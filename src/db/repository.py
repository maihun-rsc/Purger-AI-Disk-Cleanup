"""
SQLite WAL repository for Purger rules, scan snapshots, settings, and audit logs.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

from pydantic import ValidationError

from src.core.discovery import DiscoveredProtection
from src.core.guards import PathGuard
from src.core.platform import build_os_seed_rules, get_platform_paths
from src.exceptions import NotFoundError, StorageOperationError
from src.models.contracts import (
    AppSettingsView,
    AuditRecord,
    FleetNodeSnapshot,
    RuleView,
    ScanSnapshot,
)


def _seed_rules(guard: PathGuard) -> list[dict[str, object]]:
    """Build portable OS-native user rules dynamically from the user environment."""
    paths = get_platform_paths(
        platform_id=guard.platform_id,
        user_home=guard.user_home,
        local_app_data=guard.local_app_data,
        program_data=guard.program_data,
    )
    return build_os_seed_rules(paths)


class PurgerRepository:
    """Thread-safe SQLite WAL repository managing rules, snapshots, settings, and audits."""

    def __init__(self, db_path: Path, guard: PathGuard) -> None:
        self._db_path = db_path
        self._guard = guard
        self._lock = threading.RLock()
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = sqlite3.connect(self._db_path, timeout=15.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON;")
            with closing(conn), conn:
                yield conn

    def _init_schema(self) -> None:
        try:
            with self._connect() as conn:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS app_settings (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        weekly_scan_enabled INTEGER NOT NULL DEFAULT 1,
                        weekly_cooldown_days INTEGER NOT NULL DEFAULT 7,
                        last_weekly_scan_at TEXT NULL,
                        notify_threshold_gb REAL NOT NULL DEFAULT 2.0,
                        task_scheduler_installed INTEGER NOT NULL DEFAULT 0
                    );

                    CREATE TABLE IF NOT EXISTS rules (
                        id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        category TEXT NOT NULL,
                        description TEXT NOT NULL,
                        target_path TEXT NOT NULL,
                        delete_mode TEXT NOT NULL
                            CHECK (delete_mode IN ('permanent', 'recycle_bin')),
                        enabled_manual INTEGER NOT NULL,
                        enabled_scan INTEGER NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS scan_snapshots (
                        scan_id TEXT PRIMARY KEY,
                        created_at TEXT NOT NULL,
                        trigger_source TEXT NOT NULL,
                        payload_json TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS audit_log (
                        audit_id TEXT PRIMARY KEY,
                        created_at TEXT NOT NULL,
                        trigger_source TEXT NOT NULL,
                        summary TEXT NOT NULL,
                        bytes_freed INTEGER NOT NULL,
                        removed_count INTEGER NOT NULL,
                        skipped_locked_count INTEGER NOT NULL,
                        error_count INTEGER NOT NULL,
                        details_json TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS discovered_protections (
                        path TEXT PRIMARY KEY,
                        source TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS fleet_snapshots (
                        node_id TEXT PRIMARY KEY,
                        recorded_at TEXT NOT NULL,
                        payload_json TEXT NOT NULL
                    );
                    """
                )
                conn.execute("INSERT OR IGNORE INTO app_settings (id) VALUES (1);")
                existing = conn.execute("SELECT COUNT(*) FROM rules;").fetchone()[0]
                if existing == 0:
                    for item in _seed_rules(self._guard):
                        conn.execute(
                            """
                            INSERT INTO rules (
                                id, name, category, description, target_path,
                                delete_mode, enabled_manual, enabled_scan
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                            """,
                            (
                                item["id"],
                                item["name"],
                                item["category"],
                                item["description"],
                                item["target_path"],
                                item["delete_mode"],
                                item["enabled_manual"],
                                item["enabled_scan"],
                            ),
                        )
        except sqlite3.Error as exc:
            raise StorageOperationError(
                f"Failed to initialize SQLite storage: {type(exc).__name__}",
                error_code="DB_INIT_FAILED",
            ) from exc

    def list_rules(self) -> list[RuleView]:
        try:
            with self._connect() as conn:
                rows = conn.execute("SELECT * FROM rules ORDER BY category, name;").fetchall()
            return [
                RuleView(
                    id=str(r["id"]),
                    name=str(r["name"]),
                    category=str(r["category"]),
                    description=str(r["description"]),
                    target_path=str(r["target_path"]),
                    delete_mode=r["delete_mode"],
                    enabled_manual=bool(r["enabled_manual"]),
                    enabled_scan=bool(r["enabled_scan"]),
                )
                for r in rows
            ]
        except (sqlite3.Error, ValidationError, ValueError) as exc:
            raise StorageOperationError(
                f"Failed reading cleanup rules: {type(exc).__name__}",
                error_code="DB_OPERATION_FAILED",
            ) from exc

    def get_rule(self, rule_id: str) -> RuleView:
        try:
            with self._connect() as conn:
                row = conn.execute("SELECT * FROM rules WHERE id = ?;", (rule_id,)).fetchone()
        except sqlite3.Error as exc:
            raise StorageOperationError(
                f"Failed loading rule '{rule_id}': {type(exc).__name__}",
                error_code="DB_OPERATION_FAILED",
            ) from exc
        if row is None:
            raise NotFoundError(f"Unknown rule id: {rule_id}", error_code="RULE_NOT_FOUND")
        try:
            return RuleView(
                id=str(row["id"]),
                name=str(row["name"]),
                category=str(row["category"]),
                description=str(row["description"]),
                target_path=str(row["target_path"]),
                delete_mode=row["delete_mode"],
                enabled_manual=bool(row["enabled_manual"]),
                enabled_scan=bool(row["enabled_scan"]),
            )
        except (ValidationError, ValueError) as exc:
            raise StorageOperationError(
                f"Corrupted rule row '{rule_id}': {type(exc).__name__}",
                error_code="DB_CORRUPT_ROW",
            ) from exc

    def update_rule(
        self,
        rule_id: str,
        *,
        enabled_manual: bool | None = None,
        enabled_scan: bool | None = None,
    ) -> RuleView:
        try:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE;")
                row = conn.execute("SELECT * FROM rules WHERE id = ?;", (rule_id,)).fetchone()
                if row is None:
                    raise NotFoundError(f"Unknown rule id: {rule_id}", error_code="RULE_NOT_FOUND")
                new_manual = (
                    bool(row["enabled_manual"]) if enabled_manual is None else enabled_manual
                )
                new_scan = bool(row["enabled_scan"]) if enabled_scan is None else enabled_scan
                conn.execute(
                    "UPDATE rules SET enabled_manual = ?, enabled_scan = ? WHERE id = ?;",
                    (int(new_manual), int(new_scan), rule_id),
                )
        except sqlite3.Error as exc:
            raise StorageOperationError(
                f"Failed updating rule '{rule_id}': {type(exc).__name__}",
                error_code="DB_OPERATION_FAILED",
            ) from exc
        return self.get_rule(rule_id)

    def get_settings(self) -> AppSettingsView:
        try:
            with self._connect() as conn:
                row = conn.execute("SELECT * FROM app_settings WHERE id = 1;").fetchone()
        except sqlite3.Error as exc:
            raise StorageOperationError(
                f"Failed reading application settings: {type(exc).__name__}",
                error_code="DB_OPERATION_FAILED",
            ) from exc
        if row is None:
            raise StorageOperationError(
                "Settings record (id=1) is missing from database.",
                error_code="DB_SETTINGS_MISSING",
            )
        try:
            last_raw = row["last_weekly_scan_at"]
            last_dt = datetime.fromisoformat(str(last_raw)) if last_raw else None
            return AppSettingsView(
                weekly_scan_enabled=bool(row["weekly_scan_enabled"]),
                weekly_cooldown_days=int(row["weekly_cooldown_days"]),
                last_weekly_scan_at=last_dt,
                notify_threshold_gb=float(row["notify_threshold_gb"]),
                task_scheduler_installed=bool(row["task_scheduler_installed"]),
            )
        except (ValidationError, ValueError, TypeError) as exc:
            raise StorageOperationError(
                f"Corrupted settings row: {type(exc).__name__}",
                error_code="DB_CORRUPT_ROW",
            ) from exc

    def update_settings(
        self,
        *,
        weekly_scan_enabled: bool | None = None,
        weekly_cooldown_days: int | None = None,
        notify_threshold_gb: float | None = None,
        task_scheduler_installed: bool | None = None,
    ) -> AppSettingsView:
        try:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE;")
                row = conn.execute("SELECT * FROM app_settings WHERE id = 1;").fetchone()
                if row is None:
                    raise StorageOperationError(
                        "Settings record (id=1) is missing from database.",
                        error_code="DB_SETTINGS_MISSING",
                    )
                new_enabled = (
                    bool(row["weekly_scan_enabled"])
                    if weekly_scan_enabled is None
                    else weekly_scan_enabled
                )
                new_days = (
                    int(row["weekly_cooldown_days"])
                    if weekly_cooldown_days is None
                    else weekly_cooldown_days
                )
                new_thresh = (
                    float(row["notify_threshold_gb"])
                    if notify_threshold_gb is None
                    else notify_threshold_gb
                )
                new_sched = (
                    bool(row["task_scheduler_installed"])
                    if task_scheduler_installed is None
                    else task_scheduler_installed
                )
                conn.execute(
                    """
                    UPDATE app_settings
                    SET weekly_scan_enabled = ?,
                        weekly_cooldown_days = ?,
                        notify_threshold_gb = ?,
                        task_scheduler_installed = ?
                    WHERE id = 1;
                    """,
                    (int(new_enabled), new_days, new_thresh, int(new_sched)),
                )
        except sqlite3.Error as exc:
            raise StorageOperationError(
                f"Failed updating settings: {type(exc).__name__}",
                error_code="DB_OPERATION_FAILED",
            ) from exc
        return self.get_settings()

    def mark_weekly_scan(self, when_utc: datetime) -> None:
        iso_ts = when_utc.astimezone(timezone.utc).isoformat()
        try:
            with self._connect() as conn:
                conn.execute(
                    "UPDATE app_settings SET last_weekly_scan_at = ? WHERE id = 1;",
                    (iso_ts,),
                )
        except sqlite3.Error as exc:
            raise StorageOperationError(
                f"Failed recording weekly scan timestamp: {type(exc).__name__}",
                error_code="DB_OPERATION_FAILED",
            ) from exc

    def save_scan_snapshot(self, snapshot: ScanSnapshot) -> None:
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO scan_snapshots (scan_id, created_at, trigger_source, payload_json)
                    VALUES (?, ?, ?, ?);
                    """,
                    (
                        snapshot.scan_id,
                        snapshot.created_at.isoformat(),
                        snapshot.trigger_source,
                        snapshot.model_dump_json(),
                    ),
                )
                # Keep last 20 snapshots cleanly
                conn.execute(
                    """
                    DELETE FROM scan_snapshots
                    WHERE scan_id NOT IN (
                        SELECT scan_id FROM scan_snapshots ORDER BY created_at DESC LIMIT 20
                    );
                    """
                )
        except sqlite3.Error as exc:
            raise StorageOperationError(
                f"Failed saving scan snapshot: {type(exc).__name__}",
                error_code="DB_OPERATION_FAILED",
            ) from exc

    def get_scan_snapshot(self, scan_id: str) -> ScanSnapshot:
        try:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT payload_json FROM scan_snapshots WHERE scan_id = ?;", (scan_id,)
                ).fetchone()
        except sqlite3.Error as exc:
            raise StorageOperationError(
                f"Failed reading scan snapshot: {type(exc).__name__}",
                error_code="DB_OPERATION_FAILED",
            ) from exc
        if row is None:
            raise NotFoundError(
                f"Scan snapshot '{scan_id}' not found; run a fresh scan first.",
                error_code="SCAN_NOT_FOUND",
            )
        try:
            return ScanSnapshot.model_validate_json(str(row["payload_json"]))
        except (ValidationError, ValueError) as exc:
            raise StorageOperationError(
                f"Corrupted scan snapshot '{scan_id}': {type(exc).__name__}",
                error_code="DB_CORRUPT_ROW",
            ) from exc

    def get_latest_scan_snapshot(self) -> ScanSnapshot | None:
        try:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT payload_json FROM scan_snapshots ORDER BY created_at DESC LIMIT 1;"
                ).fetchone()
            if row is None:
                return None
            return ScanSnapshot.model_validate_json(str(row["payload_json"]))
        except (sqlite3.Error, ValidationError, ValueError) as exc:
            raise StorageOperationError(
                f"Failed loading latest scan snapshot: {type(exc).__name__}",
                error_code="DB_OPERATION_FAILED",
            ) from exc

    def list_scan_snapshots(self, limit: int = 10) -> list[ScanSnapshot]:
        """Return recent scan snapshots newest-first for historical delta diagnostics."""
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT payload_json FROM scan_snapshots ORDER BY created_at DESC LIMIT ?;",
                    (limit,),
                ).fetchall()
            return [ScanSnapshot.model_validate_json(str(r["payload_json"])) for r in rows]
        except (sqlite3.Error, ValidationError, ValueError) as exc:
            raise StorageOperationError(
                f"Failed listing scan snapshots: {type(exc).__name__}",
                error_code="DB_OPERATION_FAILED",
            ) from exc

    def insert_audit_log(
        self,
        *,
        audit_id: str,
        trigger_source: str,
        summary: str,
        bytes_freed: int,
        removed_count: int,
        skipped_locked_count: int,
        details: list[dict[str, object]],
    ) -> AuditRecord:
        now = datetime.now(timezone.utc)
        error_count = sum(
            len(errs) for item in details if isinstance((errs := item.get("errors")), list)
        )
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO audit_log (
                        audit_id, created_at, trigger_source, summary,
                        bytes_freed, removed_count, skipped_locked_count, error_count, details_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        audit_id,
                        now.isoformat(),
                        trigger_source,
                        summary,
                        bytes_freed,
                        removed_count,
                        skipped_locked_count,
                        error_count,
                        json.dumps(details),
                    ),
                )
        except sqlite3.Error as exc:
            raise StorageOperationError(
                f"Failed writing audit log: {type(exc).__name__}",
                error_code="DB_OPERATION_FAILED",
            ) from exc
        return AuditRecord(
            audit_id=audit_id,
            created_at=now,
            trigger_source=trigger_source,
            summary=summary,
            bytes_freed=bytes_freed,
            removed_count=removed_count,
            skipped_locked_count=skipped_locked_count,
            error_count=error_count,
        )

    def list_audit_logs(self, limit: int = 30) -> list[AuditRecord]:
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM audit_log ORDER BY created_at DESC LIMIT ?;",
                    (limit,),
                ).fetchall()
            return [
                AuditRecord(
                    audit_id=str(r["audit_id"]),
                    created_at=datetime.fromisoformat(str(r["created_at"])),
                    trigger_source=str(r["trigger_source"]),
                    summary=str(r["summary"]),
                    bytes_freed=int(r["bytes_freed"]),
                    removed_count=int(r["removed_count"]),
                    skipped_locked_count=int(r["skipped_locked_count"]),
                    error_count=int(r["error_count"]),
                )
                for r in rows
            ]
        except (sqlite3.Error, ValidationError, ValueError, TypeError) as exc:
            raise StorageOperationError(
                f"Failed listing audit logs: {type(exc).__name__}",
                error_code="DB_OPERATION_FAILED",
            ) from exc

    def save_discovered_protections(self, items: list[DiscoveredProtection]) -> None:
        """Persist current machine-discovered cloud, shell, and installed-app protections."""
        now_iso = datetime.now(timezone.utc).isoformat()
        try:
            with self._connect() as conn:
                conn.execute("DELETE FROM discovered_protections;")
                for item in items:
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO discovered_protections (
                            path, source, reason, updated_at
                        ) VALUES (?, ?, ?, ?);
                        """,
                        (str(item.path), item.source, item.reason, now_iso),
                    )
        except sqlite3.Error as exc:
            raise StorageOperationError(
                f"Failed saving discovered protections: {type(exc).__name__}",
                error_code="DB_OPERATION_FAILED",
            ) from exc

    def list_discovered_protections(self) -> list[DiscoveredProtection]:
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT path, source, reason FROM discovered_protections ORDER BY path;"
                ).fetchall()
            return [
                DiscoveredProtection(
                    path=Path(str(r["path"])),
                    source=str(r["source"]),
                    reason=str(r["reason"]),
                )
                for r in rows
            ]
        except sqlite3.Error as exc:
            raise StorageOperationError(
                f"Failed reading discovered protections: {type(exc).__name__}",
                error_code="DB_OPERATION_FAILED",
            ) from exc

    def upsert_custom_rule(
        self,
        *,
        rule_id: str,
        name: str,
        category: str,
        description: str,
        target_path: str,
        delete_mode: str = "recycle_bin",
        enabled_manual: bool = False,
        enabled_scan: bool = True,
    ) -> RuleView:
        """Insert or update a PathGuard-verified custom or community cleanup rule."""
        self._guard.assert_safe_to_delete(Path(target_path))
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO rules (
                        id, name, category, description, target_path,
                        delete_mode, enabled_manual, enabled_scan
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        rule_id,
                        name,
                        category,
                        description,
                        target_path,
                        delete_mode,
                        int(enabled_manual),
                        int(enabled_scan),
                    ),
                )
        except sqlite3.Error as exc:
            raise StorageOperationError(
                f"Failed saving custom rule '{rule_id}': {type(exc).__name__}",
                error_code="DB_OPERATION_FAILED",
            ) from exc
        return self.get_rule(rule_id)

    def save_fleet_snapshot(self, node: FleetNodeSnapshot) -> None:
        """Persist a multi-machine Tailscale/fleet telemetry snapshot cleanly."""
        utc_ts = node.recorded_at.astimezone(timezone.utc).isoformat()
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO fleet_snapshots (node_id, recorded_at, payload_json)
                    VALUES (?, ?, ?);
                    """,
                    (node.node_id, utc_ts, node.model_dump_json()),
                )
        except sqlite3.Error as exc:
            raise StorageOperationError(
                f"Failed saving fleet snapshot: {type(exc).__name__}",
                error_code="DB_OPERATION_FAILED",
            ) from exc

    def list_fleet_snapshots(self) -> list[FleetNodeSnapshot]:
        """List stored multi-machine fleet snapshots newest-first."""
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT payload_json FROM fleet_snapshots ORDER BY recorded_at DESC;"
                ).fetchall()
            return [FleetNodeSnapshot.model_validate_json(str(r["payload_json"])) for r in rows]
        except (sqlite3.Error, ValidationError, ValueError) as exc:
            raise StorageOperationError(
                f"Failed listing fleet snapshots: {type(exc).__name__}",
                error_code="DB_OPERATION_FAILED",
            ) from exc
