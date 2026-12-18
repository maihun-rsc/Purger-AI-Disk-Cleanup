"""
Non-blocking os.scandir disk bloat scanner with reparse-point safety and exact folder drilldown.
"""

from __future__ import annotations

import os
import time
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from src.core.discovery import DiscoveryBackend, get_discovery_backend
from src.core.guards import PathGuard, is_reparse_or_symlink
from src.core.platform import get_mounted_drives
from src.db.repository import PurgerRepository
from src.exceptions import NotFoundError, StorageOperationError, ValidationDomainError
from src.models.contracts import (
    BrowseResponse,
    DrilldownNode,
    DriveStat,
    RuleView,
    ScanSnapshot,
)


def _safe_resolve(path: Path) -> Path:
    if "\x00" in str(path):
        raise ValidationDomainError("Path contains invalid null byte.", error_code="INVALID_PATH")
    try:
        return path.resolve()
    except (OSError, ValueError) as exc:
        raise ValidationDomainError(
            f"Path cannot be resolved safely: {type(exc).__name__}",
            error_code="INVALID_PATH",
        ) from exc


def get_drive_stats() -> list[DriveStat]:
    """Read real capacity metrics across mounted drives on Windows, macOS, and Linux."""
    return get_mounted_drives()


def measure_tree(path: Path) -> tuple[int, int]:
    """
    Iteratively sum regular file sizes and file counts under `path`.
    Explicitly skips symlinks and Windows reparse points to prevent junction loops
    or misreporting cloud-only placeholders.
    """
    if not path.exists() or is_reparse_or_symlink(path):
        return 0, 0
    if path.is_file():
        try:
            return os.lstat(path).st_size, 1
        except OSError:
            return 0, 0

    total_bytes = 0
    file_count = 0
    stack = [str(path)]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        st = entry.stat(follow_symlinks=False)
                        attrs = getattr(st, "st_file_attributes", 0)
                        if attrs & 0x400:
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            total_bytes += st.st_size
                            file_count += 1
                    except OSError:
                        continue
        except OSError:
            continue
    return total_bytes, file_count


def _build_rule_index(rules: list[RuleView]) -> dict[str, str]:
    index: dict[str, str] = {}
    for rule in rules:
        index[os.path.normcase(str(Path(rule.target_path).resolve()))] = rule.id
    return index


def _scan_candidate_roots(guard: PathGuard) -> list[Path]:
    """Return top-level and OS-native cache/package roots so hidden bloat stands out."""
    roots: list[Path] = []
    home = guard.user_home
    cache_root = guard.local_app_data
    parents: list[Path] = [home, cache_root]
    skip_containers = {cache_root.resolve()}
    if guard.platform_id == "windows":
        packages = cache_root / "Packages"
        parents.append(packages)
        skip_containers.add((home / "AppData").resolve())
        skip_containers.add(packages.resolve())
    elif guard.platform_id == "darwin":
        skip_containers.add((home / "Library").resolve())
    else:
        dot_cache = (home / ".cache").resolve()
        if dot_cache != cache_root.resolve():
            parents.append(dot_cache)
            skip_containers.add(dot_cache)

    for parent in parents:
        if not parent.exists() or is_reparse_or_symlink(parent):
            continue
        try:
            with os.scandir(parent) as it:
                for entry in it:
                    p = Path(entry.path)
                    if p.resolve() in skip_containers:
                        continue
                    roots.append(p)
        except OSError:
            continue
    return roots


def run_scan_sync(
    *,
    repo: PurgerRepository,
    guard: PathGuard,
    trigger_source: Literal["manual", "weekly_logon", "cli"] = "manual",
    discovery: DiscoveryBackend | None = None,
    progress_cb: Callable[[str, int, int], None] | None = None,
) -> ScanSnapshot:
    """Perform dynamic protection discovery + user-level scan and save SQLite snapshot."""
    if not guard.user_home.is_dir():
        raise StorageOperationError(
            f"User home directory does not exist: {guard.user_home}",
            error_code="USER_HOME_MISSING",
        )
    t0 = time.perf_counter()
    active_discovery = discovery or get_discovery_backend(guard.platform_id)
    discovered = active_discovery.discover_all()
    if discovered:
        guard.set_discovered_protections(discovered)
        repo.save_discovered_protections(discovered)

    drives = get_drive_stats()
    base_rules = repo.list_rules()
    rule_index = _build_rule_index(base_rules)

    candidate_paths = _scan_candidate_roots(guard)
    total_steps = len(base_rules) + len(candidate_paths)
    step = 0

    measured_rules: list[RuleView] = []
    reclaimable_total = 0

    for rule in base_rules:
        step += 1
        target = Path(rule.target_path)
        if progress_cb:
            progress_cb(f"Scanning rule: {rule.name}", step, max(total_steps, 1))
        if rule.enabled_scan and target.exists():
            size_b, count_f = measure_tree(target)
            exists = True
            if rule.enabled_manual:
                reclaimable_total += size_b
        else:
            size_b, count_f = 0, 0
            exists = target.exists()

        measured_rules.append(
            RuleView(
                id=rule.id,
                name=rule.name,
                category=rule.category,
                description=rule.description,
                target_path=rule.target_path,
                delete_mode=rule.delete_mode,
                scope=rule.scope,
                enabled_manual=rule.enabled_manual,
                enabled_scan=rule.enabled_scan,
                exists_on_disk=exists,
                size_bytes=size_b,
                file_count=count_f,
            )
        )

    drill_nodes: list[DrilldownNode] = []
    seen_paths: set[str] = set()
    for p in candidate_paths:
        step += 1
        if progress_cb:
            progress_cb(f"Inspecting: {p}", step, max(total_steps, 1))
        resolved_str = str(p.resolve())
        key = os.path.normcase(resolved_str)
        if key in seen_paths:
            continue
        seen_paths.add(key)
        size_b, count_f = measure_tree(p)
        if size_b <= 0:
            continue
        protected, reason = guard.inspect_protection(p)
        drill_nodes.append(
            DrilldownNode(
                path=resolved_str,
                name=p.name,
                is_dir=p.is_dir(),
                size_bytes=size_b,
                file_count=count_f,
                protected=protected,
                protection_reason=reason,
                matched_rule_id=rule_index.get(key),
            )
        )

    drill_nodes.sort(key=lambda n: (-n.size_bytes, n.path.lower()))
    duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    snapshot = ScanSnapshot(
        scan_id=f"scan_{uuid.uuid4().hex[:16]}",
        created_at=datetime.now(timezone.utc),
        trigger_source=trigger_source,
        drives=drives,
        rules=measured_rules,
        top_items=drill_nodes[:40],
        total_reclaimable_bytes=reclaimable_total,
        duration_ms=duration_ms,
    )
    repo.save_scan_snapshot(snapshot)
    return snapshot


def browse_directory_sync(
    *,
    target_path: Path,
    repo: PurgerRepository,
    guard: PathGuard,
) -> BrowseResponse:
    """Inspect children of `target_path` sorted largest-first for interactive drilldown."""
    resolved = _safe_resolve(target_path)
    if not resolved.exists() or not resolved.is_dir():
        raise NotFoundError(f"Directory not found: {resolved}", error_code="DIR_NOT_FOUND")

    rule_index = _build_rule_index(repo.list_rules())
    cur_protected, cur_reason = guard.inspect_protection(resolved)

    children: list[DrilldownNode] = []
    try:
        with os.scandir(resolved) as it:
            for entry in it:
                p = Path(entry.path)
                if is_reparse_or_symlink(p):
                    children.append(
                        DrilldownNode(
                            path=str(p),
                            name=entry.name,
                            is_dir=entry.is_dir(follow_symlinks=False),
                            size_bytes=0,
                            file_count=0,
                            protected=True,
                            protection_reason="Symlink or junction reparse point.",
                            matched_rule_id=None,
                        )
                    )
                    continue
                size_b, count_f = measure_tree(p)
                child_resolved = str(p.resolve())
                c_prot, c_reason = guard.inspect_protection(p)
                children.append(
                    DrilldownNode(
                        path=child_resolved,
                        name=entry.name,
                        is_dir=entry.is_dir(follow_symlinks=False),
                        size_bytes=size_b,
                        file_count=count_f,
                        protected=c_prot,
                        protection_reason=c_reason,
                        matched_rule_id=rule_index.get(os.path.normcase(child_resolved)),
                    )
                )
    except OSError as exc:
        raise NotFoundError(
            f"Cannot list directory contents: {exc}",
            error_code="DIR_UNREADABLE",
        ) from exc

    children.sort(key=lambda n: (-n.size_bytes, n.name.lower()))
    parent_str = str(resolved.parent) if resolved.parent != resolved else None
    return BrowseResponse(
        current_path=str(resolved),
        parent_path=parent_str,
        protected=cur_protected,
        protection_reason=cur_reason,
        children=children[:100],
    )
