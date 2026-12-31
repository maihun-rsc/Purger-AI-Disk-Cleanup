"""
Orphaned Application Leftover Detective.
Cross-references local application data directories against host-discovered installed apps
(DiscoveryBackend) and active processes to surface stale folders from likely uninstalled apps.
Always routes cleanups to the OS Recycle Bin and enforces PathGuard.
"""

from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

import psutil
from send2trash import send2trash

from src.core.discovery import DiscoveryBackend, get_discovery_backend
from src.core.guards import PathGuard, is_reparse_or_symlink
from src.core.scanner import measure_tree
from src.db.repository import PurgerRepository
from src.exceptions import SecurityViolationError, StorageOperationError, ValidationDomainError
from src.models.contracts import (
    CleanItemOutcome,
    CleanResponse,
    OrphanLeftoverItem,
    OrphanScanResponse,
)

_CORE_VENDOR_KEEP = frozenset(
    {
        "microsoft",
        "windows",
        "packages",
        "programs",
        "purger",
        "temp",
        "crashdumps",
        "npm-cache",
        "pip",
        "uv",
        "nvidia",
        "nvidia corporation",
        "apple",
        "google",
        "mozilla",
        "jetbrains",
        "docker",
        "ms-playwright",
        "ollama",
        "d3dscache",
        "elevateddiagnostics",
        "connecteddevicesplatform",
        "fontconfig",
        "com.apple",
        "huggingface",
        "go-build",
        "thumbnails",
        "homebrew",
        "pipx",
        "yarn",
        "pnpm",
        "mesa_shader_cache",
        "ruff",
        "pre-commit",
        "icloudmailagent",
        "siritts",
        "geoservices",
    }
)

_DARWIN_SYSTEM_CACHE_PREFIXES = ("com.apple.", "icloud", "apple")


def _dir_latest_mtime(root: Path, initial_mtime: float, *, max_entries: int = 120) -> float:
    latest = initial_mtime
    seen = 0
    stack = [root]
    while stack and seen < max_entries:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    seen += 1
                    try:
                        st = entry.stat(follow_symlinks=False)
                        latest = max(latest, st.st_mtime)
                        if entry.is_dir(follow_symlinks=False) and not entry.is_symlink():
                            stack.append(Path(entry.path))
                    except OSError:
                        continue
                    if seen >= max_entries:
                        break
        except OSError:
            continue
    return latest


def _installed_app_tokens(guard: PathGuard, discovery: DiscoveryBackend | None = None) -> set[str]:
    backend = discovery or get_discovery_backend(guard.platform_id)
    discovered = guard.list_discovered_protections() or backend.discover_all()
    tokens: set[str] = set()
    for item in discovered:
        if item.source != "installed_app":
            continue
        for part in (item.path.name, item.path.parent.name, item.reason):
            for tok in part.lower().replace("(", " ").replace(")", " ").split():
                if len(tok) >= 3:
                    tokens.add(tok.strip(".,:;"))
    for proc in psutil.process_iter(["name"]):
        try:
            pname = str(proc.info.get("name") or "").lower().removesuffix(".exe")
            if len(pname) >= 3:
                tokens.add(pname)
        except (psutil.Error, OSError):
            continue
    return tokens


def scan_orphaned_app_leftovers_sync(
    *,
    guard: PathGuard,
    discovery: DiscoveryBackend | None = None,
    min_days_untouched: int = 30,
    min_size_bytes: int = 5 * 1024 * 1024,
) -> OrphanScanResponse:
    """
    Scan local app-cache containers for unreferenced vendor/app directories older than
    `min_days_untouched` that do not match any discovered installed app or running process.
    """
    installed_tokens = _installed_app_tokens(guard, discovery=discovery)
    scan_root = guard.local_app_data
    now_ts = datetime.now(timezone.utc).timestamp()
    orphans: list[OrphanLeftoverItem] = []

    if not scan_root.is_dir():
        return OrphanScanResponse(orphans=[], total_bytes=0, summary="No local app root to scan.")

    try:
        with os.scandir(scan_root) as it:
            for entry in it:
                if not entry.is_dir(follow_symlinks=False):
                    continue
                p = Path(entry.path)
                if is_reparse_or_symlink(p):
                    continue
                low = entry.name.lower()
                if low in _CORE_VENDOR_KEEP or low.startswith("."):
                    continue
                if guard.platform_id == "darwin" and low.startswith(_DARWIN_SYSTEM_CACHE_PREFIXES):
                    continue
                protected, _ = guard.inspect_protection(p)
                if protected:
                    continue
                name_tokens = {t.strip("._-") for t in low.replace("-", " ").split() if len(t) >= 3}
                if any(tok in installed_tokens for tok in name_tokens):
                    continue
                try:
                    base_mtime = p.stat().st_mtime
                except OSError:
                    continue
                mtime = _dir_latest_mtime(p, base_mtime)
                days_old = max(0, int((now_ts - mtime) // 86400))
                if days_old < min_days_untouched:
                    continue
                sz, count_f = measure_tree(p)
                if sz < min_size_bytes:
                    continue
                orphans.append(
                    OrphanLeftoverItem(
                        folder_name=entry.name,
                        path=str(p.resolve()),
                        size_bytes=sz,
                        file_count=count_f,
                        days_untouched=days_old,
                        reason=(
                            f"No matching installed app or active process; untouched {days_old}d."
                        ),
                    )
                )
    except OSError as exc:
        raise StorageOperationError(
            f"Cannot scan local app directory '{scan_root}': {type(exc).__name__}",
            error_code="ORPHAN_SCAN_FAILED",
        ) from exc

    orphans.sort(key=lambda o: (-o.size_bytes, -o.days_untouched))
    total = sum(o.size_bytes for o in orphans)
    return OrphanScanResponse(
        orphans=orphans[:40],
        total_bytes=total,
        summary=f"Detected {len(orphans)} potential uninstalled-app leftover folder(s).",
    )


def recycle_orphan_leftovers_sync(
    *,
    paths: list[str],
    guard: PathGuard,
    repo: PurgerRepository,
) -> CleanResponse:
    """Safely move selected orphan app leftover folders to OS Recycle Bin via PathGuard."""
    outcomes: list[CleanItemOutcome] = []
    total_freed = 0
    total_removed = 0
    total_skipped = 0

    for raw in paths:
        if "\x00" in raw:
            raise ValidationDomainError(
                "Invalid null byte in orphan path.", error_code="INVALID_PATH"
            )
        target = guard.assert_safe_to_delete(Path(raw))
        if not target.is_relative_to(guard.local_app_data):
            raise SecurityViolationError(
                "Orphan cleanup is strictly scoped inside local app cache container.",
                error_code="ORPHAN_SCOPE_BLOCKED",
            )
        sz, count_f = measure_tree(target)
        try:
            send2trash(str(target))
            outcomes.append(
                CleanItemOutcome(
                    target=str(target),
                    mode="recycle_bin",
                    bytes_freed=sz,
                    removed_count=max(1, count_f),
                    skipped_locked_count=0,
                    errors=[],
                )
            )
            total_freed += sz
            total_removed += max(1, count_f)
        except OSError as exc:
            total_skipped += 1
            outcomes.append(
                CleanItemOutcome(
                    target=str(target),
                    mode="recycle_bin",
                    bytes_freed=0,
                    removed_count=0,
                    skipped_locked_count=1,
                    errors=[str(exc)],
                )
            )

    audit_id = f"orph_{uuid.uuid4().hex[:12]}"
    repo.insert_audit_log(
        audit_id=audit_id,
        trigger_source="orphan_recycle",
        summary=f"Recycled {len(outcomes)} orphaned app leftover folder(s)",
        bytes_freed=total_freed,
        removed_count=total_removed,
        skipped_locked_count=total_skipped,
        details=[o.model_dump() for o in outcomes],
    )
    return CleanResponse(
        audit_id=audit_id,
        scan_id="orphan_scan",
        total_bytes_freed=total_freed,
        total_removed_count=total_removed,
        total_skipped_locked=total_skipped,
        outcomes=outcomes,
    )
