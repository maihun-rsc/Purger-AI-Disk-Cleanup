"""
Process-Lock Resolver for Purger.
When cleanup encounters locked files (e.g., WinError 32 / busy browser/IDE handles),
inspects running processes via psutil to identify which app holds the lock without force-killing.
"""

from __future__ import annotations

import os
from pathlib import Path

import psutil

from src.exceptions import ValidationDomainError
from src.models.contracts import LockHolderItem, LockResolveResponse


def inspect_locked_processes(
    *,
    target_paths: list[str],
    max_processes: int = 120,
) -> LockResolveResponse:
    """Inspect active user processes to identify open file locks inside target directories."""
    resolved_targets: list[Path] = []
    for raw_p in target_paths:
        stripped = raw_p.strip()
        if not stripped:
            continue
        if "\x00" in stripped:
            raise ValidationDomainError(
                "Path contains invalid null byte.", error_code="INVALID_PATH"
            )
        try:
            resolved_targets.append(Path(stripped).resolve())
        except (OSError, ValueError) as exc:
            raise ValidationDomainError(
                f"Invalid lock inspection path '{stripped}': {type(exc).__name__}",
                error_code="INVALID_PATH",
            ) from exc
    if not resolved_targets:
        return LockResolveResponse(
            holders=[],
            checked_paths=[],
            advice="Pass one or more target paths to inspect active file locks.",
        )

    holders: list[LockHolderItem] = []
    seen_pairs: set[tuple[int, str]] = set()
    norm_targets = [(t, os.path.normcase(str(t))) for t in resolved_targets]

    scanned = 0
    access_denied_count = 0
    truncated = False
    for proc in psutil.process_iter(["pid", "name", "exe"]):
        if scanned >= max_processes or len(holders) >= 25:
            truncated = True
            break
        if proc.info["pid"] <= 4 or not proc.info.get("exe"):
            access_denied_count += 1
            continue
        try:
            open_files = proc.open_files()
        except psutil.AccessDenied:
            access_denied_count += 1
            continue
        except (psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            continue
        scanned += 1

        proc_name = str(proc.info.get("name") or f"pid-{proc.pid}")
        proc_exe = str(proc.info["exe"]) if proc.info.get("exe") else None
        for of in open_files:
            fpath_norm = os.path.normcase(of.path)
            for _raw_t, norm_t in norm_targets:
                if fpath_norm == norm_t or fpath_norm.startswith(norm_t + os.sep):
                    pair = (proc.pid, proc_name)
                    if pair not in seen_pairs:
                        seen_pairs.add(pair)
                        holders.append(
                            LockHolderItem(
                                pid=proc.pid,
                                process_name=proc_name,
                                executable=proc_exe,
                                locked_path=of.path,
                            )
                        )
                    break

    if not holders:
        advice = (
            "No direct user-accessible open handles matched right now "
            "(locks may belong to elevated services or recently exited child processes)."
        )
    else:
        app_names = sorted({h.process_name for h in holders})
        advice = (
            f"Close or restart {', '.join(app_names[:5])} and retry cleanup to free locked files."
        )

    warnings: list[str] = []
    if access_denied_count:
        warnings.append(f"Skipped {access_denied_count} elevated/inaccessible system process(es).")
    if truncated:
        warnings.append(f"Process handle scan capped at {max_processes} inspectable processes.")

    return LockResolveResponse(
        holders=holders,
        checked_paths=[str(t) for t in resolved_targets],
        warnings=warnings,
        advice=advice,
    )
