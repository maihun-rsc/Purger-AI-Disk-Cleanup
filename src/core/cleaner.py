"""
Snapshot-verified tiered cleaner (permanent cache removal vs. Recycle Bin manual deletes).
Tracks skipped/locked files explicitly instead of swallowing permission errors.
"""

from __future__ import annotations

import os
import uuid
from pathlib import Path
from typing import Literal

from send2trash import send2trash

from src.core.guards import PathGuard, is_reparse_or_symlink
from src.core.scanner import measure_tree
from src.db.repository import PurgerRepository
from src.exceptions import ValidationDomainError
from src.models.contracts import CleanItemOutcome, CleanRequest, CleanResponse


def _delete_directory_contents_permanently(target: Path) -> tuple[int, int, int, list[str]]:
    """
    Remove unlocked files/subdirectories inside `target` permanently while preserving
    `target` itself when it is an OS/app root cache container (like %LOCALAPPDATA%\\Temp).
    Returns (bytes_freed, removed_count, skipped_locked_count, error_messages).
    """
    bytes_freed = 0
    removed = 0
    skipped = 0
    errors: list[str] = []

    if target.is_file():
        try:
            sz = os.lstat(target).st_size
            target.unlink()
            return sz, 1, 0, []
        except OSError as exc:
            return 0, 0, 1, [f"{target.name}: {exc}"]

    # Bottom-up walk without following symlinks
    for root, dirs, files in os.walk(target, topdown=False, followlinks=False):
        root_path = Path(root)
        for fname in files:
            fpath = root_path / fname
            if is_reparse_or_symlink(fpath):
                skipped += 1
                continue
            try:
                sz = os.lstat(fpath).st_size
                fpath.unlink()
                bytes_freed += sz
                removed += 1
            except OSError as exc:
                skipped += 1
                if len(errors) < 10:
                    errors.append(f"{fpath.name}: {exc}")

        for dname in dirs:
            dpath = root_path / dname
            if is_reparse_or_symlink(dpath):
                skipped += 1
                continue
            try:
                dpath.rmdir()
                removed += 1
            except OSError:
                # Directory still holds a locked file; counted under files
                continue

    return bytes_freed, removed, skipped, errors


def _recycle_target(target: Path) -> tuple[int, int, int, list[str]]:
    """Move a validated file or folder to the OS Recycle Bin cleanly."""
    size_b, count_f = measure_tree(target)
    try:
        send2trash(str(target))
        return size_b, max(1, count_f), 0, []
    except OSError as exc:
        return 0, 0, 1, [f"{target}: {exc}"]


def execute_clean_sync(
    *,
    req: CleanRequest,
    repo: PurgerRepository,
    guard: PathGuard,
    trigger_source: str = "manual",
) -> CleanResponse:
    """Execute verified cleanup against a valid scan snapshot and write SQLite audit log."""
    if not req.rule_ids and not req.manual_paths:
        raise ValidationDomainError(
            "Select at least one rule or drilldown path to clean.",
            error_code="EMPTY_CLEAN_REQUEST",
        )

    # Ensure scan snapshot exists before executing deletions
    repo.get_scan_snapshot(req.scan_id)

    outcomes: list[CleanItemOutcome] = []
    total_bytes = 0
    total_removed = 0
    total_skipped = 0

    for rule_id in dict.fromkeys(req.rule_ids):
        rule = repo.get_rule(rule_id)
        target = Path(rule.target_path)
        safe_target = guard.assert_safe_to_delete(target)
        if not safe_target.exists():
            outcomes.append(
                CleanItemOutcome(
                    target=str(safe_target),
                    mode=rule.delete_mode,
                    bytes_freed=0,
                    removed_count=0,
                    skipped_locked_count=0,
                )
            )
            continue

        if rule.delete_mode == "permanent":
            b, rem, skip, errs = _delete_directory_contents_permanently(safe_target)
        else:
            b, rem, skip, errs = _recycle_target(safe_target)

        total_bytes += b
        total_removed += rem
        total_skipped += skip
        outcomes.append(
            CleanItemOutcome(
                target=str(safe_target),
                mode=rule.delete_mode,
                bytes_freed=b,
                removed_count=rem,
                skipped_locked_count=skip,
                errors=errs,
            )
        )

    manual_mode: Literal["recycle_bin", "permanent"] = req.manual_delete_mode
    for raw_path in dict.fromkeys(req.manual_paths):
        safe_target = guard.assert_safe_to_delete(Path(raw_path))
        if not safe_target.exists():
            continue
        if manual_mode == "recycle_bin":
            b, rem, skip, errs = _recycle_target(safe_target)
        else:
            b, rem, skip, errs = _delete_directory_contents_permanently(safe_target)
            if safe_target.is_dir():
                try:
                    safe_target.rmdir()
                except OSError as exc:
                    if skip == 0:
                        skip += 1
                        errs.append(f"{safe_target.name}: {exc}")

        total_bytes += b
        total_removed += rem
        total_skipped += skip
        outcomes.append(
            CleanItemOutcome(
                target=str(safe_target),
                mode=manual_mode,
                bytes_freed=b,
                removed_count=rem,
                skipped_locked_count=skip,
                errors=errs,
            )
        )

    audit_id = f"aud_{uuid.uuid4().hex[:16]}"
    summary = (
        f"Cleaned {len(outcomes)} target(s): "
        f"{total_bytes / (1024**3):.2f} GB freed, {total_skipped} locked/skipped."
    )
    repo.insert_audit_log(
        audit_id=audit_id,
        trigger_source=trigger_source,
        summary=summary,
        bytes_freed=total_bytes,
        removed_count=total_removed,
        skipped_locked_count=total_skipped,
        details=[o.model_dump() for o in outcomes],
    )

    return CleanResponse(
        audit_id=audit_id,
        scan_id=req.scan_id,
        total_bytes_freed=total_bytes,
        total_removed_count=total_removed,
        total_skipped_locked=total_skipped,
        outcomes=outcomes,
    )
