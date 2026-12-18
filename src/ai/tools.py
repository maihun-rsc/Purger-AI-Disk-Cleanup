"""
Deterministic, PathGuard-enforced storage tools shared by the LangGraph AI agent,
FastAPI routes, and the Purger MCP server. Never reads private file contents and
never executes deletions without explicit human/caller confirmation.
"""

from __future__ import annotations

import os
import re
from collections import Counter
from pathlib import Path

from src.core.guards import PathGuard, is_reparse_or_symlink
from src.core.scanner import measure_tree
from src.db.repository import PurgerRepository
from src.exceptions import SecurityViolationError, StorageOperationError, ValidationDomainError
from src.models.contracts import (
    CleanRequest,
    DriveStat,
    FolderMetadataInspect,
    RelocationSuggestion,
    RuleView,
    SnapshotDeltaItem,
    SnapshotDiffResponse,
)


def fmt_bytes(num_bytes: int) -> str:
    """Human-readable byte formatter shared across AI advisor & MCP responses."""
    val = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{int(val)} B" if unit == "B" else f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{val:.2f} TB"


_QUOTED_PATH_RE = re.compile(
    r"""["']([A-Za-z]:\\[^"']+|/(?:Users|home|private|var|tmp|Volumes|mnt|media|opt)/[^"']+)["']"""
)
_RAW_PATH_RE = re.compile(
    r"""([A-Za-z]:\\[^<>|"\r\n]+|/(?:Users|home|private|var|tmp|Volumes|mnt|media|opt)/[^<>|"\r\n]+)"""
)
_TRAILING_STOP_WORDS = frozenset(
    {"permanently", "safely", "daily", "weekly", "older", "clean", "now", "please"}
)


def extract_path_from_text(text: str) -> Path | None:
    """Extract a Windows or POSIX path cleanly even when folder names contain spaces."""
    q_m = _QUOTED_PATH_RE.search(text)
    if q_m:
        return Path(q_m.group(1).strip())
    raw_m = _RAW_PATH_RE.search(text)
    if not raw_m:
        return None
    candidate_str = raw_m.group(1).strip().rstrip(".,;)?!")
    tokens = candidate_str.split(" ")
    for end in range(len(tokens), 0, -1):
        prefix = " ".join(tokens[:end]).rstrip(".,;)?!")
        try:
            p = Path(prefix)
            if p.exists():
                return p
        except (OSError, ValueError):
            continue
    while tokens and tokens[-1].lower() in _TRAILING_STOP_WORDS:
        tokens.pop()
    return Path(" ".join(tokens)) if tokens else None


def inspect_folder_metadata(
    *,
    target: Path,
    guard: PathGuard,
    rules: list[RuleView],
) -> FolderMetadataInspect:
    """
    Collect safe shallow filesystem metadata (filenames, extensions, size, protection badge)
    without ever opening or reading file contents.
    """
    if "\x00" in str(target):
        raise ValidationDomainError("Path contains invalid null byte.", error_code="INVALID_PATH")
    protected, reason = guard.inspect_protection(target)
    try:
        exists = target.exists()
        is_dir = target.is_dir() if exists else False
        resolved_str = str(target.resolve()) if exists else str(target)
    except (OSError, ValueError) as exc:
        raise ValidationDomainError(
            f"Target path cannot be inspected: {type(exc).__name__}",
            error_code="INVALID_PATH",
        ) from exc

    rule_match: str | None = None
    norm_target = os.path.normcase(resolved_str)
    for r in rules:
        if os.path.normcase(str(Path(r.target_path).resolve())) == norm_target:
            rule_match = r.id
            break

    if not exists:
        return FolderMetadataInspect(
            path=resolved_str,
            exists=False,
            is_dir=False,
            protected=protected,
            protection_reason=reason,
            matched_rule_id=rule_match,
        )

    size_b, count_f = measure_tree(target)
    ext_counts: Counter[str] = Counter()
    child_names: list[str] = []
    direct_count = 0

    if is_dir and not is_reparse_or_symlink(target):
        try:
            with os.scandir(target) as it:
                for entry in it:
                    direct_count += 1
                    if len(child_names) < 15:
                        child_names.append(entry.name)
                    if entry.is_file(follow_symlinks=False):
                        ext = Path(entry.name).suffix.lower() or "(no ext)"
                        ext_counts[ext] += 1
                    elif entry.is_dir(follow_symlinks=False):
                        ext_counts["<dir>"] += 1
                    if direct_count >= 500:
                        break
        except OSError as exc:
            raise StorageOperationError(
                f"Cannot inspect directory '{target}': {type(exc).__name__}",
                error_code="DIR_UNREADABLE",
            ) from exc
    elif target.is_file():
        ext_counts[target.suffix.lower() or "(no ext)"] = 1

    top_exts = [f"{ext}:{cnt}" for ext, cnt in ext_counts.most_common(6)]
    return FolderMetadataInspect(
        path=resolved_str,
        exists=True,
        is_dir=is_dir,
        protected=protected,
        protection_reason=reason,
        total_bytes=size_b,
        file_count=count_f,
        direct_child_count=direct_count,
        top_extensions=top_exts,
        sample_child_names=child_names,
        matched_rule_id=rule_match,
    )


def compute_snapshot_diff(repo: PurgerRepository) -> SnapshotDiffResponse:
    """Compare the latest two scan snapshots in SQLite to identify growing bloat."""
    snaps = repo.list_scan_snapshots(limit=2)
    if not snaps:
        return SnapshotDiffResponse(
            has_baseline=False,
            summary="No scan snapshots saved yet. Run a scan first.",
        )
    latest = snaps[0]
    if len(snaps) < 2:
        return SnapshotDiffResponse(
            has_baseline=False,
            latest_scan_id=latest.scan_id,
            summary=(
                f"Only one snapshot ({latest.scan_id}) recorded so far; "
                "run another scan later to track bloat growth."
            ),
        )

    prev = snaps[1]
    prev_rules = {r.id: r for r in prev.rules}
    rule_deltas: list[SnapshotDeltaItem] = []
    for r in latest.rules:
        old_bytes = prev_rules[r.id].size_bytes if r.id in prev_rules else 0
        delta = r.size_bytes - old_bytes
        if delta != 0:
            rule_deltas.append(
                SnapshotDeltaItem(
                    path_or_id=r.id,
                    name=r.name,
                    previous_bytes=old_bytes,
                    current_bytes=r.size_bytes,
                    delta_bytes=delta,
                )
            )
    rule_deltas.sort(key=lambda x: -x.delta_bytes)

    prev_items = {os.path.normcase(it.path): it for it in prev.top_items}
    item_deltas: list[SnapshotDeltaItem] = []
    for it in latest.top_items:
        key = os.path.normcase(it.path)
        old_b = prev_items[key].size_bytes if key in prev_items else 0
        delta = it.size_bytes - old_b
        if delta > 0:
            item_deltas.append(
                SnapshotDeltaItem(
                    path_or_id=it.path,
                    name=it.name,
                    previous_bytes=old_b,
                    current_bytes=it.size_bytes,
                    delta_bytes=delta,
                )
            )
    item_deltas.sort(key=lambda x: -x.delta_bytes)

    rec_delta = latest.total_reclaimable_bytes - prev.total_reclaimable_bytes
    growing_summary = (
        f"Compared {latest.scan_id} vs {prev.scan_id}: reclaimable rules changed by "
        f"{'+' if rec_delta >= 0 else '-'}{fmt_bytes(abs(rec_delta))}; "
        f"{len(item_deltas)} top directories grew."
    )
    return SnapshotDiffResponse(
        has_baseline=True,
        latest_scan_id=latest.scan_id,
        previous_scan_id=prev.scan_id,
        reclaimable_delta_bytes=rec_delta,
        growing_items=item_deltas[:8],
        growing_rules=[d for d in rule_deltas if d.delta_bytes > 0][:8],
        summary=growing_summary,
    )


def recommend_storage_relocations(
    *,
    guard: PathGuard,
    drives: list[DriveStat],
) -> list[RelocationSuggestion]:
    """
    Identify heavy toolchain/AI directories sitting on a constrained primary drive
    when a roomier secondary drive/mount is available.
    """
    if len(drives) < 2:
        return []

    home_norm = os.path.normcase(str(guard.user_home))
    primary_drive: DriveStat | None = None
    for d in sorted(drives, key=lambda x: -len(x.drive)):
        if home_norm.startswith(os.path.normcase(d.drive)):
            primary_drive = d
            break
    if primary_drive is None:
        return []

    secondary = max(
        (d for d in drives if os.path.normcase(d.drive) != os.path.normcase(primary_drive.drive)),
        key=lambda x: x.free_bytes,
        default=None,
    )
    if secondary is None or secondary.free_bytes < 10 * (1024**3):
        return []
    if primary_drive.used_pct < 70.0 and primary_drive.free_bytes > 50 * (1024**3):
        return []

    candidates: list[tuple[str, str, Path, str]] = [
        (
            "uv Wheel Cache",
            "UV_CACHE_DIR",
            guard.local_app_data / "uv" / "cache"
            if guard.platform_id == "windows"
            else guard.local_app_data / "uv",
            "Set UV_CACHE_DIR to store downloaded wheels on the secondary drive.",
        ),
        (
            "pip Wheel Cache",
            "PIP_CACHE_DIR",
            guard.local_app_data / "pip" / "cache"
            if guard.platform_id == "windows"
            else guard.local_app_data / "pip",
            "Set PIP_CACHE_DIR to redirect pip HTTP and wheel builds.",
        ),
        (
            "npm Package Cache",
            "npm_config_cache",
            guard.local_app_data / "npm-cache"
            if guard.platform_id == "windows"
            else guard.user_home / ".npm",
            "Set npm_config_cache to relocate npm downloads.",
        ),
        (
            "HuggingFace Hub Cache",
            "HF_HOME",
            guard.user_home / ".cache" / "huggingface",
            "Set HF_HOME so multi-GB model weights download onto the secondary drive.",
        ),
        (
            "Ollama Models",
            "OLLAMA_MODELS",
            guard.user_home / ".ollama" / "models",
            "Set OLLAMA_MODELS so local LLM blobs do not fill your OS drive.",
        ),
    ]

    suggestions: list[RelocationSuggestion] = []
    sec_base = Path(secondary.drive) / "dev" / "caches"
    for tool_name, env_var, current_path, reason in candidates:
        env_override = os.environ.get(env_var)
        if env_override and not os.path.normcase(env_override).startswith(
            os.path.normcase(primary_drive.drive)
        ):
            continue
        if not current_path.exists():
            continue
        size_b, _ = measure_tree(current_path)
        if size_b < 20 * (1024**2):
            continue
        slug = env_var.lower()
        target_dir = sec_base / slug
        hint = (
            f'[Environment]::SetEnvironmentVariable("{env_var}", "{target_dir}", "User")'
            if guard.platform_id == "windows"
            else f'export {env_var}="{target_dir}"'
        )
        suggestions.append(
            RelocationSuggestion(
                tool_name=tool_name,
                env_var=env_var,
                current_path=str(current_path.resolve()),
                current_bytes=size_b,
                target_root=str(target_dir),
                reason=reason,
                command_hint=hint,
            )
        )
    suggestions.sort(key=lambda s: -s.current_bytes)
    return suggestions


def build_dry_run_clean_plan(
    *,
    repo: PurgerRepository,
    guard: PathGuard,
    rule_ids: list[str] | None = None,
    manual_paths: list[str] | None = None,
) -> tuple[CleanRequest | None, list[str]]:
    """
    Build a strictly PathGuard-verified dry-run CleanRequest against the latest snapshot.
    Never returns protected paths; collects explicit warnings for any blocked candidate.
    """
    warnings: list[str] = []
    latest = repo.get_latest_scan_snapshot()
    if latest is None:
        return None, ["No scan snapshot found; run a scan before proposing cleanup."]

    rules_by_id = {r.id: r for r in repo.list_rules()}
    selected_rules: list[str] = []
    if rule_ids is None:
        selected_rules = [r.id for r in latest.rules if r.enabled_manual and r.size_bytes > 0]
    else:
        for rid in rule_ids:
            if rid not in rules_by_id:
                warnings.append(f"Skipped unknown rule id '{rid}'.")
                continue
            try:
                guard.assert_safe_to_delete(Path(rules_by_id[rid].target_path))
                selected_rules.append(rid)
            except SecurityViolationError as exc:
                warnings.append(f"Blocked rule '{rid}': {exc.detail}")

    safe_manual: list[str] = []
    for raw_p in manual_paths or []:
        try:
            safe_p = guard.assert_safe_to_delete(Path(raw_p))
            safe_manual.append(str(safe_p))
        except SecurityViolationError as exc:
            warnings.append(f"Blocked path '{raw_p}': {exc.detail}")

    if not selected_rules and not safe_manual:
        return None, warnings or ["No safe cleanable targets matched the request."]

    return (
        CleanRequest(
            scan_id=latest.scan_id,
            rule_ids=selected_rules,
            manual_paths=safe_manual,
            manual_delete_mode="recycle_bin",
        ),
        warnings,
    )
