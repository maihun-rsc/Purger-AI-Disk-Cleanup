"""
Official MCP Server (`purger-mcp`) exposing Purger's PathGuard-enforced disk analysis,
snapshot delta diffing, drive relocation advice, and approval-gated cleanup to AI IDEs
(Antigravity, Claude Code, Cursor).
"""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer

from src.ai.insights import (
    compile_natural_language_rule,
    compute_preflight,
    predict_disk_exhaustion,
)
from src.ai.report import generate_security_cleanup_report
from src.ai.tools import (
    build_dry_run_clean_plan,
    compute_snapshot_diff,
    inspect_folder_metadata,
    recommend_storage_relocations,
)
from src.config import Settings
from src.core.cleaner import execute_clean_sync
from src.core.dev_bloat import (
    analyze_cross_repo_duplication,
    analyze_platform_bloat_sync,
    scan_stale_dev_artifacts_sync,
)
from src.core.discovery import get_discovery_backend
from src.core.duplicates import scan_duplicates_sync
from src.core.guards import PathGuard
from src.core.locks import inspect_locked_processes
from src.core.scanner import browse_directory_sync, get_drive_stats, run_scan_sync
from src.core.system_space import get_system_space_breakdown
from src.db.repository import PurgerRepository
from src.exceptions import ValidationDomainError
from src.models.contracts import AIReportRequest, CleanRequest
from src.security.cybershield import inspect_archive_safety, run_cybershield_audit_sync
from src.security.orphans import scan_orphaned_app_leftovers_sync
from src.security.persistence import audit_persistence_sync
from src.security.secrets import scan_secrets_sync


def create_purger_mcp(
    *,
    settings: Settings | None = None,
    guard: PathGuard | None = None,
    repo: PurgerRepository | None = None,
) -> MCPServer:
    """Construct a wired Purger MCPServer using shared repository and PathGuard invariants."""
    resolved_settings = settings or Settings()
    resolved_guard = guard or PathGuard()
    resolved_repo = repo or PurgerRepository(resolved_settings.resolved_db_path, resolved_guard)
    cached = resolved_repo.list_discovered_protections()
    if cached and not resolved_guard.list_discovered_protections():
        resolved_guard.set_discovered_protections(cached)

    mcp = MCPServer(
        name="purger-mcp",
        title="Purger Storage Engineer MCP",
        description="Safe, PathGuard-enforced disk bloat scanner, protector, and cleaner.",
        version="0.1.0",
    )

    @mcp.tool(description="List mounted drives/volumes and current capacity metrics.")
    def purger_drive_status() -> dict[str, Any]:
        return {"drives": [d.model_dump() for d in get_drive_stats()]}

    @mcp.tool(description="Run a non-destructive user-level bloat scan and save snapshot.")
    def purger_run_scan() -> dict[str, Any]:
        snap = run_scan_sync(
            repo=resolved_repo,
            guard=resolved_guard,
            trigger_source="cli",
            discovery=get_discovery_backend(resolved_guard.platform_id),
        )
        return snap.model_dump(mode="json")

    @mcp.tool(description="Browse directory children sorted largest-first with protection flags.")
    def purger_browse_folder(path: str | None = None) -> dict[str, Any]:
        target = Path(path) if path else resolved_guard.user_home
        res = browse_directory_sync(target_path=target, repo=resolved_repo, guard=resolved_guard)
        return res.model_dump(mode="json")

    @mcp.tool(
        description="Inspect shallow metadata and protection status without reading file contents."
    )
    def purger_inspect_path(path: str) -> dict[str, Any]:
        insp = inspect_folder_metadata(
            target=Path(path),
            guard=resolved_guard,
            rules=resolved_repo.list_rules(),
        )
        return insp.model_dump(mode="json")

    @mcp.tool(description="Diff the latest two scan snapshots to identify growing bloat.")
    def purger_snapshot_diff() -> dict[str, Any]:
        return compute_snapshot_diff(resolved_repo).model_dump(mode="json")

    @mcp.tool(description="Suggest safe env-var cache relocations when the primary drive is tight.")
    def purger_relocation_advice() -> dict[str, Any]:
        items = recommend_storage_relocations(guard=resolved_guard, drives=get_drive_stats())
        return {"relocations": [r.model_dump() for r in items]}

    @mcp.tool(
        description="Prepare a PathGuard-validated dry-run cleanup plan without deleting anything."
    )
    def purger_propose_clean(
        rule_ids: list[str] | None = None,
        manual_paths: list[str] | None = None,
    ) -> dict[str, Any]:
        plan, warnings = build_dry_run_clean_plan(
            repo=resolved_repo,
            guard=resolved_guard,
            rule_ids=rule_ids,
            manual_paths=manual_paths,
        )
        return {
            "proposed_plan": plan.model_dump() if plan is not None else None,
            "warnings": warnings,
        }

    @mcp.tool(
        description=(
            "Execute a proposed cleanup plan. Requires confirm_execute=True and enforces "
            "PathGuard + SQLite audit logging."
        )
    )
    def purger_execute_clean(
        scan_id: str,
        rule_ids: list[str] | None = None,
        manual_paths: list[str] | None = None,
        manual_delete_mode: Literal["recycle_bin", "permanent"] = "recycle_bin",
        confirm_execute: bool = False,
    ) -> dict[str, Any]:
        if not confirm_execute:
            return {
                "executed": False,
                "detail": (
                    "Refused: pass confirm_execute=True after reviewing purger_propose_clean."
                ),
            }
        req = CleanRequest(
            scan_id=scan_id,
            rule_ids=rule_ids or [],
            manual_paths=manual_paths or [],
            manual_delete_mode=manual_delete_mode,
        )
        res = execute_clean_sync(
            req=req,
            repo=resolved_repo,
            guard=resolved_guard,
            trigger_source="mcp_agent",
        )
        return {"executed": True, "result": res.model_dump()}

    @mcp.tool(description="Audit OS startup & persistence entries (Registry, LaunchAgents, XDG).")
    def purger_audit_persistence() -> dict[str, Any]:
        return audit_persistence_sync(
            platform_id=resolved_guard.platform_id,
            user_home=resolved_guard.user_home,
            config_root=resolved_guard.config_root,
        ).model_dump(mode="json")

    @mcp.tool(
        description=(
            "Scan local shell history, shallow .env files, and SSH keys for exposed secrets "
            "(all secrets are masked/redacted)."
        )
    )
    def purger_scan_secrets() -> dict[str, Any]:
        return scan_secrets_sync(guard=resolved_guard).model_dump(mode="json")

    @mcp.tool(description="Find stale developer artifacts (node_modules, .venv, target, .gradle).")
    def purger_scan_stale_dev(stale_days: int = 60) -> dict[str, Any]:
        if stale_days < 1 or stale_days > 3650:
            raise ValidationDomainError(
                "stale_days must be between 1 and 3650.",
                error_code="INVALID_STALE_DAYS",
            )
        return scan_stale_dev_artifacts_sync(
            guard=resolved_guard,
            stale_days_threshold=stale_days,
        ).model_dump(mode="json")

    @mcp.tool(description="Analyze Docker / WSL2 / Xcode / Podman storage footprints safely.")
    def purger_platform_bloat() -> dict[str, Any]:
        return analyze_platform_bloat_sync(
            guard=resolved_guard,
            platform_id=resolved_guard.platform_id,
        ).model_dump(mode="json")

    @mcp.tool(description="Generate a redacted Markdown security and storage audit report.")
    def purger_generate_report(include_llm_summary: bool = False) -> dict[str, Any]:
        return generate_security_cleanup_report(
            req=AIReportRequest(include_llm_summary=include_llm_summary),
            repo=resolved_repo,
            guard=resolved_guard,
            settings=resolved_settings,
        ).model_dump(mode="json")

    @mcp.tool(
        description=(
            "Pre-flight check before cloning repos or installing big models/images; "
            "proposes safe cleanup if free GB < required_gb."
        )
    )
    def purger_preflight(required_gb: float = 10.0) -> dict[str, Any]:
        if not math.isfinite(required_gb) or required_gb < 0.5 or required_gb > 100_000.0:
            raise ValidationDomainError(
                "required_gb must be a finite number between 0.5 and 100000.0.",
                error_code="INVALID_REQUIRED_GB",
            )
        return compute_preflight(
            required_gb=required_gb,
            repo=resolved_repo,
            guard=resolved_guard,
        ).model_dump(mode="json")

    @mcp.tool(description="Forecast disk exhaustion velocity and generate weekly digest.")
    def purger_forecast() -> dict[str, Any]:
        return predict_disk_exhaustion(
            repo=resolved_repo,
            guard=resolved_guard,
        ).model_dump(mode="json")

    @mcp.tool(description="Identify running processes holding file locks on paths.")
    def purger_explain_locks(paths: list[str]) -> dict[str, Any]:
        return inspect_locked_processes(target_paths=paths).model_dump(mode="json")

    @mcp.tool(description="Detect orphaned local app-data folders from uninstalled software.")
    def purger_find_orphans() -> dict[str, Any]:
        return scan_orphaned_app_leftovers_sync(guard=resolved_guard).model_dump(mode="json")

    @mcp.tool(description="Scan a directory for exact SHA-256 and near-duplicate files.")
    def purger_find_duplicates(path: str | None = None) -> dict[str, Any]:
        target = Path(path) if path else (resolved_guard.user_home / "Downloads")
        return scan_duplicates_sync(root_path=target, guard=resolved_guard).model_dump(mode="json")

    @mcp.tool(description="Find duplicated dependencies across multiple local repos.")
    def purger_cross_repo_duplication() -> dict[str, Any]:
        return analyze_cross_repo_duplication(guard=resolved_guard).model_dump(mode="json")

    @mcp.tool(description="Compile natural-language rule into PathGuard-checked dry-run rule.")
    def purger_compile_rule(instruction: str, save: bool = False) -> dict[str, Any]:
        return compile_natural_language_rule(
            instruction=instruction,
            guard=resolved_guard,
            repo=resolved_repo,
            settings=resolved_settings,
            save=save,
        ).model_dump(mode="json")

    @mcp.tool(
        description=(
            "Read-only system space breakdown: APFS volumes, staged OS update vs Time Machine "
            "snapshots, live swap/RAM consumers, and TCC-unreadable directories."
        )
    )
    def purger_system_space(top_processes: int = 10) -> dict[str, Any]:
        if top_processes < 1 or top_processes > 50:
            raise ValidationDomainError(
                "top_processes must be between 1 and 50.",
                error_code="INVALID_TOP_PROCESSES",
            )
        return get_system_space_breakdown(
            guard=resolved_guard, top_processes=top_processes
        ).model_dump(mode="json")

    @mcp.tool(
        description=(
            "Run offline Cybershield audit (firewall/Gatekeeper/SIP/Defender status, "
            "Downloads risk triage, and Chromium extension permission metadata)."
        )
    )
    def purger_cybershield_audit() -> dict[str, Any]:
        return run_cybershield_audit_sync(guard=resolved_guard).model_dump(mode="json")

    @mcp.tool(
        description=(
            "Inspect a .zip or .tar archive header for zip-slip traversal, symlink escapes, "
            "and compression-ratio bombs without extracting anything."
        )
    )
    def purger_check_archive(path: str) -> dict[str, Any]:
        return inspect_archive_safety(archive_path=Path(path), guard=resolved_guard).model_dump(
            mode="json"
        )

    return mcp


def main() -> None:
    mcp = create_purger_mcp()
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
