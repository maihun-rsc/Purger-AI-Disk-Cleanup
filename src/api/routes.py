"""
Authenticated loopback API routes for Purger (scan SSE, folder drilldown, toggles, clean, audit).
"""

from __future__ import annotations

import asyncio
import hmac
import json
import socket
from collections.abc import AsyncIterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import structlog
from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.responses import StreamingResponse

from src.ai.agent import probe_ollama, run_purger_agent
from src.ai.insights import (
    compile_natural_language_rule,
    compute_preflight,
    explain_persistence_entry,
    predict_disk_exhaustion,
)
from src.ai.report import generate_security_cleanup_report
from src.ai.tools import compute_snapshot_diff, inspect_folder_metadata
from src.config import Settings
from src.core.cleaner import execute_clean_sync
from src.core.dev_bloat import (
    analyze_cross_repo_duplication,
    analyze_platform_bloat_sync,
    clean_stale_artifacts_sync,
    scan_stale_dev_artifacts_sync,
    simulate_clean_blast_radius,
)
from src.core.discovery import DiscoveryBackend
from src.core.duplicates import scan_duplicates_sync
from src.core.guards import PathGuard
from src.core.locks import inspect_locked_processes
from src.core.rule_hub import install_community_rule, load_community_rules
from src.core.scanner import browse_directory_sync, get_drive_stats, run_scan_sync
from src.core.scheduler import sync_logon_task
from src.core.system_space import get_system_space_breakdown
from src.db.repository import PurgerRepository
from src.exceptions import AuthenticationError, PurgerError
from src.models.contracts import (
    AIAskRequest,
    AIAskResponse,
    AIReportRequest,
    AIReportResponse,
    AIStatusResponse,
    AppSettingsView,
    ArchiveSafetyReport,
    BlastRadiusEstimate,
    BrowseResponse,
    CleanRequest,
    CleanResponse,
    CommunityRuleItem,
    CrossRepoDupResponse,
    CustomRuleCompileRequest,
    CustomRuleProposal,
    CybershieldAuditResponse,
    DuplicateScanResponse,
    ExhaustionForecastResponse,
    FleetNodeSnapshot,
    FleetSummaryResponse,
    FolderMetadataInspect,
    LockResolveResponse,
    OrphanRecycleRequest,
    OrphanScanResponse,
    PersistenceAuditResponse,
    PersistenceExplainRequest,
    PersistenceExplainResponse,
    PersistenceToggleRequest,
    PlatformBloatResponse,
    PreflightResponse,
    RuleToggleRequest,
    RuleView,
    SecretRemediateRequest,
    SecretScanResponse,
    SettingsUpdateRequest,
    SnapshotDiffResponse,
    StaleArtifactCleanRequest,
    StaleDevScanResponse,
    SystemSpaceBreakdownResponse,
)
from src.security.orphans import (
    recycle_orphan_leftovers_sync,
    scan_orphaned_app_leftovers_sync,
)
from src.security.persistence import audit_persistence_sync, toggle_user_persistence_item
from src.security.secrets import remediate_secret_finding, scan_secrets_sync

router = APIRouter()


def get_repo(request: Request) -> PurgerRepository:
    return request.app.state.repo  # type: ignore[no-any-return]


def get_guard(request: Request) -> PathGuard:
    return request.app.state.guard  # type: ignore[no-any-return]


def get_discovery(request: Request) -> DiscoveryBackend:
    return request.app.state.discovery  # type: ignore[no-any-return]


def get_settings(request: Request) -> Settings:
    return request.app.state.settings  # type: ignore[no-any-return]


def require_local_token(
    request: Request,
    x_purger_token: str | None = Header(default=None, alias="X-Purger-Token"),
) -> None:
    """Enforce per-launch loopback token on all API mutations and queries."""
    expected: str = request.app.state.session_token
    if not x_purger_token or not hmac.compare_digest(x_purger_token, expected):
        raise AuthenticationError(
            "Invalid or missing local session token.",
            error_code="INVALID_SESSION_TOKEN",
        )


@router.get("/api/v1/health", tags=["health"])
async def health() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/api/v1/state", dependencies=[Depends(require_local_token)], tags=["state"])
async def get_dashboard_state(
    repo: PurgerRepository = Depends(get_repo),  # noqa: B008
    guard: PathGuard = Depends(get_guard),  # noqa: B008
) -> dict[str, Any]:
    drives = await asyncio.to_thread(get_drive_stats)
    return {
        "drives": [d.model_dump() for d in drives],
        "rules": [r.model_dump() for r in repo.list_rules()],
        "settings": repo.get_settings().model_dump(mode="json"),
        "latest_scan": (
            latest.model_dump(mode="json")
            if (latest := repo.get_latest_scan_snapshot()) is not None
            else None
        ),
        "audit_logs": [a.model_dump(mode="json") for a in repo.list_audit_logs(limit=25)],
        "default_browse_path": str(guard.user_home),
    }


@router.post("/api/v1/scan/stream", dependencies=[Depends(require_local_token)], tags=["scan"])
async def stream_scan(
    repo: PurgerRepository = Depends(get_repo),  # noqa: B008
    guard: PathGuard = Depends(get_guard),  # noqa: B008
    discovery: DiscoveryBackend = Depends(get_discovery),  # noqa: B008
) -> StreamingResponse:
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[tuple[str, dict[str, Any]]] = asyncio.Queue()

    def on_progress(label: str, step: int, total: int) -> None:
        if loop.is_closed():
            return
        try:
            loop.call_soon_threadsafe(
                queue.put_nowait,
                ("progress", {"label": label, "step": step, "total": total}),
            )
        except RuntimeError:
            return

    async def worker() -> None:
        try:
            snap = await asyncio.to_thread(
                run_scan_sync,
                repo=repo,
                guard=guard,
                trigger_source="manual",
                discovery=discovery,
                progress_cb=on_progress,
            )
            await queue.put(("snapshot", snap.model_dump(mode="json")))
        except PurgerError as exc:
            await queue.put(("error", {"code": exc.error_code, "detail": exc.detail}))
        except Exception as exc:
            structlog.get_logger(__name__).exception(
                "stream_scan_failed", error_type=type(exc).__name__
            )
            await queue.put(
                ("error", {"code": "SCAN_FAILED", "detail": f"Scan failed: {type(exc).__name__}"})
            )
        finally:
            await queue.put(("done", {}))

    task = asyncio.create_task(worker())

    async def event_stream() -> AsyncIterator[str]:
        try:
            while True:
                ev_type, payload = await queue.get()
                if ev_type == "done":
                    break
                yield f"event: {ev_type}\ndata: {json.dumps(payload)}\n\n"
        finally:
            if not task.done():
                task.cancel()

    return StreamingResponse(event_stream(), media_type="text/event-stream")


@router.get(
    "/api/v1/browse",
    response_model=BrowseResponse,
    dependencies=[Depends(require_local_token)],
    tags=["browse"],
)
async def browse_folder(
    path: str | None = Query(default=None),
    repo: PurgerRepository = Depends(get_repo),  # noqa: B008
    guard: PathGuard = Depends(get_guard),  # noqa: B008
) -> BrowseResponse:
    target = Path(path) if path else guard.user_home
    return await asyncio.to_thread(
        browse_directory_sync, target_path=target, repo=repo, guard=guard
    )


@router.patch(
    "/api/v1/rules/{rule_id}",
    response_model=RuleView,
    dependencies=[Depends(require_local_token)],
    tags=["rules"],
)
async def toggle_rule(
    rule_id: str,
    payload: RuleToggleRequest,
    repo: PurgerRepository = Depends(get_repo),  # noqa: B008
) -> RuleView:
    return repo.update_rule(
        rule_id,
        enabled_manual=payload.enabled_manual,
        enabled_scan=payload.enabled_scan,
    )


@router.patch(
    "/api/v1/settings",
    response_model=AppSettingsView,
    dependencies=[Depends(require_local_token)],
    tags=["settings"],
)
async def update_settings(
    payload: SettingsUpdateRequest,
    repo: PurgerRepository = Depends(get_repo),  # noqa: B008
) -> AppSettingsView:
    return repo.update_settings(
        weekly_scan_enabled=payload.weekly_scan_enabled,
        weekly_cooldown_days=payload.weekly_cooldown_days,
        notify_threshold_gb=payload.notify_threshold_gb,
    )


@router.post(
    "/api/v1/scheduler/sync", dependencies=[Depends(require_local_token)], tags=["scheduler"]
)
async def sync_scheduler(
    request: Request,
    enabled: bool = Query(...),
    repo: PurgerRepository = Depends(get_repo),  # noqa: B008
) -> dict[str, Any]:
    project_root: Path = request.app.state.project_root
    installed, message = await asyncio.to_thread(
        sync_logon_task,
        enabled=enabled,
        project_root=project_root,
    )
    updated = repo.update_settings(
        weekly_scan_enabled=enabled,
        task_scheduler_installed=installed,
    )
    return {"installed": installed, "message": message, "settings": updated.model_dump(mode="json")}


@router.post(
    "/api/v1/clean",
    response_model=CleanResponse,
    dependencies=[Depends(require_local_token)],
    tags=["clean"],
)
async def clean_targets(
    payload: CleanRequest,
    repo: PurgerRepository = Depends(get_repo),  # noqa: B008
    guard: PathGuard = Depends(get_guard),  # noqa: B008
) -> CleanResponse:
    return await asyncio.to_thread(
        execute_clean_sync,
        req=payload,
        repo=repo,
        guard=guard,
        trigger_source="manual",
    )


@router.get(
    "/api/v1/ai/status",
    response_model=AIStatusResponse,
    dependencies=[Depends(require_local_token)],
    tags=["ai"],
)
async def ai_status(
    settings: Settings = Depends(get_settings),  # noqa: B008
) -> AIStatusResponse:
    return await asyncio.to_thread(
        probe_ollama,
        ollama_host=settings.OLLAMA_HOST,
        configured_model=settings.OLLAMA_MODEL,
    )


@router.get(
    "/api/v1/ai/diff",
    response_model=SnapshotDiffResponse,
    dependencies=[Depends(require_local_token)],
    tags=["ai"],
)
async def ai_snapshot_diff(
    repo: PurgerRepository = Depends(get_repo),  # noqa: B008
) -> SnapshotDiffResponse:
    return await asyncio.to_thread(compute_snapshot_diff, repo)


@router.get(
    "/api/v1/ai/inspect",
    response_model=FolderMetadataInspect,
    dependencies=[Depends(require_local_token)],
    tags=["ai"],
)
async def ai_inspect_path(
    path: str = Query(..., min_length=1, max_length=512),
    repo: PurgerRepository = Depends(get_repo),  # noqa: B008
    guard: PathGuard = Depends(get_guard),  # noqa: B008
) -> FolderMetadataInspect:
    return await asyncio.to_thread(
        inspect_folder_metadata,
        target=Path(path),
        guard=guard,
        rules=repo.list_rules(),
    )


@router.post(
    "/api/v1/ai/ask",
    response_model=AIAskResponse,
    dependencies=[Depends(require_local_token)],
    tags=["ai"],
)
async def ai_ask(
    payload: AIAskRequest,
    repo: PurgerRepository = Depends(get_repo),  # noqa: B008
    guard: PathGuard = Depends(get_guard),  # noqa: B008
    settings: Settings = Depends(get_settings),  # noqa: B008
) -> AIAskResponse:
    return await asyncio.to_thread(
        run_purger_agent,
        req=payload,
        repo=repo,
        guard=guard,
        settings=settings,
    )


@router.post(
    "/api/v1/ai/report",
    response_model=AIReportResponse,
    dependencies=[Depends(require_local_token)],
    tags=["ai"],
)
async def ai_report(
    payload: AIReportRequest,
    repo: PurgerRepository = Depends(get_repo),  # noqa: B008
    guard: PathGuard = Depends(get_guard),  # noqa: B008
    settings: Settings = Depends(get_settings),  # noqa: B008
) -> AIReportResponse:
    return await asyncio.to_thread(
        generate_security_cleanup_report,
        req=payload,
        repo=repo,
        guard=guard,
        settings=settings,
    )


@router.get(
    "/api/v1/security/persistence",
    response_model=PersistenceAuditResponse,
    dependencies=[Depends(require_local_token)],
    tags=["security"],
)
async def persistence_audit(
    guard: PathGuard = Depends(get_guard),  # noqa: B008
) -> PersistenceAuditResponse:
    return await asyncio.to_thread(
        audit_persistence_sync,
        platform_id=guard.platform_id,
        user_home=guard.user_home,
        config_root=guard.config_root,
    )


@router.post(
    "/api/v1/security/persistence/toggle",
    dependencies=[Depends(require_local_token)],
    tags=["security"],
)
async def persistence_toggle(
    payload: PersistenceToggleRequest,
    guard: PathGuard = Depends(get_guard),  # noqa: B008
) -> dict[str, Any]:
    enabled, message = await asyncio.to_thread(
        toggle_user_persistence_item,
        location=payload.location,
        enable=payload.enable,
        user_home=guard.user_home,
        config_root=guard.config_root,
    )
    return {"enabled": enabled, "message": message}


@router.get(
    "/api/v1/security/secrets",
    response_model=SecretScanResponse,
    dependencies=[Depends(require_local_token)],
    tags=["security"],
)
async def secret_scan(
    guard: PathGuard = Depends(get_guard),  # noqa: B008
) -> SecretScanResponse:
    return await asyncio.to_thread(scan_secrets_sync, guard=guard)


@router.post(
    "/api/v1/security/secrets/remediate",
    dependencies=[Depends(require_local_token)],
    tags=["security"],
)
async def secret_remediate(
    payload: SecretRemediateRequest,
    guard: PathGuard = Depends(get_guard),  # noqa: B008
    repo: PurgerRepository = Depends(get_repo),  # noqa: B008
) -> dict[str, str]:
    msg = await asyncio.to_thread(
        remediate_secret_finding,
        file_path=payload.file_path,
        action=payload.action,
        line_number=payload.line_number,
        guard=guard,
        repo=repo,
    )
    return {"message": msg}


@router.get(
    "/api/v1/dev/stale",
    response_model=StaleDevScanResponse,
    dependencies=[Depends(require_local_token)],
    tags=["dev"],
)
async def stale_dev_scan(
    stale_days: int = Query(default=60, ge=1, le=3650),
    guard: PathGuard = Depends(get_guard),  # noqa: B008
) -> StaleDevScanResponse:
    return await asyncio.to_thread(
        scan_stale_dev_artifacts_sync,
        guard=guard,
        stale_days_threshold=stale_days,
    )


@router.post(
    "/api/v1/dev/stale/clean",
    response_model=CleanResponse,
    dependencies=[Depends(require_local_token)],
    tags=["dev"],
)
async def stale_dev_clean(
    payload: StaleArtifactCleanRequest,
    guard: PathGuard = Depends(get_guard),  # noqa: B008
    repo: PurgerRepository = Depends(get_repo),  # noqa: B008
) -> CleanResponse:
    return await asyncio.to_thread(
        clean_stale_artifacts_sync,
        artifact_paths=payload.artifact_paths,
        stale_days_threshold=payload.stale_days_threshold,
        guard=guard,
        repo=repo,
    )


@router.get(
    "/api/v1/dev/platform-bloat",
    response_model=PlatformBloatResponse,
    dependencies=[Depends(require_local_token)],
    tags=["dev"],
)
async def platform_bloat(
    guard: PathGuard = Depends(get_guard),  # noqa: B008
) -> PlatformBloatResponse:
    return await asyncio.to_thread(
        analyze_platform_bloat_sync,
        guard=guard,
        platform_id=guard.platform_id,
    )


@router.get(
    "/api/v1/ai/forecast",
    response_model=ExhaustionForecastResponse,
    dependencies=[Depends(require_local_token)],
    tags=["ai"],
)
async def ai_forecast(
    repo: PurgerRepository = Depends(get_repo),  # noqa: B008
    guard: PathGuard = Depends(get_guard),  # noqa: B008
) -> ExhaustionForecastResponse:
    return await asyncio.to_thread(predict_disk_exhaustion, repo=repo, guard=guard)


@router.post(
    "/api/v1/ai/compile-rule",
    response_model=CustomRuleProposal,
    dependencies=[Depends(require_local_token)],
    tags=["ai"],
)
async def ai_compile_rule(
    payload: CustomRuleCompileRequest,
    repo: PurgerRepository = Depends(get_repo),  # noqa: B008
    guard: PathGuard = Depends(get_guard),  # noqa: B008
    settings: Settings = Depends(get_settings),  # noqa: B008
) -> CustomRuleProposal:
    return await asyncio.to_thread(
        compile_natural_language_rule,
        instruction=payload.instruction,
        guard=guard,
        repo=repo,
        settings=settings,
        save=payload.save,
    )


@router.get(
    "/api/v1/ai/preflight",
    response_model=PreflightResponse,
    dependencies=[Depends(require_local_token)],
    tags=["ai"],
)
async def ai_preflight(
    required_gb: float = Query(default=10.0, ge=0.5, le=100000.0),
    repo: PurgerRepository = Depends(get_repo),  # noqa: B008
    guard: PathGuard = Depends(get_guard),  # noqa: B008
) -> PreflightResponse:
    return await asyncio.to_thread(
        compute_preflight,
        required_gb=required_gb,
        repo=repo,
        guard=guard,
    )


@router.post(
    "/api/v1/security/persistence/explain",
    response_model=PersistenceExplainResponse,
    dependencies=[Depends(require_local_token)],
    tags=["security"],
)
async def persistence_explain(
    payload: PersistenceExplainRequest,
    settings: Settings = Depends(get_settings),  # noqa: B008
) -> PersistenceExplainResponse:
    return await asyncio.to_thread(
        explain_persistence_entry,
        req=payload,
        settings=settings,
    )


@router.get(
    "/api/v1/security/orphans",
    response_model=OrphanScanResponse,
    dependencies=[Depends(require_local_token)],
    tags=["security"],
)
async def scan_orphans(
    guard: PathGuard = Depends(get_guard),  # noqa: B008
    discovery: DiscoveryBackend = Depends(get_discovery),  # noqa: B008
) -> OrphanScanResponse:
    return await asyncio.to_thread(
        scan_orphaned_app_leftovers_sync,
        guard=guard,
        discovery=discovery,
    )


@router.post(
    "/api/v1/security/orphans/recycle",
    response_model=CleanResponse,
    dependencies=[Depends(require_local_token)],
    tags=["security"],
)
async def recycle_orphans(
    payload: OrphanRecycleRequest,
    guard: PathGuard = Depends(get_guard),  # noqa: B008
    repo: PurgerRepository = Depends(get_repo),  # noqa: B008
) -> CleanResponse:
    return await asyncio.to_thread(
        recycle_orphan_leftovers_sync,
        paths=payload.paths,
        guard=guard,
        repo=repo,
    )


@router.get(
    "/api/v1/dev/cross-repo",
    response_model=CrossRepoDupResponse,
    dependencies=[Depends(require_local_token)],
    tags=["dev"],
)
async def cross_repo_dup(
    guard: PathGuard = Depends(get_guard),  # noqa: B008
) -> CrossRepoDupResponse:
    return await asyncio.to_thread(analyze_cross_repo_duplication, guard=guard)


@router.get(
    "/api/v1/dev/duplicates",
    response_model=DuplicateScanResponse,
    dependencies=[Depends(require_local_token)],
    tags=["dev"],
)
async def duplicate_scan(
    path: str | None = Query(default=None),
    guard: PathGuard = Depends(get_guard),  # noqa: B008
) -> DuplicateScanResponse:
    target = Path(path) if path else (guard.user_home / "Downloads")
    return await asyncio.to_thread(scan_duplicates_sync, root_path=target, guard=guard)


@router.get(
    "/api/v1/dev/locks",
    response_model=LockResolveResponse,
    dependencies=[Depends(require_local_token)],
    tags=["dev"],
)
async def lock_resolve(
    paths: str = Query(..., min_length=1, max_length=2000),
) -> LockResolveResponse:
    raw_list = [p.strip() for p in paths.split(",") if p.strip()]
    return await asyncio.to_thread(inspect_locked_processes, target_paths=raw_list)


@router.post(
    "/api/v1/dev/blast-radius",
    response_model=BlastRadiusEstimate,
    dependencies=[Depends(require_local_token)],
    tags=["dev"],
)
async def blast_radius(
    payload: CleanRequest,
    repo: PurgerRepository = Depends(get_repo),  # noqa: B008
    guard: PathGuard = Depends(get_guard),  # noqa: B008
) -> BlastRadiusEstimate:
    return await asyncio.to_thread(
        simulate_clean_blast_radius, clean_req=payload, repo=repo, guard=guard
    )


@router.get(
    "/api/v1/rules/community",
    response_model=list[CommunityRuleItem],
    dependencies=[Depends(require_local_token)],
    tags=["rules"],
)
async def list_community_rules(
    request: Request,
    guard: PathGuard = Depends(get_guard),  # noqa: B008
) -> list[CommunityRuleItem]:
    hub_file = request.app.state.project_root / "rules_hub" / "community_rules.json"
    return await asyncio.to_thread(
        load_community_rules,
        hub_file=hub_file,
        guard=guard,
        only_current_os=False,
    )


@router.post(
    "/api/v1/rules/community/{rule_id}/install",
    response_model=RuleView,
    dependencies=[Depends(require_local_token)],
    tags=["rules"],
)
async def install_community(
    rule_id: str,
    request: Request,
    guard: PathGuard = Depends(get_guard),  # noqa: B008
    repo: PurgerRepository = Depends(get_repo),  # noqa: B008
) -> RuleView:
    hub_file = request.app.state.project_root / "rules_hub" / "community_rules.json"
    return await asyncio.to_thread(
        install_community_rule,
        rule_id=rule_id,
        guard=guard,
        repo=repo,
        hub_file=hub_file,
    )


@router.post(
    "/api/v1/fleet/import",
    response_model=FleetSummaryResponse,
    dependencies=[Depends(require_local_token)],
    tags=["fleet"],
)
async def import_fleet_node(
    payload: FleetNodeSnapshot,
    repo: PurgerRepository = Depends(get_repo),  # noqa: B008
) -> FleetSummaryResponse:
    repo.save_fleet_snapshot(payload)
    nodes = repo.list_fleet_snapshots()
    tot = sum(n.reclaimable_bytes for n in nodes)
    return FleetSummaryResponse(
        nodes=nodes,
        total_reclaimable_bytes=tot,
        summary=f"Tracking {len(nodes)} desktop node(s) across fleet.",
    )


@router.get(
    "/api/v1/fleet/summary",
    response_model=FleetSummaryResponse,
    dependencies=[Depends(require_local_token)],
    tags=["fleet"],
)
async def fleet_summary(
    repo: PurgerRepository = Depends(get_repo),  # noqa: B008
    guard: PathGuard = Depends(get_guard),  # noqa: B008
) -> FleetSummaryResponse:
    latest = repo.get_latest_scan_snapshot()
    pers, secs, drives = await asyncio.gather(
        asyncio.to_thread(
            audit_persistence_sync,
            platform_id=guard.platform_id,
            user_home=guard.user_home,
            config_root=guard.config_root,
        ),
        asyncio.to_thread(scan_secrets_sync, guard=guard),
        asyncio.to_thread(get_drive_stats),
    )
    flagged_pers = sum(1 for item in pers.items if item.risk_level != "info")
    local_node = FleetNodeSnapshot(
        node_id=f"local-{guard.platform_id}",
        hostname=socket.gethostname(),
        platform_id=guard.platform_id,
        recorded_at=datetime.now(timezone.utc),
        drives=drives,
        reclaimable_bytes=latest.total_reclaimable_bytes if latest else 0,
        flagged_persistence_count=flagged_pers,
        secret_findings_count=len(secs.findings),
    )
    stored = repo.list_fleet_snapshots()
    all_nodes = [local_node] + [n for n in stored if n.node_id != local_node.node_id]
    tot = sum(n.reclaimable_bytes for n in all_nodes)
    return FleetSummaryResponse(
        nodes=all_nodes,
        total_reclaimable_bytes=tot,
        summary=f"Fleet monitoring {len(all_nodes)} machine(s).",
    )


@router.get(
    "/api/v1/system/space",
    response_model=SystemSpaceBreakdownResponse,
    dependencies=[Depends(require_local_token)],
    tags=["system"],
)
async def system_space_breakdown(
    top_processes: int = Query(default=10, ge=1, le=50),
    guard: PathGuard = Depends(get_guard),  # noqa: B008
) -> SystemSpaceBreakdownResponse:
    return await asyncio.to_thread(
        get_system_space_breakdown,
        guard=guard,
        top_processes=top_processes,
    )


@router.get(
    "/api/v1/security/cybershield",
    response_model=CybershieldAuditResponse,
    dependencies=[Depends(require_local_token)],
    tags=["security"],
)
async def security_cybershield_audit(
    guard: PathGuard = Depends(get_guard),  # noqa: B008
) -> CybershieldAuditResponse:
    from src.security.cybershield import run_cybershield_audit_sync

    return await asyncio.to_thread(run_cybershield_audit_sync, guard=guard)


@router.get(
    "/api/v1/security/archive-check",
    response_model=ArchiveSafetyReport,
    dependencies=[Depends(require_local_token)],
    tags=["security"],
)
async def security_archive_check(
    path: str = Query(..., min_length=1, max_length=1024),
    guard: PathGuard = Depends(get_guard),  # noqa: B008
) -> ArchiveSafetyReport:
    from src.security.cybershield import inspect_archive_safety

    return await asyncio.to_thread(
        inspect_archive_safety,
        archive_path=Path(path),
        guard=guard,
    )
