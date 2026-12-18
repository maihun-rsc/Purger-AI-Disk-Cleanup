"""
AI-assisted + deterministic Markdown Security & Storage Audit Report generator.
Combines drives, persistence audit, redacted secret findings, stale dev artifacts,
and Docker/WSL/Xcode analysis—never transmitting plaintext secrets.
"""

from __future__ import annotations

from datetime import datetime, timezone

from src.ai.agent import probe_ollama
from src.ai.insights import invoke_configured_llm
from src.ai.tools import fmt_bytes, recommend_storage_relocations
from src.config import Settings
from src.core.dev_bloat import analyze_platform_bloat_sync, scan_stale_dev_artifacts_sync
from src.core.guards import PathGuard
from src.core.scanner import get_drive_stats
from src.db.repository import PurgerRepository
from src.models.contracts import AIReportRequest, AIReportResponse
from src.security.persistence import audit_persistence_sync
from src.security.secrets import scan_secrets_sync


def generate_security_cleanup_report(
    *,
    req: AIReportRequest,
    repo: PurgerRepository,
    guard: PathGuard,
    settings: Settings,
) -> AIReportResponse:
    """Compile a downloadable Markdown security & storage audit report."""
    now = datetime.now(timezone.utc)
    drives = get_drive_stats()
    latest = repo.get_latest_scan_snapshot()
    persistence = audit_persistence_sync(
        platform_id=guard.platform_id,
        user_home=guard.user_home,
        config_root=guard.config_root,
    )
    secrets = scan_secrets_sync(guard=guard)
    stale = scan_stale_dev_artifacts_sync(guard=guard, stale_days_threshold=60)
    plat_bloat = analyze_platform_bloat_sync(guard=guard, platform_id=guard.platform_id)
    relocs = recommend_storage_relocations(guard=guard, drives=drives)

    warnings: list[str] = []
    used_llm = False
    active_model: str | None = None
    exec_summary = "Executive LLM summary omitted (`include_llm_summary=false`)."

    if req.include_llm_summary:
        status = probe_ollama(
            ollama_host=settings.OLLAMA_HOST,
            configured_model=settings.OLLAMA_MODEL,
        )
        digest = "\n".join(
            [
                f"Drives: {len(drives)}",
                f"Persistence flagged: "
                f"{sum(1 for i in persistence.items if i.risk_level != 'info')} / "
                f"{len(persistence.items)}",
                f"Redacted secret findings: {len(secrets.findings)}",
                f"Stale dev artifacts: {len(stale.artifacts)} ({fmt_bytes(stale.total_bytes)})",
                f"Docker/WSL/Xcode items: {len(plat_bloat.items)} "
                f"({fmt_bytes(plat_bloat.total_bytes)})",
            ]
        )
        exec_summary, active_model = invoke_configured_llm(
            system_prompt=(
                "Write a clear, plain-English 3-bullet action checklist summarizing these verified "
                "disk and security totals for a general computer user. Put urgent security steps "
                "first (like rotating leaked keys or reviewing unusual startup entries), then easy "
                "space wins. Use ONLY the provided numbers."
            ),
            user_prompt=digest,
            settings=settings,
            precomputed_status=status,
        )
        used_llm = True

    md: list[str] = [
        f"# {req.title}",
        f"- **Generated:** {now.isoformat()}",
        f"- **Platform:** `{guard.platform_id}`",
        "",
        "## Executive Summary",
        exec_summary,
        "",
        "## 1. Drive Capacity & Cache Summary",
    ]
    for d in drives:
        md.append(
            f"- **{d.drive}**: {fmt_bytes(d.free_bytes)} free / "
            f"{fmt_bytes(d.total_bytes)} ({d.used_pct}% used)"
        )
    if latest is not None:
        md.append(
            f"- **Latest Cache Scan (`{latest.scan_id}`)**: "
            f"{fmt_bytes(latest.total_reclaimable_bytes)} reclaimable via enabled cache rules"
        )

    md.extend(["", "## 2. Startup & Persistence Audit", persistence.summary])
    for p_item in [i for i in persistence.items if i.risk_level != "info"][:15]:
        md.append(
            f"- `[{p_item.risk_level.upper()}]` **{p_item.name}** (`{p_item.kind}` / "
            f"{p_item.scope}): {p_item.risk_reason}"
        )

    md.extend(["", "## 3. Secret & Key Hygiene (Redacted)", secrets.summary])
    for s_item in secrets.findings[:15]:
        md.append(
            f"- **{s_item.rule_name}** (`{s_item.source_kind}`) in `{s_item.file_path}`"
            + (f" line {s_item.line_number}" if s_item.line_number else "")
            + f": `{s_item.redacted_preview}`"
        )

    md.extend(
        [
            "",
            "## 4. Stale Developer Artifacts (`node_modules`, `.venv`, `target`, etc.)",
            stale.summary,
        ]
    )
    for art in stale.artifacts[:15]:
        md.append(
            f"- `{art.path}` — {fmt_bytes(art.size_bytes)} ({art.days_stale}d stale, "
            f"manifest `{art.manifest_file}`)"
        )

    md.extend(["", "## 5. Docker / WSL / Xcode Analysis", plat_bloat.summary])
    for pb in plat_bloat.items[:15]:
        md.append(
            f"- **{pb.name}** (`{pb.provider}`): "
            f"{fmt_bytes(pb.size_bytes) if pb.size_bytes else pb.reclaimable_hint}"
            + (f" — Hint: `{pb.command_hint}`" if pb.command_hint else "")
        )

    if relocs:
        md.extend(["", "## 6. Cache Relocation Suggestions"])
        for rel in relocs:
            md.append(
                f"- **{rel.tool_name}** ({fmt_bytes(rel.current_bytes)}): "
                f"`{rel.env_var}` -> `{rel.target_root}`"
            )

    return AIReportResponse(
        markdown="\n".join(md),
        generated_at=now,
        used_llm=used_llm,
        model=active_model if used_llm else None,
        warnings=warnings,
    )
