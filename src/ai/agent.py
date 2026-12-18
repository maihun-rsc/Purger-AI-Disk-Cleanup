"""
Local-first LangGraph + Ollama Storage Engineer Agent for Purger.
Plans, diagnoses snapshot deltas, explains folder metadata, and proposes drive relocations
using verified filesystem tools—failing closed when the configured LLM is unavailable.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal, TypedDict

from langchain_ollama import ChatOllama
from langgraph.graph import END, START, StateGraph

from src.ai.insights import invoke_configured_llm, probe_ollama_status
from src.ai.tools import (
    build_dry_run_clean_plan,
    compute_snapshot_diff,
    extract_path_from_text,
    fmt_bytes,
    inspect_folder_metadata,
    recommend_storage_relocations,
)
from src.config import Settings
from src.core.guards import PathGuard
from src.core.scanner import get_drive_stats
from src.db.repository import PurgerRepository
from src.models.contracts import (
    AgentTraceStep,
    AIAskRequest,
    AIAskResponse,
    AIStatusResponse,
    CleanRequest,
    DriveStat,
    FolderMetadataInspect,
    RelocationSuggestion,
    ScanSnapshot,
    SnapshotDiffResponse,
)

_CLEAN_INTENT_WORDS = ("clean", "free", "reclaim", "clear", "purge", "delete", "space")


class PurgerAgentState(TypedDict, total=False):
    question: str
    target_path: str | None
    model_override: str | None
    drives: list[DriveStat]
    latest_scan: ScanSnapshot | None
    inspection: FolderMetadataInspect | None
    snapshot_diff: SnapshotDiffResponse
    relocations: list[RelocationSuggestion]
    proposed_plan: CleanRequest | None
    warnings: list[str]
    trace: list[AgentTraceStep]
    ollama_status: AIStatusResponse
    answer: str
    used_llm: bool
    active_model: str | None
    mode: Literal["langgraph_ollama", "byok_llm"]


def probe_ollama(
    *,
    ollama_host: str,
    configured_model: str,
    timeout_seconds: float = 2.5,
) -> AIStatusResponse:
    """Query local Ollama /api/tags directly."""
    return probe_ollama_status(
        ollama_host=ollama_host,
        configured_model=configured_model,
        timeout_seconds=timeout_seconds,
    )


def _extract_path_hint(question: str, explicit: str | None) -> Path | None:
    if explicit and explicit.strip():
        return Path(explicit.strip())
    return extract_path_from_text(question)


def _build_telemetry_context(state: PurgerAgentState) -> str:
    lines: list[str] = []
    for d in state.get("drives", []):
        lines.append(
            f"Drive {d.drive}: {fmt_bytes(d.free_bytes)} free / {fmt_bytes(d.total_bytes)} "
            f"({d.used_pct}% used)"
        )
    snap = state.get("latest_scan")
    if snap is not None:
        lines.append(
            f"Latest scan {snap.scan_id}: {fmt_bytes(snap.total_reclaimable_bytes)} reclaimable "
            "across enabled cache rules."
        )
        top_rules = [r for r in snap.rules if r.size_bytes > 0]
        top_rules.sort(key=lambda r: -r.size_bytes)
        for r in top_rules[:6]:
            lines.append(
                f"  Rule [{r.id}] {r.name}: {fmt_bytes(r.size_bytes)} "
                f"(enabled_manual={r.enabled_manual}, mode={r.delete_mode})"
            )
        for item in snap.top_items[:6]:
            lines.append(
                f"  Folder {item.path}: {fmt_bytes(item.size_bytes)} "
                f"(protected={item.protected}, reason={item.protection_reason})"
            )
    else:
        lines.append("Latest scan: none yet.")

    insp = state.get("inspection")
    if insp is not None:
        lines.append(
            f"Inspected target {insp.path}: exists={insp.exists}, "
            f"size={fmt_bytes(insp.total_bytes)}, files={insp.file_count}, "
            f"protected={insp.protected} ({insp.protection_reason}), "
            f"extensions={insp.top_extensions}, children={insp.sample_child_names[:8]}"
        )

    diff = state.get("snapshot_diff")
    if diff is not None:
        lines.append(f"Snapshot diff: {diff.summary}")
        for g in diff.growing_items[:4]:
            lines.append(f"  Growing folder {g.path_or_id}: +{fmt_bytes(g.delta_bytes)}")

    relocs = state.get("relocations", [])
    for rel in relocs[:4]:
        lines.append(
            f"Relocation candidate: {rel.tool_name} ({fmt_bytes(rel.current_bytes)}) at "
            f"{rel.current_path} -> suggest {rel.env_var}={rel.target_root}"
        )

    plan = state.get("proposed_plan")
    if plan is not None:
        lines.append(
            f"Dry-run safe plan prepared for scan {plan.scan_id}: "
            f"rules={plan.rule_ids}, manual_paths={plan.manual_paths} (requires user approval)."
        )
    return "\n".join(lines)


def run_purger_agent(
    *,
    req: AIAskRequest,
    repo: PurgerRepository,
    guard: PathGuard,
    settings: Settings,
) -> AIAskResponse:
    """Execute the stateful LangGraph Storage Engineer workflow cleanly."""

    def gather_telemetry(state: PurgerAgentState) -> PurgerAgentState:
        drives = get_drive_stats()
        latest = repo.get_latest_scan_snapshot()
        rules = repo.list_rules()
        diff = compute_snapshot_diff(repo)
        relocs = recommend_storage_relocations(guard=guard, drives=drives)
        warnings: list[str] = []

        hint_path = _extract_path_hint(state["question"], state.get("target_path"))
        inspection: FolderMetadataInspect | None = None
        if hint_path is not None:
            inspection = inspect_folder_metadata(target=hint_path, guard=guard, rules=rules)

        proposed_plan: CleanRequest | None = None
        lower_q = state["question"].lower()
        wants_plan = any(w in lower_q for w in _CLEAN_INTENT_WORDS)
        if wants_plan and latest is not None:
            manual_list = (
                [inspection.path]
                if inspection is not None and inspection.exists and not inspection.protected
                else None
            )
            proposed_plan, plan_warnings = build_dry_run_clean_plan(
                repo=repo,
                guard=guard,
                rule_ids=None,
                manual_paths=manual_list,
            )
            warnings.extend(plan_warnings)

        chosen_model = state.get("model_override") or settings.OLLAMA_MODEL
        ollama_status = probe_ollama(
            ollama_host=settings.OLLAMA_HOST,
            configured_model=chosen_model,
        )
        trace: list[AgentTraceStep] = [
            AgentTraceStep(
                step="gather_drives",
                status="ok",
                detail=f"Measured {len(drives)} mounted drive(s)/volume(s).",
            ),
            AgentTraceStep(
                step="snapshot_diff",
                status="ok" if diff.has_baseline else "skipped",
                detail=diff.summary,
            ),
            AgentTraceStep(
                step="relocation_scan",
                status="ok",
                detail=f"Found {len(relocs)} secondary-drive relocation suggestion(s).",
            ),
        ]
        if inspection is not None:
            trace.append(
                AgentTraceStep(
                    step="metadata_inspect",
                    status="blocked" if inspection.protected else "ok",
                    detail=(
                        f"{inspection.path}: "
                        + (
                            f"PathGuard blocked ({inspection.protection_reason})"
                            if inspection.protected
                            else (
                                f"{fmt_bytes(inspection.total_bytes)} "
                                f"across {inspection.file_count} files"
                            )
                        )
                    ),
                )
            )
        if wants_plan:
            trace.append(
                AgentTraceStep(
                    step="dry_run_plan",
                    status="ok" if proposed_plan is not None else "blocked",
                    detail=(
                        f"Prepared confirmation-gated plan ({len(proposed_plan.rule_ids)} rules, "
                        f"{len(proposed_plan.manual_paths)} paths)."
                        if proposed_plan is not None
                        else "; ".join(warnings) or "No cleanable targets."
                    ),
                )
            )
        return {
            "drives": drives,
            "latest_scan": latest,
            "inspection": inspection,
            "snapshot_diff": diff,
            "relocations": relocs,
            "proposed_plan": proposed_plan,
            "warnings": warnings,
            "trace": trace,
            "ollama_status": ollama_status,
        }

    def reason_with_llm(state: PurgerAgentState) -> PurgerAgentState:
        telemetry = _build_telemetry_context(state)
        sys_prompt = (
            "You are Purger, a sharp and helpful desktop storage advisor. Answer the user's exact "
            "question directly, thoughtfully, and thoroughly in clear, everyday English.\n\n"
            "Guidelines:\n"
            "- Explain the *why* and the concrete details behind what they asked, rather than "
            "giving generic or cookie-cutter tips.\n"
            "- Adapt your structure cleanly to the question (e.g., short explanation followed by "
            "clear headings or bullet points with **bold** takeaways).\n"
            "- Cite specific drives, folder paths, file counts, and byte sizes from the Verified "
            "Telemetry below whenever relevant; explain in plain terms what those folders are.\n"
            "- Strict grounding: use ONLY paths, numbers, and rules present in the Verified "
            "Telemetry below (never invent unrelated cache names or fake numbers, and never claim "
            "anything was deleted—Purger only deletes after explicit user confirmation)."
        )
        user_prompt = f"User Question: {state['question']}\n\nVerified Telemetry:\n{telemetry}"
        llm_txt, active_model = invoke_configured_llm(
            system_prompt=sys_prompt,
            user_prompt=user_prompt,
            settings=settings,
            model_override=state.get("model_override"),
            precomputed_status=state["ollama_status"],
            chat_ollama_cls=ChatOllama,
        )
        trace = list(state.get("trace", []))
        used_mode: Literal["langgraph_ollama", "byok_llm"] = (
            "byok_llm" if settings.LLM_PROVIDER == "openai_compatible" else "langgraph_ollama"
        )
        trace.append(
            AgentTraceStep(
                step="llm_synthesis",
                status="ok",
                detail=f"Synthesized response with {active_model} ({used_mode}).",
            )
        )
        return {
            "answer": llm_txt,
            "used_llm": True,
            "active_model": active_model,
            "mode": used_mode,
            "trace": trace,
        }

    graph_builder = StateGraph(PurgerAgentState)
    graph_builder.add_node("gather_telemetry", gather_telemetry)
    graph_builder.add_node("reason_with_llm", reason_with_llm)
    graph_builder.add_edge(START, "gather_telemetry")
    graph_builder.add_edge("gather_telemetry", "reason_with_llm")
    graph_builder.add_edge("reason_with_llm", END)

    compiled = graph_builder.compile()
    final_state = compiled.invoke(
        {
            "question": req.question,
            "target_path": req.target_path,
            "model_override": req.model,
        }
    )

    return AIAskResponse(
        answer=final_state["answer"],
        used_llm=True,
        model=final_state["active_model"],
        ollama_available=bool(final_state["ollama_status"].ollama_reachable),
        mode=final_state["mode"],
        inspection=final_state.get("inspection"),
        snapshot_diff=final_state.get("snapshot_diff"),
        relocations=final_state.get("relocations", []),
        proposed_plan=final_state.get("proposed_plan"),
        warnings=final_state.get("warnings", []),
        trace=final_state.get("trace", []),
    )
