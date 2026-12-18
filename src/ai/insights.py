"""
Predictive storage velocity forecasting, weekly narrative digests, natural-language custom
rule compiler, startup risk explainer, IDE preflight check, and unified LLM dispatch.
"""

from __future__ import annotations

import hashlib
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

import httpx
from langchain_core.messages import HumanMessage, SystemMessage
from langchain_ollama import ChatOllama

from src.ai.tools import (
    build_dry_run_clean_plan,
    compute_snapshot_diff,
    extract_path_from_text,
    fmt_bytes,
    inspect_folder_metadata,
)
from src.config import Settings
from src.core.guards import PathGuard
from src.core.scanner import get_drive_stats, measure_tree
from src.db.repository import PurgerRepository
from src.exceptions import (
    AIUnavailableError,
    SecurityViolationError,
    StorageOperationError,
    ValidationDomainError,
)
from src.models.contracts import (
    AIStatusResponse,
    CustomRuleProposal,
    DriveForecastItem,
    ExhaustionForecastResponse,
    PersistenceExplainRequest,
    PersistenceExplainResponse,
    PreflightResponse,
)
from src.security.persistence import audit_persistence_sync, inspect_persistence_publisher_hint
from src.security.secrets import scan_secrets_sync

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>\s*", re.DOTALL)
_CRITICAL_FREE_BYTES = 5 * (1024**3)


def probe_ollama_status(
    *,
    ollama_host: str,
    configured_model: str,
    timeout_seconds: float = 2.5,
) -> AIStatusResponse:
    """Query local Ollama /api/tags directly (bypassing ambient proxy vars)."""
    base = ollama_host.rstrip("/")
    try:
        with httpx.Client(timeout=timeout_seconds, trust_env=False) as client:
            resp = client.get(f"{base}/api/tags")
            resp.raise_for_status()
            data = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        return AIStatusResponse(
            ollama_reachable=False,
            ollama_host=base,
            configured_model=configured_model,
            installed_models=[],
            model_ready=False,
            reason=f"Ollama daemon unreachable at {base}: {type(exc).__name__}",
        )

    raw_models = data.get("models", []) if isinstance(data, dict) else []
    names = [
        str(m.get("name"))
        for m in raw_models
        if isinstance(m, dict) and isinstance(m.get("name"), str)
    ]
    model_ready = any(
        n == configured_model or n.split(":", 1)[0] == configured_model.split(":", 1)[0]
        for n in names
    )
    if not names:
        reason = (
            f"Ollama daemon is running at {base}, but no models are downloaded yet. "
            f"Run: ollama pull {configured_model}"
        )
    elif not model_ready:
        reason = (
            f"Ollama is running with {len(names)} model(s) ({', '.join(names[:3])}); "
            f"configured '{configured_model}' is not pulled yet."
        )
    else:
        reason = f"Ollama ready at {base} with {configured_model}."

    return AIStatusResponse(
        ollama_reachable=True,
        ollama_host=base,
        configured_model=configured_model,
        installed_models=names,
        model_ready=model_ready,
        reason=reason,
    )


def select_ollama_model(status: AIStatusResponse, override: str | None) -> str:
    """Resolve the active Ollama model strictly or fail closed when missing."""
    if not status.ollama_reachable or not status.installed_models:
        raise AIUnavailableError(status.reason, error_code="OLLAMA_UNAVAILABLE")
    if override:
        if override in status.installed_models:
            return override
        raise ValidationDomainError(
            f"Requested model '{override}' is not installed in Ollama.",
            error_code="MODEL_NOT_INSTALLED",
        )
    for m in status.installed_models:
        if (
            m == status.configured_model
            or m.split(":", 1)[0] == status.configured_model.split(":", 1)[0]
        ):
            return m
    raise AIUnavailableError(status.reason, error_code="MODEL_NOT_INSTALLED")


def invoke_configured_llm(
    *,
    system_prompt: str,
    user_prompt: str,
    settings: Settings,
    model_override: str | None = None,
    precomputed_status: AIStatusResponse | None = None,
    chat_ollama_cls: type[ChatOllama] | None = None,
) -> tuple[str, str]:
    """
    Dispatch inference strictly across local Ollama (default) or an explicit BYOK
    OpenAI-compatible provider. Returns (non_empty_text, used_model) or raises PurgerError.
    """
    if settings.LLM_PROVIDER == "openai_compatible":
        if not settings.LLM_BASE_URL:
            raise ValidationDomainError(
                "LLM_BASE_URL is required when LLM_PROVIDER='openai_compatible'.",
                error_code="LLM_CONFIG_INVALID",
            )
        model_name = model_override or settings.LLM_MODEL or "gpt-4o-mini"
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if settings.LLM_API_KEY:
            headers["Authorization"] = f"Bearer {settings.LLM_API_KEY}"
        endpoint = f"{settings.LLM_BASE_URL.rstrip('/')}/chat/completions"
        try:
            with httpx.Client(timeout=settings.AI_TIMEOUT_SECONDS, trust_env=False) as client:
                resp = client.post(
                    endpoint,
                    headers=headers,
                    json={
                        "model": model_name,
                        "temperature": settings.OLLAMA_TEMPERATURE,
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt},
                        ],
                    },
                )
                resp.raise_for_status()
                payload = resp.json()
                text = str(payload["choices"][0]["message"]["content"]).strip()
        except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as exc:
            raise AIUnavailableError(
                f"BYOK LLM request failed ({model_name}): {type(exc).__name__}",
                error_code="BYOK_LLM_FAILED",
            ) from exc
        if not text:
            raise AIUnavailableError(
                f"BYOK LLM endpoint returned an empty response ({model_name}).",
                error_code="BYOK_EMPTY_RESPONSE",
            )
        return text, model_name

    chosen_cfg = model_override or settings.OLLAMA_MODEL
    status = precomputed_status or probe_ollama_status(
        ollama_host=settings.OLLAMA_HOST, configured_model=chosen_cfg
    )
    active_model = select_ollama_model(status, model_override)

    ollama_cls = chat_ollama_cls or ChatOllama
    extra_kwargs: dict[str, object] = {}
    if active_model.lower().startswith(("qwen3", "deepseek-r1")):
        extra_kwargs["reasoning"] = False
    try:
        llm = ollama_cls(
            model=active_model,
            base_url=settings.OLLAMA_HOST,
            temperature=settings.OLLAMA_TEMPERATURE,
            num_ctx=settings.OLLAMA_NUM_CTX,
            client_kwargs={"trust_env": False, "timeout": settings.AI_TIMEOUT_SECONDS},
            **extra_kwargs,
        )
        msg = llm.invoke([SystemMessage(content=system_prompt), HumanMessage(content=user_prompt)])
        content = _THINK_BLOCK_RE.sub("", str(msg.content)).strip()
    except (httpx.HTTPError, ValueError, RuntimeError, OSError) as exc:
        raise AIUnavailableError(
            f"Local Ollama invocation failed ({active_model}): {type(exc).__name__}",
            error_code="OLLAMA_INVOKE_FAILED",
        ) from exc
    if not content:
        raise AIUnavailableError(
            f"Local Ollama model '{active_model}' returned an empty response.",
            error_code="OLLAMA_EMPTY_RESPONSE",
        )
    return content, active_model


def predict_disk_exhaustion(
    *,
    repo: PurgerRepository,
    guard: PathGuard,
) -> ExhaustionForecastResponse:
    """Compute time-series disk velocity from scan_snapshots plus an executive weekly digest."""
    snapshots = repo.list_scan_snapshots(limit=20)
    drives = get_drive_stats()
    diff = compute_snapshot_diff(repo)
    top_driver = diff.growing_items[0].name if diff.growing_items else None
    if top_driver is None and diff.growing_rules:
        top_driver = diff.growing_rules[0].name

    oldest = snapshots[-1] if len(snapshots) >= 2 else None
    newest = snapshots[0] if snapshots else None
    elapsed_days = 0.0
    if oldest is not None and newest is not None:
        # Match elapsed window from oldest snapshot to live reading against live drive delta
        elapsed_secs = (datetime.now(timezone.utc) - oldest.created_at).total_seconds()
        elapsed_days = max(elapsed_secs / 86400.0, 0.0)

    oldest_drives = (
        {os.path.normcase(d.drive): d for d in oldest.drives} if oldest is not None else {}
    )
    has_trend = elapsed_days >= (1.0 / 24.0)
    forecasts: list[DriveForecastItem] = []

    for d in drives:
        daily_growth = 0.0
        days_left: int | None = None
        key = os.path.normcase(d.drive)
        if has_trend and key in oldest_drives:
            used_delta = d.used_bytes - oldest_drives[key].used_bytes
            daily_growth = round(used_delta / elapsed_days, 2)
            if daily_growth > 0 and d.free_bytes > _CRITICAL_FREE_BYTES:
                days_left = max(1, int((d.free_bytes - _CRITICAL_FREE_BYTES) / daily_growth))
            elif d.free_bytes <= _CRITICAL_FREE_BYTES:
                days_left = 0

        if days_left is not None and daily_growth > 0:
            narrative = (
                f"Used space growing ~{fmt_bytes(int(daily_growth))}/day; "
                f"reaches <5 GB critical headroom in ~{days_left} day(s)."
            )
        elif has_trend:
            narrative = f"Stable capacity across {len(snapshots)} snapshots ({d.used_pct}% used)."
        else:
            narrative = (
                "Need >= 2 scans spaced >= 1 hour apart to measure velocity "
                f"(currently {fmt_bytes(d.free_bytes)} free)."
            )

        forecasts.append(
            DriveForecastItem(
                drive=d.drive,
                free_bytes=d.free_bytes,
                daily_growth_bytes=daily_growth,
                days_until_critical=days_left,
                top_driver=top_driver,
                narrative=narrative,
            )
        )

    pers = audit_persistence_sync(
        platform_id=guard.platform_id,
        user_home=guard.user_home,
        config_root=guard.config_root,
    )
    flagged_pers = sum(1 for i in pers.items if i.risk_level != "info")
    secs = scan_secrets_sync(guard=guard)
    rec_txt = fmt_bytes(newest.total_reclaimable_bytes) if newest is not None else "0 B"
    primary_txt = forecasts[0].narrative if forecasts else "No drives detected."
    weekly_digest = (
        f"{primary_txt} Reclaimable cache rules: {rec_txt}. "
        f"Security posture: {flagged_pers} flagged startup entry(s), "
        f"{len(secs.findings)} redacted secret finding(s)."
    )
    return ExhaustionForecastResponse(
        has_trend=has_trend,
        snapshots_analyzed=len(snapshots),
        forecasts=forecasts,
        weekly_digest=weekly_digest,
    )


def explain_persistence_entry(
    *,
    req: PersistenceExplainRequest,
    settings: Settings,
) -> PersistenceExplainResponse:
    """Explain startup entry risk & origin using static hints + optional local/BYOK LLM."""
    hint = inspect_persistence_publisher_hint(target_path=req.target_path, command=req.command)
    verdict: Literal["likely_benign", "review_recommended", "high_risk"] = (
        "high_risk"
        if req.risk_level == "high"
        else ("review_recommended" if req.risk_level == "warning" else "likely_benign")
    )
    sys_p = (
        "Explain what this startup program does in plain, everyday English so anyone can "
        "understand it—avoid raw technical jargon. Cover in 3 short sentences using ONLY the "
        "provided details (never invent facts): (1) what this entry is and where it runs from, "
        "(2) why it has this risk rating, and (3) whether turning it off at startup is safe "
        "or might affect an app the user needs."
    )
    user_p = (
        f"Name: {req.name}\nScope: {req.scope}\nCommand: {req.command}\n"
        f"Target: {req.target_path}\nRisk: {req.risk_level} ({req.risk_reason})\nHint: {hint}"
    )
    llm_txt, model_name = invoke_configured_llm(
        system_prompt=sys_p,
        user_prompt=user_p,
        settings=settings,
    )
    return PersistenceExplainResponse(
        name=req.name,
        verdict=verdict,
        explanation=llm_txt,
        publisher_hint=hint,
        used_llm=True,
        model=model_name,
    )


def compile_natural_language_rule(
    *,
    instruction: str,
    guard: PathGuard,
    repo: PurgerRepository,
    settings: Settings,
    save: bool = False,
) -> CustomRuleProposal:
    """
    Compile a natural-language cleanup request into a PathGuard-checked CustomRuleProposal.
    Refuses unparseable instructions and refuses saving any rule whose target fails `guard`.
    """
    extracted = extract_path_from_text(instruction)
    if extracted is not None:
        target = extracted
    else:
        low = instruction.lower()
        keyword_paths: list[tuple[str, Path, str]] = [
            ("playwright", guard.local_app_data / "ms-playwright", "Playwright Browsers"),
            ("go", guard.local_app_data / "go-build", "Go Build Cache"),
            ("npm", guard.local_app_data / "npm-cache", "npm Cache"),
            ("pip", guard.local_app_data / "pip", "pip Cache"),
            ("uv", guard.local_app_data / "uv", "uv Cache"),
            ("cargo", guard.user_home / ".cargo" / "registry" / "cache", "Cargo Registry Cache"),
            ("gradle", guard.user_home / ".gradle" / "caches", "Gradle Global Caches"),
            ("huggingface", guard.user_home / ".cache" / "huggingface", "HuggingFace Cache"),
            ("temp", guard.local_app_data / "Temp", "Temp Directory"),
        ]
        matched = next(
            ((p, lbl) for kw, p, lbl in keyword_paths if re.search(rf"\b{re.escape(kw)}\b", low)),
            None,
        )
        if matched is None:
            raise ValidationDomainError(
                "Could not resolve a target directory or known cache keyword from instruction.",
                error_code="UNPARSEABLE_RULE_INSTRUCTION",
            )
        target = matched[0]

    if "\x00" in str(target):
        raise ValidationDomainError(
            "Target path contains invalid null byte.",
            error_code="INVALID_TARGET_PATH",
        )
    try:
        resolved_str = str(target.resolve())
    except (OSError, ValueError) as exc:
        raise ValidationDomainError(
            f"Target path cannot be resolved: {type(exc).__name__}",
            error_code="INVALID_TARGET_PATH",
        ) from exc

    protected, prot_reason = guard.inspect_protection(target)
    insp = inspect_folder_metadata(target=target, guard=guard, rules=repo.list_rules())
    slug = hashlib.sha256(resolved_str.encode()).hexdigest()[:8]
    rule_id = f"custom_{slug}"
    del_mode: Literal["recycle_bin", "permanent"] = (
        "permanent" if "permanent" in instruction.lower() else "recycle_bin"
    )
    name = f"Custom: {target.name or 'Rule'}"

    if save and protected:
        raise SecurityViolationError(
            prot_reason or f"Refused saving custom rule on protected path: {target}",
            error_code="PROTECTED_RULE_TARGET",
        )

    saved_ok = False
    if save and not protected:
        repo.upsert_custom_rule(
            rule_id=rule_id,
            name=name,
            category="Custom Rules",
            description=instruction.strip()[:240],
            target_path=resolved_str,
            delete_mode=del_mode,
            enabled_manual=False,
            enabled_scan=True,
        )
        saved_ok = True

    return CustomRuleProposal(
        id=rule_id,
        name=name,
        category="Custom Rules",
        description=instruction.strip()[:240],
        target_path=resolved_str,
        delete_mode=del_mode,
        preview_bytes=insp.total_bytes if insp.exists else 0,
        preview_files=insp.file_count if insp.exists else 0,
        protected=protected,
        protection_reason=prot_reason,
        saved=saved_ok,
        used_llm=False,
    )


def compute_preflight(
    *,
    required_gb: float,
    repo: PurgerRepository,
    guard: PathGuard,
) -> PreflightResponse:
    """Check if the primary OS drive has `required_gb` free for an IDE/AI install task."""
    drives = get_drive_stats()
    home_norm = os.path.normcase(str(guard.user_home))
    primary = next(
        (
            d
            for d in sorted(drives, key=lambda x: -len(x.drive))
            if home_norm.startswith(os.path.normcase(d.drive))
        ),
        None,
    )
    if primary is None:
        raise StorageOperationError(
            f"No mounted drive matched user home '{guard.user_home}'.",
            error_code="PRIMARY_DRIVE_NOT_FOUND",
        )
    free_gb = round(primary.free_bytes / (1024**3), 2)
    shortfall = round(max(0.0, required_gb - free_gb), 2)
    latest = repo.get_latest_scan_snapshot()
    rec_gb = round((latest.total_reclaimable_bytes / (1024**3)) if latest else 0.0, 2)
    plan, _ = build_dry_run_clean_plan(repo=repo, guard=guard) if shortfall > 0 else (None, [])
    ok = shortfall <= 0.0
    drive_label = primary.drive
    summary = (
        f"Preflight OK: {drive_label} has {free_gb} GB free (>= {required_gb} GB required)."
        if ok
        else (
            f"Tight space on {drive_label}: {free_gb} GB free (< {required_gb} GB needed; "
            f"shortfall {shortfall} GB, {rec_gb} GB reclaimable in cache rules)."
        )
    )
    return PreflightResponse(
        ok=ok,
        required_gb=required_gb,
        primary_drive=drive_label,
        free_gb=free_gb,
        shortfall_gb=shortfall,
        reclaimable_gb=rec_gb,
        proposed_plan=plan,
        summary=summary,
    )


def measure_clean_target_bytes(path: Path) -> tuple[int, int]:
    """Convenience helper wrapping scanner.measure_tree."""
    return measure_tree(path)
