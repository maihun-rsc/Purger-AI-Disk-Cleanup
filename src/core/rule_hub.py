"""
Community Verified Rule Hub & Safety Validator.
Loads curated JSON rules from `rules_hub/community_rules.json` and validates every entry
against PathGuard invariants so unsafe rules can never be imported or merged via CI.
"""

from __future__ import annotations

import json
from pathlib import Path

from src.core.guards import PathGuard
from src.core.platform import get_platform_paths
from src.db.repository import PurgerRepository
from src.exceptions import (
    NotFoundError,
    SecurityViolationError,
    StorageOperationError,
    ValidationDomainError,
)
from src.models.contracts import CommunityRuleItem, RuleView


def _resolve_rule_path(entry: dict[str, object], guard: PathGuard) -> Path:
    rel_to = str(entry.get("relative_to", "cache_root"))
    rel_path = str(entry.get("relative_path", ""))
    if not rel_path or Path(rel_path).is_absolute() or ".." in Path(rel_path).parts:
        raise SecurityViolationError(
            f"Community rule uses unsafe relative_path: {rel_path}",
            error_code="UNSAFE_COMMUNITY_RULE",
        )
    paths = get_platform_paths(
        platform_id=guard.platform_id,
        user_home=guard.user_home,
        local_app_data=guard.local_app_data,
        program_data=guard.program_data,
    )
    base = {
        "cache_root": paths.cache_root,
        "user_home": paths.user_home,
        "data_root": paths.data_root,
    }.get(rel_to)
    if base is None:
        raise SecurityViolationError(
            f"Unsupported relative_to base '{rel_to}'",
            error_code="UNSAFE_COMMUNITY_RULE",
        )
    return (base / rel_path).resolve()


def load_community_rules(
    *,
    hub_file: Path | None = None,
    guard: PathGuard | None = None,
    only_current_os: bool = False,
) -> list[CommunityRuleItem]:
    """Load community rules and verify each against PathGuard structural invariants."""
    default_hub = Path(__file__).resolve().parents[2] / "rules_hub" / "community_rules.json"
    resolved_file = hub_file or default_hub
    if not resolved_file.is_file():
        raise StorageOperationError(
            f"Community rules file not found: {resolved_file}",
            error_code="COMMUNITY_RULES_MISSING",
        )
    try:
        raw_items = json.loads(resolved_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise StorageOperationError(
            f"Failed to read community rules JSON: {type(exc).__name__}",
            error_code="COMMUNITY_RULES_INVALID",
        ) from exc
    if not isinstance(raw_items, list):
        raise ValidationDomainError(
            "Community rules payload must be a JSON array.",
            error_code="COMMUNITY_RULES_SCHEMA_INVALID",
        )

    out: list[CommunityRuleItem] = []
    for idx, raw in enumerate(raw_items):
        if not isinstance(raw, dict):
            raise ValidationDomainError(
                f"Community rule entry at index {idx} must be a JSON object.",
                error_code="COMMUNITY_RULES_SCHEMA_INVALID",
            )
        plat = str(raw.get("platform_id", ""))
        if plat not in {"windows", "darwin", "linux"}:
            raise ValidationDomainError(
                f"Unsupported platform_id '{plat}' in community rule at index {idx}.",
                error_code="COMMUNITY_RULES_SCHEMA_INVALID",
            )
        raw_mode = raw.get("delete_mode")
        if raw_mode not in {"recycle_bin", "permanent"}:
            raise ValidationDomainError(
                f"Unsupported delete_mode '{raw_mode}' in community rule at index {idx}.",
                error_code="COMMUNITY_RULES_SCHEMA_INVALID",
            )
        if only_current_os and guard is not None and plat != guard.platform_id:
            continue

        # Validate every rule against a PathGuard matching its declared OS
        if guard is not None and guard.platform_id == plat:
            check_guard = guard
        else:
            check_guard = PathGuard(
                user_home=(guard.user_home if guard is not None else Path.home().resolve()),
                platform_id=plat,  # type: ignore[arg-type]
            )
        verified_safe = True
        safety_note: str | None = None
        try:
            target = _resolve_rule_path(raw, check_guard)
            protected, reason = check_guard.inspect_protection(target)
            if protected:
                verified_safe = False
                safety_note = reason
        except SecurityViolationError as exc:
            verified_safe = False
            safety_note = exc.detail

        if "id" not in raw or "name" not in raw:
            raise ValidationDomainError(
                f"Community rule at index {idx} is missing required 'id' or 'name'.",
                error_code="COMMUNITY_RULES_SCHEMA_INVALID",
            )
        del_mode = "permanent" if raw_mode == "permanent" else "recycle_bin"
        out.append(
            CommunityRuleItem(
                id=str(raw["id"]),
                name=str(raw["name"]),
                category=str(raw.get("category", "Community")),
                platform_id=plat,
                relative_to=str(raw.get("relative_to", "cache_root")),
                relative_path=str(raw.get("relative_path", "")),
                delete_mode=del_mode,
                description=str(raw.get("description", "")),
                verified_safe=verified_safe,
                safety_note=safety_note,
            )
        )
    return out


def install_community_rule(
    *,
    rule_id: str,
    guard: PathGuard,
    repo: PurgerRepository,
    hub_file: Path | None = None,
) -> RuleView:
    """Validate and install a community rule into the user's SQLite rules table."""
    default_hub = Path(__file__).resolve().parents[2] / "rules_hub" / "community_rules.json"
    resolved_file = hub_file or default_hub
    if not resolved_file.is_file():
        raise StorageOperationError(
            f"Community rules file not found: {resolved_file}",
            error_code="COMMUNITY_RULES_MISSING",
        )
    try:
        raw_items = json.loads(resolved_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise StorageOperationError(
            f"Failed to parse community rules JSON: {type(exc).__name__}",
            error_code="COMMUNITY_RULES_INVALID",
        ) from exc
    if not isinstance(raw_items, list):
        raise ValidationDomainError(
            "Community rules payload must be a JSON array.",
            error_code="COMMUNITY_RULES_SCHEMA_INVALID",
        )
    matched = next((r for r in raw_items if isinstance(r, dict) and r.get("id") == rule_id), None)
    if matched is None:
        raise NotFoundError(f"Community rule '{rule_id}' not found.", error_code="RULE_NOT_FOUND")
    if str(matched.get("platform_id")) != guard.platform_id:
        raise SecurityViolationError(
            f"Rule '{rule_id}' is built for {matched.get('platform_id')}, not {guard.platform_id}.",
            error_code="PLATFORM_MISMATCH",
        )
    raw_mode = matched.get("delete_mode")
    if raw_mode not in {"recycle_bin", "permanent"}:
        raise ValidationDomainError(
            f"Community rule '{rule_id}' has unsupported delete_mode '{raw_mode}'.",
            error_code="COMMUNITY_RULES_SCHEMA_INVALID",
        )
    target = _resolve_rule_path(matched, guard)
    guard.assert_safe_to_delete(target)
    return repo.upsert_custom_rule(
        rule_id=str(matched["id"]),
        name=str(matched["name"]),
        category=str(matched.get("category", "Community")),
        description=str(matched.get("description", "")),
        target_path=str(target),
        delete_mode=raw_mode,
        enabled_manual=False,
        enabled_scan=True,
    )
