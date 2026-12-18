"""
tests/unit/test_contracts.py
Tier 1: Deterministic Contract, Boundary & Invariant Test Suite.
Verifies strict schema validation, finite bounds, rejection of extra fields,
and UTC normalization on Purger's production Pydantic V2 models.
"""

from datetime import datetime, timedelta, timezone

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from src.models.contracts import (
    AIAskRequest,
    CleanRequest,
    CustomRuleCompileRequest,
    DriveStat,
    FleetNodeSnapshot,
    SettingsUpdateRequest,
)


@pytest.mark.unit
def test_contract_valid_payloads_and_utc_normalization() -> None:
    """Valid production contracts normalize whitespace and force UTC timestamps."""
    req = AIAskRequest(question="  Why is C: full?  ", target_path="  C:/Users/demo/cache  ")
    assert req.question == "Why is C: full?"
    assert req.target_path == "C:/Users/demo/cache"

    clean = CleanRequest(scan_id="scan_1234", rule_ids=["npm_cache"])
    assert clean.manual_delete_mode == "recycle_bin"

    ist = timezone(timedelta(hours=5, minutes=30))
    fleet = FleetNodeSnapshot(
        node_id="dev-laptop",
        hostname="win-host",
        platform_id="windows",
        recorded_at=datetime(2026, 12, 10, 17, 0, tzinfo=ist),
        drives=[],
        reclaimable_bytes=1024,
        flagged_persistence_count=0,
        secret_findings_count=0,
    )
    assert fleet.recorded_at.tzinfo == timezone.utc
    assert fleet.recorded_at.hour == 11


@pytest.mark.unit
@pytest.mark.parametrize(
    ("model_cls", "payload"),
    [
        (AIAskRequest, {"question": "a"}),
        (AIAskRequest, {"question": "   "}),
        (AIAskRequest, {"question": "valid question", "extra_key": "injected"}),
        (
            DriveStat,
            {
                "drive": "C:\\",
                "total_bytes": 100,
                "used_bytes": 50,
                "free_bytes": 50,
                "used_pct": float("nan"),
            },
        ),
        (
            DriveStat,
            {
                "drive": "C:\\",
                "total_bytes": 100,
                "used_bytes": 50,
                "free_bytes": 50,
                "used_pct": 105.0,
            },
        ),
        (CleanRequest, {"scan_id": "bad", "rule_ids": []}),
        (SettingsUpdateRequest, {"weekly_cooldown_days": 0}),
        (CustomRuleCompileRequest, {"instruction": "npm"}),
    ],
)
def test_contract_rejects_invalid_and_unexpected_inputs(
    model_cls: type, payload: dict[str, object]
) -> None:
    """Reject empty, out-of-bounds, non-finite, and unknown fields."""
    with pytest.raises(ValidationError):
        model_cls(**payload)


@pytest.mark.unit
@given(
    question=st.text(min_size=2, max_size=500).filter(lambda s: len(s.strip()) >= 2),
    used_pct=st.floats(min_value=0.0, max_value=100.0, allow_nan=False, allow_infinity=False),
)
def test_contract_property_invariants(question: str, used_pct: float) -> None:
    """Property fuzzing guarantees bounded normalized values across random inputs."""
    req = AIAskRequest(question=question)
    assert 2 <= len(req.question) <= 500
    stat = DriveStat(
        drive="/",
        total_bytes=1000,
        used_bytes=500,
        free_bytes=500,
        used_pct=used_pct,
    )
    assert 0.0 <= stat.used_pct <= 100.0
