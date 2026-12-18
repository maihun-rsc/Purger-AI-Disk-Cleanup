"""
tests/integration/test_ai_and_mcp.py
Integration tests for snapshot diffing, relocation recommendations, LangGraph Storage Advisor
(deterministic fallback + mocked Ollama), FastAPI AI routes, and purger-mcp tool gating.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from src.ai import agent as agent_mod
from src.ai.agent import run_purger_agent
from src.ai.tools import (
    build_dry_run_clean_plan,
    compute_snapshot_diff,
    inspect_folder_metadata,
    recommend_storage_relocations,
)
from src.api.app import create_app
from src.config import Settings
from src.core.discovery import DiscoveredProtection
from src.core.guards import PathGuard
from src.db.repository import PurgerRepository
from src.exceptions import AIUnavailableError
from src.mcp_server import create_purger_mcp
from src.models.contracts import (
    AIAskRequest,
    AIStatusResponse,
    DrilldownNode,
    DriveStat,
    RuleView,
    ScanSnapshot,
)


def _seed_two_snapshots(repo: PurgerRepository, home: Path, guard: PathGuard) -> tuple[str, str]:
    now = datetime.now(timezone.utc)
    npm_path = guard.local_app_data / "npm-cache"
    npm_path.mkdir(parents=True, exist_ok=True)
    (npm_path / "pkg.tgz").write_bytes(b"x" * 8192)

    snap1 = ScanSnapshot(
        scan_id="scan_prev_0001",
        created_at=now - timedelta(days=2),
        trigger_source="cli",
        drives=[
            DriveStat(
                drive="C:\\",
                total_bytes=100 * (1024**3),
                used_bytes=90 * (1024**3),
                free_bytes=10 * (1024**3),
                used_pct=90.0,
            )
        ],
        rules=[
            RuleView(
                id="npm_cache",
                name="npm Package Cache",
                category="Dev Caches",
                description="npm",
                target_path=str(npm_path),
                delete_mode="permanent",
                enabled_manual=True,
                enabled_scan=True,
                exists_on_disk=True,
                size_bytes=2048,
                file_count=1,
            )
        ],
        top_items=[
            DrilldownNode(
                path=str(npm_path),
                name="npm-cache",
                is_dir=True,
                size_bytes=2048,
                file_count=1,
                protected=False,
            )
        ],
        total_reclaimable_bytes=2048,
        duration_ms=10.0,
    )
    snap2 = ScanSnapshot(
        scan_id="scan_curr_0002",
        created_at=now,
        trigger_source="manual",
        drives=snap1.drives,
        rules=[
            snap1.rules[0].model_copy(update={"size_bytes": 8192}),
        ],
        top_items=[
            snap1.top_items[0].model_copy(update={"size_bytes": 8192}),
        ],
        total_reclaimable_bytes=8192,
        duration_ms=12.0,
    )
    repo.save_scan_snapshot(snap1)
    repo.save_scan_snapshot(snap2)
    return snap1.scan_id, snap2.scan_id


@pytest.mark.integration
def test_snapshot_diff_relocation_and_langgraph_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "user"
    local = home / "AppData" / "Local"
    cloud = home / "CloudDrive"
    cloud.mkdir(parents=True)
    secret = cloud / "tax.pdf"
    secret.write_bytes(b"pdf")

    uv_dir = local / "uv" / "cache"
    uv_dir.mkdir(parents=True)
    (uv_dir / "big_wheel.whl").write_bytes(b"z" * (25 * 1024 * 1024))

    db_path = tmp_path / "purger.db"
    settings = Settings(PURGER_DB_PATH=db_path)
    guard = PathGuard(
        user_home=home,
        local_app_data=local,
        program_data=tmp_path / "ProgramData",
        platform_id="windows",
        discovered_protections=[
            DiscoveredProtection(
                path=cloud,
                source="sync_root",
                reason="Cloud sync root protected",
            )
        ],
    )
    repo = PurgerRepository(db_path, guard)
    _seed_two_snapshots(repo, home, guard)

    diff = compute_snapshot_diff(repo)
    assert diff.has_baseline is True
    assert diff.reclaimable_delta_bytes == 6144
    assert diff.growing_rules[0].path_or_id == "npm_cache"

    # Simulate tight primary drive vs roomy secondary drive
    monkeypatch.delenv("UV_CACHE_DIR", raising=False)
    relocs = recommend_storage_relocations(
        guard=guard,
        drives=[
            DriveStat(
                drive=str(tmp_path.anchor or home.anchor),
                total_bytes=100 * (1024**3),
                used_bytes=90 * (1024**3),
                free_bytes=10 * (1024**3),
                used_pct=90.0,
            ),
            DriveStat(
                drive="Z:\\",
                total_bytes=500 * (1024**3),
                used_bytes=50 * (1024**3),
                free_bytes=450 * (1024**3),
                used_pct=10.0,
            ),
        ],
    )
    assert any(r.env_var == "UV_CACHE_DIR" for r in relocs)

    # 1) Offline Ollama fails closed with AIUnavailableError, while guard tools stay strict
    monkeypatch.setattr(
        agent_mod,
        "probe_ollama",
        lambda **_kw: AIStatusResponse(
            ollama_reachable=False,
            ollama_host="http://127.0.0.1:11434",
            configured_model="qwen2.5:3b",
            installed_models=[],
            model_ready=False,
            reason="Offline in unit test",
        ),
    )
    with pytest.raises(AIUnavailableError):
        run_purger_agent(
            req=AIAskRequest(
                question="Can I delete this cloud folder to free space?",
                target_path=str(cloud),
            ),
            repo=repo,
            guard=guard,
            settings=settings,
        )
    cloud_meta = inspect_folder_metadata(target=cloud, guard=guard, rules=repo.list_rules())
    assert cloud_meta.protected is True
    plan_res, _ = build_dry_run_clean_plan(repo=repo, guard=guard, manual_paths=[str(cloud)])
    if plan_res is not None:
        assert str(cloud.resolve()) not in plan_res.manual_paths

    # 2) Mocked local Ollama uses LangGraph node cleanly
    class _FakeOllama:
        def __init__(self, **_kwargs: object) -> None:
            pass

        def invoke(self, _msgs: list[object]) -> SimpleNamespace:
            return SimpleNamespace(content="npm-cache grew by 6 KB and is safe to clean.")

    monkeypatch.setattr(agent_mod, "ChatOllama", _FakeOllama)
    monkeypatch.setattr(
        agent_mod,
        "probe_ollama",
        lambda **_kw: AIStatusResponse(
            ollama_reachable=True,
            ollama_host="http://127.0.0.1:11434",
            configured_model="qwen2.5:3b",
            installed_models=["qwen2.5:3b"],
            model_ready=True,
            reason="Ready",
        ),
    )
    llm_res = run_purger_agent(
        req=AIAskRequest(question="What grew since my last scan?"),
        repo=repo,
        guard=guard,
        settings=settings,
    )
    assert llm_res.used_llm is True
    assert llm_res.mode == "langgraph_ollama"
    assert "npm-cache" in llm_res.answer


_PROJECT_ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_ai_api_routes_and_mcp_server_safety(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "user"
    local = home / "AppData" / "Local"
    db_path = tmp_path / "purger.db"
    settings = Settings(PURGER_DB_PATH=db_path)
    guard = PathGuard(
        user_home=home,
        local_app_data=local,
        program_data=tmp_path / "ProgramData",
        platform_id="windows",
    )
    repo = PurgerRepository(db_path, guard)
    _, scan_id = _seed_two_snapshots(repo, home, guard)

    monkeypatch.setattr(
        agent_mod,
        "probe_ollama",
        lambda **_kw: AIStatusResponse(
            ollama_reachable=False,
            ollama_host="http://127.0.0.1:11434",
            configured_model="qwen2.5:3b",
            installed_models=[],
            model_ready=False,
            reason="Test probe",
        ),
    )

    token = "ai-api-test-token-1234567890"
    app = create_app(
        settings=settings,
        guard=guard,
        repo=repo,
        session_token=token,
        project_root=_PROJECT_ROOT,
    )
    headers = {"X-Purger-Token": token}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1"
    ) as api:
        r_status = await api.get("/api/v1/ai/status", headers=headers)
        assert r_status.status_code == 200
        assert r_status.json()["configured_model"] == "qwen2.5:3b"

        r_diff = await api.get("/api/v1/ai/diff", headers=headers)
        assert r_diff.status_code == 200
        assert r_diff.json()["has_baseline"] is True

        r_ask_offline = await api.post(
            "/api/v1/ai/ask",
            headers=headers,
            json={"question": "Why is disk tight? Clean enabled caches."},
        )
        assert r_ask_offline.status_code == 503
        assert r_ask_offline.json()["error_code"] == "OLLAMA_UNAVAILABLE"

        class _RouteFakeOllama:
            def __init__(self, **_kw: object) -> None:
                pass

            def invoke(self, _msgs: list[object]) -> SimpleNamespace:
                return SimpleNamespace(content="Disk is tight; npm_cache can be cleaned safely.")

        monkeypatch.setattr(agent_mod, "ChatOllama", _RouteFakeOllama)
        monkeypatch.setattr(
            agent_mod,
            "probe_ollama",
            lambda **_kw: AIStatusResponse(
                ollama_reachable=True,
                ollama_host="http://127.0.0.1:11434",
                configured_model="qwen2.5:3b",
                installed_models=["qwen2.5:3b"],
                model_ready=True,
                reason="Ready",
            ),
        )
        r_ask = await api.post(
            "/api/v1/ai/ask",
            headers=headers,
            json={"question": "Why is disk tight? Clean enabled caches."},
        )
        assert r_ask.status_code == 200
        assert r_ask.json()["proposed_plan"]["scan_id"] == scan_id

    # Verify official MCPServer tool registration & explicit confirm_execute gate
    mcp = create_purger_mcp(settings=settings, guard=guard, repo=repo)
    tools = await mcp.list_tools()
    tool_names = {t.name for t in tools}
    assert {
        "purger_drive_status",
        "purger_run_scan",
        "purger_inspect_path",
        "purger_snapshot_diff",
        "purger_propose_clean",
        "purger_execute_clean",
    }.issubset(tool_names)

    refused_res = await mcp.call_tool(
        "purger_execute_clean",
        {"scan_id": scan_id, "rule_ids": ["npm_cache"], "confirm_execute": False},
    )
    refused_payload = json.loads(refused_res.content[0].text)  # type: ignore[union-attr]
    assert refused_payload["executed"] is False
    assert (local / "npm-cache" / "pkg.tgz").exists()

    ok_res = await mcp.call_tool(
        "purger_execute_clean",
        {"scan_id": scan_id, "rule_ids": ["npm_cache"], "confirm_execute": True},
    )
    ok_payload = json.loads(ok_res.content[0].text)  # type: ignore[union-attr]
    assert ok_payload["executed"] is True
    assert ok_payload["result"]["total_bytes_freed"] == 8192
    assert not (local / "npm-cache" / "pkg.tgz").exists()
