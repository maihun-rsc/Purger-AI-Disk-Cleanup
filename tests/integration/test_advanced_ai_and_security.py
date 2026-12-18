"""
tests/integration/test_advanced_ai_and_security.py
Comprehensive verification for:
  - Time-series exhaustion forecasting & weekly digest
  - Natural-language custom rule compiler & PathGuard blocking
  - Startup risk explainer & Process-lock resolver
  - Orphaned app leftover detective & reversible Recycle Bin
  - Exact SHA-256 + near-duplicate + archive overlap scanner
  - Cross-repo dependency duplication & blast-radius simulator
  - Community Rule Hub validation, Fleet telemetry, Agent Trace, & MCP preflight
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import httpx
import psutil
import pytest

from src.ai import agent as agent_mod
from src.ai import insights as insights_mod
from src.ai.agent import run_purger_agent
from src.ai.insights import (
    compile_natural_language_rule,
    compute_preflight,
    explain_persistence_entry,
    predict_disk_exhaustion,
)
from src.api.app import create_app
from src.config import Settings
from src.core import locks as locks_mod
from src.core.dev_bloat import analyze_cross_repo_duplication, simulate_clean_blast_radius
from src.core.discovery import DiscoveredProtection
from src.core.duplicates import scan_duplicates_sync
from src.core.guards import PathGuard
from src.core.locks import inspect_locked_processes
from src.core.rule_hub import install_community_rule, load_community_rules
from src.db.repository import PurgerRepository
from src.exceptions import (
    AIUnavailableError,
    SecurityViolationError,
    ValidationDomainError,
)
from src.mcp_server import create_purger_mcp
from src.models.contracts import (
    AIAskRequest,
    AIStatusResponse,
    CleanRequest,
    DriveStat,
    FleetNodeSnapshot,
    PersistenceExplainRequest,
    RuleView,
    ScanSnapshot,
)
from src.security import orphans as orphans_mod
from src.security.orphans import recycle_orphan_leftovers_sync, scan_orphaned_app_leftovers_sync
from src.security.secrets import scan_secrets_sync

_PROJECT_ROOT = Path(__file__).resolve().parents[2]


class _StubDiscovery:
    def __init__(self, installed_path: Path) -> None:
        self._installed = installed_path

    def discover_all(self) -> list[DiscoveredProtection]:
        return [
            DiscoveredProtection(
                path=self._installed,
                source="installed_app",
                reason="Detected Installed Application (ActiveEditor)",
            )
        ]


@pytest.mark.integration
def test_orphans_duplicates_cross_repo_and_blast_radius(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "user"
    local = home / "AppData" / "Local"
    old_app = local / "LegacyUnusedWidget"
    old_app.mkdir(parents=True)
    old_blob = old_app / "blob.dat"
    old_blob.write_bytes(b"o" * (6 * 1024 * 1024))
    old_ts = (datetime.now(timezone.utc) - timedelta(days=45)).timestamp()
    os.utime(old_blob, (old_ts, old_ts))
    os.utime(old_app, (old_ts, old_ts))

    active_app_install = home / "Tools" / "ActiveEditor"
    active_app_install.mkdir(parents=True)
    active_cache = local / "ActiveEditor"
    active_cache.mkdir(parents=True)
    active_bin = active_cache / "cache.bin"
    active_bin.write_bytes(b"a" * (6 * 1024 * 1024))
    os.utime(active_bin, (old_ts, old_ts))
    os.utime(active_cache, (old_ts, old_ts))

    guard = PathGuard(user_home=home, local_app_data=local, platform_id="windows")
    repo = PurgerRepository(tmp_path / "purger.db", guard)
    disc = _StubDiscovery(active_app_install)

    orphans = scan_orphaned_app_leftovers_sync(guard=guard, discovery=disc, min_days_untouched=30)
    orphan_names = {o.folder_name for o in orphans.orphans}
    assert "LegacyUnusedWidget" in orphan_names
    assert "ActiveEditor" not in orphan_names

    recycled: list[str] = []
    monkeypatch.setattr(orphans_mod, "send2trash", lambda p: recycled.append(p))
    clean_orph = recycle_orphan_leftovers_sync(paths=[str(old_app)], guard=guard, repo=repo)
    assert clean_orph.total_bytes_freed >= 6 * 1024 * 1024
    assert recycled == [str(old_app.resolve())]

    # Duplicates + Near-duplicates + Archive overlap
    dl = home / "Downloads"
    dl.mkdir(parents=True)
    (dl / "dup_one.bin").write_bytes(b"same_content_" * 200)
    (dl / "dup_two.bin").write_bytes(b"same_content_" * 200)
    (dl / "invoice.pdf").write_bytes(b"pdf1" * 500)
    (dl / "invoice (1).pdf").write_bytes(b"pdf2" * 500)
    extracted = dl / "toolkit"
    extracted.mkdir()
    (extracted / "readme.md").write_text("hi", encoding="utf-8")
    (dl / "toolkit.zip").write_bytes(b"PK" * 1000)

    dups = scan_duplicates_sync(root_path=dl, guard=guard, min_file_bytes=500)
    assert len(dups.exact_groups) == 1
    assert dups.exact_groups[0].reclaimable_bytes == len(b"same_content_" * 200)
    kinds = {n.kind for n in dups.near_duplicates}
    assert "version_variant" in kinds
    assert "extracted_archive_overlap" in kinds

    # Cross-repo dependency clustering & blast-radius simulation
    for idx in ("app1", "app2"):
        proj = home / idx
        nm = proj / "node_modules"
        nm.mkdir(parents=True)
        (proj / "package.json").write_text('{"name":"x"}', encoding="utf-8")
        (nm / "chunk.js").write_bytes(b"n" * (700 * 1024))

    xrepo = analyze_cross_repo_duplication(guard=guard, min_cluster_bytes=1024 * 1024)
    assert any(c.ecosystem == "node" and c.project_count == 2 for c in xrepo.clusters)

    blast = simulate_clean_blast_radius(
        stale_paths=[str(home / "app1" / "node_modules")],
        repo=repo,
    )
    assert blast.total_bytes >= 700 * 1024
    assert any("npm ci" in c for c in blast.rebuild_commands)


@pytest.mark.integration
def test_forecast_nl_rule_compiler_community_hub_and_explain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "user"
    local = home / "AppData" / "Local"
    custom_cache = local / "my-scratch-cache"
    custom_cache.mkdir(parents=True)
    (custom_cache / "tmp.bin").write_bytes(b"c" * 4096)
    (home / "Documents").mkdir(parents=True)

    # Exposed token produces remediation playbook
    raw_pat = "ghp_1234567890abcdefghij1234567890abcd"
    (home / ".bash_history").write_text(f"export TOKEN={raw_pat}\n", encoding="utf-8")

    guard = PathGuard(user_home=home, local_app_data=local, platform_id="windows")
    settings = Settings(PURGER_DB_PATH=tmp_path / "purger.db")
    repo = PurgerRepository(settings.resolved_db_path, guard)

    secs = scan_secrets_sync(guard=guard)
    assert secs.findings and len(secs.findings[0].playbook) >= 2

    # Save 2 snapshots 2 days apart to test exhaustion forecast
    t_old = datetime.now(timezone.utc) - timedelta(days=2)
    t_new = datetime.now(timezone.utc)
    drive_name = str((tmp_path.anchor or "C:\\"))
    s_old = ScanSnapshot(
        scan_id="scan_old_1",
        created_at=t_old,
        trigger_source="cli",
        drives=[
            DriveStat(
                drive=drive_name,
                total_bytes=100 * (1024**3),
                used_bytes=70 * (1024**3),
                free_bytes=30 * (1024**3),
                used_pct=70.0,
            )
        ],
        rules=[
            RuleView(
                id="npm_cache",
                name="npm",
                category="Dev",
                description="npm",
                target_path=str(local / "npm-cache"),
                delete_mode="permanent",
                enabled_manual=True,
                enabled_scan=True,
                exists_on_disk=False,
                size_bytes=1000,
                file_count=1,
            )
        ],
        top_items=[],
        total_reclaimable_bytes=1000,
        duration_ms=5.0,
    )
    s_new = s_old.model_copy(
        update={"scan_id": "scan_new_2", "created_at": t_new, "total_reclaimable_bytes": 5000}
    )
    repo.save_scan_snapshot(s_old)
    repo.save_scan_snapshot(s_new)

    forecast = predict_disk_exhaustion(repo=repo, guard=guard)
    assert forecast.has_trend is True
    assert forecast.snapshots_analyzed == 2
    assert "Security posture:" in forecast.weekly_digest

    # NL Rule Compiler validates safe paths & blocks protected personal paths
    prop = compile_natural_language_rule(
        instruction=f"Clean {custom_cache} permanently",
        guard=guard,
        repo=repo,
        settings=settings,
        save=True,
    )
    assert prop.saved is True
    assert prop.preview_bytes == 4096
    assert prop.protected is False

    with pytest.raises(SecurityViolationError):
        compile_natural_language_rule(
            instruction=f"Clean {home / 'Documents'}",
            guard=guard,
            repo=repo,
            settings=settings,
            save=True,
        )

    # Unparseable or substring-trap NL instructions fail closed with 422
    for vague in ("do something about disk bloat", "Clean Google Chrome cache"):
        with pytest.raises(ValidationDomainError):
            compile_natural_language_rule(
                instruction=vague,
                guard=guard,
                repo=repo,
                settings=settings,
                save=False,
            )

    # Community Rule Hub: every rule in repo verifies clean & OS matching works
    community = load_community_rules(
        hub_file=_PROJECT_ROOT / "rules_hub" / "community_rules.json",
        guard=guard,
    )
    assert len(community) >= 4
    assert all(c.verified_safe for c in community)
    installed_rule = install_community_rule(
        rule_id="go_build_cache",
        guard=guard,
        repo=repo,
        hub_file=_PROJECT_ROOT / "rules_hub" / "community_rules.json",
    )
    assert installed_rule.id == "go_build_cache"
    with pytest.raises(SecurityViolationError):
        install_community_rule(
            rule_id="gradle_caches",
            guard=guard,
            repo=repo,
            hub_file=_PROJECT_ROOT / "rules_hub" / "community_rules.json",
        )

    # Explain persistence fails closed when LLM is offline, succeeds when LLM is ready
    monkeypatch.setattr(
        "src.ai.insights.probe_ollama_status",
        lambda **_kw: AIStatusResponse(
            ollama_reachable=False,
            ollama_host="http://127.0.0.1:11434",
            configured_model="qwen2.5:3b",
            installed_models=[],
            model_ready=False,
            reason="Offline",
        ),
    )
    with pytest.raises(AIUnavailableError):
        explain_persistence_entry(
            req=PersistenceExplainRequest(
                name="EvilScript",
                command="powershell -EncodedCommand ZQBjAGgAbwA=",
                risk_level="high",
                risk_reason="Uses encoded PowerShell",
            ),
            settings=settings,
        )

    class _FakeExplainOllama:
        def __init__(self, **_kw: object) -> None:
            pass

        def invoke(self, _msgs: list[object]) -> SimpleNamespace:
            return SimpleNamespace(content="High risk: runs encoded PowerShell at logon.")

    monkeypatch.setattr(insights_mod, "ChatOllama", _FakeExplainOllama)
    monkeypatch.setattr(
        "src.ai.insights.probe_ollama_status",
        lambda **_kw: AIStatusResponse(
            ollama_reachable=True,
            ollama_host="http://127.0.0.1:11434",
            configured_model="qwen2.5:3b",
            installed_models=["qwen2.5:3b"],
            model_ready=True,
            reason="Ready",
        ),
    )
    exp = explain_persistence_entry(
        req=PersistenceExplainRequest(
            name="EvilScript",
            command="powershell -EncodedCommand ZQBjAGgAbwA=",
            risk_level="high",
            risk_reason="Uses encoded PowerShell",
        ),
        settings=settings,
    )
    assert exp.verdict == "high_risk" and exp.used_llm is True

    current_proc = psutil.Process(os.getpid())
    current_proc.info = {  # type: ignore[attr-defined]
        "pid": current_proc.pid,
        "name": current_proc.name(),
        "exe": current_proc.exe(),
    }
    monkeypatch.setattr(locks_mod.psutil, "process_iter", lambda _attrs=None: [current_proc])
    locks = inspect_locked_processes(target_paths=[str(custom_cache)], max_processes=20)
    assert locks.checked_paths

    pref = compute_preflight(required_gb=9999.0, repo=repo, guard=guard)
    assert pref.ok is False and pref.shortfall_gb > 0


@pytest.mark.integration
@pytest.mark.asyncio
async def test_agent_trace_fleet_and_all_new_routes_and_mcp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "user"
    local = home / "AppData" / "Local"
    local.mkdir(parents=True)
    db_path = tmp_path / "purger.db"
    settings = Settings(PURGER_DB_PATH=db_path)
    guard = PathGuard(user_home=home, local_app_data=local, platform_id="windows")
    repo = PurgerRepository(db_path, guard)

    monkeypatch.setattr(
        agent_mod,
        "probe_ollama",
        lambda **_kw: AIStatusResponse(
            ollama_reachable=False,
            ollama_host="http://127.0.0.1:11434",
            configured_model="qwen2.5:3b",
            installed_models=[],
            model_ready=False,
            reason="Offline",
        ),
    )
    with pytest.raises(AIUnavailableError):
        run_purger_agent(
            req=AIAskRequest(question="Why is my drive full?"),
            repo=repo,
            guard=guard,
            settings=settings,
        )

    class _OnlineFakeOllama:
        def __init__(self, **_kw: object) -> None:
            pass

        def invoke(self, _msgs: list[object]) -> SimpleNamespace:
            return SimpleNamespace(content="Drive telemetry inspected safely.")

    monkeypatch.setattr(agent_mod, "ChatOllama", _OnlineFakeOllama)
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
    agent_res = run_purger_agent(
        req=AIAskRequest(question="Why is my drive full?"),
        repo=repo,
        guard=guard,
        settings=settings,
    )
    assert agent_res.used_llm is True
    assert len(agent_res.trace) >= 3
    assert any(t.step == "gather_drives" and t.status == "ok" for t in agent_res.trace)

    current_proc = psutil.Process(os.getpid())
    current_proc.info = {  # type: ignore[attr-defined]
        "pid": current_proc.pid,
        "name": current_proc.name(),
        "exe": current_proc.exe(),
    }
    monkeypatch.setattr(locks_mod.psutil, "process_iter", lambda _attrs=None: [current_proc])
    token = "adv-routes-token-1234567890"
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
        assert (await api.get("/api/v1/ai/forecast", headers=headers)).status_code == 200
        r_pre = await api.get("/api/v1/ai/preflight?required_gb=5", headers=headers)
        assert r_pre.status_code == 200
        assert (await api.get("/api/v1/security/orphans", headers=headers)).status_code == 200
        assert (await api.get("/api/v1/dev/cross-repo", headers=headers)).status_code == 200
        assert (
            await api.get(f"/api/v1/dev/duplicates?path={home}", headers=headers)
        ).status_code == 200
        assert (
            await api.get(f"/api/v1/dev/locks?paths={local}", headers=headers)
        ).status_code == 200
        assert (await api.get("/api/v1/rules/community", headers=headers)).status_code == 200

        r_br = await api.post(
            "/api/v1/dev/blast-radius",
            headers=headers,
            json=CleanRequest(scan_id="scan_dummy_1", rule_ids=["npm_cache"]).model_dump(),
        )
        assert r_br.status_code == 200

        fleet_node = FleetNodeSnapshot(
            node_id="macbook-pro-tailnet",
            hostname="rananjay-mbp",
            platform_id="darwin",
            recorded_at=datetime.now(timezone.utc),
            drives=[],
            reclaimable_bytes=123456,
            flagged_persistence_count=0,
            secret_findings_count=0,
        )
        r_fleet = await api.post(
            "/api/v1/fleet/import",
            headers=headers,
            json=json.loads(fleet_node.model_dump_json()),
        )
        assert r_fleet.status_code == 200
        assert any(n["node_id"] == "macbook-pro-tailnet" for n in r_fleet.json()["nodes"])

    mcp = create_purger_mcp(settings=settings, guard=guard, repo=repo)
    tool_names = {t.name for t in await mcp.list_tools()}
    assert {
        "purger_preflight",
        "purger_forecast",
        "purger_explain_locks",
        "purger_find_orphans",
        "purger_find_duplicates",
        "purger_cross_repo_duplication",
        "purger_compile_rule",
    }.issubset(tool_names)
