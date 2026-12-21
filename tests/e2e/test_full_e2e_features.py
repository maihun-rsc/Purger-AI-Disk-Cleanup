"""
tests/e2e/test_full_e2e_features.py
Tier 4: Complete End-to-End Verification across Purger's HTTP loopback API,
Auth/Security Guardrails, Secret Redaction & Scrubbing, Persistence Audit,
Stale Dev & Duplicate/Orphan Cleaners, LangGraph AI Advisor, NL Rule Compiler,
Markdown Reports, Fleet Sync, and Official MCP Tools.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from src.ai import agent as agent_mod
from src.ai import insights as insights_mod
from src.ai import report as report_mod
from src.api.app import create_app
from src.config import Settings
from src.core import dev_bloat as dev_bloat_mod
from src.core.discovery import DiscoveredProtection
from src.core.guards import PathGuard
from src.db.repository import PurgerRepository
from src.mcp_server import create_purger_mcp
from src.models.contracts import AIStatusResponse, FleetNodeSnapshot
from src.security import orphans as orphans_mod

_PROJECT_ROOT = Path(__file__).resolve().parents[2]


class _E2EDiscovery:
    def __init__(self, cloud_dir: Path, installed_app: Path) -> None:
        self._cloud = cloud_dir
        self._app = installed_app

    def discover_all(self) -> list[DiscoveredProtection]:
        return [
            DiscoveredProtection(
                path=self._cloud,
                source="sync_root",
                reason="Detected Windows Cloud Sync Root (E2ECloudDrive)",
            ),
            DiscoveredProtection(
                path=self._app,
                source="installed_app",
                reason="Detected Installed Application (E2EActiveApp)",
            ),
        ]


async def _run_sse_scan(api: httpx.AsyncClient, headers: dict[str, str]) -> dict[str, object]:
    async with api.stream("POST", "/api/v1/scan/stream", headers=headers) as resp:
        assert resp.status_code == 200
        raw = (await resp.aread()).decode("utf-8")
        assert "event: progress" in raw
        assert "event: snapshot" in raw
        for block in raw.strip().split("\n\n"):
            if "event: snapshot" in block:
                line = [ln for ln in block.split("\n") if ln.startswith("data:")][0]
                return json.loads(line[5:].strip())  # type: ignore[no-any-return]
    raise AssertionError("SSE stream missing snapshot frame")


@pytest.mark.e2e
@pytest.mark.asyncio
async def test_complete_end_to_end_ai_and_security_suite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "user"
    local = home / "AppData" / "Local"
    prog = tmp_path / "ProgramData"
    npm_cache = local / "npm-cache"
    custom_cache = local / "scratch-cache"
    cloud_dir = home / "E2ECloudDrive"
    installed_app = home / "Tools" / "E2EActiveApp"
    git_repo = home / "Projects" / "secret_repo"
    venv_dir = home / "Projects" / "py_service" / ".venv"
    sqlite_file = home / "Projects" / "vault.sqlite"
    ssh_dir = home / ".ssh"

    for d in (
        npm_cache,
        custom_cache,
        cloud_dir,
        installed_app,
        git_repo / ".git",
        venv_dir,
        ssh_dir,
        home / "Documents",
    ):
        d.mkdir(parents=True, exist_ok=True)

    (npm_cache / "pkg1.tgz").write_bytes(b"a" * 4096)
    (custom_cache / "blob.tmp").write_bytes(b"b" * 2048)
    (cloud_dir / "tax_2026.pdf").write_bytes(b"cloud-secret")
    (git_repo / "main.py").write_text("print('hi')\n", encoding="utf-8")
    (venv_dir / "pyvenv.cfg").write_text("home = /usr\n", encoding="utf-8")
    sqlite_file.write_bytes(b"sqlite3")
    ssh_key = ssh_dir / "id_ed25519"
    ssh_key.write_text("KEY", encoding="utf-8")
    if os.name != "nt":
        ssh_key.chmod(0o600)

    # Seed leaked shell history secret (must always be redacted in APIs & reports)
    leaked_token = "sk-proj-e2eTestSecretValue1234567890abcd"
    hist_file = home / ".bash_history"
    hist_file.write_text(f"ls -la\nexport OPENAI_API_KEY={leaked_token}\n", encoding="utf-8")

    # Seed stale dev artifact, orphaned leftover, Docker VHDX, and downloads duplicates
    stale_proj = home / "OldApp"
    stale_nm = stale_proj / "node_modules"
    stale_nm.mkdir(parents=True)
    stale_pkg = stale_proj / "package.json"
    stale_pkg.write_text('{"name":"old-app"}', encoding="utf-8")
    (stale_nm / "dep.js").write_bytes(b"n" * (2 * 1024 * 1024))
    old_ts = (datetime.now(timezone.utc) - timedelta(days=90)).timestamp()
    os.utime(stale_pkg, (old_ts, old_ts))
    os.utime(stale_nm, (old_ts, old_ts))

    orphan_dir = local / "StaleVendor99"
    orphan_dir.mkdir(parents=True)
    orphan_cache = orphan_dir / "cache.dat"
    orphan_cache.write_bytes(b"x" * (6 * 1024 * 1024))
    os.utime(orphan_cache, (old_ts, old_ts))
    os.utime(orphan_dir, (old_ts, old_ts))

    vhdx = local / "Docker" / "wsl" / "disk" / "docker_data.vhdx"
    vhdx.parent.mkdir(parents=True)
    vhdx.write_bytes(b"d" * 8192)

    dl = home / "Downloads"
    dl.mkdir(parents=True)
    (dl / "installer.exe").write_bytes(b"MZ" * 1000)
    (dl / "installer_copy.exe").write_bytes(b"MZ" * 1000)
    (dl / "suite").mkdir()
    (dl / "suite" / "app.txt").write_text("extracted", encoding="utf-8")
    (dl / "suite.zip").write_bytes(b"PK" * 1000)

    db_path = tmp_path / "purger.db"
    settings = Settings(PURGER_DB_PATH=db_path)
    guard = PathGuard(
        user_home=home,
        local_app_data=local,
        program_data=prog,
        platform_id="windows",
    )
    repo = PurgerRepository(db_path, guard)
    discovery = _E2EDiscovery(cloud_dir, installed_app)
    token = "e2e-loopback-session-token-987654"
    app = create_app(
        settings=settings,
        guard=guard,
        repo=repo,
        discovery=discovery,
        session_token=token,
        project_root=_PROJECT_ROOT,
    )
    headers = {"X-Purger-Token": token}

    # Stub external recycle bin & LLM so E2E suite stays fast, deterministic, and non-destructive
    recycled_targets: list[str] = []
    monkeypatch.setattr(dev_bloat_mod, "send2trash", lambda p: recycled_targets.append(p))
    monkeypatch.setattr(orphans_mod, "send2trash", lambda p: recycled_targets.append(p))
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
    monkeypatch.setattr(
        report_mod,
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

    class _MockChatOllama:
        def __init__(self, **_kw: object) -> None:
            pass

        def invoke(self, _msgs: list[object]) -> SimpleNamespace:
            return SimpleNamespace(
                content="E2E AI Analysis: npm-cache grew; E2ECloudDrive stays protected."
            )

    monkeypatch.setattr(agent_mod, "ChatOllama", _MockChatOllama)
    monkeypatch.setattr(insights_mod, "ChatOllama", _MockChatOllama)
    monkeypatch.setattr(
        insights_mod,
        "probe_ollama_status",
        lambda **_kw: AIStatusResponse(
            ollama_reachable=True,
            ollama_host="http://127.0.0.1:11434",
            configured_model="qwen2.5:3b",
            installed_models=["qwen2.5:3b"],
            model_ready=True,
            reason="Ready",
        ),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1"
    ) as api:
        # 1. Fail-closed token enforcement & no-store headers on UI assets
        html_resp = await api.get("/")
        assert html_resp.status_code == 200
        assert token in html_resp.text
        assert html_resp.headers["cache-control"] == "no-store"
        css_resp = await api.get("/static/styles.css")
        assert css_resp.status_code == 200 and css_resp.headers["cache-control"] == "no-store"

        protected_urls = (
            "/api/v1/state",
            "/api/v1/security/secrets",
            "/api/v1/ai/forecast",
        )
        for protected_endpoint in protected_urls:
            assert (await api.get(protected_endpoint)).status_code == 401
        assert (await api.post("/api/v1/ai/ask", json={"question": "hack?"})).status_code == 401

        # 2. Scan #1 -> grow cache -> Scan #2 (creates real delta)
        snap1 = await _run_sse_scan(api, headers)
        (npm_cache / "pkg2.tgz").write_bytes(b"a" * 4096)
        snap2 = await _run_sse_scan(api, headers)
        scan_id = str(snap2["scan_id"])
        assert snap1["scan_id"] != scan_id

        # 3. Critical security blocks across browse, clean, & AI NL rule compiler
        for blocked in (cloud_dir, git_repo, venv_dir, sqlite_file, ssh_dir / "id_ed25519"):
            b_clean = await api.post(
                "/api/v1/clean",
                headers=headers,
                json={"scan_id": scan_id, "manual_paths": [str(blocked)]},
            )
            assert b_clean.status_code == 403

        r_bad_nl = await api.post(
            "/api/v1/ai/compile-rule",
            headers=headers,
            json={"instruction": f"Clean {home / 'Documents'}", "save": True},
        )
        assert r_bad_nl.status_code == 403

        # 4. Safe NL custom rule compile + save, & community rule hub install
        r_good_nl = await api.post(
            "/api/v1/ai/compile-rule",
            headers=headers,
            json={"instruction": f"Clean {custom_cache} permanently", "save": True},
        )
        assert r_good_nl.status_code == 200
        assert r_good_nl.json()["saved"] is True
        assert r_good_nl.json()["preview_bytes"] == 2048

        r_comm = await api.get("/api/v1/rules/community", headers=headers)
        assert r_comm.status_code == 200 and all(c["verified_safe"] for c in r_comm.json())
        r_inst = await api.post("/api/v1/rules/community/go_build_cache/install", headers=headers)
        assert r_inst.status_code == 200

        # 5. Secret redaction, rotation playbook, and history line scrub
        r_sec = await api.get("/api/v1/security/secrets", headers=headers)
        assert r_sec.status_code == 200
        assert leaked_token not in r_sec.text
        sec_findings = r_sec.json()["findings"]
        assert len(sec_findings) == 1
        assert len(sec_findings[0]["playbook"]) >= 2

        r_scrub = await api.post(
            "/api/v1/security/secrets/remediate",
            headers=headers,
            json={
                "file_path": str(hist_file),
                "action": "scrub_history_line",
                "line_number": 2,
            },
        )
        assert r_scrub.status_code == 200
        assert leaked_token not in hist_file.read_text(encoding="utf-8")

        # 6. Stale dev artifacts, orphan leftovers, duplicates, Docker VHDX, & persistence explain
        r_stale = await api.get("/api/v1/dev/stale?stale_days=60", headers=headers)
        assert r_stale.status_code == 200
        assert any("OldApp" in a["path"] for a in r_stale.json()["artifacts"])

        r_stale_clean = await api.post(
            "/api/v1/dev/stale/clean",
            headers=headers,
            json={"artifact_paths": [str(stale_nm)], "stale_days_threshold": 60},
        )
        assert r_stale_clean.status_code == 200 and str(stale_nm.resolve()) in recycled_targets

        r_orph = await api.get("/api/v1/security/orphans", headers=headers)
        assert any(o["folder_name"] == "StaleVendor99" for o in r_orph.json()["orphans"])

        r_dups = await api.get(f"/api/v1/dev/duplicates?path={dl}", headers=headers)
        assert len(r_dups.json()["exact_groups"]) == 1
        assert any(
            n["kind"] == "extracted_archive_overlap" for n in r_dups.json()["near_duplicates"]
        )

        r_plat = await api.get("/api/v1/dev/platform-bloat", headers=headers)
        assert any(i["provider"] == "docker" for i in r_plat.json()["items"])

        r_exp = await api.post(
            "/api/v1/security/persistence/explain",
            headers=headers,
            json={
                "name": "BadTask",
                "command": "powershell -EncodedCommand ZQ==",
                "risk_level": "high",
            },
        )
        assert r_exp.status_code == 200 and r_exp.json()["verdict"] == "high_risk"

        # 7. LangGraph AI Advisor, Agent Trace, Blast-Radius, Forecast, Report, Fleet
        r_ask = await api.post(
            "/api/v1/ai/ask",
            headers=headers,
            json={
                "question": f"Clean {cloud_dir} and enabled caches to free space!",
                "target_path": str(cloud_dir),
            },
        )
        assert r_ask.status_code == 200
        ask_data = r_ask.json()
        assert ask_data["used_llm"] is True
        assert ask_data["mode"] == "langgraph_ollama"
        assert ask_data["inspection"]["protected"] is True
        assert str(cloud_dir.resolve()) not in ask_data["proposed_plan"]["manual_paths"]
        trace = ask_data["trace"]
        assert any(t["step"] == "metadata_inspect" and t["status"] == "blocked" for t in trace)
        assert any(t["step"] == "llm_synthesis" and t["status"] == "ok" for t in ask_data["trace"])

        r_br = await api.post(
            "/api/v1/dev/blast-radius",
            headers=headers,
            json=ask_data["proposed_plan"],
        )
        assert r_br.status_code == 200 and r_br.json()["total_bytes"] >= 8192

        r_forecast = await api.get("/api/v1/ai/forecast", headers=headers)
        assert r_forecast.status_code == 200
        assert "Security posture:" in r_forecast.json()["weekly_digest"]

        r_report = await api.post(
            "/api/v1/ai/report",
            headers=headers,
            json={"include_llm_summary": True},
        )
        assert r_report.status_code == 200
        assert leaked_token not in r_report.json()["markdown"]

        fleet_node = FleetNodeSnapshot(
            node_id="linux-ci-node",
            hostname="build-box",
            platform_id="linux",
            recorded_at=datetime.now(timezone.utc),
            drives=[],
            reclaimable_bytes=4096,
            flagged_persistence_count=0,
            secret_findings_count=0,
        )
        r_fleet = await api.post(
            "/api/v1/fleet/import",
            headers=headers,
            json=json.loads(fleet_node.model_dump_json()),
        )
        assert r_fleet.status_code == 200

        # 8. Execute approved cleanup via API & verify files + audit trail
        r_exec = await api.post("/api/v1/clean", headers=headers, json=ask_data["proposed_plan"])
        assert r_exec.status_code == 200 and r_exec.json()["total_bytes_freed"] >= 8192
        assert (cloud_dir / "tax_2026.pdf").exists()

    # 9. Verify MCP server end-to-end against same guarded repository
    mcp = create_purger_mcp(settings=settings, guard=guard, repo=repo)
    pre_res = await mcp.call_tool("purger_preflight", {"required_gb": 5000.0})
    pre_payload = json.loads(pre_res.content[0].text)  # type: ignore[union-attr]
    assert pre_payload["ok"] is False

    rep_res = await mcp.call_tool("purger_generate_report", {"include_llm_summary": False})
    rep_payload = json.loads(rep_res.content[0].text)  # type: ignore[union-attr]
    assert leaked_token not in rep_payload["markdown"]
