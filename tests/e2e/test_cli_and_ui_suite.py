"""
tests/e2e/test_cli_and_ui_suite.py
Tier 4: Elaborate Automated CLI, UI & Cross-Platform Verification Suite.
Covers:
  1. Headless CLI (`src.cli.main` & `python -m src.cli`) for `scan`, `scan --json`,
     `weekly-check` (cooldown, `--force`, `--project-root`), and invalid subcommands.
  2. Live loopback FastAPI/Uvicorn server serving `ui/` (`/` token injection, `/static/*`
     `Cache-Control: no-store`, zero external CDNs, auth + RFC 7807 Problem Details,
     browse, rule toggles, blast-radius preview, and clean execution).
  3. Static DOM, CSS & JS contract verification for all 4 combined UI patterns, UI State
     Triad, and responsive `@media` breakpoints.
  4. Runtime JS behavioral verification via macOS JavaScriptCore (`jsc`) when available
     (gracefully skipped on non-macOS CI runners).
  5. Mocked cross-platform macOS APFS and Windows drive/path verification via CLI & API.
"""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
from collections import namedtuple
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn

from src import cli as cli_mod
from src.api import routes as routes_mod
from src.api.app import create_app
from src.config import Settings
from src.core import cleaner as cleaner_mod
from src.core import platform as platform_mod
from src.core import scanner as scanner_mod
from src.core import scheduler as scheduler_mod
from src.core.discovery import DiscoveredProtection
from src.core.guards import PathGuard
from src.db.repository import PurgerRepository
from src.models.contracts import AIStatusResponse, DriveStat, ScanSnapshot

REPO_ROOT = Path(__file__).resolve().parents[2]
UI_DIR = REPO_ROOT / "ui"
JSC_BINARY = Path(
    "/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc"
)

FakePartition = namedtuple("FakePartition", ["device", "mountpoint", "fstype", "opts"])
FakeUsage = namedtuple("FakeUsage", ["total", "used", "free", "percent"])


class _StaticDiscovery:
    def __init__(self, protections: list[DiscoveredProtection]) -> None:
        self._protections = protections

    def discover_all(self) -> list[DiscoveredProtection]:
        return list(self._protections)


class _UIHtmlInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.ids: dict[str, dict[str, str | None]] = {}
        self.tag_by_id: dict[str, str] = {}
        self.external_refs: list[str] = []
        self.select_options: dict[str, list[str]] = {}
        self._active_select_id: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        el_id = attr_map.get("id")
        if el_id:
            self.ids[el_id] = attr_map
            self.tag_by_id[el_id] = tag
        if tag == "script":
            src = attr_map.get("src") or ""
            if src.startswith(("http://", "https://", "//")):
                self.external_refs.append(src)
        if tag == "link":
            href = attr_map.get("href") or ""
            if href.startswith(("http://", "https://", "//")):
                self.external_refs.append(href)
        if tag == "select" and el_id:
            self._active_select_id = el_id
            self.select_options[el_id] = []
        if tag == "option" and self._active_select_id is not None:
            val = attr_map.get("value")
            if val is not None:
                self.select_options[self._active_select_id].append(val)

    def handle_endtag(self, tag: str) -> None:
        if tag == "select":
            self._active_select_id = None


def _seed_isolated_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    platform_id: str = "darwin",
) -> tuple[Path, Path, Path]:
    home = tmp_path / "home"
    if platform_id == "windows":
        cache_root = home / "AppData" / "Local"
        config_root = home / "AppData" / "Roaming"
    elif platform_id == "darwin":
        cache_root = home / "Library" / "Caches"
        config_root = home / "Library" / "Preferences"
    else:
        cache_root = home / ".cache"
        config_root = home / ".config"

    for d in (
        home,
        cache_root,
        config_root,
        home / "Downloads",
        home / "Documents",
        home / ".cache" / "pip",
        cache_root / "pip",
        cache_root / "npm-cache",
        cache_root / "scratch-cache",
    ):
        d.mkdir(parents=True, exist_ok=True)

    (cache_root / "npm-cache" / "tarball.tgz").write_bytes(b"n" * 8192)
    (cache_root / "scratch-cache" / "blob.tmp").write_bytes(b"s" * 4096)
    (home / "Documents" / "notes.txt").write_text("important", encoding="utf-8")

    db_path = tmp_path / "purger.db"
    monkeypatch.setenv("PURGER_DB_PATH", str(db_path))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("LOCALAPPDATA", str(cache_root))
    monkeypatch.setenv("APPDATA", str(config_root))
    monkeypatch.setenv("PROGRAMDATA", str(tmp_path / "ProgramData"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_root))
    monkeypatch.setenv("XDG_DATA_HOME", str(home / ".local" / "share"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config_root))
    return home, cache_root, db_path


def _subprocess_env(tmp_path: Path) -> dict[str, str]:
    home = tmp_path / "sub_home"
    cache_root = home / "Library" / "Caches" if sys.platform == "darwin" else home / ".cache"
    data_root = (
        home / "Library" / "Application Support"
        if sys.platform == "darwin"
        else home / ".local" / "share"
    )
    cfg_root = home / "Library" / "Preferences" if sys.platform == "darwin" else home / ".config"
    for d in (home, cache_root, data_root, cfg_root, home / "Downloads", cache_root / "pip"):
        d.mkdir(parents=True, exist_ok=True)
    (cache_root / "pip" / "wheel.whl").write_bytes(b"w" * 2048)

    env = os.environ.copy()
    env.update(
        {
            "HOME": str(home),
            "USERPROFILE": str(home),
            "LOCALAPPDATA": str(home / "AppData" / "Local"),
            "APPDATA": str(home / "AppData" / "Roaming"),
            "PROGRAMDATA": str(tmp_path / "ProgramData"),
            "XDG_CACHE_HOME": str(cache_root),
            "XDG_DATA_HOME": str(data_root),
            "XDG_CONFIG_HOME": str(cfg_root),
            "PURGER_DB_PATH": str(tmp_path / "sub_purger.db"),
            "PYTHONPATH": str(REPO_ROOT),
        }
    )
    return env


def _start_loopback_uvicorn(app: Any) -> tuple[str, uvicorn.Server, threading.Thread]:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if not thread.is_alive():
            raise RuntimeError("Uvicorn loopback test server exited unexpectedly.")
        try:
            r = httpx.get(f"{base_url}/api/v1/health", timeout=0.5)
            if r.status_code == 200:
                return base_url, server, thread
        except httpx.HTTPError:
            time.sleep(0.05)
    server.should_exit = True
    thread.join(timeout=3.0)
    raise TimeoutError("Timed out waiting for loopback Uvicorn server.")


@pytest.mark.e2e
def test_cli_scan_human_and_json_across_mocked_os(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _seed_isolated_env(tmp_path, monkeypatch, platform_id="darwin")

    # 1. Mock macOS APFS single root container drive matching diskutil apfs list
    apfs_drive = DriveStat(
        drive="/",
        total_bytes=245_054_767_104,
        used_bytes=100_082_667_520,
        free_bytes=144_972_099_584,
        used_pct=40.84,
    )
    monkeypatch.setattr(platform_mod, "get_mounted_drives", lambda: [apfs_drive])
    monkeypatch.setattr(scanner_mod, "get_mounted_drives", lambda: [apfs_drive])

    rc_human = cli_mod.main(["scan"])
    assert rc_human == 0
    human_out = capsys.readouterr().out
    assert "Scan ID:" in human_out
    assert "Drive /:" in human_out
    assert "40.84% used" in human_out
    assert "Reclaimable (enabled rules):" in human_out

    rc_json = cli_mod.main(["scan", "--json"])
    assert rc_json == 0
    snap_mac = ScanSnapshot.model_validate_json(capsys.readouterr().out)
    assert len(snap_mac.drives) == 1
    assert snap_mac.drives[0].drive == "/"
    assert snap_mac.drives[0].used_bytes == 100_082_667_520
    assert snap_mac.drives[0].used_pct == 40.84
    assert isinstance(snap_mac.rules, list)
    assert isinstance(snap_mac.top_items, list)
    assert snap_mac.total_reclaimable_bytes >= 0

    # 2. Mock Windows drives (C:\ and E:\) via purger scan --json
    win_drives = [
        DriveStat(
            drive="C:\\",
            total_bytes=512_000_000_000,
            used_bytes=320_000_000_000,
            free_bytes=192_000_000_000,
            used_pct=62.5,
        ),
        DriveStat(
            drive="E:\\",
            total_bytes=1_000_000_000_000,
            used_bytes=250_000_000_000,
            free_bytes=750_000_000_000,
            used_pct=25.0,
        ),
    ]
    monkeypatch.setattr(platform_mod, "get_mounted_drives", lambda: win_drives)
    monkeypatch.setattr(scanner_mod, "get_mounted_drives", lambda: win_drives)

    assert cli_mod.main(["scan", "--json"]) == 0
    snap_win = ScanSnapshot.model_validate_json(capsys.readouterr().out)
    assert [d.drive for d in snap_win.drives] == ["C:\\", "E:\\"]
    assert snap_win.drives[0].used_pct == 62.5
    assert snap_win.drives[1].free_bytes == 750_000_000_000


@pytest.mark.e2e
def test_cli_weekly_check_cooldown_force_and_subprocess(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _seed_isolated_env(tmp_path, monkeypatch)
    monkeypatch.setattr(cli_mod, "notify_user", lambda *_a, **_kw: None)
    monkeypatch.setattr(scheduler_mod, "notify_user", lambda *_a, **_kw: None)

    # First run executes
    assert cli_mod.main(["weekly-check"]) == 0
    first = json.loads(capsys.readouterr().out)
    assert first["ran"] is True
    assert first["scan_id"]
    assert isinstance(first["reclaimable_bytes"], int)
    assert first["weekly_digest"]

    # Second immediate run respects 7-day SQLite cooldown
    assert cli_mod.main(["weekly-check"]) == 0
    second = json.loads(capsys.readouterr().out)
    assert second["ran"] is False
    assert "Cooldown active" in second["reason"]

    # --force bypasses cooldown
    assert cli_mod.main(["weekly-check", "--force"]) == 0
    forced = json.loads(capsys.readouterr().out)
    assert forced["ran"] is True
    assert forced["scan_id"] != first["scan_id"]

    # Invalid subcommand exits non-zero cleanly
    with pytest.raises(SystemExit) as exc_info:
        cli_mod.main(["nonexistent-subcommand"])
    assert exc_info.value.code != 0

    # Real `python -m src.cli` subprocess checks (isolated home & DB)
    sub_env = _subprocess_env(tmp_path)
    res_scan = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "src.cli", "scan", "--json"],
        cwd=str(REPO_ROOT),
        env=sub_env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert res_scan.returncode == 0, res_scan.stderr
    sub_snap = ScanSnapshot.model_validate_json(res_scan.stdout)
    assert sub_snap.scan_id

    res_weekly = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-m",
            "src.cli",
            "weekly-check",
            "--project-root",
            str(REPO_ROOT),
        ],
        cwd=str(tmp_path),
        env=sub_env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert res_weekly.returncode == 0, res_weekly.stderr
    weekly_payload = json.loads(res_weekly.stdout)
    assert weekly_payload["ran"] is True

    res_bad = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "src.cli", "bad-subcommand"],
        cwd=str(REPO_ROOT),
        env=sub_env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert res_bad.returncode != 0


@pytest.mark.e2e
@pytest.mark.asyncio
async def test_live_loopback_server_ui_assets_auth_and_clean_workflow(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = tmp_path / "loopback_home"
    local = home / "AppData" / "Local"
    prog = tmp_path / "ProgramData"
    npm_cache = local / "npm-cache"
    scratch_cache = local / "scratch-cache"
    app_dir = home / "Apps" / "SampleApp.app"
    docs_dir = home / "Documents"

    for d in (npm_cache, scratch_cache, app_dir, docs_dir):
        d.mkdir(parents=True, exist_ok=True)
    (npm_cache / "pkg.tgz").write_bytes(b"p" * 4096)
    target_file = scratch_cache / "deleteme.tmp"
    target_file.write_bytes(b"d" * 2048)
    (docs_dir / "keep.txt").write_text("protected", encoding="utf-8")

    apfs_stub = [
        DriveStat(
            drive="/",
            total_bytes=245_054_767_104,
            used_bytes=100_082_667_520,
            free_bytes=144_972_099_584,
            used_pct=40.84,
        )
    ]
    monkeypatch.setattr(platform_mod, "get_mounted_drives", lambda: apfs_stub)
    monkeypatch.setattr(scanner_mod, "get_mounted_drives", lambda: apfs_stub)
    monkeypatch.setattr(
        routes_mod,
        "probe_ollama",
        lambda **_kw: AIStatusResponse(
            ollama_reachable=True,
            ollama_host="http://127.0.0.1:11434",
            configured_model="qwen2.5:3b",
            installed_models=["qwen2.5:3b"],
            model_ready=True,
            reason="Ollama Ready (qwen2.5:3b)",
        ),
    )
    recycled: list[str] = []
    monkeypatch.setattr(cleaner_mod, "send2trash", lambda p: recycled.append(p))

    db_path = tmp_path / "loopback.db"
    settings = Settings(PURGER_DB_PATH=db_path)
    guard = PathGuard(
        user_home=home,
        local_app_data=local,
        program_data=prog,
        platform_id="windows",
    )
    repo = PurgerRepository(db_path, guard)
    discovery = _StaticDiscovery(
        [
            DiscoveredProtection(
                path=app_dir,
                source="installed_app",
                reason="Detected Installed Application (SampleApp)",
            )
        ]
    )
    token = "loopback-e2e-session-token-123456"
    app = create_app(
        settings=settings,
        guard=guard,
        repo=repo,
        discovery=discovery,
        session_token=token,
        project_root=REPO_ROOT,
    )
    headers = {"X-Purger-Token": token}

    base_url, server, thread = _start_loopback_uvicorn(app)
    try:
        async with httpx.AsyncClient(base_url=base_url, timeout=10.0) as client:
            # UI HTML + static assets + zero-build / no-store invariants
            idx = await client.get("/")
            assert idx.status_code == 200
            assert idx.headers["cache-control"] == "no-store"
            assert idx.headers["x-content-type-options"] == "nosniff"
            assert idx.headers["x-frame-options"] == "DENY"
            assert f"window.__PURGER_TOKEN__ = {json.dumps(token)};" in idx.text

            parser = _UIHtmlInspector()
            parser.feed(idx.text)
            assert parser.external_refs == []

            for asset in ("/static/styles.css", "/static/app.js"):
                ares = await client.get(asset)
                assert ares.status_code == 200
                assert ares.headers["cache-control"] == "no-store"
                assert len(ares.text) > 100

            # Auth + RFC 7807 Problem Details
            unauth = await client.get("/api/v1/state")
            assert unauth.status_code == 401
            assert "application/problem+json" in unauth.headers["content-type"]
            err_body = unauth.json()
            assert err_body["error_code"] == "INVALID_SESSION_TOKEN"
            assert err_body["status"] == 401
            assert err_body["request_id"]

            # State + AI Status + Rule toggle
            state_res = await client.get("/api/v1/state", headers=headers)
            assert state_res.status_code == 200
            state_json = state_res.json()
            assert len(state_json["drives"]) == 1
            assert state_json["drives"][0]["drive"] == "/"

            ai_res = await client.get("/api/v1/ai/status", headers=headers)
            assert ai_res.status_code == 200
            assert ai_res.json()["model_ready"] is True

            first_rule_id = state_json["rules"][0]["id"]
            orig_manual = state_json["rules"][0]["enabled_manual"]
            toggled = await client.patch(
                f"/api/v1/rules/{first_rule_id}",
                headers=headers,
                json={"enabled_manual": not orig_manual},
            )
            assert toggled.status_code == 200
            assert toggled.json()["enabled_manual"] is (not orig_manual)
            await client.patch(
                f"/api/v1/rules/{first_rule_id}",
                headers=headers,
                json={"enabled_manual": orig_manual},
            )

            bad_rule = await client.patch(
                "/api/v1/rules/does_not_exist_rule",
                headers=headers,
                json={"enabled_manual": False},
            )
            assert bad_rule.status_code == 404
            assert "application/problem+json" in bad_rule.headers["content-type"]

            # SSE Scan -> Browse -> Blast-Radius (Stage 1) -> Clean (Stage 2)
            async with client.stream("POST", "/api/v1/scan/stream", headers=headers) as stream:
                assert stream.status_code == 200
                raw_sse = (await stream.aread()).decode("utf-8")
            assert "event: progress" in raw_sse
            assert "event: snapshot" in raw_sse
            snap_payload: dict[str, Any] = {}
            for block in raw_sse.strip().split("\n\n"):
                if "event: snapshot" in block:
                    data_line = next(ln for ln in block.split("\n") if ln.startswith("data:"))
                    snap_payload = json.loads(data_line[5:].strip())
            scan_id = str(snap_payload["scan_id"])

            browse_res = await client.get(
                "/api/v1/browse", params={"path": str(local)}, headers=headers
            )
            assert browse_res.status_code == 200
            child_names = {c["name"] for c in browse_res.json()["children"]}
            assert "scratch-cache" in child_names

            # Protected Documents cannot be cleaned (RFC 7807 403)
            blocked_clean = await client.post(
                "/api/v1/clean",
                headers=headers,
                json={"scan_id": scan_id, "manual_paths": [str(docs_dir)]},
            )
            assert blocked_clean.status_code == 403
            assert "application/problem+json" in blocked_clean.headers["content-type"]

            # Stage 1 Preview -> Stage 2 Clean on unprotected scratch_cache
            clean_req = {
                "scan_id": scan_id,
                "rule_ids": [],
                "manual_paths": [str(scratch_cache)],
                "manual_delete_mode": "recycle_bin",
            }
            br_res = await client.post("/api/v1/dev/blast-radius", headers=headers, json=clean_req)
            assert br_res.status_code == 200
            assert br_res.json()["total_bytes"] == 2048
            assert br_res.json()["reclaim_mode"] == "recycle_bin"

            exec_res = await client.post("/api/v1/clean", headers=headers, json=clean_req)
            assert exec_res.status_code == 200
            assert exec_res.json()["total_bytes_freed"] == 2048
            assert str(scratch_cache.resolve()) in recycled
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


@pytest.mark.e2e
@pytest.mark.asyncio
async def test_mocked_cross_os_drives_in_api_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    db_path = tmp_path / "state.db"
    settings = Settings(PURGER_DB_PATH=db_path)
    guard = PathGuard(user_home=home, local_app_data=home / ".cache", platform_id="linux")
    repo = PurgerRepository(db_path, guard)
    token = "cross-os-state-token-999"
    app = create_app(
        settings=settings,
        guard=guard,
        repo=repo,
        session_token=token,
        project_root=REPO_ROOT,
    )
    headers = {"X-Purger-Token": token}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1"
    ) as client:
        # Mock real macOS APFS partition layout through platform.get_mounted_drives
        apfs_parts = [
            FakePartition("/dev/disk3s1s1", "/", "apfs", "ro,local"),
            FakePartition("/dev/disk3s5", "/System/Volumes/Data", "apfs", "rw,local"),
            FakePartition("/dev/disk3s4", "/System/Volumes/Update", "apfs", "rw"),
            FakePartition("/dev/disk3s1", "/System/Volumes/Update/mnt1", "apfs", "rw"),
            FakePartition("/dev/disk1s1", "/System/Volumes/xarts", "apfs", "rw"),
            FakePartition("/dev/disk1s2", "/System/Volumes/iSCPreboot", "apfs", "rw"),
            FakePartition("/dev/disk1s3", "/System/Volumes/Hardware", "apfs", "rw"),
            FakePartition("/dev/disk3s2", "/System/Volumes/Preboot", "apfs", "rw"),
            FakePartition("/dev/disk3s6", "/System/Volumes/VM", "apfs", "rw"),
        ]
        monkeypatch.setattr(platform_mod, "current_platform", lambda raw=None: "darwin")
        monkeypatch.setattr(platform_mod.psutil, "disk_partitions", lambda all=False: apfs_parts)
        monkeypatch.setattr(
            platform_mod.psutil,
            "disk_usage",
            lambda _m: FakeUsage(245_054_767_104, 18_064_302_080, 144_972_099_584, 7.4),
        )

        mac_state = await client.get("/api/v1/state", headers=headers)
        assert mac_state.status_code == 200
        mac_drives = mac_state.json()["drives"]
        assert len(mac_drives) == 1
        assert mac_drives[0]["drive"] == "/"
        assert mac_drives[0]["used_bytes"] == 245_054_767_104 - 144_972_099_584
        assert mac_drives[0]["used_pct"] == 40.84

        # Mock Windows drive layout through platform.get_mounted_drives
        win_parts = [
            FakePartition("C:\\", "C:\\", "NTFS", "rw,fixed"),
            FakePartition("E:\\", "E:\\", "NTFS", "rw,fixed"),
        ]
        win_usage = {
            "C:\\": FakeUsage(500_000_000_000, 300_000_000_000, 200_000_000_000, 60.0),
            "E:\\": FakeUsage(1_000_000_000_000, 250_000_000_000, 750_000_000_000, 25.0),
        }
        monkeypatch.setattr(platform_mod, "current_platform", lambda raw=None: "windows")
        monkeypatch.setattr(platform_mod.psutil, "disk_partitions", lambda all=False: win_parts)
        monkeypatch.setattr(platform_mod.psutil, "disk_usage", lambda m: win_usage[m])

        win_state = await client.get("/api/v1/state", headers=headers)
        assert win_state.status_code == 200
        win_drives = win_state.json()["drives"]
        assert [d["drive"] for d in win_drives] == ["C:\\", "E:\\"]
        assert win_drives[0]["used_bytes"] == 300_000_000_000
        assert win_drives[1]["used_pct"] == 25.0


@pytest.mark.e2e
def test_ui_static_dom_css_and_js_contracts() -> None:
    html_text = (UI_DIR / "index.html").read_text(encoding="utf-8")
    css_text = (UI_DIR / "styles.css").read_text(encoding="utf-8")
    js_text = (UI_DIR / "app.js").read_text(encoding="utf-8")

    inspector = _UIHtmlInspector()
    inspector.feed(html_text)

    # Zero-build invariant: no external CDN links or scripts
    assert inspector.external_refs == []

    # Required DOM elements across all 4 patterns + UI State Triad
    required_ids = (
        "errorBanner",
        "errorText",
        "retryBtn",
        "scanProgressCard",
        "progressBar",
        "drivesGrid",
        "reclaimableStat",
        "lastScanStat",
        "cooldownStat",
        "cleanEnabledBtn",
        "sunburstPanel",
        "sunburstSvg",
        "sunburstZoomOutBtn",
        "sunburstEmpty",
        "sunburstReadout",
        "collectorShelf",
        "collectorList",
        "collectorCount",
        "collectorBytes",
        "collectorClearBtn",
        "stagingWorkflowBar",
        "stagedTotalCount",
        "stagedTotalBytes",
        "manualDeleteModeSelect",
        "manualDeleteModeBadge",
        "previewCleanBtn",
        "executeStagedCleanBtn",
        "cleanPreviewPanel",
        "previewModeBadges",
        "cleanPreviewTargets",
        "masterDetailReview",
        "explorerDualPane",
        "explorerBody",
        "treemapPanel",
        "treemapCanvas",
        "treemapOutlierNote",
        "itemDetailPane",
        "itemDetailBody",
        "confirmDialog",
        "confirmProceedBtn",
    )
    for el_id in required_ids:
        assert el_id in inspector.ids, f"Missing UI element #{el_id}"

    # Safety defaults in static HTML
    assert "disabled" in inspector.ids["cleanEnabledBtn"]
    assert "disabled" in inspector.ids["previewCleanBtn"]
    assert "disabled" in inspector.ids["executeStagedCleanBtn"]
    assert "disabled" in inspector.ids["sunburstZoomOutBtn"]
    assert inspector.select_options["manualDeleteModeSelect"] == ["recycle_bin", "permanent"]

    # CSS contracts: tabular numerals, patterns 1-4 badges/highlighting, responsive @media
    for css_token in (
        "font-variant-numeric: tabular-nums",
        ".sunburst-slice",
        ".collector-chip",
        ".badge-verified-rule",
        ".badge-installed-app",
        ".badge-system-daemon",
        ".badge-locked",
        ".badge-perm",
        ".badge-bin",
        ".treemap-tile",
        ".is-outlier",
        ".is-hovered",
        ".is-selected",
        "@media (max-width: 1024px)",
        "@media (max-width: 960px)",
        "@media (max-width: 640px)",
    ):
        assert css_token in css_text, f"Missing CSS token: {css_token}"

    # JS contracts: no raw innerHTML injection, sunburst guards, stage-1 preview gating
    assert ".innerHTML" not in js_text
    assert "isTopSummary" in js_text
    assert "359.9" in js_text
    assert "previewInspected" in js_text
    assert "previewSignature" in js_text
    assert "/api/v1/dev/blast-radius" in js_text
    assert re.search(r'\$\("cleanEnabledBtn"\)\.onclick[\s\S]*?await previewClean\(\)', js_text)
    assert re.search(r"function stageItemAndPreview[\s\S]*?await previewClean\(\)", js_text)


@pytest.mark.e2e
def test_ui_runtime_behavior_in_jsc(tmp_path: Path) -> None:
    if not JSC_BINARY.exists():
        pytest.skip("JavaScriptCore jsc binary is only available on macOS")

    html_text = (UI_DIR / "index.html").read_text(encoding="utf-8")
    inspector = _UIHtmlInspector()
    inspector.feed(html_text)
    static_elements = [
        {
            "id": el_id,
            "tag": inspector.tag_by_id[el_id],
            "disabled": "disabled" in attrs,
        }
        for el_id, attrs in inspector.ids.items()
    ]

    harness_path = tmp_path / "ui_jsc_harness.js"
    app_js_path = UI_DIR / "app.js"

    harness_js = f"""
const STATIC_ELEMENTS = {json.dumps(static_elements)};

function makeClassList(el) {{
  const parse = () =>
    String(el._className || "").split(/\\s+/).filter(Boolean);
  const sync = (arr) => {{
    el._className = arr.join(" ");
  }};
  return {{
    add(...tokens) {{
      const set = new Set(parse());
      for (const t of tokens) if (t) set.add(t);
      sync(Array.from(set));
    }},
    remove(...tokens) {{
      const rm = new Set(tokens);
      sync(parse().filter((t) => !rm.has(t)));
    }},
    toggle(token, force) {{
      const set = new Set(parse());
      const want = force === undefined ? !set.has(token) : Boolean(force);
      if (want) set.add(token);
      else set.delete(token);
      sync(Array.from(set));
      return want;
    }},
    contains(token) {{
      return parse().includes(token);
    }},
  }};
}}

function createMockElement(tagName, id = "", namespaceURI = "http://www.w3.org/1999/xhtml") {{
  const el = {{
    tagName: String(tagName || "div").toUpperCase(),
    namespaceURI,
    id: id || "",
    _className: "",
    get className() {{ return this._className; }},
    set className(val) {{ this._className = String(val || ""); }},
    style: {{}},
    dataset: {{}},
    attributes: {{}},
    childNodes: [],
    parentNode: null,
    _textContent: "",
    title: "",
    value: "",
    type: "",
    checked: false,
    disabled: false,
    colSpan: 1,
    open: false,
    _listeners: {{}},
    get firstChild() {{ return this.childNodes[0] || null; }},
    get children() {{ return this.childNodes.filter((c) => !c._isText); }},
    get textContent() {{
      if (this.childNodes.length === 0) return this._textContent;
      return this.childNodes.map((c) => c.textContent).join("");
    }},
    set textContent(v) {{
      this.childNodes = [];
      this._textContent = v == null ? "" : String(v);
    }},
    appendChild(child) {{
      if (!child) return child;
      child.parentNode = this;
      this.childNodes.push(child);
      return child;
    }},
    append(...nodes) {{
      for (const n of nodes) {{
        if (typeof n === "string") {{
          this.appendChild(createTextNode(n));
        }} else if (n) {{
          this.appendChild(n);
        }}
      }}
    }},
    removeChild(child) {{
      const idx = this.childNodes.indexOf(child);
      if (idx >= 0) {{
        this.childNodes.splice(idx, 1);
        child.parentNode = null;
      }}
      return child;
    }},
    setAttribute(k, v) {{
      this.attributes[k] = String(v);
      if (k === "id") this.id = String(v);
      if (k === "class") this._className = String(v);
      if (k.startsWith("data-")) {{
        const camel = k.slice(5).replace(/-([a-z])/g, (_m, ch) => ch.toUpperCase());
        this.dataset[camel] = String(v);
      }}
    }},
    getAttribute(k) {{
      if (k === "id") return this.id || null;
      if (k === "class") return this._className;
      return Object.prototype.hasOwnProperty.call(this.attributes, k) ? this.attributes[k] : null;
    }},
    addEventListener(type, fn) {{
      if (!this._listeners[type]) this._listeners[type] = [];
      this._listeners[type].push(fn);
    }},
    dispatchEvent(ev) {{
      const evType = ev && ev.type ? ev.type : "";
      const eventObj = Object.assign(
        {{ type: evType, target: this, preventDefault() {{}} }},
        ev || {{}}
      );
      const list = this._listeners[evType] || [];
      for (const fn of list) fn.call(this, eventObj);
      if (evType === "click" && typeof this.onclick === "function") this.onclick(eventObj);
      if (evType === "change" && typeof this.onchange === "function") this.onchange(eventObj);
    }},
    closest(selector) {{
      const parts = selector.split(",").map((s) => s.trim().toUpperCase());
      let cur = this;
      while (cur) {{
        if (!cur._isText && parts.includes(cur.tagName)) return cur;
        cur = cur.parentNode;
      }}
      return null;
    }},
    showModal() {{ this.open = true; }},
    close() {{ this.open = false; }},
    scrollIntoView() {{}},
  }};
  el.classList = makeClassList(el);
  return el;
}}

function createTextNode(txt) {{
  return {{ _isText: true, textContent: String(txt ?? ""), childNodes: [] }};
}}

const idRegistry = new Map();
const rootContainer = createMockElement("body", "mockBody");

for (const spec of STATIC_ELEMENTS) {{
  const el = createMockElement(spec.tag, spec.id);
  el.disabled = Boolean(spec.disabled);
  if (spec.id === "manualDeleteModeSelect") el.value = "recycle_bin";
  if (spec.id.startsWith("tab-")) {{
    el.className = spec.id === "tab-explorer" ? "panel" : "panel hidden";
  }}
  const hiddenByDefault = [
    "errorBanner",
    "resultBanner",
    "cleanPreviewPanel",
    "sunburstEmpty",
    "scanProgressCard",
  ];
  if (hiddenByDefault.includes(spec.id)) {{
    el.className = "hidden";
  }}
  idRegistry.set(spec.id, el);
  rootContainer.appendChild(el);
}}

const tabButtons = ["explorer", "rules", "security", "ai", "audit"].map((name) => {{
  const b = createMockElement("button");
  b.className = name === "explorer" ? "tab active" : "tab";
  b.dataset.tab = name;
  rootContainer.appendChild(b);
  return b;
}});

function walkAll(node, out = []) {{
  out.push(node);
  for (const ch of node.childNodes || []) {{
    if (!ch._isText) walkAll(ch, out);
  }}
  return out;
}}

globalThis.window = globalThis;
window.__PURGER_TOKEN__ = "jsc-harness-token";
globalThis.setTimeout = (fn) => {{ fn(); return 1; }};
globalThis.URL = {{ createObjectURL: () => "blob:mock", revokeObjectURL: () => {{}} }};
globalThis.Blob = function MockBlob(parts) {{ this.parts = parts; }};

globalThis.document = {{
  getElementById(id) {{
    return idRegistry.get(id) || null;
  }},
  createElement(tag) {{
    return createMockElement(tag);
  }},
  createElementNS(ns, tag) {{
    return createMockElement(tag, "", ns);
  }},
  createTextNode(txt) {{
    return createTextNode(txt);
  }},
  querySelectorAll(selector) {{
    const all = walkAll(rootContainer);
    if (selector === ".tab") return tabButtons;
    if (selector === ".panel") return all.filter((e) => e.classList.contains("panel"));
    if (selector === ".ai-preset") return [];
    if (selector === "[data-node-path]") {{
      return all.filter(
        (e) => e.dataset && Object.prototype.hasOwnProperty.call(e.dataset, "nodePath")
      );
    }}
    return [];
  }},
}};

const apiCalls = [];
const SEEDED_RULES = [
  {{
    id: "npm_cache",
    name: "npm Cache",
    category: "package_cache",
    description: "Disposable npm tarball cache",
    target_path: "/Users/tester/Library/Caches/npm-cache",
    delete_mode: "permanent",
    enabled_scan: true,
    enabled_manual: true,
    exists_on_disk: true,
    size_bytes: 5000000,
    file_count: 100,
  }},
  {{
    id: "xcode_derived_data",
    name: "Xcode DerivedData",
    category: "ide_cache",
    description: "Heavy Xcode build intermediates",
    target_path: "/Users/tester/Library/Developer/Xcode/DerivedData",
    delete_mode: "recycle_bin",
    enabled_scan: true,
    enabled_manual: false,
    exists_on_disk: true,
    size_bytes: 2000000,
    file_count: 50,
  }},
  {{
    id: "hf_hub_cache",
    name: "HuggingFace Hub Cache",
    category: "ai_cache",
    description: "Downloaded model weights",
    target_path: "/Users/tester/.cache/huggingface/hub",
    delete_mode: "recycle_bin",
    enabled_scan: true,
    enabled_manual: false,
    exists_on_disk: true,
    size_bytes: 3000000,
    file_count: 20,
  }},
];

const SEEDED_TOP_ITEMS = [
  {{
    path: "/Users/tester/Library/Caches/npm-cache",
    name: "npm-cache",
    is_dir: true,
    size_bytes: 5000000,
    file_count: 100,
    protected: false,
    protection_reason: null,
    matched_rule_id: "npm_cache",
  }},
  {{
    path: "/Users/tester/scratch-unclassified",
    name: "scratch-unclassified",
    is_dir: true,
    size_bytes: 1500000,
    file_count: 12,
    protected: false,
    protection_reason: null,
    matched_rule_id: null,
  }},
  {{
    path: "/Users/tester/Applications/TestApp.app",
    name: "TestApp.app",
    is_dir: true,
    size_bytes: 800000,
    file_count: 40,
    protected: true,
    protection_reason: "Detected macOS Application (TestApp)",
    matched_rule_id: null,
  }},
  {{
    path: "/System/Library/LaunchDaemons",
    name: "LaunchDaemons",
    is_dir: true,
    size_bytes: 400000,
    file_count: 10,
    protected: true,
    protection_reason: "System or library root",
    matched_rule_id: null,
  }},
  {{
    path: "/Users/tester/Documents",
    name: "Documents",
    is_dir: true,
    size_bytes: 600000,
    file_count: 15,
    protected: true,
    protection_reason: "Personal user shell folder (Documents)",
    matched_rule_id: null,
  }},
  {{
    path: "/Users/tester/tiny-crumb",
    name: "tiny-crumb",
    is_dir: false,
    size_bytes: 1000,
    file_count: 1,
    protected: false,
    protection_reason: null,
    matched_rule_id: null,
  }},
];

const DRIVE_ZERO = {{
  drive: "/",
  total_bytes: 245054767104,
  used_bytes: 100082667520,
  free_bytes: 144972099584,
  used_pct: 40.84,
}};

const SEEDED_STATE = {{
  drives: [DRIVE_ZERO],
  rules: SEEDED_RULES,
  settings: {{
    weekly_scan_enabled: true,
    weekly_cooldown_days: 7,
    notify_threshold_gb: 2.0,
    task_scheduler_installed: false,
    last_weekly_scan_at: null,
  }},
  latest_scan: {{
    scan_id: "scan_jsc_001",
    created_at: "2026-12-31T00:00:00Z",
    trigger_source: "manual",
    duration_ms: 42.0,
    drives: [DRIVE_ZERO],
    rules: SEEDED_RULES,
    top_items: SEEDED_TOP_ITEMS,
    total_reclaimable_bytes: 5000000,
  }},
  audit_logs: [],
  default_browse_path: "/Users/tester",
}};

globalThis.fetch = async (url, options = {{}}) => {{
  const method = (options.method || "GET").toUpperCase();
  const bodyObj = options.body ? JSON.parse(options.body) : null;
  apiCalls.push({{ url, method, body: bodyObj }});

  let payload = {{}};
  if (url === "/api/v1/state") {{
    payload = SEEDED_STATE;
  }} else if (url === "/api/v1/ai/status") {{
    payload = {{
      ollama_reachable: true,
      ollama_host: "http://127.0.0.1:11434",
      configured_model: "qwen2.5:3b",
      installed_models: ["qwen2.5:3b"],
      model_ready: true,
      reason: "Ready",
    }};
  }} else if (url.includes("sole-dir")) {{
    payload = {{
      current_path: "/Users/tester/Library/Caches/sole-dir",
      parent_path: "/Users/tester/Library/Caches",
      children: [
        {{
          path: "/Users/tester/Library/Caches/sole-dir/zero.log",
          name: "zero.log",
          is_dir: false,
          size_bytes: 0,
          file_count: 1,
          protected: false,
          protection_reason: null,
          matched_rule_id: null,
        }},
      ],
    }};
  }} else if (url.startsWith("/api/v1/browse")) {{
    payload = {{
      current_path: "/Users/tester/Library/Caches",
      parent_path: "/Users/tester/Library",
      children: [
        {{
          path: "/Users/tester/Library/Caches/sole-dir",
          name: "sole-dir",
          is_dir: true,
          size_bytes: 900000,
          file_count: 8,
          protected: false,
          protection_reason: null,
          matched_rule_id: null,
        }},
      ],
    }};
  }} else if (url === "/api/v1/dev/blast-radius") {{
    payload = {{
      target_count: (bodyObj.rule_ids || []).length + (bodyObj.manual_paths || []).length,
      total_bytes: 6500000,
      total_files: 112,
      reclaim_mode: bodyObj.manual_delete_mode || "recycle_bin",
      rebuild_commands: ["npm ci"],
      estimated_rebuild_minutes: 2,
      safe_summary: "Verified Stage-1 Blast-Radius Preview.",
    }};
  }} else if (url === "/api/v1/clean") {{
    payload = {{
      total_removed_count: 10,
      total_bytes_freed: 1500000,
      total_skipped_locked: 0,
    }};
  }}

  return {{
    ok: true,
    status: 200,
    headers: {{ get: (k) => (k.toLowerCase() === "content-type" ? "application/json" : "") }},
    json: async () => payload,
    text: async () => JSON.stringify(payload),
  }};
}};

function assert(cond, msg) {{
  if (!cond) throw new Error("JSC_ASSERT_FAILED: " + msg);
}}

// Load actual ui/app.js
load({json.dumps(str(app_js_path))});

async function flush() {{
  for (let i = 0; i < 25; i++) await Promise.resolve();
}}

(async () => {{
  await flush();

  // 1. Initialization & drives/summary
  assert(idRegistry.get("drivesGrid").children.length === 1, "expected 1 drive card");
  assert(
    idRegistry.get("drivesGrid").textContent.includes("40.84%"),
    "expected APFS 40.84%"
  );
  assert(
    idRegistry.get("cleanEnabledBtn").disabled === false,
    "cleanEnabledBtn enabled when rule has bytes"
  );

  // 2. Classification badges & safe checkbox defaults in Explorer
  const tbody = idRegistry.get("explorerBody");
  const rows = tbody.children;
  assert(rows.length === SEEDED_TOP_ITEMS.length, "expected all 6 seeded rows");
  const allText = tbody.textContent;
  const expectedBadges = [
    "Verified Rule",
    "Installed App",
    "System Daemon",
    "Protected",
    "Reviewable",
    "Outlier",
  ];
  for (const badge of expectedBadges) {{
    assert(allText.includes(badge), "missing badge: " + badge);
  }}
  // All Explorer checkboxes MUST default unchecked; protected/app/daemon MUST be disabled
  rows.forEach((tr, i) => {{
    const cb = tr.children[0].children[0];
    assert(cb.checked === false, "row checkbox must default unchecked at index " + i);
    const shouldBlock = SEEDED_TOP_ITEMS[i].protected;
    assert(cb.disabled === shouldBlock, "row checkbox disabled mismatch at index " + i);
  }});

  // Rules tab: enabled_manual === false rules (xcode_derived_data, hf_hub_cache) unchecked
  const ruleCards = idRegistry.get("rulesGrid").children;
  assert(ruleCards.length === 3, "expected 3 rule cards");
  assert(
    ruleCards[0].children[3].children[1].children[0].checked === true,
    "npm_cache quick clean checked"
  );
  assert(
    ruleCards[1].children[3].children[1].children[0].checked === false,
    "xcode quick clean unchecked"
  );
  assert(
    ruleCards[2].children[3].children[1].children[0].checked === false,
    "hf_hub quick clean unchecked"
  );
  for (const rc of ruleCards) {{
    assert(
      rc.children[3].children[2].children[0].checked === false,
      "rule Stage checkbox defaults unchecked"
    );
  }}

  // 3. Sunburst: Top Summary mode, <1 deg grouping into Other, no NaN
  assert(
    idRegistry.get("sunburstZoomOutBtn").disabled === true,
    "zoomOut disabled in Top Summary"
  );
  assert(idRegistry.get("upDirBtn").disabled === true, "upDir disabled in Top Summary");
  const svg = idRegistry.get("sunburstSvg");
  const svgHtmlCheck = JSON.stringify(svg.children.map((c) => c.attributes));
  assert(!svgHtmlCheck.includes("NaN"), "sunburst SVG must never contain NaN");
  assert(svg.textContent.includes("Other (1 small)"), "tiny <1 deg item must group into Other");

  // 4. Cross-highlighting & Outlier emphasis
  const npmRow = rows[0];
  assert(
    npmRow.classList.contains("is-outlier"),
    "dominant npm-cache row must have .is-outlier"
  );
  npmRow.dispatchEvent({{ type: "mouseenter" }});
  const matchedNodes = document.querySelectorAll("[data-node-path]").filter(
    (e) => e.dataset.nodePath === npmRow.dataset.nodePath
  );
  assert(
    matchedNodes.length >= 3,
    "row + treemap tile + sunburst slice must share data-node-path"
  );
  assert(
    matchedNodes.every((e) => e.classList.contains("is-hovered")),
    "hover must sync across row, treemap, and sunburst"
  );
  npmRow.dispatchEvent({{ type: "mouseleave" }});

  // 5. Collector staging + protection blocking + deduplication against rules
  const scratchRow = rows[1];
  const scratchStageBtn = walkAll(scratchRow).find(
    (e) => e.tagName === "BUTTON" && e.textContent === "+ Stage"
  );
  assert(Boolean(scratchStageBtn), "unprotected row must expose + Stage button");
  scratchStageBtn.onclick();
  assert(idRegistry.get("collectorCount").textContent === "1 staged", "1 item staged");
  assert(
    idRegistry.get("stagedTotalCount").textContent === "1 target",
    "1 target in staging bar"
  );

  // Check npm_cache rule AND stage npm-cache path -> verify rule path deduplication
  const npmRuleStageCb = ruleCards[0].children[3].children[2].children[0];
  npmRuleStageCb.checked = true;
  npmRuleStageCb.onchange();
  const npmStageBtn = walkAll(idRegistry.get("explorerBody").children[0]).find(
    (e) => e.tagName === "BUTTON" && e.textContent === "+ Stage"
  );
  npmStageBtn.onclick();
  // Still 2 targets total (npm_cache rule + scratch-unclassified), NOT 3!
  assert(
    idRegistry.get("stagedTotalCount").textContent === "2 targets",
    "deduplication must prevent double-counting rule + staged path"
  );

  // 6. Strict Stage-1 -> Stage-2 Preview gating & invalidation
  const previewBtn = idRegistry.get("previewCleanBtn");
  const execBtn = idRegistry.get("executeStagedCleanBtn");
  assert(previewBtn.disabled === false, "previewCleanBtn enabled when targets selected");
  assert(execBtn.disabled === true, "Stage 2 Clean MUST stay disabled before Preview");

  await previewBtn.onclick();
  await flush();
  assert(
    !idRegistry.get("cleanPreviewPanel").classList.contains("hidden"),
    "preview panel visible after Stage 1"
  );
  assert(execBtn.disabled === false, "Stage 2 Clean enabled after Stage 1 Preview");
  assert(
    idRegistry.get("cleanPreviewTargets").textContent.includes("permanent"),
    "literal permanent badge shown"
  );
  assert(
    idRegistry.get("cleanPreviewTargets").textContent.includes("recycle_bin"),
    "literal recycle_bin badge shown"
  );

  // Changing delete mode invalidates preview and disables Stage 2 Clean
  const modeSel = idRegistry.get("manualDeleteModeSelect");
  modeSel.value = "permanent";
  modeSel.onchange({{ target: modeSel }});
  assert(execBtn.disabled === true, "changing delete mode must invalidate Stage 2 Clean");
  assert(
    idRegistry.get("cleanPreviewPanel").classList.contains("hidden"),
    "stale preview panel must hide"
  );

  // 7. Clean Enabled Rules & Row Recycle Bin must route through Stage-1 Preview
  const cleanCallsBefore = apiCalls.filter((c) => c.url === "/api/v1/clean").length;
  await idRegistry.get("cleanEnabledBtn").onclick();
  await flush();
  assert(
    execBtn.disabled === false,
    "cleanEnabledBtn should populate Stage 1 Preview and enable Stage 2"
  );
  assert(
    apiCalls.filter((c) => c.url === "/api/v1/clean").length === cleanCallsBefore,
    "cleanEnabledBtn must NOT bypass Preview"
  );

  const rowBinBtn = walkAll(idRegistry.get("explorerBody").children[1]).find(
    (e) => e.tagName === "BUTTON" && e.textContent === "Recycle Bin"
  );
  await rowBinBtn.onclick();
  await flush();
  assert(
    apiCalls.filter((c) => c.url === "/api/v1/clean").length === cleanCallsBefore,
    "row Recycle Bin must NOT bypass Preview"
  );
  assert(execBtn.disabled === false, "row Recycle Bin should complete Stage 1 Preview");

  // Stage 2 Confirm -> Dialog -> Clean execution
  execBtn.onclick();
  assert(idRegistry.get("confirmDialog").open === true, "Stage 2 must open confirmDialog");
  await idRegistry.get("confirmProceedBtn").onclick();
  await flush();
  assert(
    apiCalls.filter((c) => c.url === "/api/v1/clean").length === cleanCallsBefore + 1,
    "confirmProceedBtn executes clean"
  );

  // 8. Subdirectory browse -> 360-deg single-item <circle> & zoomOut enabled, then 0-byte guard
  const drillBtn = walkAll(idRegistry.get("explorerBody").children[0]).find(
    (e) => e.tagName === "BUTTON" && e.classList.contains("link-btn")
  );
  await drillBtn.onclick();
  await flush();
  assert(
    idRegistry.get("sunburstZoomOutBtn").disabled === false,
    "zoomOut enabled after drilling into subdir"
  );
  assert(
    svg.children.some((c) => c.tagName === "CIRCLE"),
    "100% single-item sunburst must render <circle>"
  );

  const soleBtn = walkAll(idRegistry.get("explorerBody").children[0]).find(
    (e) => e.tagName === "BUTTON" && e.classList.contains("link-btn")
  );
  await soleBtn.onclick();
  await flush();
  assert(
    !idRegistry.get("sunburstEmpty").classList.contains("hidden"),
    "0-byte directory must show #sunburstEmpty"
  );
  assert(
    !JSON.stringify(svg.children.map((c) => c.attributes)).includes("NaN"),
    "0-byte sunburst must not emit NaN"
  );

  print("JSC_UI_BEHAVIOR_SUITE_OK");
}})().catch((err) => {{
  print("JSC_ERROR:", err && err.stack ? err.stack : String(err));
  throw err;
}});
"""
    harness_path.write_text(harness_js, encoding="utf-8")

    res = subprocess.run(  # noqa: S603
        [str(JSC_BINARY), str(harness_path)],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert res.returncode == 0, f"jsc failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
    assert "JSC_UI_BEHAVIOR_SUITE_OK" in res.stdout
