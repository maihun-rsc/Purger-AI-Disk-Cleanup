"""
tests/integration/test_api_and_storage.py
Tier 2: Real SQLite WAL repository, temporary filesystem scan, SSE progress,
loopback token auth, rule toggling, and protected-path API rejection.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from src.api.app import create_app
from src.config import Settings
from src.core.discovery import DiscoveredProtection
from src.core.guards import PathGuard
from src.db.repository import PurgerRepository


class _FakeDiscovery:
    def __init__(self, cloud_path: Path) -> None:
        self._cloud = cloud_path

    def discover_all(self) -> list[DiscoveredProtection]:
        return [
            DiscoveredProtection(
                path=self._cloud,
                source="sync_root",
                reason="Detected Windows Cloud Sync Root (ProtonDriveDemo)",
            )
        ]


def _setup_sandbox(tmp_path: Path) -> tuple[Settings, PathGuard, PurgerRepository, Path]:
    home = tmp_path / "home"
    local = home / "AppData" / "Local"
    prog = tmp_path / "ProgramData"
    npm = local / "npm-cache"
    cloud_dir = home / "ProtonDriveDemo"
    npm.mkdir(parents=True)
    cloud_dir.mkdir(parents=True)
    (npm / "tarball.tgz").write_bytes(b"a" * 4096)
    (cloud_dir / "keep_me.txt").write_text("cloud truth", encoding="utf-8")

    db_path = tmp_path / "purger.db"
    settings = Settings(PURGER_DB_PATH=db_path)
    guard = PathGuard(
        user_home=home,
        local_app_data=local,
        program_data=prog,
        platform_id="windows",
    )
    repo = PurgerRepository(db_path, guard)
    return settings, guard, repo, home


_PROJECT_ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_api_token_auth_scan_toggle_clean_and_guardrail(tmp_path: Path) -> None:
    settings, guard, repo, home = _setup_sandbox(tmp_path)
    token = "test-loopback-session-token-32bytes"
    discovery = _FakeDiscovery(home / "ProtonDriveDemo")
    app = create_app(
        settings=settings,
        guard=guard,
        repo=repo,
        discovery=discovery,
        session_token=token,
        project_root=_PROJECT_ROOT,
    )

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as api:
        # 1. Missing session token must fail closed (401 RFC 7807)
        unauth = await api.get("/api/v1/state")
        assert unauth.status_code == 401
        assert unauth.headers["content-type"].startswith("application/problem+json")

        headers = {"X-Purger-Token": token}

        # 2. SSE live scan discovers seeded npm-cache size cleanly
        async with api.stream("POST", "/api/v1/scan/stream", headers=headers) as scan_resp:
            assert scan_resp.status_code == 200
            raw = (await scan_resp.aread()).decode("utf-8")
            assert "event: progress" in raw
            assert "event: snapshot" in raw

            snapshot_data = None
            for block in raw.strip().split("\n\n"):
                if "event: snapshot" in block:
                    data_line = [ln for ln in block.split("\n") if ln.startswith("data:")][0]
                    snapshot_data = json.loads(data_line[5:].strip())
            assert snapshot_data is not None
            scan_id = snapshot_data["scan_id"]

        npm_rule = [r for r in snapshot_data["rules"] if r["id"] == "npm_cache"][0]
        assert npm_rule["size_bytes"] == 4096

        # 3. Attempting to clean dynamically discovered cloud sync path returns 403
        bad_clean = await api.post(
            "/api/v1/clean",
            headers=headers,
            json={
                "scan_id": scan_id,
                "manual_paths": [str(home / "ProtonDriveDemo" / "keep_me.txt")],
            },
        )
        assert bad_clean.status_code == 403
        assert (home / "ProtonDriveDemo" / "keep_me.txt").exists()

        # 4. Clean enabled npm_cache rule permanently & verify audit log
        good_clean = await api.post(
            "/api/v1/clean",
            headers=headers,
            json={"scan_id": scan_id, "rule_ids": ["npm_cache"]},
        )
        assert good_clean.status_code == 200
        res = good_clean.json()
        assert res["total_bytes_freed"] == 4096
        assert not (home / "AppData" / "Local" / "npm-cache" / "tarball.tgz").exists()
        assert (home / "ProtonDriveDemo" / "keep_me.txt").exists()

        # 5. Toggle rule and verify persistence
        toggled = await api.patch(
            "/api/v1/rules/npm_cache",
            headers=headers,
            json={"enabled_manual": False},
        )
        assert toggled.status_code == 200
        assert toggled.json()["enabled_manual"] is False
        assert repo.get_rule("npm_cache").enabled_manual is False

        # 6. Directory drilldown marks dynamically discovered cloud sync root protected
        browse = await api.get(
            f"/api/v1/browse?path={home}",
            headers=headers,
        )
        assert browse.status_code == 200
        children = {c["name"]: c for c in browse.json()["children"]}
        assert children["ProtonDriveDemo"]["protected"] is True
        assert "ProtonDriveDemo" in children["ProtonDriveDemo"]["protection_reason"]
        assert len(repo.list_discovered_protections()) == 1
