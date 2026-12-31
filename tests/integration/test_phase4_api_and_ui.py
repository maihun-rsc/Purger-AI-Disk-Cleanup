"""Integration & UI contract tests for Phase 4 FastAPI routes and Security UI panels."""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.api.app import create_app
from src.config import Settings
from src.core.guards import PathGuard
from src.db.repository import PurgerRepository


def _build_client(tmp_path: Path) -> tuple[TestClient, dict[str, str]]:
    token = "test-phase4-token-1234567890"
    guard = PathGuard(user_home=tmp_path, local_app_data=tmp_path / "cache")
    repo = PurgerRepository(tmp_path / "purger.db", guard)
    settings = Settings()
    app = create_app(settings=settings, session_token=token, repo=repo, guard=guard)
    return TestClient(app), {"X-Purger-Token": token}


@pytest.mark.integration
def test_phase4_api_routes_require_token(tmp_path: Path) -> None:
    client, _ = _build_client(tmp_path)
    for url in (
        "/api/v1/system/space",
        "/api/v1/security/cybershield",
        f"/api/v1/security/archive-check?path={tmp_path / 'a.zip'}",
    ):
        assert client.get(url).status_code == 401


@pytest.mark.integration
def test_phase4_system_space_and_cybershield_api(tmp_path: Path) -> None:
    dl = tmp_path / "Downloads"
    dl.mkdir()
    (dl / "fake.pdf.exe").write_bytes(b"MZ")
    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../escape.txt", "boom")

    client, headers = _build_client(tmp_path)

    r_space = client.get("/api/v1/system/space?top_processes=4", headers=headers)
    assert r_space.status_code == 200
    space_data = r_space.json()
    assert "container_total_bytes" in space_data
    assert "swap_used_bytes" in space_data
    assert len(space_data["top_memory_processes"]) <= 4

    r_cyber = client.get("/api/v1/security/cybershield", headers=headers)
    assert r_cyber.status_code == 200
    cyber_data = r_cyber.json()
    assert any(d["filename"] == "fake.pdf.exe" for d in cyber_data["download_risks"])

    r_arch = client.get(f"/api/v1/security/archive-check?path={evil_zip}", headers=headers)
    assert r_arch.status_code == 200
    arch_data = r_arch.json()
    assert arch_data["safe"] is False
    assert any(".." in f for f in arch_data["findings"])


@pytest.mark.e2e
def test_phase4_ui_panels_served_with_security_controls(tmp_path: Path) -> None:
    client, _ = _build_client(tmp_path)
    html = client.get("/").text
    for elem_id in (
        "systemSpaceCard",
        "refreshSpaceBtn",
        "systemSpaceVolumesBody",
        "systemSpaceProcsBody",
        "cybershieldCard",
        "runCybershieldBtn",
        "cybershieldDefensesBody",
        "cybershieldDownloadsBody",
        "cybershieldExtensionsBody",
        "archiveCheckCard",
        "archivePathInput",
        "checkArchiveBtn",
        "archiveSafetyResult",
    ):
        assert f'id="{elem_id}"' in html, f"Missing UI element id={elem_id}"

    js = client.get("/static/app.js").text
    for snippet in (
        "/api/v1/system/space",
        "/api/v1/security/cybershield",
        "/api/v1/security/archive-check",
        "renderSystemSpace",
        "renderCybershield",
    ):
        assert snippet in js
