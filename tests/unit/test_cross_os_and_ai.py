"""
tests/unit/test_cross_os_and_ai.py
Unit tests for macOS/Linux discovery backends, OS-specific PathGuard library floors,
workspace/critical-file markers (.git, pyvenv.cfg, .sqlite, .pem), and cross-OS schedulers.
"""

from __future__ import annotations

import json
import plistlib
from pathlib import Path

import pytest

from src.core.discovery import (
    LinuxDiscoveryBackend,
    MacOSDiscoveryBackend,
    get_discovery_backend,
)
from src.core.guards import PathGuard
from src.core.platform import build_os_seed_rules, get_platform_paths
from src.core.scheduler import sync_logon_task
from src.exceptions import SecurityViolationError


@pytest.mark.unit
def test_macos_discovery_and_library_guard(tmp_path: Path) -> None:
    home = tmp_path / "mac_user"
    apps = tmp_path / "Applications"
    (home / "Library" / "CloudStorage" / "OneDrive-Work").mkdir(parents=True)
    (home / "Library" / "Mobile Documents").mkdir(parents=True)
    (home / "Library" / "Application Support" / "Slack").mkdir(parents=True)
    (home / "Library" / "Caches" / "Homebrew").mkdir(parents=True)
    (home / "Pictures" / "Photos Library.photoslibrary").mkdir(parents=True)
    (apps / "Xcode.app").mkdir(parents=True)

    discovered = MacOSDiscoveryBackend(user_home=home, system_apps=apps).discover_all()
    reasons = {item.path: item.source for item in discovered}
    assert (home / "Library" / "CloudStorage" / "OneDrive-Work").resolve() in reasons
    assert (home / "Library" / "Mobile Documents").resolve() in reasons
    assert (apps / "Xcode.app").resolve() in reasons

    guard = PathGuard(
        user_home=home,
        local_app_data=home / "Library" / "Caches",
        discovered_protections=discovered,
        platform_id="darwin",
    )
    for blocked in (
        home / "Library",
        home / "Library" / "Application Support" / "Slack",
        home / "Pictures" / "Photos Library.photoslibrary",
        home / "Library" / "CloudStorage" / "OneDrive-Work",
    ):
        with pytest.raises(SecurityViolationError):
            guard.assert_safe_to_delete(blocked)

    safe_brew = home / "Library" / "Caches" / "Homebrew"
    assert guard.assert_safe_to_delete(safe_brew) == safe_brew.resolve()


@pytest.mark.unit
def test_linux_discovery_and_library_guard(tmp_path: Path) -> None:
    home = tmp_path / "linux_user"
    xdg_cfg = home / ".config"
    xdg_cfg.mkdir(parents=True)
    custom_docs = home / "WorkDocs"
    custom_docs.mkdir()
    (xdg_cfg / "user-dirs.dirs").write_text(
        'XDG_DOCUMENTS_DIR="$HOME/WorkDocs"\n', encoding="utf-8"
    )
    (home / ".dropbox").mkdir()
    dropbox_dir = home / "DropboxSync"
    dropbox_dir.mkdir()
    (home / ".dropbox" / "info.json").write_text(
        json.dumps({"personal": {"path": str(dropbox_dir)}}), encoding="utf-8"
    )
    (home / ".local" / "share" / "flatpak").mkdir(parents=True)
    (home / ".rustup" / "toolchains").mkdir(parents=True)
    (home / ".cache" / "pip").mkdir(parents=True)

    discovered = LinuxDiscoveryBackend(user_home=home).discover_all()
    disc_paths = {d.path for d in discovered}
    assert custom_docs.resolve() in disc_paths
    assert dropbox_dir.resolve() in disc_paths
    assert (home / ".local" / "share" / "flatpak").resolve() in disc_paths

    guard = PathGuard(
        user_home=home,
        local_app_data=home / ".cache",
        discovered_protections=discovered,
        platform_id="linux",
    )
    for blocked in (
        custom_docs,
        dropbox_dir,
        home / ".config",
        home / ".rustup" / "toolchains",
        home / ".local" / "share" / "flatpak",
    ):
        with pytest.raises(SecurityViolationError):
            guard.assert_safe_to_delete(blocked)

    pip_cache = home / ".cache" / "pip"
    assert guard.assert_safe_to_delete(pip_cache) == pip_cache.resolve()


@pytest.mark.unit
def test_workspace_and_critical_file_markers_protected(tmp_path: Path) -> None:
    home = tmp_path / "user"
    repo_dir = home / "projects" / "my_repo"
    venv_dir = home / "projects" / "env"
    secret_db = home / "projects" / "local.sqlite"
    key_file = home / "projects" / "deploy.pem"
    disposable = home / "projects" / "scratch_dump"

    (repo_dir / ".git").mkdir(parents=True)
    venv_dir.mkdir(parents=True)
    (venv_dir / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    secret_db.write_bytes(b"sqlite")
    key_file.write_text("PRIVATE KEY", encoding="utf-8")
    disposable.mkdir(parents=True)

    guard = PathGuard(
        user_home=home,
        local_app_data=home / "AppData" / "Local",
        platform_id="windows",
    )
    for protected_target in (repo_dir, venv_dir, secret_db, key_file):
        with pytest.raises(SecurityViolationError):
            guard.assert_safe_to_delete(protected_target)

    assert guard.assert_safe_to_delete(disposable) == disposable.resolve()


@pytest.mark.unit
def test_cross_os_seed_rules_and_scheduler_files(tmp_path: Path) -> None:
    for plat in ("windows", "darwin", "linux"):
        paths = get_platform_paths(platform_id=plat, user_home=tmp_path)  # type: ignore[arg-type]
        rules = build_os_seed_rules(paths)
        assert len(rules) >= 6
        assert any(r["id"] == "npm_cache" for r in rules)

    assert isinstance(get_discovery_backend("darwin"), MacOSDiscoveryBackend)
    assert isinstance(get_discovery_backend("linux"), LinuxDiscoveryBackend)

    mac_home = tmp_path / "mac"
    installed_mac, _ = sync_logon_task(
        enabled=True,
        project_root=tmp_path,
        platform_id="darwin",
        user_home=mac_home,
    )
    assert installed_mac is True
    plist_file = mac_home / "Library" / "LaunchAgents" / "com.purger.weekly-scan.plist"
    assert plist_file.is_file()
    loaded = plistlib.loads(plist_file.read_bytes())
    assert loaded["Label"] == "com.purger.weekly-scan"

    linux_home = tmp_path / "lin"
    installed_lin, _ = sync_logon_task(
        enabled=True,
        project_root=tmp_path,
        platform_id="linux",
        user_home=linux_home,
    )
    assert installed_lin is True
    assert (linux_home / ".config" / "systemd" / "user" / "purger-weekly.timer").is_file()
