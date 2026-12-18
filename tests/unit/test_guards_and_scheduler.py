"""
tests/unit/test_guards_and_scheduler.py
Tier 1: Immutable PathGuard checks, fail-closed settings, and 7-day cooldown math.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from src.config import Settings
from src.core.discovery import DiscoveredProtection, WindowsDiscoveryBackend
from src.core.guards import PathGuard
from src.core.scheduler import should_run_weekly_scan
from src.exceptions import SecurityViolationError
from src.models.contracts import AppSettingsView


@pytest.mark.unit
def test_settings_fail_closed_host_and_bounds() -> None:
    with pytest.raises(ValidationError):
        Settings(PURGER_HOST="0.0.0.0")  # type: ignore[arg-type]  # noqa: S104
    with pytest.raises(ValidationError):
        Settings(PURGER_NOTIFY_THRESHOLD_GB=float("nan"))
    s = Settings(PURGER_HOST="127.0.0.1", PURGER_WEEKLY_COOLDOWN_DAYS=7)
    assert s.PURGER_HOST == "127.0.0.1"


@pytest.mark.unit
@pytest.mark.parametrize(
    "rel_protected",
    [
        "Documents/important.docx",
        "Desktop",
        "Downloads/installer.exe",
        ".ssh/id_ed25519",
        ".aws/credentials",
    ],
)
def test_path_guard_blocks_universal_personal_and_credential_paths(
    tmp_path: Path, rel_protected: str
) -> None:
    home = tmp_path / "user"
    home.mkdir()
    target = home / rel_protected
    target.parent.mkdir(parents=True, exist_ok=True)
    target.touch() if "." in target.name else target.mkdir(exist_ok=True)

    guard = PathGuard(
        user_home=home,
        local_app_data=home / "AppData" / "Local",
        platform_id="windows",
    )
    with pytest.raises(SecurityViolationError):
        guard.assert_safe_to_delete(target)


@pytest.mark.unit
def test_path_guard_blocks_dynamically_discovered_sync_and_app_roots(tmp_path: Path) -> None:
    """Discovered cloud sync, shell folder, and installed app roots are protected."""
    home = tmp_path / "user"
    home.mkdir()
    nested_cloud = home / "CustomPhotosVault" / "Library"
    nested_cloud.mkdir(parents=True)
    app_dir = home / "CustomTools" / "JetBrainsIDE"
    app_dir.mkdir(parents=True)
    moved_docs = tmp_path / "RelocatedDrive" / "DocsGerman"
    moved_docs.mkdir(parents=True)

    discovered = [
        DiscoveredProtection(
            path=nested_cloud,
            source="sync_root",
            reason="Detected Windows Cloud Sync Root (CustomPhotosVault)",
        ),
        DiscoveredProtection(
            path=app_dir,
            source="installed_app",
            reason="Detected Installed Application (JetBrainsIDE)",
        ),
        DiscoveredProtection(
            path=moved_docs,
            source="shell_folder",
            reason="Detected Windows Personal Documents Shell Folder",
        ),
    ]
    guard = PathGuard(
        user_home=home,
        local_app_data=home / "AppData" / "Local",
        discovered_protections=discovered,
    )

    # Sync root, its file children, AND its immediate container folder are all blocked
    for blocked in (nested_cloud, home / "CustomPhotosVault", app_dir, moved_docs):
        with pytest.raises(SecurityViolationError):
            guard.assert_safe_to_delete(blocked)


@pytest.mark.unit
def test_windows_discovery_backend_runs_without_crashing() -> None:
    items = WindowsDiscoveryBackend().discover_all()
    assert isinstance(items, list)


@pytest.mark.unit
def test_path_guard_blocks_system_unc_and_outside_paths(tmp_path: Path) -> None:
    home = tmp_path / "user"
    home.mkdir()
    guard = PathGuard(
        user_home=home,
        local_app_data=home / "AppData" / "Local",
        platform_id="windows",
    )

    for bad in [
        Path("\\\\fileserver\\share\\file.tmp"),
        Path(home.anchor),
        tmp_path / "outside_home" / "data.tmp",
    ]:
        with pytest.raises(SecurityViolationError):
            guard.assert_safe_to_delete(bad)

    safe_cache = home / "AppData" / "Local" / "npm-cache"
    safe_cache.mkdir(parents=True)
    assert guard.assert_safe_to_delete(safe_cache) == safe_cache.resolve()

    installed_py = home / "AppData" / "Local" / "Programs" / "Python" / "Python312"
    installed_py.mkdir(parents=True)
    with pytest.raises(SecurityViolationError):
        guard.assert_safe_to_delete(installed_py)

    ipch = home / "AppData" / "Local" / "Microsoft" / "vscode-cpptools" / "ipch"
    ipch.mkdir(parents=True)
    with pytest.raises(SecurityViolationError):
        guard.assert_safe_to_delete(home / "AppData" / "Local" / "Microsoft")
    assert guard.assert_safe_to_delete(ipch) == ipch.resolve()


@pytest.mark.unit
def test_weekly_cooldown_math() -> None:
    now = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)

    disabled = AppSettingsView(
        weekly_scan_enabled=False,
        weekly_cooldown_days=7,
        last_weekly_scan_at=None,
        notify_threshold_gb=2.0,
    )
    due, _ = should_run_weekly_scan(disabled, now_utc=now)
    assert due is False

    first_run = AppSettingsView(
        weekly_scan_enabled=True,
        weekly_cooldown_days=7,
        last_weekly_scan_at=None,
        notify_threshold_gb=2.0,
    )
    due, _ = should_run_weekly_scan(first_run, now_utc=now)
    assert due is True

    too_soon = AppSettingsView(
        weekly_scan_enabled=True,
        weekly_cooldown_days=7,
        last_weekly_scan_at=now - timedelta(days=3),
        notify_threshold_gb=2.0,
    )
    due, _ = should_run_weekly_scan(too_soon, now_utc=now)
    assert due is False

    ready = AppSettingsView(
        weekly_scan_enabled=True,
        weekly_cooldown_days=7,
        last_weekly_scan_at=now - timedelta(days=7, minutes=1),
        notify_threshold_gb=2.0,
    )
    due, _ = should_run_weekly_scan(ready, now_utc=now)
    assert due is True
