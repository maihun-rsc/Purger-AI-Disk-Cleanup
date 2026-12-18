"""
Cross-OS weekly logon schedule evaluator (7-day SQLite cooldown), native Task Scheduler /
launchd / systemd-user registration, and desktop notification helpers.
"""

from __future__ import annotations

import os
import plistlib
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from src.core.platform import PlatformId, current_platform
from src.exceptions import StorageOperationError
from src.models.contracts import AppSettingsView

TASK_NAME = "PurgerWeeklyDiskScan"
LAUNCHD_LABEL = "com.purger.weekly-scan"
SYSTEMD_UNIT = "purger-weekly"


def should_run_weekly_scan(
    settings_view: AppSettingsView, *, now_utc: datetime | None = None
) -> tuple[bool, str]:
    """Determine deterministically whether a logon weekly scan is due."""
    if not settings_view.weekly_scan_enabled:
        return False, "Weekly logon scan toggle is disabled."
    current = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if settings_view.last_weekly_scan_at is None:
        return True, "No previous weekly scan recorded."
    last = settings_view.last_weekly_scan_at.astimezone(timezone.utc)
    elapsed = current - last
    cooldown = timedelta(days=settings_view.weekly_cooldown_days)
    if elapsed >= cooldown:
        return (
            True,
            f"Elapsed {elapsed.days}d >= cooldown {settings_view.weekly_cooldown_days}d.",
        )
    remaining = cooldown - elapsed
    return False, f"Cooldown active ({remaining.days}d {remaining.seconds // 3600}h remaining)."


def _sync_windows_task(*, enabled: bool, project_root: Path) -> tuple[bool, str]:
    if not enabled:
        query_res = subprocess.run(  # noqa: S603
            ["schtasks.exe", "/Query", "/TN", TASK_NAME],  # noqa: S607
            capture_output=True,
            text=True,
            check=False,
        )
        if query_res.returncode != 0:
            return False, "Weekly logon task already absent from Task Scheduler."
        res = subprocess.run(  # noqa: S603
            ["schtasks.exe", "/Delete", "/TN", TASK_NAME, "/F"],  # noqa: S607
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise StorageOperationError(
                f"Failed to remove scheduled task: {(res.stderr or res.stdout).strip()}",
                error_code="SCHEDULER_SYNC_FAILED",
            )
        return False, "Weekly logon task disabled and removed from Task Scheduler."

    python_exe = sys.executable
    pythonw = Path(python_exe).with_name("pythonw.exe")
    launcher = str(pythonw if pythonw.exists() else python_exe)
    tr_cmd = (
        f'cmd.exe /c "cd /d \\"{project_root}\\" && '
        f'\\"{launcher}\\" -m src.cli weekly-check --project-root \\"{project_root}\\""'
    )

    res = subprocess.run(  # noqa: S603
        [  # noqa: S607
            "schtasks.exe",
            "/Create",
            "/TN",
            TASK_NAME,
            "/SC",
            "ONLOGON",
            "/DELAY",
            "0001:00",
            "/TR",
            tr_cmd,
            "/F",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise StorageOperationError(
            f"Task Scheduler registration failed: {(res.stderr or res.stdout).strip()}",
            error_code="SCHEDULER_SYNC_FAILED",
        )
    return True, "Registered PurgerWeeklyDiskScan in Windows Task Scheduler (ONLOGON, 60s delay)."


def _sync_darwin_launchd(*, enabled: bool, project_root: Path, home: Path) -> tuple[bool, str]:
    plist_path = home / "Library" / "LaunchAgents" / f"{LAUNCHD_LABEL}.plist"
    is_live_home = home == Path.home().resolve() and current_platform() == "darwin"
    if not enabled:
        if is_live_home and shutil.which("launchctl") and plist_path.exists():
            res = subprocess.run(  # noqa: S603
                ["launchctl", "unload", str(plist_path)],  # noqa: S607
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0:
                raise StorageOperationError(
                    f"launchctl unload failed: {(res.stderr or res.stdout).strip()}",
                    error_code="SCHEDULER_SYNC_FAILED",
                )
        plist_path.unlink(missing_ok=True)
        return False, "Weekly launchd agent disabled and removed."

    plist_path.parent.mkdir(parents=True, exist_ok=True)
    plist_data = {
        "Label": LAUNCHD_LABEL,
        "ProgramArguments": [
            sys.executable,
            "-m",
            "src.cli",
            "weekly-check",
            "--project-root",
            str(project_root),
        ],
        "RunAtLoad": True,
        "WorkingDirectory": str(project_root),
    }
    with plist_path.open("wb") as fh:
        plistlib.dump(plist_data, fh)
    if is_live_home and shutil.which("launchctl"):
        res = subprocess.run(  # noqa: S603
            ["launchctl", "load", str(plist_path)],  # noqa: S607
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise StorageOperationError(
                f"launchctl load failed: {(res.stderr or res.stdout).strip()}",
                error_code="SCHEDULER_SYNC_FAILED",
            )
    return True, f"Registered macOS LaunchAgent ({plist_path.name})."


def _sync_linux_systemd(*, enabled: bool, project_root: Path, home: Path) -> tuple[bool, str]:
    unit_dir = home / ".config" / "systemd" / "user"
    service_path = unit_dir / f"{SYSTEMD_UNIT}.service"
    timer_path = unit_dir / f"{SYSTEMD_UNIT}.timer"
    has_systemctl = (
        shutil.which("systemctl") is not None
        and home == Path.home().resolve()
        and current_platform() == "linux"
    )

    if not enabled:
        if has_systemctl:
            res = subprocess.run(  # noqa: S603
                ["systemctl", "--user", "disable", "--now", f"{SYSTEMD_UNIT}.timer"],  # noqa: S607
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0:
                raise StorageOperationError(
                    f"systemctl disable failed: {(res.stderr or res.stdout).strip()}",
                    error_code="SCHEDULER_SYNC_FAILED",
                )
        timer_path.unlink(missing_ok=True)
        service_path.unlink(missing_ok=True)
        return False, "Weekly systemd user timer disabled and removed."

    unit_dir.mkdir(parents=True, exist_ok=True)
    service_path.write_text(
        "\n".join(
            [
                "[Unit]",
                "Description=Purger Weekly Disk Bloat Scan",
                "",
                "[Service]",
                "Type=oneshot",
                f"WorkingDirectory={project_root}",
                f'ExecStart="{sys.executable}" -m src.cli '
                f'weekly-check --project-root "{project_root}"',
                "",
            ]
        ),
        encoding="utf-8",
    )
    timer_path.write_text(
        "\n".join(
            [
                "[Unit]",
                "Description=Run Purger weekly scan at logon and weekly",
                "",
                "[Timer]",
                "OnStartupSec=60s",
                "OnUnitActiveSec=7d",
                "Persistent=true",
                "",
                "[Install]",
                "WantedBy=timers.target",
                "",
            ]
        ),
        encoding="utf-8",
    )
    if has_systemctl:
        reload_res = subprocess.run(  # noqa: S603
            ["systemctl", "--user", "daemon-reload"],  # noqa: S607
            capture_output=True,
            text=True,
            check=False,
        )
        if reload_res.returncode != 0:
            detail = (reload_res.stderr or reload_res.stdout).strip()
            raise StorageOperationError(
                f"systemctl daemon-reload failed: {detail}",
                error_code="SCHEDULER_SYNC_FAILED",
            )
        res = subprocess.run(  # noqa: S603
            ["systemctl", "--user", "enable", "--now", f"{SYSTEMD_UNIT}.timer"],  # noqa: S607
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise StorageOperationError(
                f"systemctl enable failed: {(res.stderr or res.stdout).strip()}",
                error_code="SCHEDULER_SYNC_FAILED",
            )
    return True, f"Registered Linux systemd user timer ({timer_path.name})."


def sync_logon_task(
    *,
    enabled: bool,
    project_root: Path,
    platform_id: PlatformId | None = None,
    user_home: Path | None = None,
) -> tuple[bool, str]:
    """Register or remove the OS-native logon scan task on Windows, macOS, or Linux."""
    pid = platform_id or current_platform()
    home = (user_home or Path.home()).resolve()
    if pid == "windows":
        return _sync_windows_task(enabled=enabled, project_root=project_root)
    if pid == "darwin":
        return _sync_darwin_launchd(enabled=enabled, project_root=project_root, home=home)
    return _sync_linux_systemd(enabled=enabled, project_root=project_root, home=home)


def sync_windows_logon_task(*, enabled: bool, project_root: Path) -> tuple[bool, str]:
    """Backward-compatible wrapper delegating to OS-native sync_logon_task."""
    return sync_logon_task(enabled=enabled, project_root=project_root)


def notify_user(title: str, body: str, *, platform_id: PlatformId | None = None) -> None:
    """Emit a safe non-blocking desktop notification on Windows, macOS, or Linux."""
    pid = platform_id or current_platform()
    if pid == "windows" and os.name == "nt":
        safe_title = title.replace("'", "''")[:120]
        safe_body = body.replace("'", "''")[:240]
        ps_script = (
            "Add-Type -AssemblyName System.Windows.Forms; "
            "$n = New-Object System.Windows.Forms.NotifyIcon; "
            "$n.Icon = [System.Drawing.SystemIcons]::Information; "
            "$n.Visible = $true; "
            f"$n.ShowBalloonTip(8000, '{safe_title}', '{safe_body}', "
            "[System.Windows.Forms.ToolTipIcon]::Info); "
            "Start-Sleep -Seconds 2; $n.Dispose()"
        )
        subprocess.run(  # noqa: S603
            ["powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_script],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return

    if pid == "darwin" and shutil.which("osascript"):
        safe_title = title.replace('"', '\\"')[:120]
        safe_body = body.replace('"', '\\"')[:240]
        subprocess.run(  # noqa: S603
            [  # noqa: S607
                "osascript",
                "-e",
                f'display notification "{safe_body}" with title "{safe_title}"',
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return

    if pid == "linux" and shutil.which("notify-send"):
        subprocess.run(  # noqa: S603
            ["notify-send", title[:120], body[:240]],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )


def notify_windows_user(title: str, body: str) -> None:
    """Backward-compatible alias delegating to cross-OS notify_user."""
    notify_user(title, body)
