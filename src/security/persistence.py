"""
Cross-OS Startup & Persistence Auditor for Windows, macOS, and Linux.
Detects Registry Run keys, Startup shortcuts, LaunchAgents/Daemons, XDG autostart entries,
and systemd user units; flags hidden/scripted flags or missing targets and lets the user
safely disable/re-enable user-level startup files (never modifying system-wide entries).
"""

from __future__ import annotations

import hashlib
import os
import plistlib
import shlex
import shutil
from pathlib import Path
from typing import Literal

from src.core.guards import is_reparse_or_symlink
from src.core.platform import PlatformId, current_platform, get_platform_paths
from src.exceptions import NotFoundError, SecurityViolationError, ValidationDomainError
from src.models.contracts import PersistenceAuditResponse, PersistenceItem

try:
    import winreg
except ImportError:
    winreg = None  # type: ignore[assignment]

_SUSPICIOUS_PATTERNS: tuple[tuple[str, str], ...] = (
    ("-encodedcommand", "Uses encoded PowerShell command payload (-EncodedCommand)."),
    (" -enc ", "Uses obfuscated PowerShell (-enc) flag."),
    ("hidden", "Launches hidden window/shell flag."),
    ("curl ", "Fetches remote payload via curl at startup."),
    ("wget ", "Fetches remote payload via wget at startup."),
    ("invoke-expression", "Executes dynamic PowerShell Invoke-Expression."),
    (" iex ", "Executes dynamic PowerShell IEX at startup."),
)


def _item_id(kind: str, location: str) -> str:
    return hashlib.sha256(f"{kind}:{location}".encode()).hexdigest()[:16]


def _extract_executable(command: str) -> str | None:
    stripped = command.strip()
    if not stripped:
        return None
    if stripped.startswith('"'):
        end_q = stripped.find('"', 1)
        if end_q > 1:
            return os.path.expandvars(stripped[1:end_q])
    try:
        tokens = shlex.split(stripped, posix=(os.name != "nt"))
    except ValueError:
        return None
    if not tokens:
        return None
    cand = os.path.expandvars(tokens[0].strip('"'))
    if os.path.isabs(cand):
        return cand
    found = shutil.which(cand)
    return found


def _assess_risk(
    *,
    command: str,
    target_path: str | None,
    target_exists: bool,
    location: str,
) -> tuple[Literal["info", "warning", "high"], str | None]:
    low = f" {command.lower()} "
    for pat, msg in _SUSPICIOUS_PATTERNS:
        if pat in low:
            return "high", msg
    if not target_exists and target_path:
        return "warning", f"Orphaned startup entry: target missing ({target_path})."
    low_loc = (target_path or command).lower()
    if any(seg in low_loc for seg in ("\\temp\\", "/tmp/", "\\downloads\\", "/downloads/")):  # noqa: S108
        return "high", "Startup item launches directly from Temp or Downloads."
    if location.endswith(".purger-disabled"):
        return "info", "Disabled safely by Purger."
    return "info", None


def _audit_windows(user_home: Path, config_root: Path) -> list[PersistenceItem]:
    items: list[PersistenceItem] = []
    if winreg is not None:
        reg_specs: list[tuple[int, str, Literal["user", "system"], str]] = [
            (
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                "user",
                "HKCU\\...\\Run",
            ),
            (
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                "user",
                "HKCU\\...\\RunOnce",
            ),
            (
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                "system",
                "HKLM\\...\\Run",
            ),
        ]
        for hive, subkey, scope, label in reg_specs:
            try:
                key = winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ)
            except OSError:
                continue
            with key:
                idx = 0
                while True:
                    try:
                        val_name, val_data, _ = winreg.EnumValue(key, idx)
                        idx += 1
                    except OSError:
                        break
                    cmd = str(val_data)
                    exe = _extract_executable(cmd)
                    exists = Path(exe).exists() if exe else False
                    risk, reason = _assess_risk(
                        command=cmd, target_path=exe, target_exists=exists, location=label
                    )
                    loc = f"{label}\\{val_name}"
                    items.append(
                        PersistenceItem(
                            id=_item_id("registry_run", loc),
                            platform_id="windows",
                            scope=scope,
                            kind="registry_run",
                            name=str(val_name),
                            command=cmd[:240],
                            target_path=exe,
                            location=loc,
                            target_exists=exists,
                            risk_level=risk,
                            risk_reason=reason,
                            can_disable=False,
                            enabled=True,
                        )
                    )

    startup_dirs: list[tuple[Path, Literal["user", "system"]]] = [
        (
            config_root / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
            "user",
        ),
    ]
    prog_data_raw = os.environ.get("PROGRAMDATA") or (
        f"{os.environ['SystemDrive']}\\ProgramData" if os.environ.get("SystemDrive") else None
    )
    if prog_data_raw:
        startup_dirs.append(
            (
                Path(prog_data_raw)
                / "Microsoft"
                / "Windows"
                / "Start Menu"
                / "Programs"
                / "Startup",
                "system",
            )
        )
    for sdir, scope in startup_dirs:
        if not sdir.is_dir():
            continue
        try:
            entries = list(sdir.iterdir())
        except OSError as exc:
            items.append(
                PersistenceItem(
                    id=_item_id("startup_folder", str(sdir)),
                    platform_id="windows",
                    scope=scope,
                    kind="startup_folder",
                    name=sdir.name,
                    command=str(sdir),
                    target_path=str(sdir),
                    location=str(sdir),
                    target_exists=True,
                    risk_level="warning",
                    risk_reason=f"Cannot read startup directory: {type(exc).__name__}",
                    can_disable=False,
                    enabled=True,
                )
            )
            continue
        for entry in entries:
            try:
                if not entry.is_file() or entry.name.lower() == "desktop.ini":
                    continue
                is_disabled = entry.name.endswith(".purger-disabled")
                items.append(
                    PersistenceItem(
                        id=_item_id("startup_folder", str(entry)),
                        platform_id="windows",
                        scope=scope,
                        kind="startup_folder",
                        name=entry.name.removesuffix(".purger-disabled"),
                        command=str(entry),
                        target_path=str(entry),
                        location=str(entry),
                        target_exists=True,
                        risk_level="info",
                        risk_reason="Disabled safely by Purger." if is_disabled else None,
                        can_disable=(scope == "user"),
                        enabled=not is_disabled,
                    )
                )
            except OSError:
                continue
    return items


def _audit_darwin(user_home: Path) -> list[PersistenceItem]:
    items: list[PersistenceItem] = []
    dirs: list[tuple[Path, Literal["user", "system"]]] = [
        (user_home / "Library" / "LaunchAgents", "user"),
        (Path("/Library/LaunchAgents"), "system"),
        (Path("/Library/LaunchDaemons"), "system"),
    ]
    for folder, scope in dirs:
        if not folder.is_dir():
            continue
        try:
            plist_entries = list(folder.iterdir())
        except OSError:
            continue
        for plist_path in plist_entries:
            if not plist_path.is_file():
                continue
            if not (
                plist_path.suffix == ".plist" or plist_path.name.endswith(".plist.purger-disabled")
            ):
                continue
            is_disabled = plist_path.name.endswith(".purger-disabled")
            try:
                pdata = plistlib.loads(plist_path.read_bytes())
            except (OSError, plistlib.InvalidFileException, ValueError) as exc:
                items.append(
                    PersistenceItem(
                        id=_item_id("launchd", str(plist_path)),
                        platform_id="darwin",
                        scope=scope,
                        kind="launchd",
                        name=plist_path.stem,
                        command=str(plist_path),
                        target_path=str(plist_path),
                        location=str(plist_path),
                        target_exists=True,
                        risk_level="warning",
                        risk_reason=f"Malformed or unreadable launchd plist: {type(exc).__name__}",
                        can_disable=(scope == "user"),
                        enabled=not is_disabled,
                    )
                )
                continue
            prog_args = pdata.get("ProgramArguments") or (
                [pdata["Program"]] if pdata.get("Program") else []
            )
            cmd = " ".join(str(a) for a in prog_args)
            exe = str(prog_args[0]) if prog_args else None
            exists = Path(exe).exists() if exe else False
            risk, reason = _assess_risk(
                command=cmd,
                target_path=exe,
                target_exists=exists,
                location=str(plist_path),
            )
            items.append(
                PersistenceItem(
                    id=_item_id("launchd", str(plist_path)),
                    platform_id="darwin",
                    scope=scope,
                    kind="launchd",
                    name=str(pdata.get("Label") or plist_path.stem),
                    command=cmd[:240],
                    target_path=exe,
                    location=str(plist_path),
                    target_exists=exists,
                    risk_level=risk,
                    risk_reason=reason,
                    can_disable=(scope == "user"),
                    enabled=not is_disabled,
                )
            )
    return items


def _audit_linux(user_home: Path) -> list[PersistenceItem]:
    items: list[PersistenceItem] = []
    autostart = user_home / ".config" / "autostart"
    if autostart.is_dir():
        try:
            for df in autostart.iterdir():
                if not (df.suffix == ".desktop" or df.name.endswith(".desktop.purger-disabled")):
                    continue
                is_disabled = df.name.endswith(".purger-disabled")
                exec_cmd = ""
                disp_name = df.stem
                try:
                    lines = df.read_text(encoding="utf-8", errors="ignore").splitlines()
                except OSError as exc:
                    items.append(
                        PersistenceItem(
                            id=_item_id("xdg_autostart", str(df)),
                            platform_id="linux",
                            scope="user",
                            kind="xdg_autostart",
                            name=df.stem,
                            command=str(df),
                            target_path=str(df),
                            location=str(df),
                            target_exists=True,
                            risk_level="warning",
                            risk_reason=f"Unreadable autostart entry: {type(exc).__name__}",
                            can_disable=True,
                            enabled=not is_disabled,
                        )
                    )
                    continue
                for line in lines:
                    if line.startswith("Exec="):
                        exec_cmd = line.split("=", 1)[1].strip()
                    elif line.startswith("Name="):
                        disp_name = line.split("=", 1)[1].strip()
                exe = _extract_executable(exec_cmd)
                exists = Path(exe).exists() if exe else False
                risk, reason = _assess_risk(
                    command=exec_cmd,
                    target_path=exe,
                    target_exists=exists,
                    location=str(df),
                )
                items.append(
                    PersistenceItem(
                        id=_item_id("xdg_autostart", str(df)),
                        platform_id="linux",
                        scope="user",
                        kind="xdg_autostart",
                        name=disp_name,
                        command=exec_cmd[:240],
                        target_path=exe,
                        location=str(df),
                        target_exists=exists,
                        risk_level=risk,
                        risk_reason=reason,
                        can_disable=True,
                        enabled=not is_disabled,
                    )
                )
        except OSError:
            pass

    systemd_user = user_home / ".config" / "systemd" / "user"
    if systemd_user.is_dir():
        try:
            for unit in systemd_user.glob("*.service"):
                exec_cmd = ""
                for line in unit.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.startswith("ExecStart="):
                        exec_cmd = line.split("=", 1)[1].strip()
                        break
                exe = _extract_executable(exec_cmd)
                exists = Path(exe).exists() if exe else False
                risk, reason = _assess_risk(
                    command=exec_cmd,
                    target_path=exe,
                    target_exists=exists,
                    location=str(unit),
                )
                items.append(
                    PersistenceItem(
                        id=_item_id("systemd_user", str(unit)),
                        platform_id="linux",
                        scope="user",
                        kind="systemd_user",
                        name=unit.name,
                        command=exec_cmd[:240],
                        target_path=exe,
                        location=str(unit),
                        target_exists=exists,
                        risk_level=risk,
                        risk_reason=reason,
                        can_disable=False,
                        enabled=True,
                    )
                )
        except OSError:
            pass
    return items


def audit_persistence_sync(
    *,
    platform_id: PlatformId | None = None,
    user_home: Path | None = None,
    config_root: Path | None = None,
) -> PersistenceAuditResponse:
    """Inspect OS startup/persistence locations safely in read-only mode."""
    pid = platform_id or current_platform()
    paths = get_platform_paths(platform_id=pid, user_home=user_home)
    resolved_home = paths.user_home
    resolved_cfg = (config_root or paths.config_root).resolve()

    if pid == "windows":
        items = _audit_windows(resolved_home, resolved_cfg)
    elif pid == "darwin":
        items = _audit_darwin(resolved_home)
    else:
        items = _audit_linux(resolved_home)

    rank = {"high": 0, "warning": 1, "info": 2}
    items.sort(key=lambda it: (rank[it.risk_level], it.name.lower()))
    flagged = sum(1 for it in items if it.risk_level != "info")
    summary = (
        f"Audited {len(items)} startup/persistence entries on {pid}; {flagged} flagged for review."
    )
    return PersistenceAuditResponse(items=items, summary=summary)


def toggle_user_persistence_item(
    *,
    location: str,
    enable: bool,
    user_home: Path | None = None,
    config_root: Path | None = None,
) -> tuple[bool, str]:
    """
    Safely disable/re-enable a file-backed user startup item by toggling a `.purger-disabled`
    suffix inside allowed user startup directories. System paths are strictly refused.
    """
    paths = get_platform_paths(user_home=user_home)
    resolved_home = paths.user_home
    resolved_cfg = (config_root or paths.config_root).resolve()
    allowed_roots = [
        (resolved_cfg / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup").resolve(),
        (resolved_home / "Library" / "LaunchAgents").resolve(),
        (resolved_home / ".config" / "autostart").resolve(),
    ]
    if "\x00" in location:
        raise ValidationDomainError("Invalid null byte in location.", error_code="INVALID_PATH")
    raw_path = Path(location)
    if is_reparse_or_symlink(raw_path):
        raise SecurityViolationError(
            "Symlink startup entries cannot be toggled.",
            error_code="PERSISTENCE_TOGGLE_BLOCKED",
        )
    try:
        target = raw_path.resolve()
    except (OSError, ValueError) as exc:
        raise ValidationDomainError(
            f"Cannot resolve startup item location: {type(exc).__name__}",
            error_code="INVALID_PATH",
        ) from exc
    if not any(target != r and target.is_relative_to(r) for r in allowed_roots):
        raise SecurityViolationError(
            "Only user-owned Startup/LaunchAgents/autostart files may be toggled.",
            error_code="PERSISTENCE_TOGGLE_BLOCKED",
        )
    if not target.exists() or not target.is_file():
        raise NotFoundError(f"Startup file not found: {target}", error_code="ITEM_NOT_FOUND")

    if enable:
        if not target.name.endswith(".purger-disabled"):
            return True, f"'{target.name}' is already enabled."
        new_path = target.with_name(target.name.removesuffix(".purger-disabled"))
        target.rename(new_path)
        return True, f"Re-enabled startup entry '{new_path.name}'."

    if target.name.endswith(".purger-disabled"):
        return False, f"'{target.name}' is already disabled."
    new_path = target.with_name(f"{target.name}.purger-disabled")
    target.rename(new_path)
    return False, f"Quarantined startup entry to '{new_path.name}'."


def inspect_persistence_publisher_hint(*, target_path: str | None, command: str) -> str:
    """Gather safe static publisher/location hints for a startup item without executing it."""
    if target_path and Path(target_path).exists():
        p = Path(target_path)
        low = str(p).lower()
        if any(x in low for x in ("program files", "microsoft", "apple", "system32", "/usr/")):
            return f"Installed under trusted system/application path ({p.parent.name})."
        if any(x in low for x in ("appdata", "temp", "downloads", "/tmp/")):  # noqa: S108
            return f"Runs from user-writable folder ({p.parent.name}); inspect closely."
        return f"Located at {p}."
    if "rundll32" in command.lower() or "powershell" in command.lower():
        return "Invokes Windows script/host binary; verify its script arguments."
    return "Executable path could not be resolved on disk."
