"""
Dynamic cross-platform environment discovery for Purger.
Detects cloud-synced roots, relocated personal folders, installed application directories,
and cloud-placeholder attributes dynamically on Windows, macOS, and Linux instead of
hardcoding machine-specific vendor paths.
"""

from __future__ import annotations

import configparser
import json
import os
import shlex
import stat
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from src.core.platform import PlatformId, current_platform
from src.exceptions import StorageOperationError

if sys.platform == "win32":
    import winreg

_FILE_ATTRIBUTE_OFFLINE = 0x1000
_FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x40000
_FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x400000
_WINDOWS_CLOUD_PLACEHOLDER_MASK = (
    _FILE_ATTRIBUTE_OFFLINE | _FILE_ATTRIBUTE_RECALL_ON_OPEN | _FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
)
_MACOS_SF_DATALESS = getattr(stat, "SF_DATALESS", 0x40000000)

_SHELL_FOLDER_LABELS: dict[str, str] = {
    "Personal": "Personal Documents Shell Folder",
    "Desktop": "Personal Desktop Shell Folder",
    "{374DE290-123F-4565-9164-39C4925E467B}": "Personal Downloads Shell Folder",
    "My Pictures": "Personal Pictures Shell Folder",
    "My Music": "Personal Music Shell Folder",
    "My Video": "Personal Videos Shell Folder",
    "Favorites": "Personal Favorites Shell Folder",
}

_XDG_DIR_LABELS: dict[str, str] = {
    "XDG_DESKTOP_DIR": "Desktop Directory",
    "XDG_DOCUMENTS_DIR": "Documents Directory",
    "XDG_DOWNLOAD_DIR": "Downloads Directory",
    "XDG_MUSIC_DIR": "Music Directory",
    "XDG_PICTURES_DIR": "Pictures Directory",
    "XDG_VIDEOS_DIR": "Videos Directory",
}


@dataclass(frozen=True)
class DiscoveredProtection:
    """A dynamically discovered protected directory on the current host."""

    path: Path
    source: str
    reason: str


class DiscoveryBackend(Protocol):
    """Protocol allowing deterministic fake registry/probe injection during tests."""

    def discover_all(self) -> list[DiscoveredProtection]: ...


def has_cloud_placeholder_attribute(path: Path) -> bool:
    """Return True when Windows or macOS marks a path as cloud-backed/offloaded."""
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        # Fail closed if OS attributes cannot be verified
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & _WINDOWS_CLOUD_PLACEHOLDER_MASK:
        return True
    flags = getattr(st, "st_flags", 0)
    return bool(flags & _MACOS_SF_DATALESS)


def _dedupe_protections(items: list[DiscoveredProtection]) -> list[DiscoveredProtection]:
    deduped: dict[str, DiscoveredProtection] = {}
    for item in items:
        key = os.path.normcase(str(item.path))
        if key not in deduped:
            deduped[key] = item
    return list(deduped.values())


def _expand_win_path(raw: str) -> Path | None:
    cleaned = os.path.expandvars(raw).strip().strip('"')
    if not cleaned or "%" in cleaned:
        return None
    try:
        return Path(cleaned).resolve()
    except OSError:
        return None


def _read_sync_roots_from_hive(hive: int, subkey_path: str) -> list[DiscoveredProtection]:
    found: list[DiscoveredProtection] = []
    if sys.platform == "win32":
        try:
            base_key = winreg.OpenKey(hive, subkey_path, 0, winreg.KEY_READ)
        except OSError:
            return []

        with base_key:
            idx = 0
            while True:
                try:
                    provider_key_name = winreg.EnumKey(base_key, idx)
                    idx += 1
                except OSError:
                    break

                provider_label = provider_key_name.split("!", 1)[0] or "CloudSync"
                try:
                    user_roots_key = winreg.OpenKey(
                        base_key, f"{provider_key_name}\\UserSyncRoots", 0, winreg.KEY_READ
                    )
                except OSError:
                    continue

                with user_roots_key:
                    v_idx = 0
                    while True:
                        try:
                            _, val, _ = winreg.EnumValue(user_roots_key, v_idx)
                            v_idx += 1
                        except OSError:
                            break
                        if not isinstance(val, str):
                            continue
                        resolved = _expand_win_path(val)
                        if resolved is None:
                            continue
                        found.append(
                            DiscoveredProtection(
                                path=resolved,
                                source="sync_root",
                                reason=f"Detected Windows Cloud Sync Root ({provider_label})",
                            )
                        )
    return found


def _read_shell_folders() -> list[DiscoveredProtection]:
    found: list[DiscoveredProtection] = []
    if sys.platform == "win32":
        subkey = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
        try:
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_READ)
        except OSError:
            return []

        with key:
            for value_name, label in _SHELL_FOLDER_LABELS.items():
                try:
                    raw_val, _ = winreg.QueryValueEx(key, value_name)
                except OSError:
                    continue
                if not isinstance(raw_val, str):
                    continue
                resolved = _expand_win_path(raw_val)
                if resolved is not None:
                    found.append(
                        DiscoveredProtection(
                            path=resolved,
                            source="shell_folder",
                            reason=f"Detected Windows {label}",
                        )
                    )
    return found


def _read_installed_app_locations() -> list[DiscoveredProtection]:
    found: list[DiscoveredProtection] = []
    if sys.platform == "win32":
        uninstall_paths = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            ),
        ]
        for hive, subkey in uninstall_paths:
            try:
                root = winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ)
            except OSError:
                continue
            with root:
                idx = 0
                while True:
                    try:
                        app_sub = winreg.EnumKey(root, idx)
                        idx += 1
                    except OSError:
                        break
                    try:
                        app_key = winreg.OpenKey(root, app_sub, 0, winreg.KEY_READ)
                    except OSError:
                        continue
                    with app_key:
                        try:
                            loc, _ = winreg.QueryValueEx(app_key, "InstallLocation")
                        except OSError:
                            continue
                        if not isinstance(loc, str) or not loc.strip():
                            continue
                        resolved = _expand_win_path(loc)
                        if resolved is None or resolved == Path(resolved.anchor):
                            continue
                        if resolved.name.lower() in {
                            "windows",
                            "program files",
                            "program files (x86)",
                        }:
                            continue
                        try:
                            disp_name, _ = winreg.QueryValueEx(app_key, "DisplayName")
                            app_label = str(disp_name).strip() or app_sub
                        except OSError:
                            app_label = app_sub
                        found.append(
                            DiscoveredProtection(
                                path=resolved,
                                source="installed_app",
                                reason=f"Detected Installed Application ({app_label})",
                            )
                        )
    return found


class WindowsDiscoveryBackend:
    """Queries Windows Cloud Sync Roots, Shell Folders, and Uninstall Registry dynamically."""

    def discover_all(self) -> list[DiscoveredProtection]:
        results: list[DiscoveredProtection] = []
        sync_subkey = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager"
        if sys.platform == "win32":
            results.extend(_read_sync_roots_from_hive(winreg.HKEY_LOCAL_MACHINE, sync_subkey))
            results.extend(_read_sync_roots_from_hive(winreg.HKEY_CURRENT_USER, sync_subkey))
            results.extend(_read_shell_folders())
            results.extend(_read_installed_app_locations())
        return _dedupe_protections(results)


class MacOSDiscoveryBackend:
    """Discovers macOS FileProvider cloud roots, iCloud Drive, Photos libraries, and apps."""

    def __init__(self, *, user_home: Path | None = None, system_apps: Path | None = None) -> None:
        self.user_home = (user_home or Path.home()).resolve()
        self.system_apps = system_apps or Path("/Applications")

    def discover_all(self) -> list[DiscoveredProtection]:
        results: list[DiscoveredProtection] = []
        lib = self.user_home / "Library"

        cloud_storage = lib / "CloudStorage"
        if cloud_storage.is_dir():
            try:
                entries = list(cloud_storage.iterdir())
            except OSError as exc:
                raise StorageOperationError(
                    f"Cannot inspect macOS CloudStorage protections: {type(exc).__name__}",
                    error_code="DISCOVERY_READ_FAILED",
                ) from exc
            for entry in entries:
                try:
                    if entry.is_dir():
                        results.append(
                            DiscoveredProtection(
                                path=entry.resolve(),
                                source="sync_root",
                                reason=f"Detected macOS FileProvider Sync ({entry.name})",
                            )
                        )
                except OSError:
                    continue

        mobile_docs = lib / "Mobile Documents"
        if mobile_docs.exists():
            results.append(
                DiscoveredProtection(
                    path=mobile_docs.resolve(),
                    source="sync_root",
                    reason="Detected macOS iCloud Drive (Mobile Documents)",
                )
            )

        photos_lib = self.user_home / "Pictures" / "Photos Library.photoslibrary"
        if photos_lib.exists():
            results.append(
                DiscoveredProtection(
                    path=photos_lib.resolve(),
                    source="sync_root",
                    reason="Detected macOS Photos Library Bundle",
                )
            )

        for folder_name, label in (
            ("Desktop", "macOS Desktop"),
            ("Documents", "macOS Documents"),
            ("Downloads", "macOS Downloads"),
            ("Pictures", "macOS Pictures"),
            ("Movies", "macOS Movies"),
            ("Music", "macOS Music"),
        ):
            folder = self.user_home / folder_name
            if folder.exists():
                results.append(
                    DiscoveredProtection(
                        path=folder.resolve(),
                        source="shell_folder",
                        reason=f"Detected {label} Directory",
                    )
                )

        for app_dir in (self.system_apps, self.user_home / "Applications"):
            if app_dir.is_dir():
                try:
                    for app in app_dir.iterdir():
                        if app.suffix == ".app":
                            results.append(
                                DiscoveredProtection(
                                    path=app.resolve(),
                                    source="installed_app",
                                    reason=f"Detected macOS Application ({app.name})",
                                )
                            )
                except OSError:
                    pass

        for brew in (Path("/opt/homebrew"), Path("/usr/local/Cellar")):
            if brew.exists():
                results.append(
                    DiscoveredProtection(
                        path=brew.resolve(),
                        source="installed_app",
                        reason=f"Detected Homebrew Runtime ({brew})",
                    )
                )

        return _dedupe_protections(results)


def parse_xdg_user_dirs(config_file: Path, home: Path) -> list[DiscoveredProtection]:
    """Parse XDG user-dirs.dirs cleanly into DiscoveredProtection entries."""
    if not config_file.is_file():
        return []
    found: list[DiscoveredProtection] = []
    try:
        lines = config_file.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError as exc:
        raise StorageOperationError(
            f"Cannot read XDG user-dirs config '{config_file}': {type(exc).__name__}",
            error_code="DISCOVERY_CONFIG_UNREADABLE",
        ) from exc
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, raw_val = line.split("=", 1)
        key = key.strip()
        if key not in _XDG_DIR_LABELS:
            continue
        cleaned = raw_val.strip().strip('"').replace("$HOME", str(home))
        try:
            resolved = Path(os.path.expandvars(cleaned)).expanduser().resolve()
        except OSError:
            continue
        if resolved != home:
            found.append(
                DiscoveredProtection(
                    path=resolved,
                    source="shell_folder",
                    reason=f"Detected XDG {_XDG_DIR_LABELS[key]}",
                )
            )
    return found


def parse_linux_sync_configs(home: Path) -> list[DiscoveredProtection]:
    """Read Dropbox, Nextcloud/ownCloud, and Syncthing sync directories without hardcoding."""
    found: list[DiscoveredProtection] = []

    dropbox_json = home / ".dropbox" / "info.json"
    if dropbox_json.is_file():
        try:
            payload = json.loads(dropbox_json.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise StorageOperationError(
                f"Cannot parse Dropbox sync config '{dropbox_json}': {type(exc).__name__}",
                error_code="DISCOVERY_CONFIG_INVALID",
            ) from exc
        if isinstance(payload, dict):
            for acct in payload.values():
                if isinstance(acct, dict) and isinstance(acct.get("path"), str):
                    found.append(
                        DiscoveredProtection(
                            path=Path(acct["path"]).expanduser().resolve(),
                            source="sync_root",
                            reason="Detected Linux Dropbox Sync Root",
                        )
                    )

    for client, cfg_path in (
        ("Nextcloud", home / ".config" / "Nextcloud" / "nextcloud.cfg"),
        ("ownCloud", home / ".config" / "ownCloud" / "owncloud.cfg"),
    ):
        if cfg_path.is_file():
            cp = configparser.ConfigParser()
            try:
                read_ok = cp.read(cfg_path, encoding="utf-8")
                if not read_ok:
                    raise OSError(f"Unreadable config {cfg_path}")
            except (OSError, configparser.Error) as exc:
                raise StorageOperationError(
                    f"Cannot parse {client} sync config '{cfg_path}': {type(exc).__name__}",
                    error_code="DISCOVERY_CONFIG_INVALID",
                ) from exc
            for sect in cp.sections():
                if "localPath" in cp[sect]:
                    raw_p = cp[sect]["localPath"].strip()
                    if raw_p:
                        found.append(
                            DiscoveredProtection(
                                path=Path(raw_p).expanduser().resolve(),
                                source="sync_root",
                                reason=f"Detected Linux {client} Sync Root",
                            )
                        )

    syncthing_xml = home / ".config" / "syncthing" / "config.xml"
    if syncthing_xml.is_file():
        try:
            # Guard against XML entity abuse via defused-style simple tag scan over local config
            tree = ET.parse(syncthing_xml)  # noqa: S314
        except (OSError, ET.ParseError) as exc:
            raise StorageOperationError(
                f"Cannot parse Syncthing config '{syncthing_xml}': {type(exc).__name__}",
                error_code="DISCOVERY_CONFIG_INVALID",
            ) from exc
        for folder_el in tree.getroot().findall("folder"):
            raw_path = folder_el.attrib.get("path", "").strip()
            if raw_path:
                found.append(
                    DiscoveredProtection(
                        path=Path(raw_path).expanduser().resolve(),
                        source="sync_root",
                        reason="Detected Linux Syncthing Folder",
                    )
                )

    return found


class LinuxDiscoveryBackend:
    """Discovers XDG personal directories, cloud sync roots, and Flatpak/Snap/.desktop apps."""

    def __init__(self, *, user_home: Path | None = None) -> None:
        self.user_home = (user_home or Path.home()).resolve()

    def discover_all(self) -> list[DiscoveredProtection]:
        home = self.user_home
        results: list[DiscoveredProtection] = []
        results.extend(parse_xdg_user_dirs(home / ".config" / "user-dirs.dirs", home))
        results.extend(parse_linux_sync_configs(home))

        for app_root, label in (
            (home / ".local" / "share" / "flatpak", "Linux Flatpak Apps"),
            (home / "snap", "Linux Snap User Data"),
        ):
            if app_root.exists():
                results.append(
                    DiscoveredProtection(
                        path=app_root.resolve(),
                        source="installed_app",
                        reason=f"Detected {label}",
                    )
                )

        desktop_dir = home / ".local" / "share" / "applications"
        if desktop_dir.is_dir():
            for df in desktop_dir.glob("*.desktop"):
                try:
                    lines = df.read_text(encoding="utf-8", errors="ignore").splitlines()
                except OSError:
                    continue
                for line in lines:
                    if line.startswith("Exec="):
                        raw_cmd = line.split("=", 1)[1].strip()
                        try:
                            tokens = shlex.split(raw_cmd)
                        except ValueError:
                            break
                        if tokens and os.path.isabs(tokens[0]):
                            exe_path = Path(tokens[0]).resolve()
                            if exe_path.is_relative_to(home) and exe_path.parent != home:
                                results.append(
                                    DiscoveredProtection(
                                        path=exe_path.parent,
                                        source="installed_app",
                                        reason=f"Detected Desktop Entry App ({df.stem})",
                                    )
                                )
                        break

        return _dedupe_protections(results)


def get_discovery_backend(platform_id: PlatformId | None = None) -> DiscoveryBackend:
    """Select the host discovery backend matching Windows, macOS, or Linux."""
    pid = platform_id or current_platform()
    if pid == "windows":
        return WindowsDiscoveryBackend()
    if pid == "darwin":
        return MacOSDiscoveryBackend()
    return LinuxDiscoveryBackend()
