"""
Cross-platform OS paths, mounted drive metrics, and verified cache rule catalogs
for Windows, macOS, and Linux from one shared codebase.
"""

from __future__ import annotations

import os
import re
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import platformdirs
import psutil

from src.exceptions import StorageOperationError
from src.models.contracts import DriveStat

PlatformId = Literal["windows", "darwin", "linux"]

_IGNORED_POSIX_FSTYPES = frozenset(
    {
        "autofs",
        "binfmt_misc",
        "bpf",
        "cgroup",
        "cgroup2",
        "configfs",
        "debugfs",
        "devfs",
        "devpts",
        "devtmpfs",
        "efivarfs",
        "fuse.gvfsd-fuse",
        "fuse.portal",
        "fusectl",
        "hugetlbfs",
        "mqueue",
        "nsfs",
        "overlay",
        "proc",
        "pstore",
        "ramfs",
        "rpc_pipefs",
        "securityfs",
        "selinuxfs",
        "squashfs",
        "sysfs",
        "tmpfs",
        "tracefs",
    }
)


def current_platform(raw_platform: str | None = None) -> PlatformId:
    """Normalize sys.platform into one of Purger's three supported OS targets."""
    plat = (raw_platform or sys.platform).lower()
    if plat.startswith("win") or plat == "nt":
        return "windows"
    if plat == "darwin":
        return "darwin"
    return "linux"


@dataclass(frozen=True)
class PlatformPaths:
    """Resolved OS-native base directories for the active user."""

    platform_id: PlatformId
    user_home: Path
    cache_root: Path
    data_root: Path
    config_root: Path
    temp_root: Path
    program_data: Path | None
    db_path: Path


def get_platform_paths(
    *,
    platform_id: PlatformId | None = None,
    user_home: Path | None = None,
    local_app_data: Path | None = None,
    program_data: Path | None = None,
) -> PlatformPaths:
    """Resolve user cache, config, data, and DB paths dynamically on any OS."""
    pid = platform_id or current_platform()
    home = (user_home or Path.home()).resolve()
    temp_dir = Path(tempfile.gettempdir()).resolve()

    if pid == "windows":
        env_local = os.environ.get("LOCALAPPDATA")
        default_local = Path(env_local) if env_local else home / "AppData" / "Local"
        resolved_local = (local_app_data or default_local).resolve()
        env_roaming = os.environ.get("APPDATA")
        config_root = (
            Path(env_roaming).resolve() if env_roaming else (home / "AppData" / "Roaming").resolve()
        )
        if program_data is not None:
            resolved_prog: Path | None = program_data.resolve()
        else:
            env_prog = os.environ.get("PROGRAMDATA")
            if env_prog:
                default_prog = Path(env_prog)
            else:
                sys_drive = os.environ.get("SystemDrive") or home.drive
                if sys_drive:
                    default_prog = Path(f"{sys_drive}/ProgramData")
                elif user_home is not None:
                    # Synthetic cross-OS Windows path testing on POSIX hosts (no drive letter)
                    default_prog = home / "ProgramData"
                else:
                    raise StorageOperationError(
                        "Unable to determine Windows SystemDrive/PROGRAMDATA path.",
                        error_code="PROGRAMDATA_UNRESOLVED",
                    )
            resolved_prog = default_prog.resolve()
        db_dir = (resolved_local / "Purger").resolve()
        return PlatformPaths(
            platform_id=pid,
            user_home=home,
            cache_root=resolved_local,
            data_root=resolved_local,
            config_root=config_root,
            temp_root=temp_dir,
            program_data=resolved_prog,
            db_path=(db_dir / "purger.db").resolve(),
        )

    if pid == "darwin":
        cache_root = (local_app_data or (home / "Library" / "Caches")).resolve()
        data_root = (home / "Library" / "Application Support").resolve()
        config_root = (home / "Library" / "Preferences").resolve()
        return PlatformPaths(
            platform_id=pid,
            user_home=home,
            cache_root=cache_root,
            data_root=data_root,
            config_root=config_root,
            temp_root=temp_dir,
            program_data=None,
            db_path=(data_root / "Purger" / "purger.db").resolve(),
        )

    # Linux / POSIX XDG Base Directory layout
    use_host_xdg = user_home is None and current_platform() == "linux"
    xdg_cache = os.environ.get("XDG_CACHE_HOME") if use_host_xdg else None
    xdg_data = os.environ.get("XDG_DATA_HOME") if use_host_xdg else None
    xdg_config = os.environ.get("XDG_CONFIG_HOME") if use_host_xdg else None
    default_cache = Path(platformdirs.user_cache_dir()) if use_host_xdg else (home / ".cache")
    default_data = (
        Path(platformdirs.user_data_dir()) if use_host_xdg else (home / ".local" / "share")
    )
    default_cfg = Path(platformdirs.user_config_dir()) if use_host_xdg else (home / ".config")
    cache_root = (local_app_data or (Path(xdg_cache) if xdg_cache else default_cache)).resolve()
    data_root = (Path(xdg_data) if xdg_data else default_data).resolve()
    config_root = (Path(xdg_config) if xdg_config else default_cfg).resolve()
    return PlatformPaths(
        platform_id=pid,
        user_home=home,
        cache_root=cache_root,
        data_root=data_root,
        config_root=config_root,
        temp_root=temp_dir,
        program_data=None,
        db_path=(data_root / "Purger" / "purger.db").resolve(),
    )


_APFS_CONTAINER_RE = re.compile(r"^(/dev/disk\d+)s\d+")


def _apfs_container_key(device: str, mountpoint: str, total_bytes: int) -> str:
    """Identify the backing APFS container key for macOS volume deduplication."""
    match = _APFS_CONTAINER_RE.match(device)
    if match:
        return match.group(1)
    if mountpoint in {"/", "/System/Volumes/Data"}:
        return f"apfs-root-container:{total_bytes}"
    return f"apfs-mount:{device}:{mountpoint}"


def _is_ignored_darwin_mount(mountpoint: str) -> bool:
    """Exclude macOS internal /System/Volumes/* mounts except /System/Volumes/Data."""
    return mountpoint == "/System/Volumes" or (
        mountpoint.startswith("/System/Volumes/") and mountpoint != "/System/Volumes/Data"
    )


def get_mounted_drives() -> list[DriveStat]:
    """Read real capacity metrics across physical/user mounts on Windows, macOS, and Linux."""
    pid = current_platform()
    drives: list[DriveStat] = []
    seen_mounts: set[str] = set()
    apfs_root_containers: dict[str, int] = {}

    for part in psutil.disk_partitions(all=False):
        fstype = (part.fstype or "").lower()
        if pid != "windows":
            if fstype in _IGNORED_POSIX_FSTYPES:
                continue
            if part.mountpoint.startswith("/snap/"):
                continue
            if pid == "darwin":
                if _is_ignored_darwin_mount(part.mountpoint):
                    continue
            elif part.mountpoint.startswith(("/System/Volumes/Preboot", "/System/Volumes/VM")):
                continue
        norm_mount = os.path.normcase(part.mountpoint)
        if norm_mount in seen_mounts:
            continue
        seen_mounts.add(norm_mount)
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except OSError:
            continue
        if usage.total <= 0:
            continue

        total_bytes = int(usage.total)
        free_bytes = int(usage.free)
        if pid == "darwin" and fstype == "apfs":
            used_bytes = max(0, total_bytes - free_bytes)
            pct = round((used_bytes / total_bytes) * 100.0, 2)
        else:
            used_bytes = int(usage.used)
            pct = round((usage.used / usage.total) * 100.0, 2)

        stat = DriveStat(
            drive=part.mountpoint,
            total_bytes=total_bytes,
            used_bytes=used_bytes,
            free_bytes=free_bytes,
            used_pct=min(100.0, max(0.0, pct)),
        )

        if (
            pid == "darwin"
            and fstype == "apfs"
            and part.mountpoint in {"/", "/System/Volumes/Data"}
        ):
            container_key = _apfs_container_key(part.device or "", part.mountpoint, total_bytes)
            existing_idx = apfs_root_containers.get(container_key)
            if existing_idx is not None:
                if drives[existing_idx].drive == "/System/Volumes/Data" and part.mountpoint == "/":
                    drives[existing_idx] = stat
                continue
            apfs_root_containers[container_key] = len(drives)

        drives.append(stat)

    if not drives:
        anchor_root = "/" if pid != "windows" else (Path.home().resolve().anchor or "/")
        try:
            usage = psutil.disk_usage(anchor_root)
        except OSError as exc:
            raise StorageOperationError(
                f"Unable to read capacity of mounted drives ({anchor_root}): {type(exc).__name__}",
                error_code="DRIVE_PROBE_FAILED",
            ) from exc
        if usage.total <= 0:
            raise StorageOperationError(
                f"Drive probe returned non-positive capacity for '{anchor_root}'.",
                error_code="DRIVE_PROBE_FAILED",
            )
        total_bytes = int(usage.total)
        free_bytes = int(usage.free)
        if pid == "darwin" and anchor_root == "/":
            used_bytes = max(0, total_bytes - free_bytes)
            pct = round((used_bytes / total_bytes) * 100.0, 2)
        else:
            used_bytes = int(usage.used)
            pct = round((usage.used / usage.total) * 100.0, 2)
        drives.append(
            DriveStat(
                drive=anchor_root,
                total_bytes=total_bytes,
                used_bytes=used_bytes,
                free_bytes=free_bytes,
                used_pct=min(100.0, max(0.0, pct)),
            )
        )
    return drives


def _env_or(var_name: str, fallback: Path, *, allow: bool) -> Path:
    if allow:
        val = os.environ.get(var_name)
        if val and val.strip():
            return Path(val.strip()).expanduser().resolve()
    return fallback.resolve()


def build_os_seed_rules(paths: PlatformPaths) -> list[dict[str, object]]:
    """Build deterministic OS-native disposable cache rules from resolved PlatformPaths."""
    home = paths.user_home
    cache = paths.cache_root
    pid = paths.platform_id
    allow_env = home == Path.home().resolve()

    hf_cache = _env_or("HF_HOME", home / ".cache" / "huggingface", allow=allow_env) / "hub"

    if pid == "windows":
        npm_cache = _env_or("npm_config_cache", cache / "npm-cache", allow=allow_env)
        uv_cache = _env_or("UV_CACHE_DIR", cache / "uv" / "cache", allow=allow_env)
        pip_cache = _env_or("PIP_CACHE_DIR", cache / "pip" / "cache", allow=allow_env)
        if paths.program_data is None:
            raise StorageOperationError(
                "Windows program_data path is required to build seed rules.",
                error_code="PROGRAMDATA_UNRESOLVED",
            )
        prog = paths.program_data
        rules: list[dict[str, object]] = [
            {
                "id": "user_temp",
                "name": "User Temp Files",
                "category": "System Temp",
                "description": "Disposable temporary files in %LOCALAPPDATA%\\Temp.",
                "target_path": str((cache / "Temp").resolve()),
                "delete_mode": "permanent",
                "enabled_manual": 1,
                "enabled_scan": 1,
            },
            {
                "id": "npm_cache",
                "name": "npm Package Cache",
                "category": "Dev Caches",
                "description": "Node npm tarball cache (existing node_modules stay intact).",
                "target_path": str(npm_cache),
                "delete_mode": "permanent",
                "enabled_manual": 1,
                "enabled_scan": 1,
            },
            {
                "id": "uv_cache",
                "name": "uv Python Wheel Cache",
                "category": "Dev Caches",
                "description": "uv Python archive cache (project .venv environments stay intact).",
                "target_path": str(uv_cache),
                "delete_mode": "permanent",
                "enabled_manual": 1,
                "enabled_scan": 1,
            },
            {
                "id": "pip_cache",
                "name": "pip Wheel Cache",
                "category": "Dev Caches",
                "description": "Python pip HTTP & wheel build cache.",
                "target_path": str(pip_cache),
                "delete_mode": "permanent",
                "enabled_manual": 1,
                "enabled_scan": 1,
            },
            {
                "id": "vscode_ipch",
                "name": "VS Code C++ IntelliSense Cache",
                "category": "IDE Caches",
                "description": "Precompiled header ipch cache rebuilt per open workspace.",
                "target_path": str((cache / "Microsoft" / "vscode-cpptools" / "ipch").resolve()),
                "delete_mode": "permanent",
                "enabled_manual": 1,
                "enabled_scan": 1,
            },
            {
                "id": "nvidia_dxcache",
                "name": "NVIDIA DirectX Shader Cache",
                "category": "GPU Caches",
                "description": "Compiled GPU shader cache recreated automatically by apps/games.",
                "target_path": str((cache / "NVIDIA" / "DXCache").resolve()),
                "delete_mode": "permanent",
                "enabled_manual": 1,
                "enabled_scan": 1,
            },
            {
                "id": "nvidia_glcache",
                "name": "NVIDIA OpenGL Shader Cache",
                "category": "GPU Caches",
                "description": "Compiled OpenGL shader cache recreated on demand.",
                "target_path": str((cache / "NVIDIA" / "GLCache").resolve()),
                "delete_mode": "permanent",
                "enabled_manual": 1,
                "enabled_scan": 1,
            },
            {
                "id": "nvidia_downloader",
                "name": "NVIDIA Downloaded Driver Installers",
                "category": "Installers",
                "description": "Previously downloaded NVIDIA driver installer packages.",
                "target_path": str((prog / "NVIDIA Corporation" / "Downloader").resolve()),
                "delete_mode": "permanent",
                "enabled_manual": 1,
                "enabled_scan": 1,
            },
            {
                "id": "crash_dumps",
                "name": "Windows User CrashDumps",
                "category": "Diagnostics",
                "description": "Local application minidump files generated after crashes.",
                "target_path": str((cache / "CrashDumps").resolve()),
                "delete_mode": "permanent",
                "enabled_manual": 1,
                "enabled_scan": 1,
            },
            {
                "id": "hf_hub_cache",
                "name": "HuggingFace Hub Model Cache",
                "category": "AI / ML Caches",
                "description": "Cached weights under ~/.cache/huggingface (off by default).",
                "target_path": str(hf_cache.resolve()),
                "delete_mode": "recycle_bin",
                "enabled_manual": 0,
                "enabled_scan": 1,
            },
            {
                "id": "playwright_browsers",
                "name": "Playwright Browser Binaries",
                "category": "Dev Caches",
                "description": "Downloaded headless runtimes in ms-playwright (off by default).",
                "target_path": str((cache / "ms-playwright").resolve()),
                "delete_mode": "recycle_bin",
                "enabled_manual": 0,
                "enabled_scan": 1,
            },
        ]
        return rules

    if pid == "darwin":
        npm_cache = _env_or("npm_config_cache", home / ".npm", allow=allow_env)
        uv_cache = _env_or("UV_CACHE_DIR", cache / "uv", allow=allow_env)
        pip_cache = _env_or("PIP_CACHE_DIR", cache / "pip", allow=allow_env)
        return [
            {
                "id": "user_temp",
                "name": "macOS User Temporary Directory",
                "category": "System Temp",
                "description": "Disposable user temp files inside TMPDIR.",
                "target_path": str(paths.temp_root),
                "delete_mode": "permanent",
                "enabled_manual": 1,
                "enabled_scan": 1,
            },
            {
                "id": "npm_cache",
                "name": "npm Package Cache",
                "category": "Dev Caches",
                "description": "Node npm tarball cache (project node_modules stay intact).",
                "target_path": str(npm_cache),
                "delete_mode": "permanent",
                "enabled_manual": 1,
                "enabled_scan": 1,
            },
            {
                "id": "uv_cache",
                "name": "uv Python Wheel Cache",
                "category": "Dev Caches",
                "description": "uv Python archive cache in ~/Library/Caches/uv.",
                "target_path": str(uv_cache),
                "delete_mode": "permanent",
                "enabled_manual": 1,
                "enabled_scan": 1,
            },
            {
                "id": "pip_cache",
                "name": "pip Wheel Cache",
                "category": "Dev Caches",
                "description": "Python pip cache in ~/Library/Caches/pip.",
                "target_path": str(pip_cache),
                "delete_mode": "permanent",
                "enabled_manual": 1,
                "enabled_scan": 1,
            },
            {
                "id": "homebrew_cache",
                "name": "Homebrew Download Cache",
                "category": "Dev Caches",
                "description": "Downloaded Homebrew bottle tarballs in ~/Library/Caches/Homebrew.",
                "target_path": str((cache / "Homebrew").resolve()),
                "delete_mode": "permanent",
                "enabled_manual": 1,
                "enabled_scan": 1,
            },
            {
                "id": "xcode_derived_data",
                "name": "Xcode DerivedData Cache",
                "category": "IDE Caches",
                "description": "Rebuilt Xcode build intermediates and indexes.",
                "target_path": str(
                    (home / "Library" / "Developer" / "Xcode" / "DerivedData").resolve()
                ),
                "delete_mode": "recycle_bin",
                "enabled_manual": 0,
                "enabled_scan": 1,
            },
            {
                "id": "hf_hub_cache",
                "name": "HuggingFace Hub Model Cache",
                "category": "AI / ML Caches",
                "description": "Cached weights under ~/.cache/huggingface (off by default).",
                "target_path": str(hf_cache.resolve()),
                "delete_mode": "recycle_bin",
                "enabled_manual": 0,
                "enabled_scan": 1,
            },
            {
                "id": "playwright_browsers",
                "name": "Playwright Browser Binaries",
                "category": "Dev Caches",
                "description": "Playwright browser binaries in Library/Caches (off by default).",
                "target_path": str((cache / "ms-playwright").resolve()),
                "delete_mode": "recycle_bin",
                "enabled_manual": 0,
                "enabled_scan": 1,
            },
        ]

    # Linux XDG rules
    npm_cache = _env_or("npm_config_cache", home / ".npm", allow=allow_env)
    uv_cache = _env_or("UV_CACHE_DIR", cache / "uv", allow=allow_env)
    pip_cache = _env_or("PIP_CACHE_DIR", cache / "pip", allow=allow_env)
    return [
        {
            "id": "npm_cache",
            "name": "npm Package Cache",
            "category": "Dev Caches",
            "description": "Node npm tarball cache under ~/.npm (node_modules stay intact).",
            "target_path": str(npm_cache),
            "delete_mode": "permanent",
            "enabled_manual": 1,
            "enabled_scan": 1,
        },
        {
            "id": "uv_cache",
            "name": "uv Python Wheel Cache",
            "category": "Dev Caches",
            "description": "uv Python archive cache under ~/.cache/uv.",
            "target_path": str(uv_cache),
            "delete_mode": "permanent",
            "enabled_manual": 1,
            "enabled_scan": 1,
        },
        {
            "id": "pip_cache",
            "name": "pip Wheel Cache",
            "category": "Dev Caches",
            "description": "Python pip wheel cache under ~/.cache/pip.",
            "target_path": str(pip_cache),
            "delete_mode": "permanent",
            "enabled_manual": 1,
            "enabled_scan": 1,
        },
        {
            "id": "thumbnails_cache",
            "name": "Desktop Thumbnail Cache",
            "category": "System Temp",
            "description": "Regenerable file manager thumbnails under ~/.cache/thumbnails.",
            "target_path": str((cache / "thumbnails").resolve()),
            "delete_mode": "permanent",
            "enabled_manual": 1,
            "enabled_scan": 1,
        },
        {
            "id": "hf_hub_cache",
            "name": "HuggingFace Hub Model Cache",
            "category": "AI / ML Caches",
            "description": "Cached weights under ~/.cache/huggingface (off by default).",
            "target_path": str(hf_cache.resolve()),
            "delete_mode": "recycle_bin",
            "enabled_manual": 0,
            "enabled_scan": 1,
        },
        {
            "id": "playwright_browsers",
            "name": "Playwright Browser Binaries",
            "category": "Dev Caches",
            "description": "Headless runtimes in ~/.cache/ms-playwright (off by default).",
            "target_path": str((cache / "ms-playwright").resolve()),
            "delete_mode": "recycle_bin",
            "enabled_manual": 0,
            "enabled_scan": 1,
        },
    ]
