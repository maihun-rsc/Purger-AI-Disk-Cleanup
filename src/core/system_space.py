"""
Read-only OS system space breakdown: APFS container volumes, staged macOS update vs. Time Machine
local snapshots, live swap/RAM consumers, and TCC-unreadable directory detection.
Never modifies or deletes files or snapshots.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import psutil

from src.core.guards import PathGuard
from src.core.platform import PlatformId, current_platform, get_mounted_drives
from src.models.contracts import (
    APFSVolumeBreakdown,
    ProcessMemoryItem,
    SystemSpaceBreakdownResponse,
)

_CONTAINER_USED_RE = re.compile(r"Capacity In Use By Volumes:\s*(\d+)\s*B")
_CONTAINER_FREE_RE = re.compile(r"Capacity Not Allocated:\s*(\d+)\s*B")
_CONTAINER_SIZE_RE = re.compile(r"Size \(Capacity Ceiling\):\s*(\d+)\s*B")
_VOLUME_ROLE_RE = re.compile(r"APFS Volume Disk \(Role\):\s*(\S+)\s*\(([^)]+)\)")
_VOLUME_NAME_RE = re.compile(r"^\s*[|+ -]*Name:\s*(.+?)(?:\s*\(Case-.*)?$")
_VOLUME_MOUNT_RE = re.compile(r"Mount Point:\s*(.+)")
_VOLUME_CONSUMED_RE = re.compile(r"Capacity Consumed:\s*(\d+)\s*B")
_SNAPSHOT_LINE_RE = re.compile(r"^(com\.apple\.\S+)")


def parse_diskutil_apfs_list(raw_output: str) -> tuple[int, int, int, list[APFSVolumeBreakdown]]:
    """Parse `diskutil apfs list` output for the primary container and its volumes."""
    total = 0
    used = 0
    free = 0
    volumes: list[APFSVolumeBreakdown] = []

    # Focus on the primary container (the first container holding `/` or `Data` or largest size).
    blocks = re.split(r"(?=\+-- Container disk\d+)", raw_output)
    selected_block = ""
    for blk in blocks:
        if "Container disk" not in blk:
            continue
        if "Mount Point:               /\n" in blk or "/System/Volumes/Data" in blk:
            selected_block = blk
            break
    if not selected_block:
        for blk in blocks:
            if "Container disk" in blk:
                selected_block = blk
                break
    if not selected_block:
        return 0, 0, 0, []

    m_size = _CONTAINER_SIZE_RE.search(selected_block)
    m_used = _CONTAINER_USED_RE.search(selected_block)
    m_free = _CONTAINER_FREE_RE.search(selected_block)
    if m_size:
        total = int(m_size.group(1))
    if m_used:
        used = int(m_used.group(1))
    if m_free:
        free = int(m_free.group(1))

    cur_dev = ""
    cur_role = ""
    cur_name = ""
    cur_mount: str | None = None

    for line in selected_block.splitlines():
        m_role = _VOLUME_ROLE_RE.search(line)
        if m_role:
            cur_dev = m_role.group(1).strip()
            cur_role = m_role.group(2).strip()
            cur_name = ""
            cur_mount = None
            continue
        if not cur_dev:
            continue
        m_name = _VOLUME_NAME_RE.match(line)
        if m_name and not cur_name:
            cur_name = m_name.group(1).strip()
            continue
        m_mount = _VOLUME_MOUNT_RE.search(line)
        if m_mount and cur_mount is None:
            raw_m = m_mount.group(1).strip()
            cur_mount = None if raw_m.lower() == "not mounted" else raw_m
            continue
        m_cons = _VOLUME_CONSUMED_RE.search(line)
        if m_cons:
            consumed = int(m_cons.group(1))
            share = round((consumed / total) * 100.0, 2) if total > 0 else 0.0
            volumes.append(
                APFSVolumeBreakdown(
                    device=cur_dev,
                    role=cur_role,
                    name=cur_name or cur_dev,
                    mount_point=cur_mount,
                    consumed_bytes=consumed,
                    share_pct=min(100.0, max(0.0, share)),
                )
            )
            cur_dev = ""
            cur_role = ""
            cur_name = ""
            cur_mount = None

    volumes.sort(key=lambda v: -v.consumed_bytes)
    return total, used, free, volumes


def parse_tmutil_snapshots(raw_output: str) -> tuple[list[str], list[str]]:
    """Split `tmutil listlocalsnapshots /` into (os_update_snapshots, time_machine_snapshots)."""
    os_updates: list[str] = []
    time_machine: list[str] = []
    for line in raw_output.splitlines():
        m = _SNAPSHOT_LINE_RE.match(line.strip())
        if not m:
            continue
        snap = m.group(1)
        if snap.startswith("com.apple.os.update"):
            os_updates.append(snap)
        else:
            time_machine.append(snap)
    return os_updates, time_machine


def _detect_tcc_unreadable_dirs(home: Path) -> list[str]:
    candidates = [
        home / "Downloads",
        home / "Documents",
        home / "Pictures" / "Photos Library.photoslibrary",
    ]
    blocked: list[str] = []
    for cand in candidates:
        if not cand.exists():
            continue
        try:
            with os.scandir(cand) as it:
                next(it, None)
        except PermissionError:
            blocked.append(str(cand))
        except OSError:
            continue
    return blocked


def _top_memory_processes(limit: int = 10) -> list[ProcessMemoryItem]:
    items: list[ProcessMemoryItem] = []
    for proc in psutil.process_iter(["pid", "name", "memory_info", "memory_percent"]):
        try:
            info = proc.info
            mem_info = info.get("memory_info")
            rss = int(mem_info.rss) if mem_info is not None else 0
            if rss <= 0:
                continue
            mem_pct = float(info.get("memory_percent") or 0.0)
            items.append(
                ProcessMemoryItem(
                    pid=int(info.get("pid") or 0),
                    name=str(info.get("name") or "unknown"),
                    rss_bytes=rss,
                    memory_pct=min(100.0, max(0.0, round(mem_pct, 2))),
                )
            )
        except (psutil.Error, OSError, ValueError):
            continue
    items.sort(key=lambda p: -p.rss_bytes)
    return items[: max(1, limit)]


def get_system_space_breakdown(
    *,
    platform_id: PlatformId | None = None,
    guard: PathGuard | None = None,
    top_processes: int = 10,
) -> SystemSpaceBreakdownResponse:
    """
    Build a read-only system-level storage attribution report explaining where non-user-cache
    disk space lives (APFS volumes, staged macOS update snapshots, swap, TCC-blocked folders,
    and top live memory processes).
    """
    pid = platform_id or current_platform()
    resolved_guard = guard or PathGuard()
    warnings: list[str] = []
    recommendations: list[str] = []

    drives = get_mounted_drives()
    primary = drives[0] if drives else None
    total_b = primary.total_bytes if primary else 0
    used_b = primary.used_bytes if primary else 0
    free_b = primary.free_bytes if primary else 0

    apfs_volumes: list[APFSVolumeBreakdown] = []
    os_update_snaps: list[str] = []
    tm_snaps: list[str] = []
    tcc_blocked: list[str] = []

    if pid == "darwin":
        diskutil = shutil.which("diskutil")
        if diskutil:
            try:
                res = subprocess.run(  # noqa: S603
                    [diskutil, "apfs", "list"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                if res.returncode == 0:
                    ct, cu, cf, parsed_vols = parse_diskutil_apfs_list(res.stdout)
                    if ct > 0:
                        total_b, used_b, free_b = ct, cu, cf
                    apfs_volumes = parsed_vols
                else:
                    warnings.append("diskutil apfs list returned non-zero status.")
            except (OSError, subprocess.TimeoutExpired) as exc:
                warnings.append(f"Unable to query diskutil apfs list: {type(exc).__name__}")
        else:
            warnings.append("diskutil binary not found on macOS.")

        tmutil = shutil.which("tmutil")
        if tmutil:
            try:
                res_tm = subprocess.run(  # noqa: S603
                    [tmutil, "listlocalsnapshots", "/"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                if res_tm.returncode == 0:
                    os_update_snaps, tm_snaps = parse_tmutil_snapshots(res_tm.stdout)
            except (OSError, subprocess.TimeoutExpired) as exc:
                warnings.append(f"Unable to query tmutil snapshots: {type(exc).__name__}")

        tcc_blocked = _detect_tcc_unreadable_dirs(resolved_guard.user_home)

    try:
        swap = psutil.swap_memory()
        swap_total = int(swap.total)
        swap_used = int(swap.used)
        swap_free = int(swap.free)
    except (OSError, RuntimeError):
        swap_total = swap_used = swap_free = 0

    top_mem = _top_memory_processes(limit=top_processes)
    used_pct = round((used_b / total_b) * 100.0, 2) if total_b > 0 else 0.0

    if swap_used >= 4 * (1024**3):
        recommendations.append(
            f"Swap is using {swap_used / (1024**3):.1f} GiB; close idle memory-heavy apps "
            "or restart to reclaim VM space safely."
        )
    if os_update_snaps:
        recommendations.append(
            f"Detected {len(os_update_snaps)} staged macOS update snapshot(s) "
            "(SIP-protected); install the pending macOS update/reboot to clear them."
        )
    if tm_snaps:
        recommendations.append(
            f"Detected {len(tm_snaps)} Time Machine local snapshot(s); "
            "you can thin them with `tmutil thinlocalsnapshots` if free space is tight."
        )
    if tcc_blocked:
        recommendations.append(
            "Grant Files & Folders / Full Disk Access so Purger can measure TCC-protected "
            f"folders ({len(tcc_blocked)} skipped)."
        )

    summary = (
        f"{used_b / (1024**3):.1f} GiB used / {total_b / (1024**3):.1f} GiB total "
        f"({used_pct}% used); swap {swap_used / (1024**3):.1f} GiB; "
        f"{len(apfs_volumes)} APFS volume(s), {len(os_update_snaps)} OS update snapshot(s), "
        f"{len(tm_snaps)} Time Machine snapshot(s)."
    )

    return SystemSpaceBreakdownResponse(
        platform_id=pid,
        container_total_bytes=total_b,
        container_used_bytes=used_b,
        container_free_bytes=free_b,
        container_used_pct=min(100.0, max(0.0, used_pct)),
        swap_total_bytes=swap_total,
        swap_used_bytes=swap_used,
        swap_free_bytes=swap_free,
        apfs_volumes=apfs_volumes,
        os_update_snapshots=os_update_snaps,
        time_machine_snapshots=tm_snaps,
        tcc_unreadable_dirs=tcc_blocked,
        top_memory_processes=top_mem,
        recommendations=recommendations,
        warnings=warnings,
        summary=summary,
    )
