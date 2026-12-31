"""Phase 4 unit tests for APFS/system-space breakdown (mixing pytest and unittest.TestCase)."""

from __future__ import annotations

import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from src.core.guards import PathGuard
from src.core.system_space import (
    get_system_space_breakdown,
    parse_diskutil_apfs_list,
    parse_tmutil_snapshots,
)
from src.models.contracts import DriveStat

_SAMPLE_APFS = """
APFS Containers (1 found)
|
+-- Container disk3 088000E2-0EBB-4D8A-8186-78F8A75C5462
    ====================================================
    APFS Container Reference:     disk3
    Size (Capacity Ceiling):      245054767104 B (245.1 GB)
    Capacity In Use By Volumes:   109334056960 B (109.3 GB) (44.6% used)
    Capacity Not Allocated:       135720710144 B (135.7 GB) (55.4% free)
    |
    +-> Volume disk3s1 11111111-1111-1111-1111-111111111111
    |   ---------------------------------------------------
    |   APFS Volume Disk (Role):   disk3s1 (System)
    |   Name:                      Macintosh HD (Case-insensitive)
    |   Mount Point:               /System/Volumes/Update/mnt1
    |   Capacity Consumed:         18064302080 B (18.1 GB)
    |
    +-> Volume disk3s5 22222222-2222-2222-2222-222222222222
    |   ---------------------------------------------------
    |   APFS Volume Disk (Role):   disk3s5 (Data)
    |   Name:                      Data (Case-insensitive)
    |   Mount Point:               /System/Volumes/Data
    |   Capacity Consumed:         51314696192 B (51.3 GB)
    |
    +-> Volume disk3s6 33333333-3333-3333-3333-333333333333
        ---------------------------------------------------
        APFS Volume Disk (Role):   disk3s6 (VM)
        Name:                      VM (Case-insensitive)
        Mount Point:               /System/Volumes/VM
        Capacity Consumed:         19327381504 B (19.3 GB)
"""

_SAMPLE_TMUTIL = """
Snapshots for volume group containing disk /:
com.apple.os.update-MSUPrepareUpdate
com.apple.os.update-76FA018591E79E8D
com.apple.TimeMachine.2026-12-30-120000.local
"""


class TestAPFSAndSnapshotParsing(unittest.TestCase):
    def test_parse_diskutil_apfs_list(self) -> None:
        total, used, free, vols = parse_diskutil_apfs_list(_SAMPLE_APFS)
        self.assertEqual(total, 245054767104)
        self.assertEqual(used, 109334056960)
        self.assertEqual(free, 135720710144)
        self.assertEqual(len(vols), 3)
        self.assertEqual(vols[0].role, "Data")
        self.assertEqual(vols[1].role, "VM")
        self.assertEqual(vols[2].role, "System")

    def test_parse_tmutil_splits_os_update_and_time_machine(self) -> None:
        os_snaps, tm_snaps = parse_tmutil_snapshots(_SAMPLE_TMUTIL)
        self.assertEqual(len(os_snaps), 2)
        self.assertEqual(tm_snaps, ["com.apple.TimeMachine.2026-12-30-120000.local"])


@pytest.mark.unit
@pytest.mark.parametrize("plat", ["windows", "linux"])
def test_system_space_non_darwin_uses_drives_and_swap(tmp_path: Path, plat: str) -> None:
    fake_drive = DriveStat(
        drive="C:\\" if plat == "windows" else "/",
        total_bytes=500_000_000_000,
        used_bytes=200_000_000_000,
        free_bytes=300_000_000_000,
        used_pct=40.0,
    )
    fake_swap = MagicMock(total=8 * 1024**3, used=5 * 1024**3, free=3 * 1024**3)
    guard = PathGuard(
        platform_id=plat,  # type: ignore[arg-type]
        user_home=tmp_path,
        local_app_data=tmp_path / "cache",
    )
    with (
        patch("src.core.system_space.get_mounted_drives", return_value=[fake_drive]),
        patch("src.core.system_space.psutil.swap_memory", return_value=fake_swap),
    ):
        report = get_system_space_breakdown(platform_id=plat, guard=guard, top_processes=3)  # type: ignore[arg-type]
    assert report.platform_id == plat
    assert report.container_total_bytes == 500_000_000_000
    assert report.container_used_pct == 40.0
    assert report.apfs_volumes == []
    assert any("Swap" in r for r in report.recommendations)
