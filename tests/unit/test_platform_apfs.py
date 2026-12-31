"""
tests/unit/test_platform_apfs.py
Unit tests for macOS APFS container-accurate drive reporting, internal mount filtering,
container deduplication, and Windows/Linux drive reporting preservation.
"""

from __future__ import annotations

from collections import namedtuple
from pathlib import PureWindowsPath

import pytest

from src.core import platform as platform_mod
from src.models.contracts import DriveStat

FakePartition = namedtuple("FakePartition", ["device", "mountpoint", "fstype", "opts"])
FakeUsage = namedtuple("FakeUsage", ["total", "used", "free", "percent"])

CONTAINER_TOTAL = 245_054_767_104
CONTAINER_FREE = 144_972_099_584
CONTAINER_USED_EXPECTED = CONTAINER_TOTAL - CONTAINER_FREE  # 100_082_667_520
CONTAINER_PCT_EXPECTED = round((CONTAINER_USED_EXPECTED / CONTAINER_TOTAL) * 100.0, 2)  # 40.84


def _assert_valid_drive_stat(stat: DriveStat) -> None:
    assert isinstance(stat, DriveStat)
    assert set(DriveStat.model_fields.keys()) == {
        "drive",
        "total_bytes",
        "used_bytes",
        "free_bytes",
        "used_pct",
    }
    assert stat.total_bytes >= 0
    assert stat.used_bytes >= 0
    assert stat.free_bytes >= 0
    assert 0.0 <= stat.used_pct <= 100.0


def _macos_apfs_partitions(*, data_first: bool = False) -> list[FakePartition]:
    root_part = FakePartition("/dev/disk3s1s1", "/", "apfs", "ro,local,rootfs,dovolfs")
    data_part = FakePartition("/dev/disk3s5", "/System/Volumes/Data", "APFS", "rw,local,dovolfs")
    pair = [data_part, root_part] if data_first else [root_part, data_part]
    internal = [
        FakePartition("/dev/disk3s2", "/System/Volumes/Preboot", "apfs", "rw"),
        FakePartition("/dev/disk3s6", "/System/Volumes/VM", "apfs", "rw"),
        FakePartition("/dev/disk3s4", "/System/Volumes/Update", "apfs", "rw"),
        FakePartition("/dev/disk3s1", "/System/Volumes/Update/mnt1", "apfs", "rw"),
        FakePartition("/dev/disk2s1", "/System/Volumes/Update/SFR/mnt1", "apfs", "rw"),
        FakePartition("/dev/disk1s1", "/System/Volumes/xarts", "apfs", "rw"),
        FakePartition("/dev/disk1s2", "/System/Volumes/iSCPreboot", "apfs", "rw"),
        FakePartition("/dev/disk1s3", "/System/Volumes/Hardware", "apfs", "rw"),
        FakePartition("/dev/disk3s3", "/System/Volumes/Recovery", "apfs", "rw"),
        FakePartition("/dev/disk1s4", "/System/Volumes/FieldService", "apfs", "rw"),
        FakePartition("/dev/disk1s5", "/System/Volumes", "apfs", "rw"),
        FakePartition("devfs", "/dev", "devfs", "rw"),
    ]
    return pair + internal


@pytest.mark.unit
@pytest.mark.parametrize("data_first", [False, True])
def test_macos_apfs_collapses_root_and_filters_internal_mounts(
    monkeypatch: pytest.MonkeyPatch,
    data_first: bool,
) -> None:
    parts = _macos_apfs_partitions(data_first=data_first)
    usage_by_mount = {
        "/": FakeUsage(CONTAINER_TOTAL, 18_064_302_080, CONTAINER_FREE, 11.1),
        "/System/Volumes/Data": FakeUsage(CONTAINER_TOTAL, 48_564_035_584, CONTAINER_FREE, 25.1),
    }

    monkeypatch.setattr(platform_mod, "current_platform", lambda raw=None: "darwin")
    monkeypatch.setattr(platform_mod.psutil, "disk_partitions", lambda all=False: parts)
    monkeypatch.setattr(
        platform_mod.psutil,
        "disk_usage",
        lambda mount: usage_by_mount[mount],
    )

    drives = platform_mod.get_mounted_drives()
    assert len(drives) == 1
    root = drives[0]
    _assert_valid_drive_stat(root)
    assert root.drive == "/"
    assert root.total_bytes == CONTAINER_TOTAL
    assert root.free_bytes == CONTAINER_FREE
    assert root.used_bytes == CONTAINER_USED_EXPECTED
    assert root.used_pct == CONTAINER_PCT_EXPECTED


@pytest.mark.unit
def test_macos_apfs_synthetic_container_fallback_key(monkeypatch: pytest.MonkeyPatch) -> None:
    parts = [
        FakePartition("apfs-data-vol", "/System/Volumes/Data", "apfs", "rw"),
        FakePartition("apfs-sys-snap", "/", "apfs", "ro"),
    ]
    usage_by_mount = {
        "/": FakeUsage(CONTAINER_TOTAL, 18_000_000_000, CONTAINER_FREE, 10.0),
        "/System/Volumes/Data": FakeUsage(CONTAINER_TOTAL, 50_000_000_000, CONTAINER_FREE, 30.0),
    }

    monkeypatch.setattr(platform_mod, "current_platform", lambda raw=None: "darwin")
    monkeypatch.setattr(platform_mod.psutil, "disk_partitions", lambda all=False: parts)
    monkeypatch.setattr(platform_mod.psutil, "disk_usage", lambda mount: usage_by_mount[mount])

    drives = platform_mod.get_mounted_drives()
    assert len(drives) == 1
    assert drives[0].drive == "/"
    assert drives[0].used_bytes == CONTAINER_USED_EXPECTED


@pytest.mark.unit
def test_macos_apfs_preserves_data_volume_when_root_absent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parts = [
        FakePartition("/dev/disk3s5", "/System/Volumes/Data", "apfs", "rw"),
        FakePartition("/dev/disk3s2", "/System/Volumes/Preboot", "apfs", "rw"),
    ]
    usage_by_mount = {
        "/System/Volumes/Data": FakeUsage(CONTAINER_TOTAL, 48_564_035_584, CONTAINER_FREE, 25.1),
    }

    monkeypatch.setattr(platform_mod, "current_platform", lambda raw=None: "darwin")
    monkeypatch.setattr(platform_mod.psutil, "disk_partitions", lambda all=False: parts)
    monkeypatch.setattr(platform_mod.psutil, "disk_usage", lambda mount: usage_by_mount[mount])

    drives = platform_mod.get_mounted_drives()
    assert len(drives) == 1
    assert drives[0].drive == "/System/Volumes/Data"
    assert drives[0].used_bytes == CONTAINER_USED_EXPECTED
    assert drives[0].used_pct == CONTAINER_PCT_EXPECTED


@pytest.mark.unit
def test_macos_apfs_preserves_external_volumes_and_clamps_anomalous_free(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ext_total = 1_000_000_000_000
    ext_free = 400_000_000_000
    parts = [
        FakePartition("/dev/disk3s1s1", "/", "apfs", "ro"),
        FakePartition("/dev/disk3s5", "/System/Volumes/Data", "apfs", "rw"),
        FakePartition("/dev/disk4s1", "/Volumes/Backup", "apfs", "rw"),
        FakePartition("/dev/disk5s1", "/Volumes/Anomaly", "apfs", "rw"),
    ]
    usage_by_mount = {
        "/": FakeUsage(CONTAINER_TOTAL, 18_000_000_000, CONTAINER_FREE, 10.0),
        "/System/Volumes/Data": FakeUsage(CONTAINER_TOTAL, 48_000_000_000, CONTAINER_FREE, 25.0),
        "/Volumes/Backup": FakeUsage(ext_total, 590_000_000_000, ext_free, 59.0),
        "/Volumes/Anomaly": FakeUsage(1000, 100, 1200, 10.0),
    }

    monkeypatch.setattr(platform_mod, "current_platform", lambda raw=None: "darwin")
    monkeypatch.setattr(platform_mod.psutil, "disk_partitions", lambda all=False: parts)
    monkeypatch.setattr(platform_mod.psutil, "disk_usage", lambda mount: usage_by_mount[mount])

    drives = platform_mod.get_mounted_drives()
    by_mount = {d.drive: d for d in drives}
    assert list(by_mount.keys()) == ["/", "/Volumes/Backup", "/Volumes/Anomaly"]
    for stat in drives:
        _assert_valid_drive_stat(stat)

    assert by_mount["/"].used_bytes == CONTAINER_USED_EXPECTED
    assert by_mount["/Volumes/Backup"].used_bytes == ext_total - ext_free
    assert by_mount["/Volumes/Backup"].used_pct == 60.0
    assert by_mount["/Volumes/Anomaly"].used_bytes == 0
    assert by_mount["/Volumes/Anomaly"].used_pct == 0.0


@pytest.mark.unit
def test_macos_fallback_root_uses_container_accurate_formula(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_mounts: list[str] = []

    def fake_disk_usage(mount: str) -> FakeUsage:
        seen_mounts.append(mount)
        return FakeUsage(CONTAINER_TOTAL, 18_000_000_000, CONTAINER_FREE, 10.0)

    monkeypatch.setattr(platform_mod, "current_platform", lambda raw=None: "darwin")
    monkeypatch.setattr(platform_mod.psutil, "disk_partitions", lambda all=False: [])
    monkeypatch.setattr(platform_mod.psutil, "disk_usage", fake_disk_usage)

    drives = platform_mod.get_mounted_drives()
    assert seen_mounts == ["/"]
    assert len(drives) == 1
    assert drives[0].drive == "/"
    assert drives[0].used_bytes == CONTAINER_USED_EXPECTED
    assert drives[0].used_pct == CONTAINER_PCT_EXPECTED


@pytest.mark.unit
def test_windows_fallback_preserves_home_anchor(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeWinHome:
        def resolve(self) -> PureWindowsPath:
            return PureWindowsPath("D:\\Users\\runner")

    seen_mounts: list[str] = []

    def fake_disk_usage(mount: str) -> FakeUsage:
        seen_mounts.append(mount)
        return FakeUsage(500_000_000_000, 320_000_000_000, 170_000_000_000, 64.0)

    monkeypatch.setattr(platform_mod, "current_platform", lambda raw=None: "windows")
    monkeypatch.setattr(platform_mod.psutil, "disk_partitions", lambda all=False: [])
    monkeypatch.setattr(platform_mod.psutil, "disk_usage", fake_disk_usage)
    monkeypatch.setattr(platform_mod.Path, "home", classmethod(lambda cls: _FakeWinHome()))

    drives = platform_mod.get_mounted_drives()
    assert seen_mounts == ["D:\\"]
    assert len(drives) == 1
    assert drives[0].drive == "D:\\"
    assert drives[0].used_bytes == 320_000_000_000
    assert drives[0].used_pct == 64.0
    _assert_valid_drive_stat(drives[0])


@pytest.mark.unit
def test_windows_drive_reporting_preserved(monkeypatch: pytest.MonkeyPatch) -> None:
    parts = [
        FakePartition("C:\\", "C:\\", "NTFS", "rw,fixed"),
        FakePartition("D:\\", "D:\\", "NTFS", "rw,fixed"),
    ]
    usage_by_mount = {
        "C:\\": FakeUsage(500_000_000_000, 320_000_000_000, 170_000_000_000, 64.0),
        "D:\\": FakeUsage(1_000_000_000_000, 250_000_000_000, 740_000_000_000, 25.0),
    }

    monkeypatch.setattr(platform_mod, "current_platform", lambda raw=None: "windows")
    monkeypatch.setattr(platform_mod.psutil, "disk_partitions", lambda all=False: parts)
    monkeypatch.setattr(platform_mod.psutil, "disk_usage", lambda mount: usage_by_mount[mount])

    drives = platform_mod.get_mounted_drives()
    assert len(drives) == 2
    by_mount = {d.drive: d for d in drives}
    assert by_mount["C:\\"].used_bytes == 320_000_000_000
    assert by_mount["C:\\"].used_pct == 64.0
    assert by_mount["D:\\"].used_bytes == 250_000_000_000
    assert by_mount["D:\\"].used_pct == 25.0
    for stat in drives:
        _assert_valid_drive_stat(stat)


@pytest.mark.unit
def test_linux_drive_reporting_and_filtering_preserved(monkeypatch: pytest.MonkeyPatch) -> None:
    parts = [
        FakePartition("/dev/nvme0n1p2", "/", "ext4", "rw"),
        FakePartition("/dev/nvme0n1p3", "/home", "xfs", "rw"),
        FakePartition("tmpfs", "/run/user/1000", "tmpfs", "rw"),
        FakePartition("/dev/loop0", "/snap/core22/100", "squashfs", "ro"),
        FakePartition("/dev/loop1", "/snap/firefox/200", "ext4", "ro"),
    ]
    usage_by_mount = {
        "/": FakeUsage(200_000_000_000, 80_000_000_000, 110_000_000_000, 40.0),
        "/home": FakeUsage(800_000_000_000, 200_000_000_000, 580_000_000_000, 25.0),
    }

    monkeypatch.setattr(platform_mod, "current_platform", lambda raw=None: "linux")
    monkeypatch.setattr(platform_mod.psutil, "disk_partitions", lambda all=False: parts)
    monkeypatch.setattr(platform_mod.psutil, "disk_usage", lambda mount: usage_by_mount[mount])

    drives = platform_mod.get_mounted_drives()
    assert [d.drive for d in drives] == ["/", "/home"]
    assert drives[0].used_bytes == 80_000_000_000
    assert drives[0].used_pct == 40.0
    assert drives[1].used_bytes == 200_000_000_000
    assert drives[1].used_pct == 25.0
    for stat in drives:
        _assert_valid_drive_stat(stat)
