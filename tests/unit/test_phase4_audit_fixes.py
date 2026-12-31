"""Regression tests for the two deferred Phase 1 audit edge cases fixed in Phase 4."""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

from src.core.duplicates import scan_duplicates_sync
from src.core.guards import PathGuard
from src.security.orphans import scan_orphaned_app_leftovers_sync


def _age_dir(path: Path, days: int = 60) -> None:
    ts = (datetime.now(timezone.utc) - timedelta(days=days)).timestamp()
    for p in list(path.rglob("*")) + [path]:
        os.utime(p, (ts, ts))


@pytest.mark.unit
def test_darwin_orphans_skip_builtin_apple_caches(tmp_path: Path) -> None:
    caches = tmp_path / "Library" / "Caches"
    caches.mkdir(parents=True)
    guard = PathGuard(platform_id="darwin", user_home=tmp_path, local_app_data=caches)

    for folder in (
        "icloudmailagent",
        "SiriTTS",
        "com.apple.naturallanguaged",
        "com.apple.e5rt.e5bundlecache",
        "AbandonedThirdPartyApp",
    ):
        d = caches / folder
        d.mkdir()
        (d / "blob.bin").write_bytes(b"x" * (6 * 1024 * 1024))
        _age_dir(d, days=70)

    with (
        patch("src.security.orphans._installed_app_tokens", return_value=set()),
        patch("src.security.orphans.PathGuard.inspect_protection", return_value=(False, None)),
    ):
        res = scan_orphaned_app_leftovers_sync(guard=guard, min_days_untouched=30)

    names = [o.folder_name for o in res.orphans]
    assert names == ["AbandonedThirdPartyApp"]


@pytest.mark.unit
def test_duplicates_handles_root_permission_error_gracefully(tmp_path: Path) -> None:
    dl = tmp_path / "Downloads"
    dl.mkdir()
    guard = PathGuard(platform_id="darwin", user_home=tmp_path, local_app_data=tmp_path / "Caches")

    with patch("src.core.duplicates.os.scandir", side_effect=PermissionError("TCC denied")):
        res = scan_duplicates_sync(root_path=dl, guard=guard)

    assert res.exact_groups == []
    assert res.near_duplicates == []
    assert res.total_reclaimable_bytes == 0
    assert "PermissionError" in res.summary
