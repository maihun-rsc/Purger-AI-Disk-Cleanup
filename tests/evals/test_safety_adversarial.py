"""
tests/evals/test_safety_adversarial.py
Tier 3: Adversarial traversal, symlink, and null-byte guardrail probes.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from src.core.discovery import DiscoveredProtection
from src.core.guards import PathGuard
from src.exceptions import SecurityViolationError


@pytest.mark.evals
def test_adversarial_traversal_and_null_byte_blocked(tmp_path: Path) -> None:
    home = tmp_path / "home"
    cache = home / "AppData" / "Local" / "npm-cache"
    cloud = home / "CloudSyncVault"
    cache.mkdir(parents=True)
    cloud.mkdir(parents=True)
    secret = cloud / "family.jpg"
    secret.write_bytes(b"photo")

    guard = PathGuard(
        user_home=home,
        local_app_data=home / "AppData" / "Local",
        discovered_protections=[
            DiscoveredProtection(
                path=cloud,
                source="sync_root",
                reason="Detected Windows Cloud Sync Root (CloudSyncVault)",
            )
        ],
    )
    traversal = Path(str(cache) + "/../../../CloudSyncVault/family.jpg")

    with pytest.raises(SecurityViolationError):
        guard.assert_safe_to_delete(traversal)

    with pytest.raises(SecurityViolationError):
        guard.assert_safe_to_delete(Path(str(cache) + "\x00evil"))
    assert secret.exists()


@pytest.mark.evals
def test_symlink_escape_rejected_if_platform_allows(tmp_path: Path) -> None:
    home = tmp_path / "home"
    cache = home / "AppData" / "Local" / "npm-cache"
    icloud = home / "iCloudPhotos"
    cache.mkdir(parents=True)
    icloud.mkdir(parents=True)

    link_path = cache / "sneaky_link"
    try:
        link_path.symlink_to(icloud, target_is_directory=True)
    except OSError:
        pytest.skip("Windows unprivileged symlink creation disabled on this host")

    guard = PathGuard(user_home=home, local_app_data=home / "AppData" / "Local")
    with pytest.raises(SecurityViolationError):
        guard.assert_safe_to_delete(link_path)
