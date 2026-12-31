"""Phase 4 unit tests for offline Cybershield (mixing pytest and stdlib unittest.TestCase)."""

from __future__ import annotations

import json
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest

from src.core.guards import PathGuard
from src.exceptions import SecurityViolationError
from src.models.contracts import PersistenceItem
from src.security.cybershield import (
    audit_browser_extensions_sync,
    audit_firewall_and_defenses,
    detect_persistence_drift,
    inspect_archive_safety,
    triage_downloads_sync,
)


def _make_guard(home: Path, platform_id: str = "darwin") -> PathGuard:
    return PathGuard(
        platform_id=platform_id,  # type: ignore[arg-type]
        user_home=home,
        local_app_data=home / "Library" / "Caches" if platform_id == "darwin" else home / "cache",
    )


class TestDownloadsAndArchives(unittest.TestCase):
    def test_triage_flags_double_ext_exec_and_macro(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp).resolve()
            dl = home / "Downloads"
            dl.mkdir()
            (dl / "invoice.pdf.exe").write_bytes(b"MZFAKE")
            (dl / "installer.sh").write_bytes(b"#!/bin/sh\necho hi\n")
            (dl / "budget.xlsm").write_bytes(b"macro")
            (dl / "notes.txt").write_bytes(b"plain text")

            guard = _make_guard(home)
            risks, warnings = triage_downloads_sync(guard=guard, downloads_dir=dl)
            self.assertEqual(warnings, [])
            by_name = {r.filename: r for r in risks}
            self.assertEqual(
                set(by_name.keys()), {"invoice.pdf.exe", "installer.sh", "budget.xlsm"}
            )
            self.assertEqual(by_name["invoice.pdf.exe"].risk_level, "high")
            self.assertEqual(by_name["installer.sh"].risk_level, "medium")
            self.assertEqual(by_name["budget.xlsm"].risk_level, "medium")
            self.assertIsNotNone(by_name["invoice.pdf.exe"].sha256_prefix)

    def test_triage_handles_permission_error_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp).resolve()
            dl = home / "Downloads"
            dl.mkdir()
            guard = _make_guard(home)
            with patch("src.security.cybershield.os.scandir", side_effect=PermissionError("TCC")):
                risks, warnings = triage_downloads_sync(guard=guard, downloads_dir=dl)
            self.assertEqual(risks, [])
            self.assertTrue(any("PermissionError" in w for w in warnings))

    def test_zip_slip_and_clean_zip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp).resolve()
            guard = _make_guard(home)

            bad_zip = home / "evil.zip"
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zf.writestr("../../outside.txt", "pwn")
                zf.writestr("/etc/passwd", "root")
            report_bad = inspect_archive_safety(archive_path=bad_zip, guard=guard)
            self.assertFalse(report_bad.safe)
            self.assertEqual(report_bad.format, "zip")
            self.assertGreaterEqual(len(report_bad.findings), 2)

            good_zip = home / "clean.zip"
            with zipfile.ZipFile(good_zip, "w") as zf:
                zf.writestr("folder/hello.txt", "safe content")
            report_good = inspect_archive_safety(archive_path=good_zip, guard=guard)
            self.assertTrue(report_good.safe)
            self.assertEqual(report_good.findings, [])

    def test_tar_symlink_escape_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp).resolve()
            guard = _make_guard(home)
            bad_tar = home / "escape.tar"
            with tarfile.open(bad_tar, "w") as tf:
                info = tarfile.TarInfo("link_to_etc")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/shadow"
                tf.addfile(info)
            report = inspect_archive_safety(archive_path=bad_tar, guard=guard)
            self.assertFalse(report.safe)
            self.assertTrue(any("symlink" in f.lower() for f in report.findings))

    def test_archive_blocks_outside_home(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp).resolve() / "user"
            home.mkdir()
            outside = Path(tmp).resolve() / "outside.zip"
            with zipfile.ZipFile(outside, "w") as zf:
                zf.writestr("a.txt", "x")
            guard = _make_guard(home)
            with self.assertRaises(SecurityViolationError):
                inspect_archive_safety(archive_path=outside, guard=guard)


class TestFirewallStatusCrossOS(unittest.TestCase):
    def test_darwin_firewall_gatekeeper_sip(self) -> None:
        def fake_cmd(args: list[str], *, timeout: int = 8) -> tuple[int, str]:
            joined = " ".join(args)
            if "socketfilterfw" in joined:
                return 0, "Firewall is enabled. (State = 1)"
            if "spctl" in joined:
                return 0, "assessments enabled"
            if "csrutil" in joined:
                return 0, "System Integrity Protection status: enabled."
            return 1, "unknown"

        with (
            patch("src.security.cybershield.Path.is_file", return_value=True),
            patch("src.security.cybershield.shutil.which", side_effect=lambda x: f"/usr/bin/{x}"),
            patch("src.security.cybershield._run_cmd_text", side_effect=fake_cmd),
        ):
            items = audit_firewall_and_defenses(platform_id="darwin")
        self.assertEqual(len(items), 3)
        self.assertTrue(all(i.status == "enabled" for i in items))

    def test_windows_firewall_and_defender(self) -> None:
        def fake_cmd(args: list[str], *, timeout: int = 8) -> tuple[int, str]:
            joined = " ".join(args)
            if "Get-NetFirewallProfile" in joined:
                return 0, '[{"Name":"Domain","Enabled":true},{"Name":"Private","Enabled":true}]'
            if "Get-MpComputerStatus" in joined:
                return 0, "True"
            return 1, ""

        with (
            patch("src.security.cybershield.shutil.which", return_value="pwsh"),
            patch("src.security.cybershield._run_cmd_text", side_effect=fake_cmd),
        ):
            items = audit_firewall_and_defenses(platform_id="windows")
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0].status, "enabled")
        self.assertEqual(items[1].status, "enabled")

    def test_linux_ufw_disabled(self) -> None:
        with (
            patch(
                "src.security.cybershield.shutil.which",
                side_effect=lambda x: "/usr/sbin/ufw" if x == "ufw" else None,
            ),
            patch("src.security.cybershield._run_cmd_text", return_value=(0, "Status: inactive")),
        ):
            items = audit_firewall_and_defenses(platform_id="linux")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].status, "disabled")


@pytest.mark.unit
def test_browser_extension_permission_audit(tmp_path: Path) -> None:
    guard = _make_guard(tmp_path)
    ext_root = tmp_path / "Extensions"
    risky_dir = ext_root / "ext_high" / "1.0.0"
    safe_dir = ext_root / "ext_low" / "2.0.0"
    risky_dir.mkdir(parents=True)
    safe_dir.mkdir(parents=True)

    (risky_dir / "manifest.json").write_text(
        json.dumps(
            {
                "name": "Sus Helper",
                "version": "1.0.0",
                "permissions": ["cookies", "history"],
                "host_permissions": ["<all_urls>"],
            }
        ),
        encoding="utf-8",
    )
    (safe_dir / "manifest.json").write_text(
        json.dumps({"name": "Clock", "version": "2.0.0", "permissions": ["storage"]}),
        encoding="utf-8",
    )

    items, warns = audit_browser_extensions_sync(guard=guard, roots=[("Chrome", ext_root)])
    assert warns == []
    assert [i.name for i in items] == ["Sus Helper", "Clock"]
    assert items[0].risk_level == "high"
    assert "<all_urls>" in items[0].high_risk_permissions
    assert items[1].risk_level == "low"


@pytest.mark.unit
def test_persistence_drift_detects_all_changes() -> None:
    base = PersistenceItem(
        id="keep",
        platform_id="darwin",
        scope="user",
        kind="launchd",
        name="keep",
        command="/usr/bin/a",
        location="/tmp/keep.plist",
        target_exists=True,
        risk_level="info",
        can_disable=True,
    )
    mod = base.model_copy(update={"id": "mod", "name": "mod"})
    esc = base.model_copy(update={"id": "esc", "name": "esc"})
    gone = base.model_copy(update={"id": "gone", "name": "gone"})

    current = [
        base,
        mod.model_copy(update={"command": "/usr/bin/b"}),
        esc.model_copy(update={"risk_level": "high"}),
        base.model_copy(update={"id": "new", "name": "new", "risk_level": "warning"}),
    ]
    drift = detect_persistence_drift(previous=[base, mod, esc, gone], current=current)
    by_id = {d.item_id: d.change for d in drift}
    assert by_id == {
        "mod": "modified",
        "esc": "risk_elevated",
        "new": "added",
        "gone": "removed",
    }
