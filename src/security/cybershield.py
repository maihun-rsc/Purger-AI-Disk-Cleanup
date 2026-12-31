"""
Offline Cybershield & Security Automation Suite (read-only / alert-only).
Provides:
  - Downloads risk triage (double extensions, executables/scripts, macro docs)
  - Archive zip-slip & zip-bomb pre-scan (never extracts)
  - OS-native firewall / Gatekeeper / SIP / Defender status surfacing
  - Browser extension permission audit (metadata-only manifest.json)
  - Persistence baseline-vs-current drift detection
Never auto-deletes files, never uploads data, and never reads file contents into LLM prompts.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tarfile
import zipfile
from pathlib import Path, PurePosixPath, PureWindowsPath

from src.core.guards import PathGuard, is_reparse_or_symlink
from src.core.platform import PlatformId, current_platform
from src.exceptions import NotFoundError, SecurityViolationError, ValidationDomainError
from src.models.contracts import (
    ArchiveSafetyReport,
    BrowserExtensionRiskItem,
    CybershieldAuditResponse,
    DefenseStatusItem,
    DownloadRiskItem,
    PersistenceDriftItem,
    PersistenceItem,
)
from src.security.persistence import audit_persistence_sync

_EXEC_SUFFIXES = frozenset(
    {
        ".exe",
        ".msi",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".scr",
        ".com",
        ".pif",
        ".dmg",
        ".pkg",
        ".command",
        ".appimage",
        ".sh",
    }
)
_DECOY_FIRST_SUFFIXES = frozenset(
    {
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".txt",
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".mp4",
        ".zip",
    }
)
_MACRO_SUFFIXES = frozenset({".docm", ".xlsm", ".pptm", ".dotm", ".xltm"})
_HIGH_RISK_EXT_PERMS = frozenset(
    {
        "<all_urls>",
        "webRequestBlocking",
        "cookies",
        "history",
        "debugger",
        "clipboardRead",
        "proxy",
        "nativeMessaging",
        "declarativeNetRequest",
        "management",
        "*://*/*",
        "http://*/*",
        "https://*/*",
    }
)


def _sha256_prefix(path: Path, *, max_bytes: int = 16 * 1024 * 1024) -> str | None:
    try:
        st = path.stat()
        if st.st_size > max_bytes:
            return None
        h = hashlib.sha256()
        with path.open("rb") as fh:
            while chunk := fh.read(65536):
                h.update(chunk)
        return h.hexdigest()[:16]
    except OSError:
        return None


def triage_downloads_sync(
    *,
    guard: PathGuard,
    downloads_dir: Path | None = None,
    max_entries: int = 500,
) -> tuple[list[DownloadRiskItem], list[str]]:
    """Inspect Downloads shallowly for risky file types without modifying or executing them."""
    target_dir = (downloads_dir or (guard.user_home / "Downloads")).resolve()
    warnings: list[str] = []
    risks: list[DownloadRiskItem] = []

    if not target_dir.exists() or not target_dir.is_dir():
        return [], [f"Downloads directory not found: {target_dir}"]

    seen = 0
    try:
        with os.scandir(target_dir) as it:
            for entry in it:
                if seen >= max_entries:
                    break
                seen += 1
                p = Path(entry.path)
                if is_reparse_or_symlink(p) or not entry.is_file(follow_symlinks=False):
                    continue
                name = entry.name
                suffixes = [s.lower() for s in Path(name).suffixes]
                if not suffixes:
                    continue
                last = suffixes[-1]
                prev = suffixes[-2] if len(suffixes) >= 2 else ""
                reasons: list[str] = []
                level: str = "low"

                if prev in _DECOY_FIRST_SUFFIXES and last in _EXEC_SUFFIXES:
                    reasons.append(f"Suspicious double extension ({prev}{last}).")
                    level = "high"
                elif last in _EXEC_SUFFIXES:
                    reasons.append(f"Executable or installer script ({last}).")
                    level = "medium"
                elif last in _MACRO_SUFFIXES:
                    reasons.append(f"Macro-enabled Office document ({last}).")
                    level = "medium"

                if not reasons:
                    continue
                try:
                    sz = int(entry.stat(follow_symlinks=False).st_size)
                except OSError:
                    continue
                typed_level: str = level
                risks.append(
                    DownloadRiskItem(
                        path=str(p.resolve()),
                        filename=name,
                        size_bytes=sz,
                        sha256_prefix=_sha256_prefix(p),
                        risk_level=typed_level,
                        reasons=reasons,
                    )
                )
    except PermissionError:
        warnings.append(
            f"Skipped unreadable directory '{target_dir}': PermissionError (grant TCC access)."
        )
    except OSError as exc:
        warnings.append(f"Unable to scan '{target_dir}': {type(exc).__name__}")

    order = {"high": 0, "medium": 1, "low": 2}
    risks.sort(key=lambda r: (order.get(r.risk_level, 9), -r.size_bytes))
    return risks, warnings


def _is_unsafe_member_name(name: str) -> str | None:
    if "\x00" in name:
        return "Member path contains null byte."
    posix = PurePosixPath(name)
    win = PureWindowsPath(name)
    if posix.is_absolute() or win.is_absolute() or name.startswith(("/", "\\")):
        return f"Absolute path in archive member: {name}"
    if ".." in posix.parts or ".." in win.parts:
        return f"Path traversal ('..') in archive member: {name}"
    if win.drive:
        return f"Drive-qualified path in archive member: {name}"
    return None


def inspect_archive_safety(
    *,
    archive_path: Path,
    guard: PathGuard,
    max_ratio: float = 100.0,
    max_uncompressed_bytes: int = 500 * 1024 * 1024,
    max_entries: int = 10_000,
) -> ArchiveSafetyReport:
    """
    Inspect archive headers (.zip, .tar, .tar.gz, .tgz) for zip-slip path traversal,
    symlink/device escapes, and compression-ratio bombs without extracting anything.
    """
    if "\x00" in str(archive_path):
        raise ValidationDomainError("Invalid null byte in archive path.", error_code="INVALID_PATH")
    resolved = archive_path.resolve()
    if is_reparse_or_symlink(archive_path):
        raise SecurityViolationError(
            "Archive inspection refuses symlinks/reparse points.",
            error_code="ARCHIVE_SYMLINK_BLOCKED",
        )
    if not resolved.is_relative_to(guard.user_home):
        raise SecurityViolationError(
            "Archive inspection is restricted inside user home.",
            error_code="OUTSIDE_HOME_BLOCKED",
        )
    if not resolved.is_file():
        raise NotFoundError(f"Archive not found: {resolved}", error_code="FILE_NOT_FOUND")

    compressed_bytes = int(resolved.stat().st_size)
    findings: list[str] = []
    warnings: list[str] = []
    uncompressed_bytes = 0
    entry_count = 0
    fmt: str = "unknown"

    try:
        if zipfile.is_zipfile(resolved):
            fmt = "zip"
            with zipfile.ZipFile(resolved, "r") as zf:
                infos = zf.infolist()
                entry_count = len(infos)
                if entry_count > max_entries:
                    findings.append(f"Archive contains {entry_count} entries (> {max_entries}).")
                for info in infos:
                    uncompressed_bytes += max(0, int(info.file_size))
                    bad = _is_unsafe_member_name(info.filename)
                    if bad:
                        findings.append(bad)
        elif tarfile.is_tarfile(resolved):
            fmt = "tar"
            with tarfile.open(resolved, "r:*") as tf:
                members = tf.getmembers()
                entry_count = len(members)
                if entry_count > max_entries:
                    findings.append(f"Archive contains {entry_count} entries (> {max_entries}).")
                for m in members:
                    uncompressed_bytes += max(0, int(m.size))
                    bad = _is_unsafe_member_name(m.name)
                    if bad:
                        findings.append(bad)
                    if m.issym() or m.islnk():
                        findings.append(
                            f"Archive symlink/hardlink member: {m.name} -> {m.linkname}"
                        )
                    if m.isdev() or m.isfifo():
                        findings.append(f"Archive special device/FIFO member: {m.name}")
        else:
            warnings.append("Unsupported or unrecognized archive format.")
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        warnings.append(f"Failed to read archive headers: {type(exc).__name__}")

    ratio = (
        round(uncompressed_bytes / compressed_bytes, 2)
        if compressed_bytes > 0 and uncompressed_bytes > 0
        else 0.0
    )
    if uncompressed_bytes > max_uncompressed_bytes:
        findings.append(
            f"Uncompressed size {uncompressed_bytes} B exceeds limit {max_uncompressed_bytes} B."
        )
    if ratio > max_ratio and uncompressed_bytes > 10 * 1024 * 1024:
        findings.append(f"Suspicious compression ratio {ratio}x (> {max_ratio}x).")

    is_safe = fmt in {"zip", "tar"} and not findings and not warnings
    summary = (
        f"Archive '{resolved.name}' ({fmt}): {'SAFE' if is_safe else 'REVIEW REQUIRED'} "
        f"— {entry_count} entries, ratio {ratio}x, {len(findings)} finding(s)."
    )
    return ArchiveSafetyReport(
        archive_path=str(resolved),
        format=fmt,
        safe=is_safe,
        entry_count=entry_count,
        compressed_bytes=compressed_bytes,
        uncompressed_bytes=uncompressed_bytes,
        compression_ratio=ratio,
        findings=findings[:50],
        warnings=warnings,
        summary=summary,
    )


def _run_cmd_text(args: list[str], *, timeout: int = 8) -> tuple[int, str]:
    try:
        res = subprocess.run(  # noqa: S603
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return res.returncode, (res.stdout + "\n" + res.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return -1, type(exc).__name__


def audit_firewall_and_defenses(
    *, platform_id: PlatformId | None = None
) -> list[DefenseStatusItem]:
    """Read-only surface of OS-native firewall and endpoint-protection states."""
    pid = platform_id or current_platform()
    items: list[DefenseStatusItem] = []

    if pid == "darwin":
        fw_bin = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        if Path(fw_bin).is_file():
            rc, out = _run_cmd_text([fw_bin, "--getglobalstate"])
            low = out.lower()
            if rc == 0 and "enabled" in low:
                items.append(
                    DefenseStatusItem(
                        component="macOS Application Firewall", status="enabled", detail=out
                    )
                )
            elif rc == 0 and "disabled" in low:
                items.append(
                    DefenseStatusItem(
                        component="macOS Application Firewall", status="disabled", detail=out
                    )
                )
            else:
                items.append(
                    DefenseStatusItem(
                        component="macOS Application Firewall", status="unknown", detail=out
                    )
                )
        else:
            items.append(
                DefenseStatusItem(
                    component="macOS Application Firewall",
                    status="unavailable",
                    detail="socketfilterfw not found.",
                )
            )

        spctl = shutil.which("spctl")
        if spctl:
            rc, out = _run_cmd_text([spctl, "--status"])
            low = out.lower()
            st = (
                "enabled"
                if "assessments enabled" in low
                else ("disabled" if "disabled" in low else "unknown")
            )
            items.append(DefenseStatusItem(component="Gatekeeper", status=st, detail=out))

        csrutil = shutil.which("csrutil")
        if csrutil:
            rc, out = _run_cmd_text([csrutil, "status"])
            low = out.lower()
            st = "enabled" if "enabled" in low else ("disabled" if "disabled" in low else "unknown")
            items.append(
                DefenseStatusItem(
                    component="System Integrity Protection (SIP)", status=st, detail=out
                )
            )
        return items

    if pid == "windows":
        pwsh = shutil.which("powershell") or shutil.which("pwsh")
        if not pwsh:
            return [
                DefenseStatusItem(
                    component="Windows Firewall / Defender",
                    status="unavailable",
                    detail="PowerShell not found.",
                )
            ]
        rc, out = _run_cmd_text(
            [
                pwsh,
                "-NoProfile",
                "-Command",
                "Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress",
            ]
        )
        if rc == 0 and out:
            low = out.lower()
            status = (
                "enabled"
                if "true" in low and "false" not in low
                else ("disabled" if "false" in low else "unknown")
            )
            items.append(DefenseStatusItem(component="Windows Firewall", status=status, detail=out))
        else:
            items.append(
                DefenseStatusItem(
                    component="Windows Firewall",
                    status="unknown",
                    detail=out or "Unable to query firewall profiles.",
                )
            )
        rc_d, out_d = _run_cmd_text(
            [
                pwsh,
                "-NoProfile",
                "-Command",
                "(Get-MpComputerStatus).RealTimeProtectionEnabled",
            ]
        )
        low_d = out_d.lower()
        st_d = "enabled" if "true" in low_d else ("disabled" if "false" in low_d else "unknown")
        items.append(
            DefenseStatusItem(
                component="Microsoft Defender Real-Time Protection",
                status=st_d,
                detail=out_d or "Unavailable",
            )
        )
        return items

    # Linux
    ufw = shutil.which("ufw")
    if ufw:
        rc, out = _run_cmd_text([ufw, "status"])
        low = out.lower()
        st = (
            "enabled"
            if "status: active" in low
            else ("disabled" if "status: inactive" in low else "unknown")
        )
        items.append(DefenseStatusItem(component="UFW Firewall", status=st, detail=out))
        return items
    fwcmd = shutil.which("firewall-cmd")
    if fwcmd:
        rc, out = _run_cmd_text([fwcmd, "--state"])
        low = out.lower()
        st = "enabled" if "running" in low else ("disabled" if "not running" in low else "unknown")
        items.append(DefenseStatusItem(component="firewalld", status=st, detail=out))
        return items
    return [
        DefenseStatusItem(
            component="Linux Firewall",
            status="unavailable",
            detail="Neither ufw nor firewall-cmd detected.",
        )
    ]


def _browser_extension_roots(guard: PathGuard) -> list[tuple[str, Path]]:
    home = guard.user_home
    if guard.platform_id == "darwin":
        app_sup = home / "Library" / "Application Support"
        return [
            ("Chrome", app_sup / "Google" / "Chrome" / "Default" / "Extensions"),
            ("Brave", app_sup / "BraveSoftware" / "Brave-Browser" / "Default" / "Extensions"),
            ("Edge", app_sup / "Microsoft Edge" / "Default" / "Extensions"),
        ]
    if guard.platform_id == "windows":
        loc = guard.local_app_data
        return [
            ("Chrome", loc / "Google" / "Chrome" / "User Data" / "Default" / "Extensions"),
            (
                "Brave",
                loc / "BraveSoftware" / "Brave-Browser" / "User Data" / "Default" / "Extensions",
            ),
            ("Edge", loc / "Microsoft" / "Edge" / "User Data" / "Default" / "Extensions"),
        ]
    cfg = home / ".config"
    return [
        ("Chrome", cfg / "google-chrome" / "Default" / "Extensions"),
        ("Chromium", cfg / "chromium" / "Default" / "Extensions"),
        ("Brave", cfg / "BraveSoftware" / "Brave-Browser" / "Default" / "Extensions"),
    ]


def audit_browser_extensions_sync(
    *, guard: PathGuard, roots: list[tuple[str, Path]] | None = None
) -> tuple[list[BrowserExtensionRiskItem], list[str]]:
    """Read-only audit of Chromium extension manifest.json permissions (no browsing data read)."""
    items: list[BrowserExtensionRiskItem] = []
    warnings: list[str] = []
    scan_roots = roots if roots is not None else _browser_extension_roots(guard)

    for browser, root in scan_roots:
        if not root.is_dir():
            continue
        try:
            with os.scandir(root) as ext_it:
                for ext_entry in ext_it:
                    if not ext_entry.is_dir(follow_symlinks=False):
                        continue
                    ext_dir = Path(ext_entry.path)
                    versions = sorted(
                        (d for d in ext_dir.iterdir() if d.is_dir() and not d.is_symlink()),
                        key=lambda d: d.name,
                    )
                    if not versions:
                        continue
                    manifest = versions[-1] / "manifest.json"
                    if not manifest.is_file():
                        continue
                    try:
                        data = json.loads(manifest.read_text(encoding="utf-8", errors="replace"))
                    except (OSError, ValueError):
                        continue
                    if not isinstance(data, dict):
                        continue
                    perms_raw = list(data.get("permissions") or []) + list(
                        data.get("host_permissions") or []
                    )
                    perms = [str(p) for p in perms_raw if isinstance(p, str)]
                    risky = sorted({p for p in perms if p in _HIGH_RISK_EXT_PERMS})
                    if len(risky) >= 3 or "<all_urls>" in risky or "debugger" in risky:
                        level = "high"
                    elif risky:
                        level = "medium"
                    else:
                        level = "low"
                    items.append(
                        BrowserExtensionRiskItem(
                            browser=browser,
                            extension_id=ext_entry.name,
                            name=str(data.get("name") or ext_entry.name),
                            version=str(data.get("version") or "unknown"),
                            risk_level=level,
                            high_risk_permissions=risky,
                            manifest_path=str(manifest),
                        )
                    )
        except PermissionError:
            warnings.append(f"Skipped unreadable extensions dir '{root}': PermissionError")
        except OSError as exc:
            warnings.append(f"Unable to read extensions dir '{root}': {type(exc).__name__}")

    order = {"high": 0, "medium": 1, "low": 2}
    items.sort(key=lambda e: (order.get(e.risk_level, 9), e.name.lower()))
    return items, warnings


def detect_persistence_drift(
    *,
    previous: list[PersistenceItem],
    current: list[PersistenceItem],
) -> list[PersistenceDriftItem]:
    """Compare two persistence snapshots to detect added, modified, escalated, or removed items."""
    prev_map = {item.id: item for item in previous}
    curr_map = {item.id: item for item in current}
    risk_rank = {"info": 0, "warning": 1, "high": 2}
    drift: list[PersistenceDriftItem] = []

    for item_id, cur in curr_map.items():
        old = prev_map.get(item_id)
        if old is None:
            drift.append(
                PersistenceDriftItem(
                    change="added",
                    item_id=cur.id,
                    name=cur.name,
                    location=cur.location,
                    risk_level=cur.risk_level,
                    detail=f"New persistence entry detected: {cur.command}",
                )
            )
            continue
        if risk_rank[cur.risk_level] > risk_rank[old.risk_level]:
            drift.append(
                PersistenceDriftItem(
                    change="risk_elevated",
                    item_id=cur.id,
                    name=cur.name,
                    location=cur.location,
                    risk_level=cur.risk_level,
                    detail=f"Risk escalated from {old.risk_level} to {cur.risk_level}.",
                )
            )
        elif cur.command != old.command:
            drift.append(
                PersistenceDriftItem(
                    change="modified",
                    item_id=cur.id,
                    name=cur.name,
                    location=cur.location,
                    risk_level=cur.risk_level,
                    detail=f"Command changed from '{old.command}' to '{cur.command}'.",
                )
            )

    for item_id, old in prev_map.items():
        if item_id not in curr_map:
            drift.append(
                PersistenceDriftItem(
                    change="removed",
                    item_id=old.id,
                    name=old.name,
                    location=old.location,
                    risk_level="info",
                    detail="Previously recorded persistence entry is no longer present.",
                )
            )

    return drift


def run_cybershield_audit_sync(
    *,
    guard: PathGuard,
    platform_id: PlatformId | None = None,
    baseline_persistence: list[PersistenceItem] | None = None,
) -> CybershieldAuditResponse:
    """Run the full offline Cybershield audit (read-only, alert-only, zero auto-deletion)."""
    pid = platform_id or guard.platform_id
    defenses = audit_firewall_and_defenses(platform_id=pid)
    downloads, dl_warns = triage_downloads_sync(guard=guard)
    extensions, ext_warns = audit_browser_extensions_sync(guard=guard)
    drift: list[PersistenceDriftItem] = []
    if baseline_persistence is not None:
        current_pers = audit_persistence_sync(platform_id=pid, user_home=guard.user_home).items
        drift = detect_persistence_drift(previous=baseline_persistence, current=current_pers)

    warnings = dl_warns + ext_warns
    summary = (
        f"Cybershield audit ({pid}): {len(defenses)} defense check(s), "
        f"{len(downloads)} flagged download(s), {len(extensions)} browser extension(s), "
        f"{len(drift)} persistence drift item(s)."
    )
    return CybershieldAuditResponse(
        platform_id=pid,
        defenses=defenses,
        download_risks=downloads,
        browser_extensions=extensions,
        persistence_drift=drift,
        warnings=warnings,
        summary=summary,
    )
