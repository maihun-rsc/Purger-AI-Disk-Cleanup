"""
Local-only Secret, Shell History & SSH Key Permission Scanner.
Detects exposed tokens/keys in user shell histories and shallow .env files, checks SSH private
key permissions, and ALWAYS redacts secrets in memory/UI/AI outputs—never exposing full tokens.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import uuid
from pathlib import Path
from typing import Literal

from src.core.guards import PathGuard
from src.db.repository import PurgerRepository
from src.exceptions import (
    NotFoundError,
    SecurityViolationError,
    StorageOperationError,
    ValidationDomainError,
)
from src.models.contracts import SecretFinding, SecretScanResponse

_SECRET_PATTERNS: tuple[tuple[str, Literal["high", "medium"], re.Pattern[str]], ...] = (
    ("OpenAI / Anthropic Key", "high", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("GitHub Token", "high", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b")),
    ("GitHub Fine-Grained PAT", "high", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{24,}\b")),
    ("AWS Access Key ID", "high", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Tavily API Key", "high", re.compile(r"\btvly-[A-Za-z0-9_-]{16,}\b")),
    ("Groq API Key", "high", re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b")),
    ("Google API Key", "high", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("Private Key Block", "high", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
)

_IGNORED_HOME_SUBDIRS = frozenset(
    {
        "appdata",
        "library",
        "node_modules",
        ".venv",
        "venv",
        ".cache",
        ".cargo",
        ".rustup",
        "target",
    }
)


def _build_playbook(rule_name: str, source_kind: str) -> list[str]:
    steps: list[str] = []
    if source_kind == "shell_history":
        steps.append("1. Click 'Scrub Line' to remove the exposed credential from shell history.")
    else:
        steps.append("1. Move credential out of disk config into your OS keychain or secret store.")
    low = rule_name.lower()
    if "github" in low:
        steps.append("2. Revoke token at github.com/settings/tokens or check 'gh auth status'.")
    elif "aws" in low:
        steps.append("2. Deactivate & rotate the key in AWS IAM Console -> Security Credentials.")
    elif "openai" in low or "anthropic" in low or "groq" in low or "tavily" in low:
        steps.append(f"2. Rotate and revoke the leaked {rule_name} in its provider dashboard.")
    elif "private key" in low or "ssh" in low:
        steps.append("2. Enforce chmod 600 (or Windows owner-only ACL) and replace if shared.")
    steps.append("3. Verify the repo wasn't pushed with 'git log -S <redacted_prefix>'.")
    return steps


def redact_secret(raw: str) -> str:
    """Mask secret tokens so full credentials never appear in UI, logs, or LLM prompts."""
    if len(raw) <= 10:
        return "****"
    return f"{raw[:5]}...{raw[-4:]}"


def _finding_id(path: str, line_no: int | None, rule_name: str) -> str:
    return hashlib.sha256(f"{path}:{line_no}:{rule_name}".encode()).hexdigest()[:16]


def _allowed_history_paths(guard: PathGuard) -> list[Path]:
    home = guard.user_home
    cands = [
        home / ".bash_history",
        home / ".zsh_history",
        home / ".python_history",
        home
        / "AppData"
        / "Roaming"
        / "Microsoft"
        / "Windows"
        / "PowerShell"
        / "PSReadLine"
        / "ConsoleHost_history.txt",
    ]
    if guard.config_root:
        cands.append(
            guard.config_root
            / "Microsoft"
            / "Windows"
            / "PowerShell"
            / "PSReadLine"
            / "ConsoleHost_history.txt"
        )
    seen: set[str] = set()
    unique: list[Path] = []
    for p in cands:
        key = os.path.normcase(str(p.resolve()))
        if key not in seen and p.is_file():
            seen.add(key)
            unique.append(p.resolve())
    return unique


def _scan_text_file(
    *,
    path: Path,
    source_kind: Literal["shell_history", "env_file"],
    remediation: Literal["scrub_history_line", "review_manual"],
    max_bytes: int = 2 * 1024 * 1024,
) -> tuple[list[SecretFinding], str | None]:
    findings: list[SecretFinding] = []
    try:
        if path.stat().st_size > max_bytes:
            return findings, f"Skipped oversized file (>2 MB): {path}"
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        return findings, f"Unreadable secret-scan target '{path}': {type(exc).__name__}"

    for line_no, line in enumerate(text.splitlines(), start=1):
        for rule_name, severity, pattern in _SECRET_PATTERNS:
            m = pattern.search(line)
            if m:
                findings.append(
                    SecretFinding(
                        id=_finding_id(str(path), line_no, rule_name),
                        rule_name=rule_name,
                        severity=severity,
                        source_kind=source_kind,
                        file_path=str(path),
                        line_number=line_no,
                        redacted_preview=redact_secret(m.group(0)),
                        remediation_action=remediation,
                        description=(f"Matched {rule_name} at line {line_no} in {path.name}."),
                        playbook=_build_playbook(rule_name, source_kind),
                    )
                )
                break
    return findings, None


def _iter_shallow_env_files(user_home: Path, max_depth: int = 3) -> list[Path]:
    env_files: list[Path] = []
    stack: list[tuple[Path, int]] = [(user_home, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            continue
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    name_low = entry.name.lower()
                    if entry.is_dir(follow_symlinks=False):
                        if depth < max_depth and name_low not in _IGNORED_HOME_SUBDIRS:
                            stack.append((Path(entry.path), depth + 1))
                    elif entry.is_file(follow_symlinks=False) and name_low == ".env":
                        env_files.append(Path(entry.path).resolve())
        except OSError:
            continue
        if len(env_files) >= 40:
            break
    return env_files


def scan_secrets_sync(*, guard: PathGuard) -> SecretScanResponse:
    """Scan local shell histories, shallow .env files, and SSH key permissions cleanly."""
    findings: list[SecretFinding] = []
    warnings: list[str] = []
    scanned = 0

    for hpath in _allowed_history_paths(guard):
        items, warn = _scan_text_file(
            path=hpath,
            source_kind="shell_history",
            remediation="scrub_history_line",
        )
        if warn:
            warnings.append(warn)
        else:
            scanned += 1
        findings.extend(items)

    for env_path in _iter_shallow_env_files(guard.user_home):
        items, warn = _scan_text_file(
            path=env_path,
            source_kind="env_file",
            remediation="review_manual",
        )
        if warn:
            warnings.append(warn)
        else:
            scanned += 1
        findings.extend(items)

    ssh_dir = guard.user_home / ".ssh"
    if ssh_dir.is_dir():
        try:
            ssh_entries = list(ssh_dir.iterdir())
        except OSError as exc:
            ssh_entries = []
            warnings.append(f"Cannot inspect SSH directory '{ssh_dir}': {type(exc).__name__}")
        for key_file in ssh_entries:
            try:
                if not key_file.is_file() or key_file.suffix in {".pub"}:
                    continue
                if key_file.name in {"known_hosts", "config", "authorized_keys"}:
                    continue
                scanned += 1
                if os.name != "nt":
                    mode = stat.S_IMODE(key_file.stat().st_mode)
                    if mode & 0o077:
                        findings.append(
                            SecretFinding(
                                id=_finding_id(str(key_file), None, "SSH Key Permissions"),
                                rule_name="Over-Permissive SSH Key",
                                severity="medium",
                                source_kind="ssh_permissions",
                                file_path=str(key_file.resolve()),
                                line_number=None,
                                redacted_preview=f"chmod {oct(mode)} (expected 0o600)",
                                remediation_action="fix_permissions",
                                description=(
                                    f"Private key '{key_file.name}' is readable by group/other."
                                ),
                                playbook=_build_playbook("SSH Key", "ssh_permissions"),
                            )
                        )
            except OSError as exc:
                warnings.append(f"Cannot inspect SSH file '{key_file}': {type(exc).__name__}")

    summary = (
        f"Scanned {scanned} local history/env/key files; found {len(findings)} redacted finding(s)."
    )
    return SecretScanResponse(
        findings=findings,
        scanned_files_count=scanned,
        warnings=warnings,
        summary=summary,
    )


def remediate_secret_finding(
    *,
    file_path: str,
    action: Literal["scrub_history_line", "fix_permissions"],
    line_number: int | None,
    guard: PathGuard,
    repo: PurgerRepository,
) -> str:
    """Safely scrub a matched line from an allowed shell history file or tighten SSH mode."""
    if "\x00" in file_path:
        raise ValidationDomainError("Invalid null byte in file_path.", error_code="INVALID_PATH")
    try:
        target = Path(file_path).resolve()
    except (OSError, ValueError) as exc:
        raise ValidationDomainError(
            f"Invalid secret target path: {type(exc).__name__}",
            error_code="INVALID_PATH",
        ) from exc
    if not target.exists() or not target.is_file():
        raise NotFoundError(f"Target file not found: {target}", error_code="FILE_NOT_FOUND")

    if action == "fix_permissions":
        ssh_dir = (guard.user_home / ".ssh").resolve()
        if not target.is_relative_to(ssh_dir):
            raise SecurityViolationError(
                "Permission hardening is restricted to ~/.ssh keys.",
                error_code="SSH_PATH_REQUIRED",
            )
        try:
            os.chmod(target, 0o600)
        except OSError as exc:
            raise StorageOperationError(
                f"Failed updating SSH key permissions: {type(exc).__name__}",
                error_code="CHMOD_FAILED",
            ) from exc
        return f"Updated permissions on '{target.name}' to owner-only (0600)."

    allowed_histories = {os.path.normcase(str(p)) for p in _allowed_history_paths(guard)}
    if os.path.normcase(str(target)) not in allowed_histories:
        raise SecurityViolationError(
            "History scrubbing is strictly restricted to shell history files.",
            error_code="HISTORY_SCRUB_BLOCKED",
        )
    if line_number is None or line_number < 1:
        raise SecurityViolationError(
            "Valid 1-based line_number required for history scrub.",
            error_code="INVALID_LINE_NUMBER",
        )

    try:
        lines = target.read_text(encoding="utf-8", errors="ignore").splitlines(keepends=True)
    except OSError as exc:
        raise StorageOperationError(
            f"Cannot read shell history file: {type(exc).__name__}",
            error_code="HISTORY_READ_FAILED",
        ) from exc
    if line_number > len(lines):
        raise NotFoundError("Line number out of range.", error_code="LINE_OUT_OF_RANGE")

    line_text = lines[line_number - 1]
    if not any(pat.search(line_text) for _, _, pat in _SECRET_PATTERNS):
        raise SecurityViolationError(
            "Line content no longer matches a secret pattern; aborting stale scrub.",
            error_code="STALE_LINE_MISMATCH",
        )

    del lines[line_number - 1]
    try:
        target.write_text("".join(lines), encoding="utf-8")
    except OSError as exc:
        raise StorageOperationError(
            f"Failed writing scrubbed shell history: {type(exc).__name__}",
            error_code="HISTORY_WRITE_FAILED",
        ) from exc
    repo.insert_audit_log(
        audit_id=f"sec_{uuid.uuid4().hex[:12]}",
        trigger_source="secret_scrub",
        summary=f"Scrubbed secret line {line_number} from {target.name}",
        bytes_freed=len(line_text.encode("utf-8", errors="ignore")),
        removed_count=1,
        skipped_locked_count=0,
        details=[{"target": str(target), "line_scrubbed": line_number}],
    )
    return f"Scrubbed leaked secret at line {line_number} from {target.name}."
