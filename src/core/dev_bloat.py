"""
Stale Developer Artifact Scanner (`node_modules`, `.venv`, `target`, `.gradle`, `__pycache__`)
with strict manifest + age verification and Recycle-Bin-only cleanup, PLUS Cross-OS
Docker / WSL / Xcode / Podman bloat diagnostics.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from send2trash import send2trash

from src.core.discovery import has_cloud_placeholder_attribute
from src.core.guards import PathGuard, is_reparse_or_symlink
from src.core.platform import PlatformId, current_platform
from src.core.scanner import measure_tree
from src.db.repository import PurgerRepository
from src.exceptions import SecurityViolationError, ValidationDomainError
from src.models.contracts import (
    BlastRadiusEstimate,
    CleanItemOutcome,
    CleanRequest,
    CleanResponse,
    CrossRepoDupItem,
    CrossRepoDupResponse,
    PlatformBloatItem,
    PlatformBloatResponse,
    StaleDevArtifact,
    StaleDevScanResponse,
)

ArtifactType = Literal["node_modules", ".venv", "venv", "target", ".gradle", "__pycache__"]

_ARTIFACT_MANIFESTS: dict[ArtifactType, tuple[str, ...]] = {
    "node_modules": ("package.json",),
    ".venv": ("pyproject.toml", "requirements.txt", "setup.py"),
    "venv": ("pyproject.toml", "requirements.txt", "setup.py"),
    "target": ("Cargo.toml", "pom.xml"),
    ".gradle": ("build.gradle", "build.gradle.kts", "settings.gradle"),
    "__pycache__": ("pyproject.toml", "setup.py", "requirements.txt"),
}

_SKIP_SCAN_CONTAINERS = frozenset(
    {
        "appdata",
        "library",
        ".git",
        ".cargo",
        ".rustup",
        ".npm",
        ".cache",
        "$recycle.bin",
    }
)


def _find_manifest(parent: Path, artifact_type: ArtifactType) -> str | None:
    for mf in _ARTIFACT_MANIFESTS[artifact_type]:
        if (parent / mf).is_file():
            return mf
    return None


def _safe_resolve_dev(raw_path: str) -> Path:
    if "\x00" in raw_path:
        raise ValidationDomainError("Path contains invalid null byte.", error_code="INVALID_PATH")
    try:
        return Path(raw_path).resolve()
    except (OSError, ValueError) as exc:
        raise ValidationDomainError(
            f"Path cannot be resolved: {type(exc).__name__}",
            error_code="INVALID_PATH",
        ) from exc


def _project_days_stale(parent: Path, artifact: Path, now_ts: float) -> tuple[int, datetime]:
    """Compute age in days from the newest relevant timestamp of parent manifests & artifact."""
    try:
        newest_ts = artifact.stat().st_mtime
    except OSError:
        return 0, datetime.fromtimestamp(now_ts, tz=timezone.utc)
    all_manifests = (
        "package.json",
        "pyproject.toml",
        "requirements.txt",
        "setup.py",
        "Cargo.toml",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
    )
    for fname in all_manifests:
        mf = parent / fname
        if mf.is_file():
            try:
                newest_ts = max(newest_ts, mf.stat().st_mtime)
            except OSError:
                continue
    days = max(0, int((now_ts - newest_ts) // 86400))
    return days, datetime.fromtimestamp(newest_ts, tz=timezone.utc)


def scan_stale_dev_artifacts_sync(
    *,
    guard: PathGuard,
    stale_days_threshold: int = 60,
    max_depth: int = 4,
    min_size_bytes: int = 1024 * 1024,
) -> StaleDevScanResponse:
    """
    Walk user workspace directories (skipping AppData/Library/OS paths) for stale regenerable
    developer build/env artifacts whose project manifests exist.
    """
    now_ts = datetime.now(timezone.utc).timestamp()
    found: list[StaleDevArtifact] = []
    warnings: list[str] = []
    stack: list[tuple[Path, int]] = [(guard.user_home, 0)]

    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            continue
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    if not entry.is_dir(follow_symlinks=False):
                        continue
                    p = Path(entry.path)
                    if is_reparse_or_symlink(p):
                        continue
                    name = entry.name
                    low = name.lower()
                    is_hidden_non_art = low.startswith(".") and low not in {".venv", ".gradle"}
                    if low in _SKIP_SCAN_CONTAINERS or is_hidden_non_art:
                        continue

                    if name in _ARTIFACT_MANIFESTS:
                        art_type: ArtifactType = name
                        manifest = _find_manifest(cur, art_type)
                        if manifest is None:
                            continue
                        days, mtime_dt = _project_days_stale(cur, p, now_ts)
                        if days < stale_days_threshold:
                            continue
                        size_b, count_f = measure_tree(p)
                        if size_b < min_size_bytes:
                            continue
                        found.append(
                            StaleDevArtifact(
                                path=str(p.resolve()),
                                artifact_type=art_type,
                                project_root=str(cur.resolve()),
                                manifest_file=manifest,
                                size_bytes=size_b,
                                file_count=count_f,
                                days_stale=days,
                                last_modified_at=mtime_dt,
                            )
                        )
                        continue

                    if depth < max_depth:
                        stack.append((p, depth + 1))
        except OSError as exc:
            if len(warnings) < 20:
                warnings.append(f"Skipped unreadable directory '{cur}': {type(exc).__name__}")
            continue

    found.sort(key=lambda a: (-a.size_bytes, -a.days_stale))
    total = sum(a.size_bytes for a in found)
    return StaleDevScanResponse(
        artifacts=found[:50],
        total_bytes=total,
        stale_days_threshold=stale_days_threshold,
        warnings=warnings,
        summary=(
            f"Found {len(found)} stale dev artifacts (>= {stale_days_threshold}d) "
            f"with reconstructible manifests."
        ),
    )


def clean_stale_artifacts_sync(
    *,
    artifact_paths: list[str],
    stale_days_threshold: int,
    guard: PathGuard,
    repo: PurgerRepository,
) -> CleanResponse:
    """
    Move verified stale dev artifacts strictly to the OS Recycle Bin (`send2trash`).
    Never permanently unlinks and refuses active/manifestless directories.
    """
    now_ts = datetime.now(timezone.utc).timestamp()
    outcomes: list[CleanItemOutcome] = []
    total_freed = 0
    total_removed = 0
    total_skipped = 0

    for raw_path in artifact_paths:
        target = _safe_resolve_dev(raw_path)
        if (
            not target.exists()
            or not target.is_dir()
            or is_reparse_or_symlink(Path(raw_path))
            or is_reparse_or_symlink(target)
        ):
            raise SecurityViolationError(
                f"Invalid stale artifact directory: {target}",
                error_code="INVALID_STALE_ARTIFACT",
            )
        if has_cloud_placeholder_attribute(target):
            raise SecurityViolationError(
                f"Cloud-backed placeholder folder cannot be recycled: {target}",
                error_code="PROTECTED_PATH_BLOCKED",
            )
        if not target.is_relative_to(guard.user_home):
            raise SecurityViolationError(
                "Stale artifact cleanup is restricted inside user home.",
                error_code="OUTSIDE_HOME_BLOCKED",
            )
        for item in guard.list_discovered_protections():
            prot_path = item.path.resolve()
            if item.source in {"sync_root", "installed_app"} and (
                target == prot_path or target.is_relative_to(prot_path)
            ):
                raise SecurityViolationError(
                    item.reason,
                    error_code="PROTECTED_PATH_BLOCKED",
                )
        if target.name not in _ARTIFACT_MANIFESTS:
            raise SecurityViolationError(
                f"Unsupported artifact folder '{target.name}'.",
                error_code="UNSUPPORTED_ARTIFACT",
            )
        art_type: ArtifactType = target.name
        manifest = _find_manifest(target.parent, art_type)
        if manifest is None:
            raise SecurityViolationError(
                f"Refused: parent of '{target.name}' has no manifest to rebuild from.",
                error_code="MISSING_MANIFEST",
            )
        days, _ = _project_days_stale(target.parent, target, now_ts)
        if days < stale_days_threshold:
            raise SecurityViolationError(
                f"Refused: '{target}' was modified {days}d ago (< {stale_days_threshold}d).",
                error_code="ARTIFACT_NOT_STALE",
            )
        if (target / ".git").exists():
            raise SecurityViolationError(
                "Refused: target contains .git metadata.",
                error_code="GIT_REPO_BLOCKED",
            )

        size_b, count_f = measure_tree(target)
        try:
            send2trash(str(target))
            outcomes.append(
                CleanItemOutcome(
                    target=str(target),
                    mode="recycle_bin",
                    bytes_freed=size_b,
                    removed_count=max(1, count_f),
                    skipped_locked_count=0,
                    errors=[],
                )
            )
            total_freed += size_b
            total_removed += max(1, count_f)
        except OSError as exc:
            total_skipped += 1
            outcomes.append(
                CleanItemOutcome(
                    target=str(target),
                    mode="recycle_bin",
                    bytes_freed=0,
                    removed_count=0,
                    skipped_locked_count=1,
                    errors=[str(exc)],
                )
            )

    import uuid

    audit_id = f"stale_{uuid.uuid4().hex[:12]}"
    repo.insert_audit_log(
        audit_id=audit_id,
        trigger_source="stale_dev_recycle",
        summary=f"Recycled {len(outcomes)} stale dev artifact(s)",
        bytes_freed=total_freed,
        removed_count=total_removed,
        skipped_locked_count=total_skipped,
        details=[o.model_dump() for o in outcomes],
    )
    return CleanResponse(
        audit_id=audit_id,
        scan_id="stale_dev_scan",
        total_bytes_freed=total_freed,
        total_removed_count=total_removed,
        total_skipped_locked=total_skipped,
        outcomes=outcomes,
    )


def _probe_docker_df() -> tuple[list[PlatformBloatItem], list[str]]:
    if shutil.which("docker") is None:
        return [], []
    warnings: list[str] = []
    try:
        res = subprocess.run(  # noqa: S603
            ["docker", "system", "df", "--format", "{{json .}}"],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=2.5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [], [f"Docker daemon probe failed: {type(exc).__name__}"]
    if res.returncode != 0:
        err_msg = (res.stderr or res.stdout or f"exit {res.returncode}").strip()
        return [], [f"Docker probe returned error: {err_msg[:180]}"]
    if not res.stdout.strip():
        return [], ["Docker probe returned empty output."]

    items: list[PlatformBloatItem] = []
    for line in res.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError as exc:
            warnings.append(f"Malformed Docker JSON line ignored: {type(exc).__name__}")
            continue
        dtype = str(row.get("Type") or "Docker")
        rec = str(row.get("Reclaimable") or "unknown")
        items.append(
            PlatformBloatItem(
                provider="docker",
                name=f"Docker {dtype}",
                path=None,
                size_bytes=0,
                reclaimable_hint=f"Total: {row.get('Size', '?')} • Reclaimable: {rec}",
                command_hint="docker system prune --volumes",
            )
        )
    return items, warnings


def analyze_platform_bloat_sync(
    *,
    guard: PathGuard,
    platform_id: PlatformId | None = None,
) -> PlatformBloatResponse:
    """Inspect Docker / WSL / Xcode / Podman virtual disk and simulator footprints safely."""
    pid = platform_id or current_platform()
    docker_items, warnings = _probe_docker_df()
    items: list[PlatformBloatItem] = list(docker_items)

    home = guard.user_home
    local = guard.local_app_data

    if pid == "windows":
        vhdx_candidates: list[tuple[Literal["docker", "wsl"], str, Path, str]] = [
            (
                "docker",
                "Docker Desktop WSL2 Virtual Disk",
                local / "Docker" / "wsl" / "disk" / "docker_data.vhdx",
                "wsl --shutdown; Optimize-VHD or 'docker system prune -af'",
            ),
            (
                "docker",
                "Docker Desktop Legacy VHDX",
                local / "Docker" / "wsl" / "data" / "ext4.vhdx",
                "docker system prune -af && wsl --shutdown",
            ),
        ]
        for prov, name, p, cmd in vhdx_candidates:
            if p.is_file():
                try:
                    sz = p.stat().st_size
                    items.append(
                        PlatformBloatItem(
                            provider=prov,
                            name=name,
                            path=str(p.resolve()),
                            size_bytes=sz,
                            reclaimable_hint="Virtual disk image size on host drive.",
                            command_hint=cmd,
                        )
                    )
                except OSError as exc:
                    warnings.append(f"Cannot stat '{p}': {type(exc).__name__}")

        pkg_dir = local / "Packages"
        if pkg_dir.is_dir():
            try:
                pkg_children = list(pkg_dir.iterdir())
            except OSError as exc:
                pkg_children = []
                warnings.append(f"Cannot list Windows Packages dir: {type(exc).__name__}")
            for pkg in pkg_children:
                vhdx = pkg / "LocalState" / "ext4.vhdx"
                try:
                    if vhdx.is_file():
                        sz = vhdx.stat().st_size
                        items.append(
                            PlatformBloatItem(
                                provider="wsl",
                                name=f"WSL Distro Disk ({pkg.name.split('_')[0]})",
                                path=str(vhdx.resolve()),
                                size_bytes=sz,
                                reclaimable_hint=(
                                    "WSL2 virtual disk (compacts only via Optimize-VHD)."
                                ),
                                command_hint="wsl --shutdown",
                            )
                        )
                except OSError as exc:
                    warnings.append(f"Cannot inspect WSL disk '{vhdx}': {type(exc).__name__}")

    elif pid == "darwin":
        mac_targets: list[tuple[Literal["xcode", "docker"], str, Path, str]] = [
            (
                "xcode",
                "Xcode DerivedData",
                home / "Library" / "Developer" / "Xcode" / "DerivedData",
                "Safe to remove unused build intermediates inside Xcode",
            ),
            (
                "xcode",
                "Xcode iOS Simulators",
                home / "Library" / "Developer" / "CoreSimulator" / "Devices",
                "xcrun simctl delete unavailable",
            ),
            (
                "xcode",
                "iOS Device Backups",
                home / "Library" / "Application Support" / "MobileSync" / "Backup",
                "Remove outdated device backups in Finder / System Settings -> Storage",
            ),
            (
                "docker",
                "Docker Desktop VM Disk",
                home / "Library" / "Containers" / "com.docker.docker" / "Data" / "vms",
                "docker system prune -af",
            ),
            (
                "docker",
                "OrbStack VM Data",
                home / ".orbstack",
                "orbctl prune / docker system prune -af",
            ),
        ]
        for mac_prov, mac_name, mac_p, mac_cmd in mac_targets:
            if mac_p.exists():
                sz, _ = measure_tree(mac_p)
                items.append(
                    PlatformBloatItem(
                        provider=mac_prov,
                        name=mac_name,
                        path=str(mac_p.resolve()),
                        size_bytes=sz,
                        reclaimable_hint="Measured local container/Xcode storage footprint.",
                        command_hint=mac_cmd,
                    )
                )

    else:
        linux_targets: list[tuple[Literal["podman", "containers"], str, Path, str]] = [
            (
                "podman",
                "User Containers Storage (Podman)",
                home / ".local" / "share" / "containers",
                "podman system prune -af",
            ),
            (
                "containers",
                "Flatpak User Runtimes",
                home / ".local" / "share" / "flatpak",
                "flatpak uninstall --unused",
            ),
        ]
        for lin_prov, lin_name, lin_p, lin_cmd in linux_targets:
            if lin_p.exists():
                sz, _ = measure_tree(lin_p)
                items.append(
                    PlatformBloatItem(
                        provider=lin_prov,
                        name=lin_name,
                        path=str(lin_p.resolve()),
                        size_bytes=sz,
                        reclaimable_hint="Measured container/runtime footprint.",
                        command_hint=lin_cmd,
                    )
                )

    items.sort(key=lambda x: (-x.size_bytes, x.name))
    total = sum(it.size_bytes for it in items)
    return PlatformBloatResponse(
        platform_id=pid,
        items=items,
        total_bytes=total,
        warnings=warnings,
        summary=f"Analyzed {len(items)} container/WSL/Xcode items on {pid}.",
    )


def simulate_clean_blast_radius(
    *,
    clean_req: CleanRequest | None = None,
    stale_paths: list[str] | None = None,
    repo: PurgerRepository,
    guard: PathGuard | None = None,
) -> BlastRadiusEstimate:
    """Estimate recoverable space, deletion mode, and rebuild time before any file is touched."""
    targets: list[Path] = []
    mode: Literal["recycle_bin", "permanent"] = "recycle_bin"
    if clean_req is not None:
        rules_map = {r.id: r for r in repo.list_rules()}
        for rid in clean_req.rule_ids:
            if rid in rules_map:
                targets.append(_safe_resolve_dev(rules_map[rid].target_path))
                if rules_map[rid].delete_mode == "permanent":
                    mode = "permanent"
        for mp in clean_req.manual_paths:
            resolved_mp = _safe_resolve_dev(mp)
            if guard is not None:
                guard.assert_safe_to_delete(resolved_mp)
            targets.append(resolved_mp)
        if clean_req.manual_paths and clean_req.manual_delete_mode == "permanent":
            mode = "permanent"
    for sp in stale_paths or []:
        resolved_sp = _safe_resolve_dev(sp)
        if guard is not None and not resolved_sp.is_relative_to(guard.user_home):
            raise SecurityViolationError(
                "Blast-radius target is outside user home.",
                error_code="OUTSIDE_HOME_BLOCKED",
            )
        targets.append(resolved_sp)

    total_b = 0
    total_f = 0
    rebuild_cmds: list[str] = []
    for t in targets:
        if t.exists():
            b, f = measure_tree(t)
            total_b += b
            total_f += f
        name = t.name.lower()
        if name == "node_modules":
            rebuild_cmds.append(f"cd {t.parent} && npm ci")
        elif name in {".venv", "venv"}:
            rebuild_cmds.append(f"cd {t.parent} && uv sync")
        elif name == "target":
            rebuild_cmds.append(f"cd {t.parent} && cargo build")

    est_minutes = max(1, (total_b // (512 * 1024 * 1024)) + len(rebuild_cmds))
    dedup_cmds = list(dict.fromkeys(rebuild_cmds))
    return BlastRadiusEstimate(
        target_count=len(targets),
        total_bytes=total_b,
        total_files=total_f,
        reclaim_mode=mode,
        rebuild_commands=dedup_cmds[:8],
        estimated_rebuild_minutes=est_minutes,
        safe_summary=(
            f"Reclaims {total_b / (1024**2):.1f} MB across {total_f} files via {mode}; "
            f"source code & manifests stay untouched."
        ),
    )


def analyze_cross_repo_duplication(
    *,
    guard: PathGuard,
    max_depth: int = 4,
    min_cluster_bytes: int = 1024 * 1024,
) -> CrossRepoDupResponse:
    """Spot multiple local projects duplicating node_modules, .venv, or Cargo targets."""
    ecosystem_dirs: dict[str, Literal["node", "python", "rust", "java"]] = {
        "node_modules": "node",
        ".venv": "python",
        "venv": "python",
        "target": "rust",
        ".gradle": "java",
    }
    clusters: dict[Literal["node", "python", "rust", "java"], list[tuple[str, int]]] = {
        "node": [],
        "python": [],
        "rust": [],
        "java": [],
    }
    stack: list[tuple[Path, int]] = [(guard.user_home, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            continue
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    if not entry.is_dir(follow_symlinks=False):
                        continue
                    p = Path(entry.path)
                    if is_reparse_or_symlink(p):
                        continue
                    low = entry.name.lower()
                    if low in _SKIP_SCAN_CONTAINERS:
                        continue
                    eco = ecosystem_dirs.get(entry.name)
                    if eco is not None and _find_manifest(cur, entry.name) is not None:  # type: ignore[arg-type]
                        sz, _ = measure_tree(p)
                        if sz > 0:
                            clusters[eco].append((str(cur.resolve()), sz))
                        continue
                    if not (low.startswith(".") and low != ".gradle") and depth < max_depth:
                        stack.append((p, depth + 1))
        except OSError:
            continue

    recs: dict[Literal["node", "python", "rust", "java"], str] = {
        "node": "Switch to pnpm content-addressable store or clean stale node_modules.",
        "python": "Consolidate downloads via shared uv hardlink cache (UV_CACHE_DIR).",
        "rust": "Share a unified CARGO_TARGET_DIR or clean stale target/ folders.",
        "java": "Prune unused Gradle wrapper versions under ~/.gradle/wrapper/dists.",
    }
    savings_factor = {"node": 0.65, "python": 0.55, "rust": 0.5, "java": 0.45}

    out: list[CrossRepoDupItem] = []
    for eco, items in clusters.items():
        if len(items) < 2:
            continue
        tot = sum(sz for _, sz in items)
        if tot < min_cluster_bytes:
            continue
        est = int(tot * savings_factor[eco])
        out.append(
            CrossRepoDupItem(
                ecosystem=eco,
                project_count=len(items),
                total_bytes=tot,
                estimated_savings_bytes=est,
                project_roots=[r for r, _ in sorted(items, key=lambda x: -x[1])[:8]],
                recommendation=recs[eco],
            )
        )

    out.sort(key=lambda c: -c.estimated_savings_bytes)
    tot_save = sum(c.estimated_savings_bytes for c in out)
    return CrossRepoDupResponse(
        clusters=out,
        total_estimated_savings_bytes=tot_save,
        summary=(
            f"Found {len(out)} multi-project dependency cluster(s) with estimated "
            f"{tot_save / (1024**2):.1f} MB deduplication potential."
        ),
    )
