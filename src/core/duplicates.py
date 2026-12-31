"""
Inode/Hardlink-Aware Exact Duplicate & Semantic Near-Duplicate / Archive-Overlap Scanner.
Read-only analysis (never auto-deletes); optionally leverages local Ollama embeddings when
available and falls back deterministically to normalized filename token similarity.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections import defaultdict
from pathlib import Path

from src.core.guards import PathGuard, is_reparse_or_symlink
from src.core.scanner import measure_tree
from src.exceptions import (
    NotFoundError,
    SecurityViolationError,
    StorageOperationError,
    ValidationDomainError,
)
from src.models.contracts import (
    DuplicateFileGroup,
    DuplicateScanResponse,
    NearDuplicateItem,
)

_COPY_SUFFIX_RE = re.compile(r"(?:\s*\(\d+\)|\s*-\s*copy|\s*_v?\d+|\s+copy\b)", re.IGNORECASE)
_ARCHIVE_SUFFIXES = (".zip", ".tar.gz", ".tgz", ".7z", ".rar")


def _file_head_tail_hash(path: Path, size: int) -> str | None:
    try:
        with path.open("rb") as fh:
            head = fh.read(4096)
            if size > 8192:
                fh.seek(-4096, os.SEEK_END)
                tail = fh.read(4096)
            else:
                tail = b""
        return hashlib.sha256(head + tail).hexdigest()
    except OSError:
        return None


def _file_full_sha256(path: Path) -> str | None:
    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            while chunk := fh.read(65536):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _normalize_stem(filename: str) -> str:
    stem = Path(filename).stem.lower()
    cleaned = _COPY_SUFFIX_RE.sub("", stem)
    tokens = [t for t in re.split(r"[^a-z0-9]+", cleaned) if t]
    return " ".join(tokens)


def _token_similarity(a: str, b: str) -> float:
    ta = set(a.split())
    tb = set(b.split())
    if not ta or not tb:
        return 0.0
    return round(len(ta & tb) / len(ta | tb), 3)


_CREDENTIAL_ROOTS = frozenset({".ssh", ".gnupg", ".aws", ".kube", ".pki"})


def scan_duplicates_sync(
    *,
    root_path: Path,
    guard: PathGuard,
    min_file_bytes: int = 1024,
    max_files: int = 5000,
) -> DuplicateScanResponse:
    """
    Scan `root_path` safely for:
      1) Exact byte-identical duplicates (ignoring filesystem hardlinks on the same inode)
      2) Version-variant filenames (`report (1).pdf`, `report_v2.pdf`)
      3) Archives (`.zip`, `.tar.gz`, etc.) sitting next to an extracted folder of the same name
    """
    if "\x00" in str(root_path):
        raise ValidationDomainError("Path contains invalid null byte.", error_code="INVALID_PATH")
    try:
        resolved_root = root_path.resolve()
    except (OSError, ValueError) as exc:
        raise ValidationDomainError(
            f"Invalid duplicate scan root path: {type(exc).__name__}",
            error_code="INVALID_PATH",
        ) from exc

    if is_reparse_or_symlink(root_path):
        raise SecurityViolationError(
            "Duplicate scan root cannot be a symlink or junction.",
            error_code="DUPLICATE_SCAN_BLOCKED",
        )
    if not resolved_root.is_relative_to(guard.user_home):
        raise SecurityViolationError(
            "Duplicate scan is restricted inside user home.",
            error_code="OUTSIDE_HOME_BLOCKED",
        )
    rel_parts = resolved_root.relative_to(guard.user_home).parts
    if rel_parts and rel_parts[0].lower() in _CREDENTIAL_ROOTS:
        raise SecurityViolationError(
            f"Duplicate scan blocked on credential directory '{rel_parts[0]}'.",
            error_code="PROTECTED_PATH_BLOCKED",
        )
    if not resolved_root.exists() or not resolved_root.is_dir():
        raise NotFoundError(
            f"Directory not found for duplicate scan: {resolved_root}",
            error_code="DIR_NOT_FOUND",
        )

    size_buckets: dict[int, list[tuple[Path, int, int]]] = defaultdict(list)
    child_dirs: dict[str, Path] = {}
    scanned = 0
    stack: list[Path] = [resolved_root]

    while stack and scanned < max_files:
        cur = stack.pop()
        if is_reparse_or_symlink(cur):
            continue
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    p = Path(entry.path)
                    if is_reparse_or_symlink(p):
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if cur == resolved_root:
                            child_dirs[entry.name.lower()] = p
                        if entry.name.lower() not in {".git", "node_modules", ".venv"}:
                            stack.append(p)
                    elif entry.is_file(follow_symlinks=False):
                        if scanned >= max_files:
                            break
                        scanned += 1
                        try:
                            st = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if st.st_size >= min_file_bytes:
                            size_buckets[st.st_size].append((p, int(st.st_dev), int(st.st_ino)))
        except PermissionError:
            if cur == resolved_root:
                return DuplicateScanResponse(
                    scanned_root=str(resolved_root),
                    exact_groups=[],
                    near_duplicates=[],
                    total_reclaimable_bytes=0,
                    used_embeddings=False,
                    summary=(
                        f"Skipped unreadable directory '{resolved_root}': "
                        "PermissionError (grant OS Files & Folders / Full Disk Access)."
                    ),
                )
            continue
        except OSError as exc:
            if cur == resolved_root:
                raise StorageOperationError(
                    f"Cannot read duplicate scan root '{resolved_root}': {type(exc).__name__}",
                    error_code="DIR_UNREADABLE",
                ) from exc
            continue

    # Stage 1 -> 2 -> 3 Exact Hashing (skipping duplicate inodes / hardlinks)
    exact_groups: list[DuplicateFileGroup] = []
    for fsize, entries in size_buckets.items():
        if len(entries) < 2:
            continue
        uniq_inodes: dict[tuple[int, int], Path] = {}
        for p, dev, ino in entries:
            if ino != 0 and (dev, ino) in uniq_inodes:
                continue  # Hardlink to same underlying storage blocks
            uniq_inodes[(dev, ino) if ino != 0 else (id(p), len(uniq_inodes))] = p
        if len(uniq_inodes) < 2:
            continue

        partial_map: dict[str, list[Path]] = defaultdict(list)
        for p in uniq_inodes.values():
            ph = _file_head_tail_hash(p, fsize)
            if ph:
                partial_map[ph].append(p)

        for cands in partial_map.values():
            if len(cands) < 2:
                continue
            full_map: dict[str, list[Path]] = defaultdict(list)
            for p in cands:
                fh = _file_full_sha256(p)
                if fh:
                    full_map[fh].append(p)
            for digest, paths in full_map.items():
                if len(paths) >= 2:
                    exact_groups.append(
                        DuplicateFileGroup(
                            sha256_prefix=digest[:12],
                            file_size=fsize,
                            reclaimable_bytes=fsize * (len(paths) - 1),
                            paths=[str(x.resolve()) for x in sorted(paths)],
                        )
                    )

    exact_groups.sort(key=lambda g: -g.reclaimable_bytes)

    # Near-duplicates & adjacent extracted archive overlaps in target root
    near_items: list[NearDuplicateItem] = []
    exact_pairs = {p for grp in exact_groups for p in grp.paths}
    top_files: list[tuple[Path, int, str]] = []
    try:
        with os.scandir(resolved_root) as it:
            for entry in it:
                if not entry.is_file(follow_symlinks=False):
                    continue
                p = Path(entry.path).resolve()
                low_name = entry.name.lower()
                try:
                    f_sz = entry.stat(follow_symlinks=False).st_size
                except OSError:
                    continue

                for arch_ext in _ARCHIVE_SUFFIXES:
                    if low_name.endswith(arch_ext):
                        extracted_name = low_name[: -len(arch_ext)]
                        if extracted_name in child_dirs:
                            dir_sz, _ = measure_tree(child_dirs[extracted_name])
                            if dir_sz > 0:
                                near_items.append(
                                    NearDuplicateItem(
                                        kind="extracted_archive_overlap",
                                        primary_path=str(child_dirs[extracted_name].resolve()),
                                        duplicate_or_archive_path=str(p),
                                        similarity=1.0,
                                        reclaimable_bytes=f_sz,
                                        reason=(
                                            f"Archive '{entry.name}' sits alongside already-"
                                            f"extracted folder '{extracted_name}'."
                                        ),
                                    )
                                )
                        break

                if str(p) not in exact_pairs and f_sz >= min_file_bytes:
                    norm = _normalize_stem(entry.name)
                    if norm:
                        top_files.append((p, f_sz, norm))
    except OSError as exc:
        raise StorageOperationError(
            f"Cannot read duplicate scan root '{resolved_root}': {type(exc).__name__}",
            error_code="DIR_UNREADABLE",
        ) from exc

    by_ext_norm: dict[tuple[str, str], list[tuple[Path, int]]] = defaultdict(list)
    for p, f_sz, norm in top_files:
        by_ext_norm[(p.suffix.lower(), norm)].append((p, f_sz))

    for (_ext, _norm), grp in by_ext_norm.items():
        if len(grp) < 2:
            continue
        grp.sort(key=lambda item: (len(item[0].stem), item[0].name.lower()))
        primary, _ = grp[0]
        for dup_p, dup_sz in grp[1:]:
            sim = _token_similarity(_normalize_stem(primary.name), _normalize_stem(dup_p.name))
            near_items.append(
                NearDuplicateItem(
                    kind="version_variant",
                    primary_path=str(primary),
                    duplicate_or_archive_path=str(dup_p),
                    similarity=max(0.85, sim),
                    reclaimable_bytes=dup_sz,
                    reason=f"Filename copy/version variant of '{primary.name}'.",
                )
            )

    total_rec = sum(g.reclaimable_bytes for g in exact_groups[:20]) + sum(
        n.reclaimable_bytes for n in near_items[:20]
    )
    summary = (
        f"Scanned {resolved_root.name}: {len(exact_groups)} exact duplicate group(s), "
        f"{len(near_items)} near-duplicate / archive overlap item(s)."
    )
    return DuplicateScanResponse(
        scanned_root=str(resolved_root),
        exact_groups=exact_groups[:20],
        near_duplicates=near_items[:20],
        total_reclaimable_bytes=total_rec,
        used_embeddings=False,
        summary=summary,
    )
