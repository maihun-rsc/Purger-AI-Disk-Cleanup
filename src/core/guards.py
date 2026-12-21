"""
Dynamic & Immutable Cross-OS Path Guardrails.
Combines per-OS structural & critical-library floors (Windows, macOS, Linux),
deterministic non-system workspace/secret markers (.git, pyvenv.cfg, keystores, SQLite DBs),
and dynamically discovered host protections from discovery.py.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

from src.core.discovery import DiscoveredProtection, has_cloud_placeholder_attribute
from src.core.platform import PlatformId, current_platform, get_platform_paths
from src.exceptions import SecurityViolationError

_FILE_ATTRIBUTE_REPARSE_POINT = 0x400

_PROTECTED_WINDOWS_SYSTEM_NAMES = frozenset(
    {
        "windows",
        "program files",
        "program files (x86)",
        "recovery",
        "system volume information",
        "$recycle.bin",
        "boot",
        "perflogs",
    }
)

_PROTECTED_POSIX_TOP_DIRS = frozenset(
    {
        "bin",
        "boot",
        "dev",
        "etc",
        "lib",
        "lib32",
        "lib64",
        "opt",
        "private",
        "proc",
        "root",
        "run",
        "sbin",
        "snap",
        "nix",
        "sys",
        "system",
        "usr",
        "var",
        "library",
        "applications",
    }
)

_UNIVERSAL_CREDENTIAL_DOTDIRS: dict[str, str] = {
    ".ssh": "SSH credentials directory is protected.",
    ".gnupg": "GPG keyring directory is protected.",
    ".aws": "AWS credentials directory is protected.",
    ".kube": "Kubernetes credentials directory is protected.",
    ".pki": "PKI certificate store is protected.",
}

_FALLBACK_PERSONAL_NAMES: dict[str, str] = {
    "documents": "Personal Documents directory is protected.",
    "desktop": "Personal Desktop directory is protected.",
    "downloads": "Personal Downloads directory is protected.",
    "pictures": "Personal Pictures directory is protected.",
    "music": "Personal Music directory is protected.",
    "videos": "Personal Videos directory is protected.",
    "movies": "Personal Movies directory is protected.",
    "favorites": "Personal Favorites directory is protected.",
}

_CRITICAL_DATA_SUFFIXES = frozenset(
    {".kdbx", ".key", ".p12", ".pem", ".pfx", ".sqlite", ".sqlite3", ".db"}
)

_MACOS_PROTECTED_LIBRARY_SUBDIRS = frozenset(
    {
        "application support",
        "containers",
        "frameworks",
        "group containers",
        "keychains",
        "mail",
        "messages",
        "mobile documents",
        "preferences",
        "safari",
    }
)

_BUNDLE_SUFFIXES = frozenset({".app", ".bundle", ".framework", ".photoslibrary"})


def is_reparse_or_symlink(path: Path) -> bool:
    """Detect symlinks, NTFS directory junctions, or cloud placeholder reparse points."""
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        # Fail closed when lstat fails so protected paths stay blocked
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)


class PathGuard:
    """Canonical cross-OS safety verifier merging structural invariants and discovery."""

    def __init__(
        self,
        *,
        user_home: Path | None = None,
        local_app_data: Path | None = None,
        program_data: Path | None = None,
        extra_allowed_roots: list[Path] | None = None,
        discovered_protections: list[DiscoveredProtection] | None = None,
        protect_fallback_personal_names: bool = True,
        platform_id: PlatformId | None = None,
    ) -> None:
        self.platform_id: PlatformId = platform_id or current_platform()
        resolved_paths = get_platform_paths(
            platform_id=self.platform_id,
            user_home=user_home,
            local_app_data=local_app_data,
            program_data=program_data,
        )
        self.user_home = resolved_paths.user_home
        self.local_app_data = resolved_paths.cache_root
        self.data_root = resolved_paths.data_root
        self.config_root = resolved_paths.config_root
        self.program_data: Path | None = resolved_paths.program_data
        self.extra_allowed_roots = [p.resolve() for p in (extra_allowed_roots or [])]
        self.protect_fallback_personal_names = protect_fallback_personal_names
        if self.platform_id == "windows" and self.program_data is not None:
            self.allowed_cache_outside_home = [
                (self.program_data / "NVIDIA Corporation" / "Downloader").resolve()
            ]
        elif self.platform_id == "darwin" and resolved_paths.temp_root.is_relative_to(
            Path("/private/var/folders")
        ):
            self.allowed_cache_outside_home = [resolved_paths.temp_root]
        else:
            self.allowed_cache_outside_home = []
        self._discovered: list[DiscoveredProtection] = []
        if discovered_protections:
            self.set_discovered_protections(discovered_protections)

    def set_discovered_protections(self, items: list[DiscoveredProtection]) -> None:
        """Replace discovered protections cleanly, dropping root-wide app entries."""
        structural_roots = {
            p.resolve()
            for p in (
                self.user_home,
                self.local_app_data,
                self.data_root,
                self.config_root,
                self.program_data,
            )
            if p is not None
        }
        filtered: list[DiscoveredProtection] = []
        for item in items:
            if item.source == "installed_app":
                try:
                    res = item.path.resolve()
                except OSError:
                    continue
                if res in structural_roots or res == Path(res.anchor):
                    continue
            filtered.append(item)
        self._discovered = filtered

    def list_discovered_protections(self) -> list[DiscoveredProtection]:
        return list(self._discovered)

    def _inspect_os_structural_floor(self, resolved: Path) -> str | None:
        lowered_parts = [p.lower() for p in resolved.parts]

        if self.platform_id == "windows":
            if len(lowered_parts) > 1 and lowered_parts[1] in _PROTECTED_WINDOWS_SYSTEM_NAMES:
                return "Windows system or Program Files path is protected in user-level mode."
            structural_dirs: tuple[Path | None, ...] = (
                self.user_home,
                self.user_home / "AppData",
                self.local_app_data,
                self.local_app_data / "Microsoft",
                self.local_app_data / "Packages",
                self.local_app_data / "Purger",
                self.user_home / "AppData" / "Roaming",
                self.program_data,
            )
            for structural in structural_dirs:
                if structural is not None and resolved == structural.resolve():
                    return f"Structural directory '{resolved.name}' cannot be deleted."
            programs_dir = (self.local_app_data / "Programs").resolve()
            if resolved == programs_dir or resolved.is_relative_to(programs_dir):
                return "Installed applications under AppData\\Local\\Programs are protected."
            roaming_dir = (self.user_home / "AppData" / "Roaming").resolve()
            if resolved.is_relative_to(roaming_dir):
                return "User application settings under AppData\\Roaming are protected."
            return None

        # POSIX (macOS & Linux) top-level system & shared library roots
        in_allowed_boundary = resolved.is_relative_to(self.user_home) or any(
            resolved == r or resolved.is_relative_to(r) for r in self.allowed_cache_outside_home
        )
        if (
            not in_allowed_boundary
            and len(lowered_parts) > 1
            and lowered_parts[1] in _PROTECTED_POSIX_TOP_DIRS
        ):
            return f"System or library root '/{resolved.parts[1]}' is protected."

        if self.platform_id == "darwin":
            lib_dir = (self.user_home / "Library").resolve()
            if resolved == lib_dir or resolved == self.local_app_data:
                return f"Structural macOS directory '{resolved.name}' cannot be deleted."
            if resolved.is_relative_to(lib_dir):
                lib_parts = resolved.relative_to(lib_dir).parts
                if lib_parts and lib_parts[0].lower() in _MACOS_PROTECTED_LIBRARY_SUBDIRS:
                    return f"Critical macOS Library state '{lib_parts[0]}' is protected."
            if any(part.lower().endswith(tuple(_BUNDLE_SUFFIXES)) for part in resolved.parts):
                return "macOS application or library bundle is protected."
            return None

        # Linux XDG structural & toolchain protections
        for structural in (
            self.user_home,
            self.local_app_data,
            self.data_root,
            self.config_root,
            self.data_root / "Purger",
        ):
            if resolved == structural.resolve():
                return f"Structural directory '{resolved.name}' cannot be deleted."

        for protected_prefix in (
            self.config_root,
            self.data_root,
            self.user_home / ".local" / "lib",
            self.user_home / ".local" / "bin",
            self.user_home / ".rustup",
            self.user_home / ".cargo",
            self.user_home / ".nvm",
            self.user_home / ".pyenv",
            self.user_home / ".conda",
        ):
            p_res = protected_prefix.resolve()
            if resolved == p_res or resolved.is_relative_to(p_res):
                return f"Critical Linux user config/runtime '{protected_prefix.name}' is protected."
        return None

    def _inspect_workspace_markers(self, resolved: Path) -> str | None:
        """Protect active code repositories, Python venvs, keystores, and SQLite databases."""
        if resolved.is_file():
            is_critical = (
                resolved.name.lower() == ".env"
                or resolved.suffix.lower() in _CRITICAL_DATA_SUFFIXES
            )
            if is_critical:
                return f"Critical secret/database file '{resolved.name}' is protected."
            return None

        if resolved.is_dir():
            if (resolved / ".git").exists():
                return "Active Git repository workspace (.git) is protected."
            if (resolved / "pyvenv.cfg").exists():
                return "Active Python virtual environment (pyvenv.cfg) is protected."
            if resolved.suffix.lower() in _BUNDLE_SUFFIXES:
                return f"Application/Library bundle '{resolved.name}' is protected."
        return None

    def inspect_protection(self, candidate: Path) -> tuple[bool, str | None]:
        """Return (is_protected, reason) for UI badges and deletion gating."""
        raw_str = str(candidate).strip()
        if not raw_str or "\x00" in raw_str:
            return True, "Empty or invalid path."
        if raw_str.startswith("\\\\"):
            return True, "Network UNC paths are blocked."

        if is_reparse_or_symlink(candidate):
            return True, "Symlinks, NTFS junctions, and reparse points are never deleted."

        lexical = Path(os.path.abspath(candidate))
        for anc in lexical.parents:
            if anc == Path(anc.anchor) or anc == self.user_home:
                break
            if anc.is_relative_to(self.user_home) and is_reparse_or_symlink(anc):
                return True, f"Path traverses symlink/junction: {anc.name}"

        if has_cloud_placeholder_attribute(candidate):
            return True, "Cloud-backed placeholder folder/file detected via OS attributes."

        try:
            resolved = candidate.resolve()
        except OSError:
            return True, "Path cannot be resolved safely."

        if resolved == Path(resolved.anchor):
            return True, "Drive or filesystem root is protected."

        for parent in resolved.parents:
            if (
                parent != Path(parent.anchor)
                and (self.platform_id == "windows" or parent.is_relative_to(self.user_home))
                and is_reparse_or_symlink(parent)
            ):
                return True, f"Ancestor contains symlink/junction: {parent.name}"

        floor_reason = self._inspect_os_structural_floor(resolved)
        if floor_reason is not None:
            return True, floor_reason

        # Check dynamically discovered protections (Cloud Sync, Shell Folders, Installed Apps)
        for item in self._discovered:
            prot_path = item.path.resolve()
            if resolved == prot_path or resolved.is_relative_to(prot_path):
                return True, item.reason
            # Protect direct parent container when a sync provider nests one level down
            if (
                item.source == "sync_root"
                and resolved == prot_path.parent
                and resolved != self.user_home
                and resolved != Path(resolved.anchor)
            ):
                return True, f"{item.reason} (sync root container)"

        # Universal credential dotdirs & standard shell folder names as fallback safety net
        try:
            rel_home = resolved.relative_to(self.user_home)
            if rel_home.parts:
                top_name = rel_home.parts[0].lower()
                if top_name in _UNIVERSAL_CREDENTIAL_DOTDIRS:
                    return True, _UNIVERSAL_CREDENTIAL_DOTDIRS[top_name]
                if self.protect_fallback_personal_names and top_name in _FALLBACK_PERSONAL_NAMES:
                    return True, _FALLBACK_PERSONAL_NAMES[top_name]
        except ValueError:
            pass

        marker_reason = self._inspect_workspace_markers(resolved)
        if marker_reason is not None:
            return True, marker_reason

        in_home = resolved.is_relative_to(self.user_home)
        in_safe_prog = any(
            resolved == root or resolved.is_relative_to(root)
            for root in self.allowed_cache_outside_home
        )
        in_extra = any(
            resolved == root or resolved.is_relative_to(root) for root in self.extra_allowed_roots
        )
        if not (in_home or in_safe_prog or in_extra):
            return True, "Outside allowed user-level workspace boundaries."

        return False, None

    def assert_safe_to_delete(self, candidate: Path) -> Path:
        """Validate target passes all guardrails; raise SecurityViolationError otherwise."""
        protected, reason = self.inspect_protection(candidate)
        if protected:
            raise SecurityViolationError(
                reason or f"Deletion blocked by safety guardrails: {candidate}",
                error_code="PROTECTED_PATH_BLOCKED",
            )
        return candidate.resolve()
