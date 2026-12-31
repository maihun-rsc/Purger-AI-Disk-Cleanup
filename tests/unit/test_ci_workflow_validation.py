"""
tests/unit/test_ci_workflow_validation.py
Pre-deployment cross-platform CI/CD validation suite verifying GitHub Actions workflows,
repository root hygiene, AST-level OS import guards, synthetic cross-OS path/rule
resolution, and packaging/UI asset integrity.
"""

from __future__ import annotations

import ast
import fnmatch
import importlib
import sys
import tomllib
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CI_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"
RELEASE_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "release.yml"
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"
SRC_DIR = REPO_ROOT / "src"

FORBIDDEN_ROOT_EXTENSIONS = frozenset({".docx", ".pptx", ".png", ".jpg"})
FORBIDDEN_ROOT_EXACT_NAMES = frozenset(
    {
        "BUILD.md",
        "AGENTS.md",
        "antigravity.md",
        "Memory.md",
        "Decisions.md",
        "Flow.md",
    }
)
FORBIDDEN_ROOT_GLOBS = ("tempCodeRunnerFile.*", "*_GUIDE.md")

WINDOWS_ONLY_MODULES = frozenset({"winreg", "msvcrt", "ctypes.wintypes", "winsound", "msilib"})
POSIX_ONLY_MODULES = frozenset({"pwd", "grp", "fcntl", "termios", "resource", "posix", "syslog"})


def _always_exits(stmts: list[ast.stmt]) -> bool:
    """Return True if executing stmts unconditionally transfers control out of the block."""
    if not stmts:
        return False
    last = stmts[-1]
    if isinstance(last, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
        return True
    if isinstance(last, ast.If) and last.orelse:
        return _always_exits(last.body) and _always_exits(last.orelse)
    return False


def _match_os_guard(expr: ast.expr) -> tuple[str, bool] | None:
    """
    Identify platform guard expressions such as:
    - sys.platform == "win32" / sys.platform != "win32"
    - sys.platform.startswith("win")
    - os.name == "nt" / os.name != "nt"
    - platform.system() == "Windows"
    Returns (target_os, is_positive) where target_os is "windows" or "posix".
    """
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        inner = _match_os_guard(expr.operand)
        if inner is not None:
            return (inner[0], not inner[1])
        return None

    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.And):
        for value in expr.values:
            matched = _match_os_guard(value)
            if matched is not None and matched[1]:
                return matched
        return None

    if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and len(expr.comparators) == 1:
        op = expr.ops[0]
        left = expr.left
        right = expr.comparators[0]

        def _const_str(node: ast.expr) -> str | None:
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                return node.value
            return None

        # sys.platform == "win32" / != "win32"
        if (
            isinstance(left, ast.Attribute)
            and isinstance(left.value, ast.Name)
            and left.value.id == "sys"
            and left.attr == "platform"
        ):
            val = _const_str(right)
            if val is not None and isinstance(op, (ast.Eq, ast.NotEq)):
                if val.startswith("win"):
                    return ("windows", isinstance(op, ast.Eq))
                if val in {"darwin", "linux"}:
                    return ("posix", isinstance(op, ast.Eq))

        # os.name == "nt" / != "nt"
        if (
            isinstance(left, ast.Attribute)
            and isinstance(left.value, ast.Name)
            and left.value.id == "os"
            and left.attr == "name"
        ):
            val = _const_str(right)
            if val == "nt" and isinstance(op, (ast.Eq, ast.NotEq)):
                return ("windows", isinstance(op, ast.Eq))
            if val == "posix" and isinstance(op, (ast.Eq, ast.NotEq)):
                return ("posix", isinstance(op, ast.Eq))

        # platform.system() == "Windows" / != "Windows"
        if (
            isinstance(left, ast.Call)
            and isinstance(left.func, ast.Attribute)
            and isinstance(left.func.value, ast.Name)
            and left.func.value.id == "platform"
            and left.func.attr == "system"
        ):
            val = _const_str(right)
            if val == "Windows" and isinstance(op, (ast.Eq, ast.NotEq)):
                return ("windows", isinstance(op, ast.Eq))
            if val in {"Darwin", "Linux"} and isinstance(op, (ast.Eq, ast.NotEq)):
                return ("posix", isinstance(op, ast.Eq))

    # sys.platform.startswith("win")
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "startswith"
        and isinstance(expr.func.value, ast.Attribute)
        and isinstance(expr.func.value.value, ast.Name)
        and expr.func.value.value.id == "sys"
        and expr.func.value.attr == "platform"
        and len(expr.args) == 1
        and isinstance(expr.args[0], ast.Constant)
        and isinstance(expr.args[0].value, str)
        and expr.args[0].value.startswith("win")
    ):
        return ("windows", True)

    return None


def _collect_unguarded_os_usages(tree: ast.Module) -> list[str]:
    """Walk AST and return descriptions of unguarded OS-specific imports or attributes."""
    violations: list[str] = []

    def _check_node(node: ast.AST, active_guards: frozenset[str]) -> None:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in WINDOWS_ONLY_MODULES and "windows" not in active_guards:
                    violations.append(f"line {node.lineno}: unguarded import '{alias.name}'")
                if alias.name in POSIX_ONLY_MODULES and "posix" not in active_guards:
                    violations.append(f"line {node.lineno}: unguarded import '{alias.name}'")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            root_mod = mod.split(".")[0]
            if (
                mod in WINDOWS_ONLY_MODULES or root_mod in WINDOWS_ONLY_MODULES
            ) and "windows" not in active_guards:
                violations.append(f"line {node.lineno}: unguarded from-import '{mod}'")
            if (
                mod in POSIX_ONLY_MODULES or root_mod in POSIX_ONLY_MODULES
            ) and "posix" not in active_guards:
                violations.append(f"line {node.lineno}: unguarded from-import '{mod}'")
        elif (
            isinstance(node, ast.Attribute)
            and node.attr in {"windll", "oledll"}
            and isinstance(node.value, ast.Name)
            and node.value.id == "ctypes"
            and "windows" not in active_guards
        ):
            violations.append(f"line {node.lineno}: unguarded ctypes.{node.attr} access")

        if isinstance(node, ast.If):
            guard = _match_os_guard(node.test)
            body_guards = set(active_guards)
            else_guards = set(active_guards)
            if guard is not None:
                target_os, is_positive = guard
                if is_positive:
                    body_guards.add(target_os)
                else:
                    else_guards.add(target_os)
            _check_stmt_list(node.body, frozenset(body_guards))
            _check_stmt_list(node.orelse, frozenset(else_guards))
            return

        for field_name, child in ast.iter_fields(node):
            if field_name in {"body", "orelse", "finalbody", "handlers"} and isinstance(
                child, list
            ):
                _check_stmt_list(child, active_guards)
            elif isinstance(child, ast.AST):
                _check_node(child, active_guards)
            elif isinstance(child, list):
                for item in child:
                    if isinstance(item, ast.AST):
                        _check_node(item, active_guards)

    def _check_stmt_list(stmts: list[ast.stmt], active_guards: frozenset[str]) -> None:
        current_guards = set(active_guards)
        for stmt in stmts:
            _check_node(stmt, frozenset(current_guards))
            if isinstance(stmt, ast.If) and not stmt.orelse and _always_exits(stmt.body):
                guard = _match_os_guard(stmt.test)
                if guard is not None:
                    target_os, is_positive = guard
                    if not is_positive:
                        current_guards.add(target_os)

    _check_stmt_list(tree.body, frozenset())
    return violations


@pytest.mark.unit
def test_ci_workflow_yaml_and_matrix() -> None:
    assert CI_WORKFLOW_PATH.is_file(), f"Missing CI workflow: {CI_WORKFLOW_PATH}"
    ci = yaml.safe_load(CI_WORKFLOW_PATH.read_text(encoding="utf-8"))
    assert isinstance(ci, dict)

    jobs = ci.get("jobs", {})
    assert "cross-os-suite" in jobs
    suite_job = jobs["cross-os-suite"]
    assert suite_job["runs-on"] == "${{ matrix.os }}"

    matrix = suite_job["strategy"]["matrix"]
    assert set(matrix["os"]) == {"windows-latest", "macos-latest", "ubuntu-latest"}
    assert [str(v) for v in matrix["python-version"]] == ["3.11", "3.12"]

    steps = suite_job["steps"]
    assert isinstance(steps, list) and len(steps) >= 5

    hygiene_steps = [s for s in steps if "Hygiene" in str(s.get("name", ""))]
    assert len(hygiene_steps) == 1
    hygiene_step = hygiene_steps[0]
    assert hygiene_step.get("shell") == "pwsh"
    hygiene_script = str(hygiene_step.get("run", ""))
    for token in (
        ".docx",
        ".pptx",
        ".png",
        ".jpg",
        "tempCodeRunnerFile.*",
        "*_GUIDE.md",
        "BUILD.md",
        "AGENTS.md",
        "antigravity.md",
        "Memory.md",
        "Decisions.md",
        "Flow.md",
    ):
        assert token in hygiene_script, f"Hygiene audit missing check for '{token}'"

    # Ensure no step uses OS-exclusive shell (e.g., bash/cmd/powershell) without OS guard
    for step in steps:
        shell = step.get("shell")
        if shell is not None:
            assert shell == "pwsh", f"Unexpected non-cross-platform shell '{shell}' in {step}"

    all_runs = "\n".join(str(s.get("run", "")) for s in steps)
    assert 'pip install -e ".[dev]"' in all_runs
    assert "ruff check src tests" in all_runs
    assert "mypy src" in all_runs
    assert "pytest tests/unit tests/integration tests/evals tests/e2e -v" in all_runs


@pytest.mark.unit
def test_release_workflow_yaml_and_matrix() -> None:
    assert RELEASE_WORKFLOW_PATH.is_file(), f"Missing release workflow: {RELEASE_WORKFLOW_PATH}"
    rel = yaml.safe_load(RELEASE_WORKFLOW_PATH.read_text(encoding="utf-8"))
    assert isinstance(rel, dict)

    build_job = rel["jobs"]["build-artifacts"]
    assert build_job["runs-on"] == "${{ matrix.os }}"
    includes = build_job["strategy"]["matrix"]["include"]
    by_os = {entry["os"]: entry["asset_name"] for entry in includes}
    assert by_os == {
        "windows-latest": "purger-windows-x64.zip",
        "macos-latest": "purger-macos-universal.zip",
        "ubuntu-latest": "purger-linux-x64.tar.gz",
    }

    steps = build_job["steps"]
    test_idx = next(
        (
            idx
            for idx, step in enumerate(steps)
            if "pytest tests/unit tests/integration tests/evals -v" in str(step.get("run", ""))
        ),
        None,
    )
    package_idx = next(
        (
            idx
            for idx, step in enumerate(steps)
            if "pyinstaller --noconfirm" in str(step.get("run", ""))
        ),
        None,
    )
    assert test_idx is not None, "release.yml must run pytest before packaging"
    assert package_idx is not None, "release.yml must build standalone binary with pyinstaller"
    assert test_idx < package_idx, "release.yml must run tests before packaging"

    package_step = steps[package_idx]
    assert package_step.get("shell") == "pwsh"
    package_script = str(package_step.get("run", ""))
    assert "$IsWindows" in package_script
    assert "$IsMacOS" in package_script
    assert "tar -czf" in package_script


@pytest.mark.unit
def test_repository_root_passes_hygiene_audit() -> None:
    offending: list[str] = []
    for entry in REPO_ROOT.iterdir():
        if not entry.is_file():
            continue
        name = entry.name
        if entry.suffix.lower() in FORBIDDEN_ROOT_EXTENSIONS:
            offending.append(name)
        elif name in FORBIDDEN_ROOT_EXACT_NAMES:
            offending.append(name)
        elif any(fnmatch.fnmatch(name, pattern) for pattern in FORBIDDEN_ROOT_GLOBS):
            offending.append(name)
    assert offending == [], f"Forbidden/stray files present in repository root: {offending}"


@pytest.mark.unit
def test_src_ast_guards_windows_and_posix_only_imports() -> None:
    py_files = sorted(SRC_DIR.rglob("*.py"))
    assert py_files, "Expected Python modules under src/"

    all_violations: dict[str, list[str]] = {}
    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        violations = _collect_unguarded_os_usages(tree)
        if violations:
            all_violations[str(py_file.relative_to(REPO_ROOT))] = violations

    assert all_violations == {}, f"Unguarded OS-specific imports/attrs found: {all_violations}"

    # Also verify all src modules import cleanly on the active host OS
    for py_file in py_files:
        rel_parts = py_file.relative_to(REPO_ROOT).with_suffix("").parts
        mod_name = ".".join(p for p in rel_parts if p != "__init__")
        mod = importlib.import_module(mod_name)
        assert mod is not None


@pytest.mark.unit
def test_platform_paths_and_seed_rules_for_all_three_platforms(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from src.core.platform import PlatformId, build_os_seed_rules, get_platform_paths

    for var in (
        "LOCALAPPDATA",
        "APPDATA",
        "PROGRAMDATA",
        "SystemDrive",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
    ):
        monkeypatch.delenv(var, raising=False)

    real_home = Path.home().resolve()
    platforms: tuple[PlatformId, ...] = ("windows", "darwin", "linux")

    for pid in platforms:
        synthetic_home = (tmp_path / f"home_{pid}").resolve()
        synthetic_home.mkdir(parents=True, exist_ok=True)
        kwargs: dict[str, Path] = {"user_home": synthetic_home}
        if pid == "windows":
            kwargs["local_app_data"] = synthetic_home / "AppData" / "Local"
            kwargs["program_data"] = synthetic_home / "ProgramData"

        paths = get_platform_paths(platform_id=pid, **kwargs)
        assert paths.platform_id == pid
        assert paths.user_home == synthetic_home
        assert paths.user_home != real_home or synthetic_home == real_home
        assert paths.db_path.name == "purger.db"
        assert synthetic_home in paths.cache_root.parents or paths.cache_root == synthetic_home
        assert synthetic_home in paths.data_root.parents or paths.data_root == synthetic_home

        rules = build_os_seed_rules(paths)
        assert len(rules) >= 6
        seen_ids: set[str] = set()
        for rule in rules:
            rule_id = str(rule["id"])
            assert rule_id not in seen_ids
            seen_ids.add(rule_id)
            assert rule["delete_mode"] in {"permanent", "recycle_bin"}
            target = Path(str(rule["target_path"]))
            assert (
                target == paths.temp_root
                or paths.temp_root in target.parents
                or synthetic_home in target.parents
            ), f"Rule {rule_id} escaped synthetic root: {target}"


@pytest.mark.unit
def test_pyproject_scripts_and_ui_assets_resolve_cleanly() -> None:
    pyproject = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
    dev_deps = pyproject["project"]["optional-dependencies"]["dev"]
    assert any(dep.lower().startswith("pyyaml") for dep in dev_deps)

    scripts = pyproject["project"]["scripts"]
    assert set(scripts.keys()) >= {"purger", "purger-ui", "purger-mcp"}

    repo_str = str(REPO_ROOT)
    if repo_str not in sys.path:
        sys.path.insert(0, repo_str)

    for script_name, target in scripts.items():
        mod_path, attr_name = target.split(":", 1)
        mod = importlib.import_module(mod_path)
        fn = getattr(mod, attr_name, None)
        assert callable(fn), f"Script '{script_name}' -> '{target}' is not callable"

    import src.api.app as app_module

    resolved_root = Path(app_module.__file__).resolve().parents[2]
    assert resolved_root == REPO_ROOT
    ui_dir = resolved_root / "ui"
    for asset_name in ("index.html", "app.js", "styles.css"):
        asset_path = ui_dir / asset_name
        assert asset_path.is_file(), f"Missing UI asset expected by src/api/app.py: {asset_path}"
        assert asset_path.stat().st_size > 0
