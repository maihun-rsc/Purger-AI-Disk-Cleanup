"""Integration tests for Phase 4 CLI commands and MCP server tool registration."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import pytest

from src.config import Settings
from src.core.guards import PathGuard
from src.db.repository import PurgerRepository
from src.mcp_server import create_purger_mcp


class TestPhase4CLI(unittest.TestCase):
    def test_system_space_cli_json(self) -> None:
        res = subprocess.run(
            [sys.executable, "-m", "src.cli", "system-space", "--json", "--top", "3"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        payload = json.loads(res.stdout)
        self.assertIn("container_total_bytes", payload)
        self.assertIn("swap_used_bytes", payload)
        self.assertLessEqual(len(payload["top_memory_processes"]), 3)

    def test_cybershield_cli_json(self) -> None:
        res = subprocess.run(
            [sys.executable, "-m", "src.cli", "cybershield", "--json"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        payload = json.loads(res.stdout)
        self.assertIn("defenses", payload)
        self.assertIn("download_risks", payload)
        self.assertIn("browser_extensions", payload)


@pytest.mark.integration
def test_phase4_mcp_tools_registered(tmp_path: Path) -> None:
    guard = PathGuard(user_home=tmp_path, local_app_data=tmp_path / "cache")
    repo = PurgerRepository(tmp_path / "test.db", guard)
    settings = Settings()
    mcp = create_purger_mcp(settings=settings, guard=guard, repo=repo)
    tool_names = set(mcp._tool_manager._tools.keys())  # type: ignore[attr-defined]
    assert {
        "purger_system_space",
        "purger_cybershield_audit",
        "purger_check_archive",
    }.issubset(tool_names)
