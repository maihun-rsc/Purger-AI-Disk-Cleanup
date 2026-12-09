# Contributing to Purger

Thank you for helping make Purger safer and faster across Windows, macOS, and Linux!

## Architecture Rules

1. **One Codebase, One Version:** Keep platform-specific logic inside adapters (`src/core/platform.py`, `src/core/discovery.py`, `src/core/scheduler.py`) and guard OS-only imports cleanly so `ruff`, `mypy`, and `pytest` pass across `windows-latest`, `macos-latest`, and `ubuntu-latest`.
2. **Never Lower `PathGuard` Guarantees:** All delete targets (UI, CLI, AI plan, or MCP) must pass `PathGuard.assert_safe_to_delete()`. Never bypass symlink/reparse checks, cloud placeholder checks, or OS Recycle Bin defaults for manual paths.
3. **Never Give AI Autonomous Delete Power:** `src/ai/` and `src/mcp_server.py` may only read shallow metadata (`os.scandir`, `lstat`) and propose validated `CleanRequest` objects requiring explicit human/caller confirmation.
4. **No Silent Error Swallowing:** Return structured domain errors (`PurgerError`, RFC 7807 Problem Details) and track locked/skipped files explicitly.

## Verification Checklist Before Opening a PR

```bash
ruff check src tests
ruff format --check src tests
mypy src
pytest tests/unit tests/integration tests/evals -v
```
