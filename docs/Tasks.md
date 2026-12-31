# Purger — Engineering Task Backlog (`Tasks.md`)

## Phase 1: Core Guards, SQLite Registry & Contracts
- [x] Initialize `E:\Purger`, privacy `.gitignore`, `pytest.ini`, CI workflow, and `docs/` specs
- [ ] Configure `pyproject.toml`, `.env.example`, and `uv` environment (`fastapi`, `pydantic`, `pydantic-settings`, `pywebview`, `send2trash`, `pytest`, `hypothesis`, `ruff`, `mypy`)
- [ ] Implement fail-closed `src/config.py`, `src/exceptions.py`, and `src/models/contracts.py`
- [ ] Implement `src/core/guards.py` (immutable protected-path denylist + Windows reparse/symlink blocker)
- [ ] Implement `src/db/repository.py` (SQLite WAL schema: `rules`, `scan_snapshots`, `settings`, `audit_log`)

## Phase 2: Async Scanner, Tiered Cleaner & Scheduler CLI
- [ ] Implement `src/core/scanner.py` (`os.scandir` worker returning rule matches + exact folder/file drilldown tree)
- [ ] Implement `src/core/cleaner.py` (snapshot-validated permanent vs Recycle Bin deletion + explicit locked-file accounting)
- [ ] Implement `src/core/scheduler.py` (`7-day` SQLite cooldown check, Windows Task Scheduler `Register-ScheduledTask`, toast notification)
- [ ] Pass Tier 1 & Tier 2 real-SQLite/temp-dir tests (`pytest -m unit`, `pytest -m integration`)

## Phase 3: Local FastAPI Server, `pywebview` Desktop App & `/clean-disk` Hook
- [ ] Implement `src/api/app.py` & `src/api/routes.py` (`127.0.0.1` + `X-Purger-Token` auth + SSE scan progress + RFC 7807 errors)
- [ ] Build `ui/` (`index.html`, `styles.css`, `app.js`) with drilldown explorer, toggles, audit log, and State Triad
- [ ] Wire `src/desktop.py` (`pywebview` native window) and `src/cli.py`
- [ ] Install Antigravity `/clean-disk` keyword hook (`hooks.json`) + skill (`skills/disk-cleanup/SKILL.md`)
- [ ] Verify end-to-end with `ruff`, `mypy`, `pytest` (including Playwright UI State Triad tests)

## Phase 4: Security / Firewall Integration & APFS/Swap Breakdown (Separate Branch)
- [x] Add read-only macOS **APFS & System Space Breakdown** (`diskutil apfs list` volumes, `tmutil listlocalsnapshots` vs. `os.update` snapshots, top RAM/swap processes via `psutil`, TCC-skipped directory visibility) across CLI & MCP (`src/core/system_space.py`)
- [x] Implement persistence drift engine (`detect_persistence_drift`, alert-only, never auto-delete) — background daemon/watcher unit left for optional follow-up
- [x] Implement offline **Cybershield** cybersecurity automation (`src/security/cybershield.py`: Downloads risk triage, zip-slip/zip-bomb archive pre-scan, Chromium extension permission audit, OS-native Firewall/Gatekeeper/SIP/Defender status surfacing)
- [x] Build comprehensive `pytest` + `unittest` test suite covering Phase 4 across Windows, macOS, and Linux mocks + live macOS CLI/MCP integration (`77` pytest + `12` unittest passing)
- [x] Fix audited edge cases deferred from Phase 1 (`purger_find_orphans` built-in macOS/Apple cache classification & `purger_find_duplicates` TCC `PermissionError` handling)
