# Purger

**Cross-platform disk bloat analyzer, PathGuard-enforced cleanup engine, local LangGraph + Ollama Storage Advisor, and MCP server (`purger-mcp`).**

Purger replaces opaque "one-click clean" utilities with transparent, deterministic directory inspection, dynamic host protection discovery across **Windows, macOS, and Linux**, reversible OS Trash/Recycle Bin defaults, and an optional local-first AI agent that never has autonomous delete authority.

---

## Core Architecture & Safety Invariants

1. **Dynamic Host Discovery (`src/core/discovery.py`)**
   Instead of hardcoding user paths or cloud providers, Purger probes each machine dynamically:
   - **Windows:** `SyncRootManager\*\UserSyncRoots`, `User Shell Folders`, `Uninstall\*\InstallLocation`, and cloud-offloaded attributes (`OFFLINE`, `RECALL_ON_OPEN`, `RECALL_ON_DATA_ACCESS`).
   - **macOS:** `~/Library/CloudStorage/*` FileProvider mounts, `~/Library/Mobile Documents`, `.app` / `.photoslibrary` bundles, Homebrew prefixes, and `SF_DATALESS` flags.
   - **Linux:** `~/.config/user-dirs.dirs`, Dropbox/Nextcloud/ownCloud/Syncthing sync configs, Flatpak/Snap/`.desktop` apps.

2. **Fail-Closed `PathGuard` (`src/core/guards.py`)**
   Every cleanup candidate passes `assert_safe_to_delete()` before any byte is touched:
   - Blocks drive/filesystem roots, symlinks, NTFS junctions, ancestor reparse points, and UNC shares.
   - Enforces OS-specific structural & library floors (`C:\Windows`, `~/Library/*`, `/usr`, `/lib`, `~/.local/share`, `~/.config`).
   - Protects credentials (`.ssh`, `.gnupg`, `.aws`, `.kube`, `.pki`) and non-system workspaces/secrets (`.git`, `pyvenv.cfg`, `.env`, `.kdbx`, `.pem`, `.key`, `.sqlite`, `.db`).

3. **Local-First AI & MCP (`src/ai/`, `src/mcp_server.py`)**
   - Uses **LangGraph + local Ollama** (`qwen2.5:3b` default) over **shallow folder metadata only**—never reading file contents and gracefully falling back to deterministic advice when Ollama is offline.
   - Exposes **`purger-mcp`** so AI coding tools (Antigravity, Claude Code, Cursor) can inspect bloat, diff historical SQLite scan snapshots, suggest secondary-drive cache relocations, and propose `PathGuard`-verified cleanup plans requiring explicit confirmation.

---

## Quickstart

### Prerequisites
- Python `>= 3.11` (managed with [`uv`](https://docs.astral.sh/uv/) or `pip`)
- Optional local LLM narration: [Ollama](https://ollama.com) + `ollama pull qwen2.5:3b`

### Run with `uv`
```bash
uv sync --extra dev
uv run purger-ui
```

Or on Windows, double-click `Launch-Purger.cmd`.

### CLI & Scheduled Logon Checks
```bash
# Non-destructive disk scan
uv run purger scan

# Weekly scan-only check (7-day SQLite cooldown)
uv run purger weekly-check
```

### Browser Fallback / Headless API Mode
```bash
uv run purger-ui --browser-only
```

### MCP Server (`purger-mcp`)
Configure your AI IDE / MCP client with stdio command:
```json
{
  "mcpServers": {
    "purger": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/Purger", "purger-mcp"]
    }
  }
}
```

---

## Configuration

Copy `.env.example` to `.env` if you want to customize loopback port, cooldown, notification threshold, or Ollama model settings (`OLLAMA_HOST`, `OLLAMA_MODEL`).

---

## Development & Verification

```bash
ruff check src tests
mypy src
pytest tests/unit tests/integration tests/evals -v
```

---

## License

MIT License — Copyright (c) 2026 Rananjay Singh Chauhan. See [LICENSE](LICENSE).
