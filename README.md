# Purger

**Cross-platform disk bloat analyzer, `PathGuard`-enforced cleanup engine, security & dev-artifact auditor, local LangGraph + Ollama Storage Advisor, and MCP server (`purger-mcp`).**

Purger replaces opaque "one-click clean" utilities with transparent directory inspection, dynamic host protection discovery across **Windows, macOS, and Linux**, reversible OS Trash/Recycle Bin defaults, and a local-first AI advisor that **never deletes files autonomously** and **fails closed** when its configured LLM is unreachable.

---

## Table of Contents

1. [Prerequisites](#prerequisites)
2. [Installation](#installation)
3. [Running Purger](#running-purger)
4. [Configuration (`.env`)](#configuration-env)
5. [How Purger Works & What Invokes What](#how-purger-works--what-invokes-what)
6. [Security & Safety Invariants](#security--safety-invariants)
7. [Project Layout](#project-layout)
8. [HTTP API Reference (`127.0.0.1`)](#http-api-reference-127001)
9. [MCP Tools Reference (`purger-mcp`)](#mcp-tools-reference-purger-mcp)
10. [Development, Testing & CI](#development-testing--ci)
11. [License](#license)

---

## Prerequisites

- **Python `>= 3.11`** (tested on 3.11 and 3.12 across Windows, macOS, and Linux CI; also runs on 3.14)
- **Package manager:** [`uv`](https://docs.astral.sh/uv/) *(recommended)* or standard `pip` + `venv`
- **Native WebView runtime** *(for desktop window mode `purger-ui`; not required for `--browser-only`, CLI, or MCP)*:
  - **Windows:** Microsoft Edge WebView2 Runtime (pre-installed on Windows 11)
  - **macOS:** Built-in WKWebView
  - **Linux:** WebKitGTK + PyGObject system libraries (e.g., on Ubuntu/Debian: `sudo apt install python3-gi gir1.2-webkit2-4.1` or use `--browser-only`)
- **AI Advisor LLM** *(required only for `/api/v1/ai/ask`, persistence risk explanation, NL rule compilation with LLM, and LLM report narration; all scanning, cleaning, security, and dev-bloat features work completely offline without an LLM)*:
  - Local [Ollama](https://ollama.com) with a model pulled:
    ```bash
    ollama pull qwen2.5:3b
    ```
  - *(Optional)* Any OpenAI-compatible endpoint configured via `.env` (`LLM_PROVIDER=openai_compatible`).

---

## Installation

### Option A: Using `uv` (Recommended)

```bash
git clone https://github.com/maihun-rsc/Purger-AI-Disk-Cleanup.git
cd Purger-AI-Disk-Cleanup

# Install runtime dependencies
uv sync

# Or include dev/test tooling (pytest, ruff, mypy, hypothesis)
uv sync --extra dev
```

### Option B: Using `pip` and `venv`

**Windows (PowerShell):**
```powershell
git clone https://github.com/maihun-rsc/Purger-AI-Disk-Cleanup.git
cd Purger-AI-Disk-Cleanup

python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e .

# Optional dev tools:
pip install -e ".[dev]"
```

**macOS / Linux:**
```bash
git clone https://github.com/maihun-rsc/Purger-AI-Disk-Cleanup.git
cd Purger-AI-Disk-Cleanup

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e .

# Optional dev tools:
pip install -e ".[dev]"
```

### Verify Installation

```bash
# With uv
uv run purger scan

# Or inside an activated venv
purger scan
```

### Optional: Set Up Local Ollama for the AI Advisor

```bash
ollama pull qwen2.5:3b
# Verify Ollama is reachable
ollama list
```

### Optional: Create a Local `.env`

```bash
cp .env.example .env
```
*(Never commit `.env`; it is already listed in `.gitignore`.)*

---

## Running Purger

### 1. Desktop App (`purger-ui`)
Opens a native `pywebview` window backed by a loopback FastAPI server on `127.0.0.1` (single-instance lock protects against duplicate windows):

```bash
uv run purger-ui
# or inside activated venv:
purger-ui
```
- **Windows shortcut:** Double-click `Launch-Purger.cmd` (launches `.venv\Scripts\pythonw.exe -m src.desktop` with no console window).
- **Flags:**
  - `--browser-only` — starts the local FastAPI/UI server without opening WebView and prints the `http://127.0.0.1:<port>/` URL.
  - `--allow-duplicate` — skips the single-instance lock check (useful for isolated tests/runs).

### 2. Headless CLI (`purger`)
```bash
# Non-destructive user-level bloat scan
uv run purger scan

# JSON output for scripting
uv run purger scan --json

# Weekly scan-only check (enforces 7-day SQLite cooldown)
uv run purger weekly-check

# Force weekly check immediately (bypass cooldown)
uv run purger weekly-check --force
```

### 3. MCP Server (`purger-mcp`)
Exposes Purger's `PathGuard`-enforced tools over stdio to MCP clients (Antigravity, Claude Code, Cursor):

```json
{
  "mcpServers": {
    "purger": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/Purger-AI-Disk-Cleanup", "purger-mcp"]
    }
  }
}
```
On Windows, replace `/path/to/Purger-AI-Disk-Cleanup` with `E:\\Purger` (escaped backslashes), or run `.venv\Scripts\purger-mcp.exe` directly.

---

## Configuration (`.env`)

All settings are validated fail-closed via Pydantic (`Settings` in `src/config.py`, `extra="forbid"`, `case_sensitive=True`).

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `APP_ENV` | `development` | `development` or `production` |
| `APP_NAME` | `Purger` | FastAPI application title |
| `PURGER_HOST` | `127.0.0.1` | Strictly loopback-only in Phase 1 |
| `PURGER_PORT` | `0` | `0` picks a free ephemeral loopback port |
| `PURGER_DB_PATH` | OS-native data dir | Override SQLite path (defaults to AppData / Application Support / XDG Data) |
| `PURGER_WEEKLY_COOLDOWN_DAYS` | `7` | Minimum days between scheduled `weekly-check` scans (`1..90`) |
| `PURGER_NOTIFY_THRESHOLD_GB` | `2.0` | Reclaimable threshold to trigger weekly briefing notification (`0.1..500.0`) |
| `OLLAMA_HOST` | `http://127.0.0.1:11434` | Local Ollama base URL |
| `OLLAMA_MODEL` | `qwen2.5:3b` | Default Ollama model for AI Advisor / reports |
| `OLLAMA_NUM_CTX` | `4096` | Ollama context window (`1024..32768`) |
| `OLLAMA_TEMPERATURE` | `0.25` | Generation temperature (`0.0..1.5`) |
| `AI_TIMEOUT_SECONDS` | `45.0` | LLM request timeout (`2.0..300.0`) |
| `LLM_PROVIDER` | `ollama` | `ollama` or `openai_compatible` |
| `LLM_BASE_URL` | `None` | Required when `LLM_PROVIDER=openai_compatible` |
| `LLM_MODEL` | `None` | Optional model override for OpenAI-compatible provider |
| `LLM_API_KEY` | `None` | Optional API key (kept local in `.env`) |

---

## How Purger Works & What Invokes What

Purger has **three entrypoints** (`purger-ui`, `purger`, `purger-mcp`) that all share the **same core engines, SQLite repository, and `PathGuard` safety layer**.

### High-Level Architecture & Invocation Map

```mermaid
flowchart TD
    subgraph Entrypoints["Entrypoints (pyproject.toml scripts)"]
        UI_ENTRY["purger-ui (src/desktop.py)"]
        CLI_ENTRY["purger (src/cli.py)"]
        MCP_ENTRY["purger-mcp (src/mcp_server.py)"]
        CMD["Launch-Purger.cmd"] --> UI_ENTRY
    end

    subgraph WebLayer["Loopback Web & API Layer"]
        WEBVIEW["pywebview Window + ui/ (index.html, app.js, styles.css)"]
        APP["FastAPI App (src/api/app.py)"]
        ROUTES["REST + SSE Routes (src/api/routes.py)"]
        UI_ENTRY --> APP
        UI_ENTRY --> WEBVIEW
        WEBVIEW -- "HTTP + X-Purger-Token" --> APP
        APP --> ROUTES
    end

    subgraph Core["Shared Safety, Discovery & Scanning Core"]
        PLATFORM["OS Paths & Drives (src/core/platform.py)"]
        DISCOVERY["Dynamic Discovery (src/core/discovery.py)"]
        GUARD["PathGuard (src/core/guards.py)"]
        SCANNER["Scanner (src/core/scanner.py)"]
        CLEANER["Tiered Cleaner (src/core/cleaner.py)"]
        REPO["SQLite Repository (src/db/repository.py)"]
        SCHED["Scheduler / Notify (src/core/scheduler.py)"]
    end

    subgraph Analyzers["Security & Dev-Bloat Analyzers"]
        PERSIST["Persistence Auditor (src/security/persistence.py)"]
        SECRETS["Secret Scanner (src/security/secrets.py)"]
        ORPHANS["Orphan Detector (src/security/orphans.py)"]
        DEVBLOAT["Stale Dev / Platform Bloat (src/core/dev_bloat.py)"]
        DUPES["Duplicates Scanner (src/core/duplicates.py)"]
        LOCKS["Process Lock Resolver (src/core/locks.py)"]
        RULES["Community Rule Hub (src/core/rule_hub.py + rules_hub/)"]
    end

    subgraph AI["Local-First AI Layer"]
        AGENT["LangGraph Agent (src/ai/agent.py)"]
        TOOLS["Metadata & Diff Tools (src/ai/tools.py)"]
        INSIGHTS["Forecast / Preflight / Rule Compiler (src/ai/insights.py)"]
        REPORT["Audit Report Generator (src/ai/report.py)"]
        LLM["Ollama / BYOK OpenAI-Compatible LLM"]
    end

    ROUTES --> SCANNER
    ROUTES --> CLEANER
    ROUTES --> AGENT
    ROUTES --> INSIGHTS
    ROUTES --> REPORT
    ROUTES --> PERSIST
    ROUTES --> SECRETS
    ROUTES --> ORPHANS
    ROUTES --> DEVBLOAT
    ROUTES --> DUPES
    ROUTES --> LOCKS
    ROUTES --> RULES
    ROUTES --> SCHED

    CLI_ENTRY --> SCANNER
    CLI_ENTRY --> INSIGHTS
    CLI_ENTRY --> SCHED
    CLI_ENTRY --> REPO

    MCP_ENTRY --> SCANNER
    MCP_ENTRY --> CLEANER
    MCP_ENTRY --> TOOLS
    MCP_ENTRY --> INSIGHTS
    MCP_ENTRY --> REPORT
    MCP_ENTRY --> PERSIST
    MCP_ENTRY --> SECRETS
    MCP_ENTRY --> ORPHANS
    MCP_ENTRY --> DEVBLOAT
    MCP_ENTRY --> DUPES
    MCP_ENTRY --> LOCKS

    SCANNER --> DISCOVERY
    SCANNER --> GUARD
    SCANNER --> PLATFORM
    SCANNER --> REPO
    CLEANER --> GUARD
    CLEANER --> SCANNER
    CLEANER --> REPO
    GUARD --> PLATFORM
    DISCOVERY --> PLATFORM

    AGENT --> TOOLS
    AGENT --> INSIGHTS
    AGENT --> SCANNER
    AGENT --> REPO
    AGENT --> LLM
    INSIGHTS --> LLM
    REPORT --> LLM
    TOOLS --> GUARD
    TOOLS --> REPO
```

### Detailed Call Flows (What Invokes What)

#### 1. Desktop Startup (`purger-ui` / `Launch-Purger.cmd`)
1. `src/desktop.py:main()` loads `Settings()` from `src/config.py`.
2. Checks `desktop.instance.json` via `_check_existing_instance()` (using `psutil.pid_exists` + `GET /api/v1/health`); on Windows, restores & focuses the existing window via `user32` if already running.
3. Calls `create_app()` (`src/api/app.py`), which constructs `PathGuard`, `get_discovery_backend()`, and `PurgerRepository` (SQLite), loads cached discovered protections into `PathGuard`, attaches a random per-session CSRF token (`app.state.session_token`), security headers (`X-Content-Type-Options`, `X-Frame-Options`, `X-Request-ID`), and RFC 7807 `application/problem+json` error handlers.
4. Binds a loopback TCP socket (`127.0.0.1`), starts `uvicorn` in a background thread, polls `/api/v1/health` via `_wait_for_server()`, and opens a `pywebview` window pointing at `http://127.0.0.1:<port>/`.
5. `GET /` serves `ui/index.html` with the per-session CSRF token injected; `ui/app.js` sends `X-Purger-Token` on every protected `/api/v1/*` request.

#### 2. Disk Scan & Dynamic Protection Discovery (`POST /api/v1/scan/stream`, `purger scan`, `purger_run_scan`)
1. Calls `run_scan_sync()` in `src/core/scanner.py`.
2. Probes the host via `get_discovery_backend(platform_id)` (`src/core/discovery.py`):
   - **Windows (`sys.platform == "win32"`):** `winreg` queries `SyncRootManager\*\UserSyncRoots`, `User Shell Folders`, and `Uninstall\*\InstallLocation`.
   - **macOS:** Checks `~/Library/CloudStorage/*`, `~/Library/Mobile Documents`, `.app` / `.photoslibrary` bundles, and Homebrew prefixes.
   - **Linux:** Checks `~/.config/user-dirs.dirs`, cloud sync configs (Dropbox/Nextcloud/ownCloud/Syncthing), Flatpak/Snap/`.desktop` apps.
3. Stores discovered roots in SQLite (`PurgerRepository`) and updates `PathGuard`.
4. Walks user directories and enabled rules iteratively with `os.scandir` (`measure_tree()`), skipping symlinks and Windows reparse points (`0x400`) to avoid loops or triggering cloud placeholder downloads.
5. Reads volume stats via `get_mounted_drives()` (`src/core/platform.py`), saves a `ScanSnapshot` to SQLite, and (in API mode) streams live SSE progress back to `ui/app.js`.

#### 3. Safe Cleanup (`POST /api/v1/clean`, `purger_execute_clean`)
1. Invokes `execute_clean_sync()` in `src/core/cleaner.py` with a `CleanRequest` tied to a verified `scan_id`.
2. Every rule target and manual path passes `PathGuard.assert_safe_to_delete()` (`src/core/guards.py`). Any blocked path raises `SecurityViolationError` before touching disk.
3. Executes deletion according to tier:
   - **Permanent cache rules:** `_delete_directory_contents_permanently()` unlinks unlocked children bottom-up (`followlinks=False`) while keeping the root cache folder intact; locked files are counted and reported explicitly rather than swallowed.
   - **Manual paths / user files:** `_recycle_target()` invokes `send2trash` to move items to the OS Recycle Bin / Trash reversibly.
4. Logs outcomes (`CleanResponse`) in SQLite (`PurgerRepository`).

#### 4. Local-First AI Storage Advisor (`POST /api/v1/ai/ask`)
1. `src/api/routes.py` calls `run_purger_agent()` in `src/ai/agent.py`.
2. Compiles a two-node **LangGraph `StateGraph(PurgerAgentState)`**:
   - `START -> gather_telemetry`: Calls `get_drive_stats()`, `repo.get_latest_scan_snapshot()`, `compute_snapshot_diff()`, `recommend_storage_relocations()`, optionally `inspect_folder_metadata()` (shallow metadata only—never reads file contents), optionally `build_dry_run_clean_plan()` when clean-intent words appear, and `probe_ollama()` (`/api/tags`). Records every step in `AgentTraceStep[]`.
   - `gather_telemetry -> reason_with_llm -> END`: Calls `invoke_configured_llm()` (`src/ai/insights.py` with `ChatOllama` or BYOK OpenAI-compatible client), grounded strictly in the verified telemetry context. Fails closed with `AIUnavailableError` if the configured LLM isn't reachable or the model isn't installed.
3. Returns `AIAskResponse` containing the answer, execution trace, snapshot diff, relocation advice, and optional **confirmation-gated** `proposed_plan` (never executes deletion).

#### 5. CLI Scheduled Check (`purger weekly-check`)
1. `src/cli.py:main()` reads `Settings` and `PurgerRepository`.
2. Calls `should_run_weekly_scan()` (`src/core/scheduler.py`) against the SQLite cooldown (`PURGER_WEEKLY_COOLDOWN_DAYS`).
3. When due (or `--force`), runs `run_scan_sync()`, marks the timestamp (`repo.mark_weekly_scan()`), generates a forecast digest via `predict_disk_exhaustion()` (`src/ai/insights.py`), and calls `notify_user()` if reclaimable GB exceeds `notify_threshold_gb`.

#### 6. Security, Dev-Bloat & MCP Flows
- **Persistence Auditor** (`src/security/persistence.py`): Inspects Windows Registry Run/RunOnce (`winreg`, guarded by `sys.platform == "win32"`), macOS LaunchAgents/Daemons (`plistlib`), and Linux XDG autostart / systemd user units; disables/re-enables user-level entries safely (`.purger-disabled`).
- **Secret Scanner** (`src/security/secrets.py`): Scans text/config files & shell history for credential patterns (OpenAI/Anthropic, GitHub PAT, Tavily, Google API keys, etc.).
- **Orphan Detector** (`src/security/orphans.py`): Finds leftover folders from uninstalled apps and sends selected leftovers to OS Trash.
- **Dev Bloat / Duplicates / Locks** (`src/core/dev_bloat.py`, `src/core/duplicates.py`, `src/core/locks.py`): Detects stale `node_modules` / `.venv` / `target`, platform bloat (Docker/WSL/Xcode), cross-repo duplication, SHA-256 / near duplicates, blast-radius simulations, and active file locks via `psutil` (skipping `pid <= 4` and system entries with no executable path).
- **Community Rule Hub** (`src/core/rule_hub.py` + `rules_hub/community_rules.json`): Loads and validates community cleanup rules before installing into SQLite.
- **MCP Server** (`src/mcp_server.py`): Instantiates `MCPServer("purger-mcp")` sharing the exact same `PurgerRepository`, `PathGuard`, scanners, analyzers, and report generator as the FastAPI app.

---

## Security & Safety Invariants

1. **Loopback-Only + CSRF Token:** FastAPI binds strictly to `127.0.0.1` (`Settings.PURGER_HOST: Literal["127.0.0.1"]`) and enforces `X-Purger-Token` on all mutating and sensitive routes.
2. **Fail-Closed `PathGuard` (`src/core/guards.py`):**
   - Blocks drive/filesystem roots, symlinks, NTFS junctions, ancestor reparse points, and UNC shares.
   - Protects OS and user structural floors (`C:\Windows`, `~/Library/*`, `/usr`, `/lib`, `~/.local/share`, `~/.config`).
   - Protects credentials (`.ssh`, `.gnupg`, `.aws`, `.kube`, `.pki`), workspaces/repos (`.git`, `pyvenv.cfg`), and sensitive files (`.env`, `.kdbx`, `.pem`, `.key`, `.sqlite`, `.db`).
3. **Human-in-the-Loop Deletion:** Neither the LangGraph agent nor `purger weekly-check` can delete files autonomously; manual deletions default to OS Trash/Recycle Bin via `send2trash`.
4. **Metadata-Only AI:** The AI advisor inspects folder sizes, counts, extensions, and protection flags—never reading user file contents.

---

## Project Layout

```text
Purger-AI-Disk-Cleanup/
├── pyproject.toml              # Package metadata, dependencies, entrypoints, ruff/mypy config
├── Launch-Purger.cmd           # Windows double-click launcher (pythonw -m src.desktop)
├── .env.example                # Local configuration template
├── rules_hub/
│   └── community_rules.json    # Curated community cleanup rules
├── ui/
│   ├── index.html              # Console layout (token injected by FastAPI)
│   ├── app.js                  # SSE scan streaming, REST client, modals
│   └── styles.css              # UI styling
├── src/
│   ├── config.py               # Strict Pydantic Settings
│   ├── exceptions.py           # Domain errors -> RFC 7807 Problem Details
│   ├── desktop.py              # purger-ui single-instance pywebview launcher
│   ├── cli.py                  # purger scan / weekly-check CLI
│   ├── mcp_server.py           # purger-mcp MCPServer (20 tools)
│   ├── models/contracts.py     # Shared Pydantic request/response contracts
│   ├── db/repository.py        # SQLite persistence (scans, rules, settings, fleet)
│   ├── api/
│   │   ├── app.py              # FastAPI factory, CSRF, security headers, error handlers
│   │   └── routes.py           # 34 REST/SSE endpoints under /api/v1/*
│   ├── core/
│   │   ├── platform.py         # OS paths & mounted drive inspection
│   │   ├── discovery.py        # Dynamic cloud/shell/app discovery (Win/macOS/Linux)
│   │   ├── guards.py           # Fail-closed PathGuard & reparse-point checks
│   │   ├── scanner.py          # Non-blocking os.scandir bloat scanner
│   │   ├── cleaner.py          # Tiered cleaner (permanent cache vs send2trash)
│   │   ├── scheduler.py        # Weekly cooldown & desktop notifications
│   │   ├── dev_bloat.py        # Stale dev artifacts, platform bloat, cross-repo, blast radius
│   │   ├── duplicates.py       # SHA-256 & near-duplicate scanner
│   │   ├── locks.py            # psutil process-lock resolver
│   │   └── rule_hub.py         # Community rule loader & installer
│   ├── security/
│   │   ├── persistence.py      # Cross-OS startup/persistence auditor & safe toggler
│   │   ├── secrets.py          # Secret/credential leak scanner & remediator
│   │   └── orphans.py          # Uninstalled app leftover detector & recycler
│   └── ai/
│       ├── agent.py            # LangGraph Storage Engineer StateGraph
│       ├── tools.py            # Metadata inspect, snapshot diff, relocation, dry-run plan
│       ├── insights.py         # Ollama/BYOK invoker, forecast, preflight, rule compiler
│       └── report.py           # Markdown audit report generator
├── tests/
│   ├── unit/                   # Contracts, cross-OS, AI, guards, scheduler
│   ├── integration/            # API/storage, AI/MCP, security, dev-bloat, advanced flows
│   ├── evals/                  # Adversarial safety / PathGuard tests
│   └── e2e/                    # Full end-to-end feature tests
└── .github/workflows/
    ├── ci.yml                  # Cross-OS matrix: Windows/macOS/Linux x Python 3.11/3.12
    └── release.yml             # Tag-triggered PyInstaller release artifacts
```

---

## HTTP API Reference (`127.0.0.1`)

All routes except `/api/v1/health` require the `X-Purger-Token` header injected into `ui/index.html`.

| Group | Method & Path | Purpose |
| :--- | :--- | :--- |
| **Core** | `GET /api/v1/health` | Unauthenticated readiness check |
| | `GET /api/v1/state` | Drives, latest scan, rules, settings, protections |
| | `POST /api/v1/scan/stream` | SSE-streaming disk scan |
| | `GET /api/v1/browse` | Directory drilldown sorted largest-first |
| | `PATCH /api/v1/rules/{rule_id}` | Toggle cleanup rule |
| | `PATCH /api/v1/settings` | Update app settings |
| | `POST /api/v1/scheduler/sync` | Sync OS weekly logon task |
| | `POST /api/v1/clean` | Execute `PathGuard`-verified cleanup |
| **AI & Forecasting** | `GET /api/v1/ai/status` | Probe Ollama reachability & installed models |
| | `GET /api/v1/ai/diff` | Diff latest two scan snapshots |
| | `GET /api/v1/ai/inspect` | Shallow metadata inspection for a path |
| | `POST /api/v1/ai/ask` | Run LangGraph Storage Advisor agent |
| | `POST /api/v1/ai/report` | Generate security/cleanup Markdown report |
| | `GET /api/v1/ai/forecast` | Disk exhaustion forecast & weekly digest |
| | `POST /api/v1/ai/compile-rule` | Compile natural-language cleanup rule |
| | `GET /api/v1/ai/preflight` | Check free-space preflight for a workload |
| **Security** | `GET /api/v1/security/persistence` | Audit startup/persistence entries |
| | `POST /api/v1/security/persistence/toggle` | Safely disable/enable a user startup item |
| | `POST /api/v1/security/persistence/explain` | LLM risk explanation for a startup entry |
| | `GET /api/v1/security/secrets` | Scan config/history for leaked secrets |
| | `POST /api/v1/security/secrets/remediate` | Remediate flagged secret findings |
| | `GET /api/v1/security/orphans` | Detect orphaned app leftover folders |
| | `POST /api/v1/security/orphans/recycle` | Move orphan folders to OS Trash |
| **Dev Bloat & Tools** | `GET /api/v1/dev/stale` | Find stale `node_modules`/`.venv`/`target` |
| | `POST /api/v1/dev/stale/clean` | Clean approved stale dev artifacts |
| | `GET /api/v1/dev/platform-bloat` | Docker/WSL/Xcode bloat breakdown |
| | `GET /api/v1/dev/cross-repo` | Cross-repository dependency duplication |
| | `GET /api/v1/dev/duplicates` | SHA-256 & near-duplicate file scan |
| | `GET /api/v1/dev/locks` | Inspect active process file locks |
| | `POST /api/v1/dev/blast-radius` | Simulate impact of a cleanup plan |
| **Rules & Fleet** | `GET /api/v1/rules/community` | List curated community rules |
| | `POST /api/v1/rules/community/{rule_id}/install` | Validate & install a community rule |
| | `POST /api/v1/fleet/import` | Import another machine's snapshot JSON |
| | `GET /api/v1/fleet/summary` | Summarize imported multi-device snapshots |

---

## MCP Tools Reference (`purger-mcp`)

- **Core & Storage:** `purger_drive_status`, `purger_run_scan`, `purger_browse_folder`, `purger_inspect_path`, `purger_snapshot_diff`, `purger_relocation_advice`, `purger_propose_clean`, `purger_execute_clean`
- **Security:** `purger_audit_persistence`, `purger_scan_secrets`, `purger_find_orphans`
- **Dev Bloat & Diagnostics:** `purger_scan_stale_dev`, `purger_platform_bloat`, `purger_find_duplicates`, `purger_cross_repo_duplication`, `purger_explain_locks`
- **AI & Reporting:** `purger_preflight`, `purger_forecast`, `purger_compile_rule`, `purger_generate_report`

---

## Development, Testing & CI

```bash
# Lint & format checks
ruff check src tests

# Strict type checking (win32 / linux / darwin)
mypy src

# Run all test suites
pytest tests/unit tests/integration tests/evals tests/e2e -v
```

GitHub Actions (`.github/workflows/ci.yml`) runs the hygiene audit, `ruff`, `mypy`, and full `pytest` matrix on **Windows, macOS, and Linux** across **Python 3.11 and 3.12**. Tagging a commit with `v*` triggers `.github/workflows/release.yml` to build standalone PyInstaller binaries (`purger-windows-x64.zip`, `purger-macos-universal.zip`, `purger-linux-x64.tar.gz`).

---

## License

MIT License — Copyright (c) 2026 Rananjay Singh Chauhan. See [LICENSE](LICENSE).
