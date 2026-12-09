# Purger — Product Requirements Document (`PRD.md`)

## 1. Product Vision
**Purger** is an interactive, fail-closed Windows disk-bloat analyzer, toggle-driven cleanup engine, and scheduled health monitor built with **Python (FastAPI + SQLite)** and **`pywebview`** (`HTML/CSS/vanilla JS`), engineered so every rule and trigger stays transparently under user control.

### Phase Roadmap
- **Phase 1 (Current Target):**
  - User-level deep directory/file bloat scanner (`os.scandir` worker, reparse-point safe).
  - SQLite rule registry with per-rule UI toggles, immutable protected-path guardrails, and full audit trail.
  - Interactive Desktop App (`pywebview` + FastAPI on `127.0.0.1`) with exact path drilldown and tiered deletion (`permanent` for verified cache rules; `Recycle Bin` default for manual drilldown selections).
  - Windows Logon Weekly Task (`7-day` SQLite cooldown, scan-only + Windows notification to review in app).
  - Antigravity `/clean-disk` keyword hook + skill integration.
- **Phase 2 (Planned Extension):**
  - Elevated OS-level rules (`DISM /StartComponentCleanup`, `SoftwareDistribution\Download`, `Windows\Temp`, `Optimize-VHD`) gated behind explicit UAC helper.
  - Mobile PWA client over **Tailscale Private Mesh VPN** for remote scan & approved cleanup triggers.

---

## 2. Core Functional Requirements

### FR-1: Reparse-Safe Disk Bloat Scanner (`os.scandir`)
* Scans configurable user roots (`C:\Users\<user>`, `AppData\Local`, `AppData\Roaming`, selected cache dirs) in background async threads with live SSE progress.
* Skips symlinks, directory junctions, and Windows reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`) so cloud placeholders (`iCloud`, `OneDrive`) and NTFS junctions are never traversed, miscounted, or mutated.
* Computes both:
  1. **Rule Matches:** Known disposable caches (`uv`, `pip`, `npm-cache`, `vscode-cpptools\ipch`, NVIDIA `DXCache`/`GLCache`, crash dumps, updaters, user `Temp`).
  2. **Unknown Heavy Paths:** Sorted folder/file drilldown tree exposing unexpected bloat (e.g., offline UWP media, large archives) with exact paths and sizes.

### FR-2: Toggleable SQLite Rule Registry & Immutable Guardrails
* Stores rules in SQLite (`rules` table: `id`, `name`, `category`, `path_pattern`, `scope`, `delete_mode`, `enabled_manual`, `enabled_weekly`) and global scheduler config (`weekly_cooldown_days=7`, `last_weekly_scan_at`).
* Enforces a hardcoded **Protected-Path Guard** inside the engine rejecting any scan-delete/clean operation targeting drive roots, `C:\Windows`, `C:\Program Files*`, `iCloudPhotos`, `iCloudDrive`, `SharedPhotos`, `OneDrive`, `.gemini`, `Documents`, `Desktop`, `Downloads`, or `Pictures`.

### FR-3: Preview-Then-Clean & Tiered Deletion
* Cleaning requires an explicit list of rule IDs or manual drilldown paths validated against a live scan snapshot (`scan_id`) and Protected-Path Guard.
* **Verified Cache Rules:** Deleted directly (recording skipped OS-locked handles explicitly in `audit_log` rather than silently claiming 100% success).
* **Manual Drilldown Paths:** Default to **Windows Recycle Bin** (`send2trash` / Shell recycle), with explicit user opt-in for permanent delete.

### FR-4: Weekly Windows Logon Scan & Antigravity `/clean-disk` Trigger
* Windows Task Scheduler runs `python -m purger.cli weekly-check` cleanly after Windows logon (~60s delay).
* Checks SQLite: if `weekly_scan_enabled == false` or `< 7 days` elapsed since `last_weekly_scan_at`, exits cleanly. Otherwise executes a **scan-only** pass, stores results in SQLite, updates `last_weekly_scan_at`, and dispatches a Windows notification when bloat exceeds threshold.
* Antigravity `/clean-disk` keyword hook triggers the exact same CLI scan preview in chat (`--scan-only --json`), requiring explicit confirmation before any deletion.
