# Purger — System Architecture (`Architecture.md`)

## 1. Topology & Modular Monolith Layout

```mermaid
flowchart TD
    UI["Desktop UI (pywebview HTML/CSS/Vanilla JS)"] -->|"X-Purger-Token (127.0.0.1)"| API["FastAPI Local Server (src/api/)"]
    CLI["CLI (purger weekly-check / /clean-disk)"] --> Core["Purger Core Engine (src/core/)"]
    API --> Core
    Core --> Guard["Immutable Protected-Path Guard (src/core/guards.py)"]
    Core --> Scanner["Async os.scandir Worker (src/core/scanner.py)"]
    Core --> Cleaner["Tiered Cleaner (src/core/cleaner.py)"]
    Core --> DB["SQLite WAL Store (src/db/repository.py)"]
    CLI --> Notify["Windows Toast Notification"]
```

---

## 2. Package Structure

```text
E:\Purger\
├── src/
│   ├── __init__.py
│   ├── config.py           # Fail-closed pydantic-settings config
│   ├── exceptions.py       # Typed domain errors -> RFC 7807 JSON
│   ├── models/
│   │   ├── __init__.py
│   │   └── contracts.py    # Strict Pydantic V2 schemas (extra="forbid")
│   ├── core/
│   │   ├── __init__.py
│   │   ├── guards.py       # Hardcoded canonical protected-path & symlink/reparse checks
│   │   ├── scanner.py      # Non-blocking os.scandir drilldown & rule matcher
│   │   ├── cleaner.py      # Snapshot-verified permanent vs Recycle Bin deletion
│   │   └── scheduler.py    # 7-day SQLite cooldown & Task Scheduler XML/PS registration
│   ├── db/
│   │   ├── __init__.py
│   │   └── repository.py   # SQLite WAL migrations, rules, scan_snapshots, audit_log
│   ├── api/
│   │   ├── __init__.py
│   │   ├── app.py          # FastAPI factory, 127.0.0.1 bind, CSRF/Token auth, static UI
│   │   └── routes.py       # /api/v1/scan (SSE), /rules, /clean, /schedule, /audit
│   ├── desktop.py          # pywebview launcher booting local FastAPI cleanly
│   └── cli.py              # Headless CLI for weekly logon task & /clean-disk keyword hook
├── ui/
│   ├── index.html          # Semantic HTML5 workbench (Overview, Drilldown, Rules, Audit)
│   ├── styles.css          # Editorial light/slate responsive design tokens
│   └── app.js              # Vanilla JS (fetch + SSE scan stream + State Triad)
└── tests/
    ├── unit/               # Guards, reparse rejection, cooldown math, Pydantic contracts
    ├── integration/        # Real ephemeral SQLite WAL, temp-tree scan+recycle/delete tests
    ├── evals/              # Rule-safety adversarial traversal/junction tests
    └── e2e/                # Playwright UI & State Triad tests against live FastAPI UI
```

---

## 3. Security & Zero-Fallback Controls

1. **Localhost CSRF & Unauthorized Trigger Defense:**
   - FastAPI binds strictly to `127.0.0.1` (`port=0` ephemeral or configured local port).
   - Every `/api/v1/*` request requires a per-launch random `X-Purger-Token` (`secrets.token_urlsafe(32)`, validated via `hmac.compare_digest`), injected only into the `pywebview` session. Arbitrary browser tabs cannot trigger scans or deletions.
2. **Immutable Protected-Path & Reparse Guard (`src/core/guards.py`):**
   - Resolves canonical paths via `Path.resolve()`, rejects UNC paths (`\\server\share`), drive roots, system directories, cloud sync roots (`iCloudPhotos`, `iCloudDrive`, `SharedPhotos`, `OneDrive`), `.gemini`, and personal folders (`Documents`, `Desktop`, `Downloads`, `Pictures`).
   - Rejects any target or parent containing Windows `FILE_ATTRIBUTE_REPARSE_POINT` or symlinks before deletion.
3. **Failure Policy:**
   - Config errors fail closed at boot. Individual locked files during active Windows/NVIDIA cache cleanup are never silently ignored—they are counted (`skipped_locked`) and logged with path + `PermissionError` summary inside `audit_log` and returned explicitly to the UI.
4. **Stage 2 Tailscale Readiness:**
   - Every mutation passes through FastAPI `/api/v1/*` contracts (`ScanRequest`, `CleanRequest`, `RuleToggleRequest`) with zero desktop-only UI assumptions, so adding Tailscale HTTPS + device JWT pairing in Stage 2 requires no core changes.
