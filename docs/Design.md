# Purger — UI & Interface Design (`Design.md`)

## 1. Visual Direction
* **Palette:** High-contrast light engineering console (`#F8FAFC` paper canvas, `#FFFFFF` elevated cards, `#0F172A` primary ink, `#2563EB` primary cobalt action, `#D97706` Recycle Bin / caution badge, `#DC2626` permanent-delete warning badge, `#E2E8F0` hairlines).
* **Typography:** System sans/Inter for labels & tables; tabular monospace (`Consolas` / `JetBrains Mono`) for byte sizes, exact paths, and cooldown timers.

---

## 2. Core Views & User Controls
1. **Drive Health Header:** Live `C:\` vs. `E:\` capacity bars, master **Weekly Logon Scan Toggle**, 7-day countdown badge, and **Scan Now** button.
2. **Exact Bloat Drilldown Explorer:** Breadcrumb folder tree sorted descending by byte size. Shows exact paths, file counts, rule badge (`Known Cache` vs. `Unknown Heavy`), protected lock icon on cloud/system roots, and per-item **Send to Recycle Bin** (default) or **Permanent Delete** actions.
3. **Rule Registry & Toggles:** Interactive toggle switches per rule (`Manual Clean`, `Include in Scan`, `Category`, `Delete Mode`), plus live preview of reclaimable GB before execution.
4. **Audit History:** Immutable table of every manual/scheduled scan & cleanup run (`timestamp UTC`, `trigger`, `bytes_freed`, `removed_count`, `skipped_locked_count`, error breakdown).

---

## 3. UI State Triad
* **Loading State:** Live SSE scan progress bar + current scanned folder path + skeleton rows.
* **Empty State:** Explicit clean state (*"Zero bloat above threshold detected"* / *"No audit runs yet"*).
* **Error State:** RFC 7807 error banner naming exact failing route/detail + **Retry** control.
