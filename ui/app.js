(() => {
  const TOKEN = window.__PURGER_TOKEN__ || "";
  const PALETTE = [
    "#2563eb",
    "#0ea5e9",
    "#059669",
    "#d97706",
    "#7c3aed",
    "#db2777",
    "#0d9488",
    "#4f46e5",
    "#ea580c",
    "#64748b",
  ];

  const state = {
    snapshot: null,
    rules: [],
    settings: null,
    auditLogs: [],
    defaultHome: null,
    isTopSummary: true,
    currentBrowsePath: null,
    parentBrowsePath: null,
    explorerNodes: [],
    selectedNodePath: null,
    hoveredPath: null,
    checkedExplorerPaths: new Set(),
    checkedRuleIds: new Set(),
    collectorItems: new Map(),
    manualDeleteMode: "recycle_bin",
    previewInspected: false,
    previewSignature: null,
    lastPreviewEstimate: null,
    lastAction: null,
  };

  const $ = (id) => document.getElementById(id);

  function fmtBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let idx = 0;
    let val = bytes;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx += 1;
    }
    return `${val.toFixed(idx === 0 ? 0 : 2)} ${units[idx]}`;
  }

  function normalizePathKey(rawPath) {
    if (!rawPath) return "";
    let p = String(rawPath).trim();
    if (!p) return "";
    p = p.replace(/[\\/]+$/, (m, offset) => {
      if (offset === 0) return p[0];
      if (offset === 2 && p[1] === ":") return p[2];
      return "";
    });
    if (/^[a-zA-Z]:/.test(p)) {
      p = p.replace(/\//g, "\\").toLowerCase();
    }
    return p;
  }

  function clearEl(el) {
    if (!el) return;
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function showError(msg, retryFn = null) {
    $("errorText").textContent = msg;
    state.lastAction = retryFn;
    $("errorBanner").classList.remove("hidden");
  }

  function hideError() {
    $("errorBanner").classList.add("hidden");
    state.lastAction = null;
  }

  function showResult(msg) {
    $("resultText").textContent = msg;
    $("resultBanner").classList.remove("hidden");
  }

  async function parseErrorResponse(resp) {
    let detail = `HTTP ${resp.status}`;
    const ctype = resp.headers.get("content-type") || "";
    if (ctype.includes("json")) {
      const body = await resp.json();
      const code = body.error_code ? `[${body.error_code}] ` : "";
      const title = body.title ? `${body.title}: ` : "";
      const msg = body.detail || detail;
      const reqId = body.request_id ? ` (req: ${body.request_id})` : "";
      detail = `${code}${title}${msg}${reqId}`;
    } else {
      const txt = (await resp.text()).trim();
      if (txt) detail = `${detail}: ${txt.slice(0, 200)}`;
    }
    return detail;
  }

  async function apiFetch(url, options = {}) {
    const headers = Object.assign(
      { "X-Purger-Token": TOKEN, "Content-Type": "application/json" },
      options.headers || {}
    );
    let resp;
    try {
      resp = await fetch(url, Object.assign({}, options, { headers }));
    } catch (err) {
      const errMsg = err && err.message ? err.message : "Network error";
      throw new Error(
        `Local Purger backend is unreachable (${errMsg}). Verify Purger is running and click Retry.`
      );
    }
    if (!resp.ok) {
      throw new Error(await parseErrorResponse(resp));
    }
    return resp.json();
  }

  function classifyNode(node) {
    const reason = String(node.protection_reason || "").toLowerCase();
    const nameLow = String(node.name || "").toLowerCase();
    const pathStr = String(node.path || "").trim();

    if (node.protected) {
      // Personal folders, cloud sync roots, workspaces, and credentials MUST remain Protected
      const personalOrCloudOrWorkspace =
        /\b(personal|shell folder|desktop|documents|downloads|pictures|movies|music|videos|favorites|sync|cloud|icloud|onedrive|dropbox|nextcloud|owncloud|syncthing|mobile documents|git|pyvenv|credential|ssh|gnupg|aws|kube|pki|symlink|junction|reparse|unc|sqlite|secret|roaming|outside allowed|structural)\b/i.test(
          reason
        );

      const isInstalledApp =
        nameLow.endsWith(".app") ||
        nameLow.endsWith(".bundle") ||
        nameLow.endsWith(".photoslibrary") ||
        /\b(installed application|macos application|homebrew runtime|flatpak|snap|desktop entry app)\b/i.test(
          reason
        ) ||
        /appdata\\local\\programs/i.test(reason);

      if (isInstalledApp) {
        return {
          key: "installed_app",
          label: "Installed App",
          badgeClass: "badge-installed-app",
          isSystemOrApp: true,
        };
      }

      if (!personalOrCloudOrWorkspace) {
        const isSystemFloorReason =
          /\b(system or library root|windows system or program files|critical macos library state|critical linux user config)\b/i.test(
            reason
          );
        const isSystemFloorPath =
          /^\/(system|usr|bin|sbin|etc|library)(\/|$)/i.test(pathStr) ||
          /^[a-z]:\\(windows|program files|program files \(x86\)|programdata)(\\|$)/i.test(pathStr);
        if (isSystemFloorReason || isSystemFloorPath) {
          return {
            key: "system_daemon",
            label: "System Daemon",
            badgeClass: "badge-system-daemon",
            isSystemOrApp: true,
          };
        }
      }

      return {
        key: "protected",
        label: "Protected",
        badgeClass: "badge-locked",
        isSystemOrApp: false,
      };
    }

    if (node.matched_rule_id != null) {
      return {
        key: "verified_rule",
        label: "Verified Rule",
        badgeClass: "badge-verified-rule",
        isSystemOrApp: false,
      };
    }

    if (
      nameLow.endsWith(".app") ||
      nameLow.endsWith(".bundle") ||
      nameLow.endsWith(".photoslibrary")
    ) {
      return {
        key: "installed_app",
        label: "Installed App",
        badgeClass: "badge-installed-app",
        isSystemOrApp: true,
      };
    }

    return {
      key: "reviewable",
      label: "Reviewable",
      badgeClass: "badge-reviewable",
      isSystemOrApp: false,
    };
  }

  function createBadge(text, className, title = "") {
    const b = document.createElement("span");
    b.className = `badge ${className}`;
    b.textContent = text;
    if (title) b.title = title;
    return b;
  }

  function getMergedRules() {
    const snapRules = (state.snapshot && state.snapshot.rules) || [];
    const snapMap = new Map(snapRules.map((r) => [r.id, r]));
    const base = state.rules && state.rules.length > 0 ? state.rules : snapRules;
    return base.map((r) => {
      const s = snapMap.get(r.id);
      return s
        ? Object.assign({}, r, {
            exists_on_disk: s.exists_on_disk,
            size_bytes: s.size_bytes,
            file_count: s.file_count,
          })
        : r;
    });
  }

  function findRuleById(ruleId) {
    if (!ruleId) return null;
    return getMergedRules().find((r) => r.id === ruleId) || null;
  }

  function computeOutlierMap(nodes) {
    const pos = (nodes || []).filter((n) => (n.size_bytes || 0) > 0);
    const totalBytes = pos.reduce((sum, n) => sum + n.size_bytes, 0);
    const outliers = new Set();
    if (totalBytes <= 0 || pos.length === 0) {
      return { totalBytes: 0, outliers };
    }
    let statThreshold = Infinity;
    if (pos.length >= 3) {
      const mean = totalBytes / pos.length;
      const variance =
        pos.reduce((acc, n) => acc + Math.pow(n.size_bytes - mean, 2), 0) / pos.length;
      statThreshold = mean + 1.5 * Math.sqrt(variance);
    }
    for (const n of pos) {
      const sharePct = (n.size_bytes / totalBytes) * 100;
      if (sharePct >= 35 || (pos.length >= 3 && n.size_bytes > statThreshold)) {
        outliers.add(normalizePathKey(n.path));
      }
    }
    return { totalBytes, outliers };
  }

  function computeCleanSelection() {
    const mergedRules = getMergedRules();
    const ruleMap = new Map(mergedRules.map((r) => [r.id, r]));
    const nodeByKey = new Map();
    for (const n of (state.snapshot && state.snapshot.top_items) || []) {
      nodeByKey.set(normalizePathKey(n.path), n);
    }
    for (const n of state.explorerNodes || []) {
      nodeByKey.set(normalizePathKey(n.path), n);
    }

    const selectedRuleIds = [];
    const selectedRules = [];
    const coveredRulePaths = new Set();
    const coveredRuleIdSet = new Set();

    for (const rid of state.checkedRuleIds) {
      const rule = ruleMap.get(rid);
      if (!rule) continue;
      selectedRuleIds.push(rule.id);
      selectedRules.push(rule);
      coveredRuleIdSet.add(rule.id);
      coveredRulePaths.add(normalizePathKey(rule.target_path));
    }

    const manualByKey = new Map();
    for (const [key, item] of state.collectorItems.entries()) {
      if (item && !item.protected) {
        manualByKey.set(key, item);
      }
    }
    for (const key of state.checkedExplorerPaths) {
      if (manualByKey.has(key)) continue;
      const node = nodeByKey.get(key);
      if (!node || node.protected) continue;
      const cls = classifyNode(node);
      if (cls.isSystemOrApp) continue;
      manualByKey.set(key, node);
    }

    const manualItems = [];
    for (const [key, item] of manualByKey.entries()) {
      if (coveredRulePaths.has(key)) continue;
      if (item.matched_rule_id && coveredRuleIdSet.has(item.matched_rule_id)) continue;
      manualItems.push(item);
    }

    const ruleBytes = selectedRules.reduce((sum, r) => sum + (r.size_bytes || 0), 0);
    const manualBytes = manualItems.reduce((sum, it) => sum + (it.size_bytes || 0), 0);
    const selectedCount = selectedRules.length + manualItems.length;
    const selectedTotalBytes = ruleBytes + manualBytes;

    const sortedRuleIds = [...selectedRuleIds].sort();
    const sortedManualPaths = manualItems.map((it) => it.path).sort();
    const signature = JSON.stringify({
      scan_id: state.snapshot ? state.snapshot.scan_id : "",
      rule_ids: sortedRuleIds,
      manual_paths: sortedManualPaths.map((p) => normalizePathKey(p)),
      manual_delete_mode: state.manualDeleteMode,
    });

    return {
      selectedRules,
      selectedRuleIds: sortedRuleIds,
      manualItems,
      manualPaths: sortedManualPaths,
      selectedCount,
      selectedTotalBytes,
      signature,
    };
  }

  function invalidatePreviewIfStale() {
    const sel = computeCleanSelection();
    if (state.previewSignature !== sel.signature) {
      state.previewInspected = false;
      state.lastPreviewEstimate = null;
      const panel = $("cleanPreviewPanel");
      if (panel) panel.classList.add("hidden");
    }
  }

  function updateStagingBar() {
    invalidatePreviewIfStale();
    const sel = computeCleanSelection();
    $("stagedTotalCount").textContent = `${sel.selectedCount} target${sel.selectedCount === 1 ? "" : "s"}`;
    $("stagedTotalBytes").textContent = fmtBytes(sel.selectedTotalBytes);

    const modeBadge = $("manualDeleteModeBadge");
    modeBadge.textContent = state.manualDeleteMode;
    modeBadge.className = `badge mono ${
      state.manualDeleteMode === "permanent" ? "badge-perm" : "badge-bin"
    }`;

    const hasSnapshot = Boolean(state.snapshot && state.snapshot.scan_id);
    $("previewCleanBtn").disabled = !hasSnapshot || sel.selectedCount === 0;
    const previewValid =
      hasSnapshot &&
      sel.selectedCount > 0 &&
      state.previewInspected === true &&
      state.previewSignature === sel.signature;
    $("executeStagedCleanBtn").disabled = !previewValid;
  }

  function renderCollectorShelf() {
    const listEl = $("collectorList");
    const countEl = $("collectorCount");
    const bytesEl = $("collectorBytes");
    const clearBtn = $("collectorClearBtn");

    const items = Array.from(state.collectorItems.values());
    const totalBytes = items.reduce((sum, it) => sum + (it.size_bytes || 0), 0);
    countEl.textContent = `${items.length} staged`;
    bytesEl.textContent = fmtBytes(totalBytes);
    clearBtn.disabled = items.length === 0;

    clearEl(listEl);
    if (items.length === 0) {
      const empty = document.createElement("div");
      empty.className = "muted empty-inline";
      empty.textContent =
        "Collector shelf is empty. Use \"+ Stage\" on any unprotected item to gather targets.";
      listEl.appendChild(empty);
      updateStagingBar();
      return;
    }

    for (const item of items) {
      const key = normalizePathKey(item.path);
      const chip = document.createElement("div");
      chip.className = "collector-chip";
      chip.dataset.nodePath = key;

      const info = document.createElement("div");
      info.className = "collector-chip-info";
      const title = document.createElement("strong");
      title.className = "truncate";
      title.textContent = item.name || item.path;
      const meta = document.createElement("span");
      meta.className = "mono muted truncate";
      meta.textContent = `${fmtBytes(item.size_bytes)} • ${item.path}`;
      meta.title = item.path;
      info.append(title, meta);

      const rmBtn = document.createElement("button");
      rmBtn.type = "button";
      rmBtn.className = "btn btn-ghost btn-small";
      rmBtn.textContent = "Remove";
      rmBtn.onclick = () => {
        state.collectorItems.delete(key);
        renderCollectorShelf();
        renderExplorerTableOnly();
      };

      chip.append(info, rmBtn);
      listEl.appendChild(chip);
    }
    updateStagingBar();
  }

  function stageNodeInCollector(node) {
    if (!node || node.protected) {
      showError(
        `Protected items cannot be staged for deletion: ${
          node && node.protection_reason ? node.protection_reason : "PathGuard Locked"
        }`
      );
      return false;
    }
    const cls = classifyNode(node);
    if (cls.isSystemOrApp) {
      showError(`${cls.label} entries are locked from collector staging.`);
      return false;
    }
    const key = normalizePathKey(node.path);
    if (!key) return false;
    if (!state.collectorItems.has(key)) {
      state.collectorItems.set(key, {
        path: node.path,
        name: node.name || node.path,
        size_bytes: node.size_bytes || 0,
        file_count: node.file_count || 0,
        is_dir: Boolean(node.is_dir),
        protected: false,
        matched_rule_id: node.matched_rule_id || null,
      });
    }
    renderCollectorShelf();
    renderExplorerTableOnly();
    return true;
  }

  function renderDrives(drives) {
    const grid = $("drivesGrid");
    clearEl(grid);
    if (!drives || drives.length === 0) {
      const empty = document.createElement("div");
      empty.className = "drive-card muted";
      empty.textContent = "No mounted drives detected.";
      grid.appendChild(empty);
      return;
    }
    for (const d of drives) {
      const card = document.createElement("div");
      card.className = "drive-card";

      const top = document.createElement("div");
      top.className = "drive-top";
      const title = document.createElement("strong");
      title.textContent = `Drive ${d.drive}`;
      const free = document.createElement("span");
      free.className = "mono";
      free.textContent = `${fmtBytes(d.free_bytes)} free`;
      top.append(title, free);

      const barWrap = document.createElement("div");
      barWrap.className = `drive-bar ${d.used_pct >= 88 ? "crit" : ""}`;
      const fill = document.createElement("span");
      fill.style.width = `${Math.min(100, d.used_pct)}%`;
      barWrap.appendChild(fill);

      const sub = document.createElement("div");
      sub.className = "muted mono";
      sub.textContent = `${fmtBytes(d.used_bytes)} used of ${fmtBytes(d.total_bytes)} (${d.used_pct}%)`;

      card.append(top, barWrap, sub);
      grid.appendChild(card);
    }
  }

  function renderSummary() {
    const snap = state.snapshot;
    const mergedRules = getMergedRules();
    if (!snap) {
      $("reclaimableStat").textContent = "Run scan";
      $("lastScanStat").textContent = "No scan run yet";
      $("cleanEnabledBtn").disabled = true;
    } else {
      const enabledBytes = mergedRules
        .filter((r) => r.enabled_manual)
        .reduce((acc, r) => acc + (r.size_bytes || 0), 0);
      $("reclaimableStat").textContent = fmtBytes(enabledBytes);
      $("lastScanStat").textContent = `${new Date(snap.created_at).toLocaleTimeString()} (${snap.duration_ms.toFixed(0)} ms)`;
      const hasCleanable = mergedRules.some((r) => r.enabled_manual && (r.size_bytes || 0) > 0);
      $("cleanEnabledBtn").disabled = !hasCleanable;
    }

    if (state.settings) {
      $("weeklyScheduleToggle").checked = Boolean(state.settings.weekly_scan_enabled);
      $("taskBadge").textContent = state.settings.task_scheduler_installed ? "Task Installed" : "Task Off";
      $("cooldownStat").textContent = `${state.settings.weekly_cooldown_days} days (scan-only)`;
    }
    updateStagingBar();
  }

  function openConfirm(title, bodyText, onConfirm) {
    const dialog = $("confirmDialog");
    $("confirmTitle").textContent = title;
    $("confirmBody").textContent = bodyText;
    const proceed = $("confirmProceedBtn");
    const cancel = $("confirmCancelBtn");
    proceed.onclick = async () => {
      dialog.close();
      try {
        await onConfirm();
      } catch (err) {
        showError(err && err.message ? err.message : String(err));
      }
    };
    cancel.onclick = () => dialog.close();
    dialog.showModal();
  }

  function setHoveredPath(normKey, meta = null) {
    state.hoveredPath = normKey || null;
    document.querySelectorAll("[data-node-path]").forEach((el) => {
      el.classList.toggle("is-hovered", Boolean(normKey) && el.dataset.nodePath === normKey);
    });
    const readout = $("sunburstReadout");
    if (!readout) return;
    if (!normKey || !meta) {
      readout.textContent =
        "Hover or focus a slice, row, or treemap tile to inspect share and size.";
      return;
    }
    readout.textContent = `${meta.label}: ${fmtBytes(meta.size_bytes)} (${meta.sharePct.toFixed(1)}%) — ${meta.path || "Grouped small items"}`;
  }

  function selectDetailNode(node) {
    state.selectedNodePath = node ? normalizePathKey(node.path) : null;
    document.querySelectorAll("[data-node-path]").forEach((el) => {
      el.classList.toggle(
        "is-selected",
        Boolean(state.selectedNodePath) && el.dataset.nodePath === state.selectedNodePath
      );
    });

    const body = $("itemDetailBody");
    const badgeHost = $("detailBadgeHost");
    clearEl(body);
    clearEl(badgeHost);

    if (!node) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent =
        "Click any Explorer row or Treemap tile to inspect its canonical path, classification, protection reason, rule metadata, and safe actions.";
      body.appendChild(p);
      return;
    }

    const cls = classifyNode(node);
    const { totalBytes, outliers } = computeOutlierMap(state.explorerNodes);
    const sharePct = totalBytes > 0 ? ((node.size_bytes || 0) / totalBytes) * 100 : 0;
    const isOutlier = outliers.has(normalizePathKey(node.path));

    badgeHost.appendChild(createBadge(cls.label, cls.badgeClass));
    if (isOutlier) {
      badgeHost.appendChild(createBadge("Outlier", "badge-outlier"));
    }

    const title = document.createElement("h3");
    title.className = "detail-title";
    title.textContent = node.name || node.path;

    const pathEl = document.createElement("div");
    pathEl.className = "mono detail-path";
    pathEl.textContent = node.path;

    const stats = document.createElement("dl");
    stats.className = "detail-dl";
    const pairs = [
      ["Measured Size", fmtBytes(node.size_bytes)],
      ["Directory Share", `${sharePct.toFixed(1)}%`],
      ["File Count", String(node.file_count)],
      ["Entry Type", node.is_dir ? "Directory" : "File"],
      ["Classification", cls.label],
    ];
    for (const [k, v] of pairs) {
      const dt = document.createElement("dt");
      dt.textContent = k;
      const dd = document.createElement("dd");
      dd.className = "mono";
      dd.textContent = v;
      stats.append(dt, dd);
    }

    const reasonBox = document.createElement("div");
    reasonBox.className = "detail-note";
    if (node.protected) {
      reasonBox.textContent = `Protection Reason: ${
        node.protection_reason || "Protected by PathGuard safety floor."
      }`;
    } else if (node.matched_rule_id) {
      const r = findRuleById(node.matched_rule_id);
      if (r) {
        reasonBox.textContent = `Rule Metadata: ${r.name} (${r.category}) • Default mode: ${r.delete_mode} • Quick Clean: ${
          r.enabled_manual ? "Enabled" : "Off by default"
        }`;
      } else {
        reasonBox.textContent = `Matched Verified Rule: ${node.matched_rule_id}`;
      }
    } else {
      reasonBox.textContent =
        "Unclassified user item. Review contents with AI Inspector or stage in Collector before Preview.";
    }

    const actions = document.createElement("div");
    actions.className = "detail-actions";

    const aiBtn = document.createElement("button");
    aiBtn.type = "button";
    aiBtn.className = "btn btn-ghost btn-small";
    aiBtn.textContent = "Inspect with AI";
    aiBtn.onclick = () => askAboutPath(node.path);
    actions.appendChild(aiBtn);

    if (node.is_dir) {
      const drillBtn = document.createElement("button");
      drillBtn.type = "button";
      drillBtn.className = "btn btn-ghost btn-small";
      drillBtn.textContent = "Drill Down";
      drillBtn.onclick = () => browsePath(node.path);
      actions.appendChild(drillBtn);
    }

    if (!node.protected && !cls.isSystemOrApp) {
      const stageBtn = document.createElement("button");
      stageBtn.type = "button";
      stageBtn.className = "btn btn-primary btn-small";
      const key = normalizePathKey(node.path);
      stageBtn.textContent = state.collectorItems.has(key) ? "Staged in Collector" : "Stage in Collector";
      stageBtn.disabled = state.collectorItems.has(key);
      stageBtn.onclick = () => {
        if (stageNodeInCollector(node)) {
          selectDetailNode(node);
        }
      };
      actions.appendChild(stageBtn);
    } else {
      const lockBadge = createBadge("Locked", "badge-locked");
      actions.appendChild(lockBadge);
    }

    body.append(title, pathEl, stats, reasonBox, actions);
  }

  function polarToCartesian(cx, cy, r, angleDeg) {
    const rad = ((angleDeg - 90) * Math.PI) / 180;
    return {
      x: cx + r * Math.cos(rad),
      y: cy + r * Math.sin(rad),
    };
  }

  function buildAnnulusArcPath(cx, cy, rIn, rOut, startDeg, endDeg) {
    const p1 = polarToCartesian(cx, cy, rOut, startDeg);
    const p2 = polarToCartesian(cx, cy, rOut, endDeg);
    const p3 = polarToCartesian(cx, cy, rIn, endDeg);
    const p4 = polarToCartesian(cx, cy, rIn, startDeg);
    const largeArc = endDeg - startDeg > 180 ? 1 : 0;
    const nums = [p1.x, p1.y, p2.x, p2.y, p3.x, p3.y, p4.x, p4.y];
    if (!nums.every((n) => Number.isFinite(n))) return "";
    return [
      `M ${p1.x.toFixed(2)} ${p1.y.toFixed(2)}`,
      `A ${rOut} ${rOut} 0 ${largeArc} 1 ${p2.x.toFixed(2)} ${p2.y.toFixed(2)}`,
      `L ${p3.x.toFixed(2)} ${p3.y.toFixed(2)}`,
      `A ${rIn} ${rIn} 0 ${largeArc} 0 ${p4.x.toFixed(2)} ${p4.y.toFixed(2)}`,
      "Z",
    ].join(" ");
  }

  function renderSunburst(nodes) {
    const svg = $("sunburstSvg");
    const emptyEl = $("sunburstEmpty");
    const legend = $("sunburstLegend");
    const centerLabel = $("sunburstCenterLabel");
    const centerBytes = $("sunburstCenterBytes");
    const zoomBtn = $("sunburstZoomOutBtn");

    clearEl(svg);
    clearEl(legend);

    const folderTitle = state.isTopSummary
      ? "Top Bloat"
      : (state.currentBrowsePath || "").split(/[\\/]/).filter(Boolean).pop() ||
        state.currentBrowsePath ||
        "Root";
    centerLabel.textContent = folderTitle;
    centerLabel.title = state.currentBrowsePath || "Top Detected Bloat";
    zoomBtn.disabled = state.isTopSummary || !state.parentBrowsePath;

    const pos = (nodes || [])
      .filter((n) => Number.isFinite(n.size_bytes) && n.size_bytes > 0)
      .sort((a, b) => b.size_bytes - a.size_bytes);
    const totalBytes = pos.reduce((s, n) => s + n.size_bytes, 0);

    if (!Number.isFinite(totalBytes) || totalBytes <= 0 || pos.length === 0) {
      centerBytes.textContent = "0 B";
      emptyEl.classList.remove("hidden");
      return;
    }

    emptyEl.classList.add("hidden");
    centerBytes.textContent = fmtBytes(totalBytes);

    const slices = [];
    let otherBytes = 0;
    let otherCount = 0;
    for (const n of pos) {
      const deg = (n.size_bytes / totalBytes) * 360;
      if (deg < 1.0) {
        otherBytes += n.size_bytes;
        otherCount += 1;
      } else {
        slices.push({
          label: n.name || n.path,
          path: n.path,
          size_bytes: n.size_bytes,
          sharePct: (n.size_bytes / totalBytes) * 100,
          node: n,
        });
      }
    }
    if (otherBytes > 0) {
      slices.push({
        label: `Other (${otherCount} small)`,
        path: "",
        size_bytes: otherBytes,
        sharePct: (otherBytes / totalBytes) * 100,
        node: null,
      });
    }

    const ns = "http://www.w3.org/2000/svg";
    const cx = 130;
    const cy = 130;
    const rIn = 52;
    const rOut = 114;

    let cursorDeg = 0;
    slices.forEach((slice, idx) => {
      const color = slice.node ? PALETTE[idx % (PALETTE.length - 1)] : "#94a3b8";
      const spanDeg = (slice.size_bytes / totalBytes) * 360;
      const endDeg = Math.min(360, cursorDeg + spanDeg);
      const normKey = slice.node ? normalizePathKey(slice.node.path) : "";

      let shape;
      if (spanDeg >= 359.9) {
        // Full 360-degree single-item annulus via concentric circle stroke
        shape = document.createElementNS(ns, "circle");
        shape.setAttribute("cx", String(cx));
        shape.setAttribute("cy", String(cy));
        shape.setAttribute("r", String((rIn + rOut) / 2));
        shape.setAttribute("fill", "none");
        shape.setAttribute("stroke", color);
        shape.setAttribute("stroke-width", String(rOut - rIn));
      } else {
        const d = buildAnnulusArcPath(cx, cy, rIn, rOut, cursorDeg, endDeg);
        if (!d) {
          cursorDeg = endDeg;
          return;
        }
        shape = document.createElementNS(ns, "path");
        shape.setAttribute("d", d);
        shape.setAttribute("fill", color);
        shape.setAttribute("stroke", "#ffffff");
        shape.setAttribute("stroke-width", "1.5");
      }

      shape.classList.add("sunburst-slice");
      if (normKey) shape.dataset.nodePath = normKey;
      shape.setAttribute("tabindex", "0");
      shape.setAttribute("role", "button");
      shape.setAttribute(
        "aria-label",
        `${slice.label} ${fmtBytes(slice.size_bytes)} (${slice.sharePct.toFixed(1)}%)`
      );
      const titleEl = document.createElementNS(ns, "title");
      titleEl.textContent = `${slice.label}: ${fmtBytes(slice.size_bytes)} (${slice.sharePct.toFixed(1)}%)`;
      shape.appendChild(titleEl);

      shape.addEventListener("mouseenter", () => setHoveredPath(normKey, slice));
      shape.addEventListener("mouseleave", () => setHoveredPath(null, null));
      shape.addEventListener("focus", () => setHoveredPath(normKey, slice));
      shape.addEventListener("blur", () => setHoveredPath(null, null));
      shape.addEventListener("click", () => {
        if (slice.node && slice.node.is_dir) {
          browsePath(slice.node.path);
        } else if (slice.node) {
          selectDetailNode(slice.node);
        }
      });
      shape.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          if (slice.node && slice.node.is_dir) browsePath(slice.node.path);
          else if (slice.node) selectDetailNode(slice.node);
        }
      });
      svg.appendChild(shape);

      if (idx < 6) {
        const legRow = document.createElement("div");
        legRow.className = "legend-item";
        if (normKey) legRow.dataset.nodePath = normKey;
        const swatch = document.createElement("span");
        swatch.className = "legend-swatch";
        swatch.style.backgroundColor = color;
        const lbl = document.createElement("span");
        lbl.className = "truncate";
        lbl.textContent = slice.label;
        const val = document.createElement("span");
        val.className = "mono muted";
        val.textContent = `${slice.sharePct.toFixed(1)}%`;
        legRow.append(swatch, lbl, val);
        legRow.addEventListener("mouseenter", () => setHoveredPath(normKey, slice));
        legRow.addEventListener("mouseleave", () => setHoveredPath(null, null));
        legend.appendChild(legRow);
      }

      cursorDeg = endDeg;
    });
  }

  function layoutTreemapRects(items, x, y, w, h, out) {
    if (!items || items.length === 0 || w <= 0 || h <= 0) return;
    if (items.length === 1) {
      out.push({ item: items[0], x, y, w, h });
      return;
    }
    const total = items.reduce((s, it) => s + it.size_bytes, 0);
    if (total <= 0) return;

    let half = 0;
    let splitIdx = 1;
    for (let i = 0; i < items.length - 1; i++) {
      half += items[i].size_bytes;
      splitIdx = i + 1;
      if (half >= total / 2) break;
    }
    const left = items.slice(0, splitIdx);
    const right = items.slice(splitIdx);
    const ratio = Math.max(0.05, Math.min(0.95, half / total));

    if (w >= h) {
      const lw = w * ratio;
      layoutTreemapRects(left, x, y, lw, h, out);
      layoutTreemapRects(right, x + lw, y, w - lw, h, out);
    } else {
      const lh = h * ratio;
      layoutTreemapRects(left, x, y, w, lh, out);
      layoutTreemapRects(right, x, y + lh, w, h - lh, out);
    }
  }

  function renderTreemap(nodes) {
    const canvas = $("treemapCanvas");
    const note = $("treemapOutlierNote");
    clearEl(canvas);

    const { totalBytes, outliers } = computeOutlierMap(nodes);
    note.textContent = `${outliers.size} outlier${outliers.size === 1 ? "" : "s"}`;

    const pos = (nodes || [])
      .filter((n) => Number.isFinite(n.size_bytes) && n.size_bytes > 0)
      .sort((a, b) => b.size_bytes - a.size_bytes);

    if (totalBytes <= 0 || pos.length === 0) {
      const empty = document.createElement("div");
      empty.className = "chart-empty";
      empty.textContent = "No positive-byte entries to plot in treemap.";
      canvas.appendChild(empty);
      return;
    }

    const capped = pos.slice(0, 22);
    const tailBytes = pos.slice(22).reduce((s, n) => s + n.size_bytes, 0);
    if (tailBytes > 0) {
      capped.push({
        path: "",
        name: `Other (${pos.length - 22})`,
        is_dir: false,
        size_bytes: tailBytes,
        file_count: 0,
        protected: true,
        protection_reason: null,
        matched_rule_id: null,
        _synthetic: true,
      });
    }

    const rects = [];
    layoutTreemapRects(capped, 0, 0, 100, 100, rects);

    rects.forEach((r, idx) => {
      const n = r.item;
      const normKey = n._synthetic ? "" : normalizePathKey(n.path);
      const sharePct = (n.size_bytes / totalBytes) * 100;
      const isOutlier = !n._synthetic && outliers.has(normKey);
      const cls = n._synthetic ? { badgeClass: "badge-locked", label: "Other" } : classifyNode(n);

      const tile = document.createElement("div");
      tile.className = `treemap-tile ${isOutlier ? "is-outlier" : ""}`;
      if (normKey) tile.dataset.nodePath = normKey;
      tile.setAttribute("role", "listitem");
      tile.setAttribute("tabindex", "0");
      tile.style.left = `${r.x.toFixed(3)}%`;
      tile.style.top = `${r.y.toFixed(3)}%`;
      tile.style.width = `${r.w.toFixed(3)}%`;
      tile.style.height = `${r.h.toFixed(3)}%`;
      tile.style.backgroundColor = n._synthetic
        ? "#e2e8f0"
        : isOutlier
        ? "#fff7ed"
        : idx % 2 === 0
        ? "#eff6ff"
        : "#f8fafc";
      tile.title = `${n.name || n.path} — ${fmtBytes(n.size_bytes)} (${sharePct.toFixed(1)}%)`;

      const top = document.createElement("div");
      top.className = "treemap-tile-head";
      const nameSpan = document.createElement("span");
      nameSpan.className = "treemap-name truncate";
      nameSpan.textContent = n.name || n.path;
      top.appendChild(nameSpan);
      if (isOutlier) {
        const oTag = document.createElement("span");
        oTag.className = "badge badge-outlier";
        oTag.textContent = "Outlier";
        top.appendChild(oTag);
      }

      const meta = document.createElement("div");
      meta.className = "treemap-meta mono";
      meta.textContent = `${fmtBytes(n.size_bytes)} • ${sharePct.toFixed(1)}%`;

      const tag = document.createElement("div");
      tag.className = "treemap-class";
      if (!n._synthetic) tag.appendChild(createBadge(cls.label, cls.badgeClass));

      if (r.w >= 11 && r.h >= 12) {
        tile.append(top, meta);
        if (r.h >= 22) tile.appendChild(tag);
      } else if (r.w >= 6 && r.h >= 8) {
        tile.append(top);
      }

      tile.addEventListener("mouseenter", () =>
        setHoveredPath(normKey, {
          label: n.name || n.path,
          path: n.path,
          size_bytes: n.size_bytes,
          sharePct,
        })
      );
      tile.addEventListener("mouseleave", () => setHoveredPath(null, null));
      tile.addEventListener("focus", () =>
        setHoveredPath(normKey, {
          label: n.name || n.path,
          path: n.path,
          size_bytes: n.size_bytes,
          sharePct,
        })
      );
      tile.addEventListener("blur", () => setHoveredPath(null, null));
      tile.addEventListener("click", () => {
        if (!n._synthetic) selectDetailNode(n);
      });
      tile.addEventListener("dblclick", () => {
        if (!n._synthetic && n.is_dir) browsePath(n.path);
      });
      tile.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" && !n._synthetic) selectDetailNode(n);
      });

      canvas.appendChild(tile);
    });
  }

  function renderExplorerTableOnly() {
    const tbody = $("explorerBody");
    clearEl(tbody);
    const nodes = state.explorerNodes || [];
    const { totalBytes, outliers } = computeOutlierMap(nodes);

    if (nodes.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 7;
      td.className = "muted";
      td.textContent = "No items above 0 bytes here. Click 'Scan System Now' to inspect your drive.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const node of nodes) {
      const normKey = normalizePathKey(node.path);
      const cls = classifyNode(node);
      const sharePct = totalBytes > 0 ? ((node.size_bytes || 0) / totalBytes) * 100 : 0;
      const isOutlier = outliers.has(normKey);

      const tr = document.createElement("tr");
      tr.dataset.nodePath = normKey;
      if (isOutlier) tr.classList.add("is-outlier");
      if (state.selectedNodePath === normKey) tr.classList.add("is-selected");
      if (state.hoveredPath === normKey) tr.classList.add("is-hovered");

      tr.addEventListener("mouseenter", () =>
        setHoveredPath(normKey, {
          label: node.name || node.path,
          path: node.path,
          size_bytes: node.size_bytes,
          sharePct,
        })
      );
      tr.addEventListener("mouseleave", () => setHoveredPath(null, null));
      tr.addEventListener("click", (ev) => {
        if (ev.target && ev.target.closest("button, input, a")) return;
        selectDetailNode(node);
      });

      // Checkbox column (Safety Default: non-rule, protected, System Daemon, Installed App, enabled_manual===false NEVER pre-checked)
      const tdCb = document.createElement("td");
      tdCb.className = "cb-col";
      const cb = document.createElement("input");
      cb.type = "checkbox";
      const blocked = Boolean(node.protected) || cls.isSystemOrApp;
      cb.disabled = blocked;
      cb.checked = !blocked && state.checkedExplorerPaths.has(normKey);
      cb.setAttribute("aria-label", `Select ${node.name || node.path}`);
      if (blocked) {
        cb.title = node.protection_reason || `${cls.label} cannot be selected`;
      }
      cb.onchange = () => {
        if (cb.checked) state.checkedExplorerPaths.add(normKey);
        else state.checkedExplorerPaths.delete(normKey);
        updateStagingBar();
      };
      tdCb.appendChild(cb);

      const tdLoc = document.createElement("td");
      tdLoc.style.maxWidth = "340px";
      const locTop = document.createElement("div");
      locTop.className = "loc-top";
      if (node.is_dir) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "link-btn";
        btn.textContent = node.name || node.path;
        btn.title = node.path;
        btn.onclick = () => browsePath(node.path);
        locTop.appendChild(btn);
      } else {
        const span = document.createElement("span");
        span.textContent = node.name;
        locTop.appendChild(span);
      }
      if (isOutlier) {
        locTop.appendChild(createBadge("Outlier", "badge-outlier"));
      }
      tdLoc.appendChild(locTop);
      const subPath = document.createElement("div");
      subPath.className = "muted mono truncate";
      subPath.style.fontSize = "0.74rem";
      subPath.textContent = node.path;
      subPath.title = node.path;
      tdLoc.appendChild(subPath);

      const tdSize = document.createElement("td");
      tdSize.className = "num mono";
      tdSize.textContent = fmtBytes(node.size_bytes);

      const tdShare = document.createElement("td");
      tdShare.className = "num mono";
      tdShare.textContent = `${sharePct.toFixed(1)}%`;

      const tdFiles = document.createElement("td");
      tdFiles.className = "num mono";
      tdFiles.textContent = String(node.file_count);

      const tdStatus = document.createElement("td");
      tdStatus.appendChild(
        createBadge(cls.label, cls.badgeClass, node.protection_reason || "")
      );
      if (node.protected && node.protection_reason) {
        const reasonEl = document.createElement("div");
        reasonEl.className = "muted";
        reasonEl.style.fontSize = "0.72rem";
        reasonEl.textContent = node.protection_reason;
        tdStatus.appendChild(reasonEl);
      } else if (node.matched_rule_id) {
        const r = findRuleById(node.matched_rule_id);
        const rEl = document.createElement("div");
        rEl.className = "muted mono";
        rEl.style.fontSize = "0.72rem";
        rEl.textContent = r
          ? `${node.matched_rule_id} (${r.delete_mode})`
          : node.matched_rule_id;
        tdStatus.appendChild(rEl);
      }

      const tdAct = document.createElement("td");
      tdAct.className = "actions-col";
      const explainBtn = document.createElement("button");
      explainBtn.type = "button";
      explainBtn.className = "btn btn-ghost btn-small";
      explainBtn.textContent = "Explain";
      explainBtn.onclick = () => askAboutPath(node.path);
      tdAct.appendChild(explainBtn);

      if (!node.protected && !cls.isSystemOrApp && state.snapshot) {
        const stageBtn = document.createElement("button");
        stageBtn.type = "button";
        stageBtn.className = "btn btn-ghost btn-small";
        const isStaged = state.collectorItems.has(normKey);
        stageBtn.textContent = isStaged ? "Staged" : "+ Stage";
        stageBtn.disabled = isStaged;
        stageBtn.onclick = () => stageNodeInCollector(node);

        const binBtn = document.createElement("button");
        binBtn.type = "button";
        binBtn.className = "btn btn-warn btn-small";
        binBtn.textContent = "Recycle Bin";
        binBtn.onclick = () => stageItemAndPreview(node, "recycle_bin");

        const permBtn = document.createElement("button");
        permBtn.type = "button";
        permBtn.className = "btn btn-ghost btn-small";
        permBtn.textContent = "Delete";
        permBtn.onclick = () => stageItemAndPreview(node, "permanent");

        tdAct.append(stageBtn, binBtn, permBtn);
      } else {
        const lockTxt = document.createElement("span");
        lockTxt.className = "muted";
        lockTxt.style.marginLeft = "0.4rem";
        lockTxt.textContent = node.protected || cls.isSystemOrApp ? "Locked" : "Scan first";
        tdAct.appendChild(lockTxt);
      }

      tr.append(tdCb, tdLoc, tdSize, tdShare, tdFiles, tdStatus, tdAct);
      tbody.appendChild(tr);
    }
  }

  function renderExplorerRows(nodes, currentPath, parentPath, isTopSummary = false) {
    state.isTopSummary = Boolean(isTopSummary);
    state.currentBrowsePath = state.isTopSummary ? null : currentPath || null;
    state.parentBrowsePath = state.isTopSummary ? null : parentPath || null;
    state.explorerNodes = Array.isArray(nodes) ? nodes : [];

    // Strict safety default: clear row checkboxes when changing view; nothing auto-checked
    state.checkedExplorerPaths.clear();

    const modeBadge = $("explorerModeBadge");
    if (state.isTopSummary) {
      $("breadcrumbs").textContent = currentPath || "Top Detected Bloat (Home & AppData)";
      modeBadge.textContent = "Top Summary";
      modeBadge.className = "badge badge-locked";
    } else {
      $("breadcrumbs").textContent = currentPath || state.defaultHome || "/";
      modeBadge.textContent = "Directory Browse";
      modeBadge.className = "badge badge-verified-rule";
    }
    $("upDirBtn").disabled = state.isTopSummary || !state.parentBrowsePath;

    renderSunburst(state.explorerNodes);
    renderTreemap(state.explorerNodes);
    renderExplorerTableOnly();

    const activeSel = state.explorerNodes.find(
      (n) => normalizePathKey(n.path) === state.selectedNodePath
    );
    selectDetailNode(activeSel || state.explorerNodes[0] || null);
    updateStagingBar();
  }

  async function previewClean() {
    hideError();
    if (!state.snapshot || !state.snapshot.scan_id) {
      showError("Run a scan before previewing cleanup.");
      return;
    }
    const sel = computeCleanSelection();
    if (sel.selectedCount === 0) {
      showError("Select at least one rule or stage an unprotected item before Stage-1 Preview.");
      return;
    }

    const previewBtn = $("previewCleanBtn");
    previewBtn.disabled = true;
    previewBtn.textContent = "Simulating Blast Radius...";
    try {
      const payload = {
        scan_id: state.snapshot.scan_id,
        rule_ids: sel.selectedRuleIds,
        manual_paths: sel.manualPaths,
        manual_delete_mode: state.manualDeleteMode,
      };
      const estimate = await apiFetch("/api/v1/dev/blast-radius", {
        method: "POST",
        body: JSON.stringify(payload),
      });

      state.previewInspected = true;
      state.previewSignature = sel.signature;
      state.lastPreviewEstimate = estimate;
      renderPreviewPanel(sel, estimate);
      updateStagingBar();
    } catch (err) {
      state.previewInspected = false;
      state.previewSignature = null;
      showError(err.message, previewClean);
      updateStagingBar();
    } finally {
      previewBtn.textContent = "Stage 1: Preview Cleanup";
      updateStagingBar();
    }
  }

  function renderPreviewPanel(sel, estimate) {
    const panel = $("cleanPreviewPanel");
    const badges = $("previewModeBadges");
    const summaryEl = $("cleanPreviewSummary");
    const targetsEl = $("cleanPreviewTargets");
    const notesEl = $("cleanPreviewNotes");

    clearEl(badges);
    clearEl(summaryEl);
    clearEl(targetsEl);
    clearEl(notesEl);

    badges.appendChild(
      createBadge(
        estimate.reclaim_mode,
        estimate.reclaim_mode === "permanent" ? "badge-perm" : "badge-bin"
      )
    );
    if (sel.manualPaths.length > 0 && state.manualDeleteMode !== estimate.reclaim_mode) {
      badges.appendChild(
        createBadge(
          `manual:${state.manualDeleteMode}`,
          state.manualDeleteMode === "permanent" ? "badge-perm" : "badge-bin"
        )
      );
    }

    const sumStrong = document.createElement("strong");
    sumStrong.className = "mono";
    sumStrong.textContent = `${estimate.target_count} target(s) • ${fmtBytes(
      estimate.total_bytes
    )} verified (${fmtBytes(sel.selectedTotalBytes)} live staged) • ${estimate.total_files} files`;
    const sumSafe = document.createElement("div");
    sumSafe.className = "muted";
    sumSafe.textContent = estimate.safe_summary;
    summaryEl.append(sumStrong, sumSafe);

    for (const r of sel.selectedRules) {
      const row = document.createElement("div");
      row.className = "preview-target-row";
      row.appendChild(
        createBadge(r.delete_mode, r.delete_mode === "permanent" ? "badge-perm" : "badge-bin")
      );
      const pSpan = document.createElement("span");
      pSpan.className = "mono";
      pSpan.textContent = `${r.name}: ${r.target_path}`;
      const szSpan = document.createElement("span");
      szSpan.className = "mono muted";
      szSpan.textContent = fmtBytes(r.size_bytes || 0);
      row.append(pSpan, szSpan);
      targetsEl.appendChild(row);
    }

    for (const item of sel.manualItems) {
      const row = document.createElement("div");
      row.className = "preview-target-row";
      row.appendChild(
        createBadge(
          state.manualDeleteMode,
          state.manualDeleteMode === "permanent" ? "badge-perm" : "badge-bin"
        )
      );
      const pSpan = document.createElement("span");
      pSpan.className = "mono";
      pSpan.textContent = item.path;
      const szSpan = document.createElement("span");
      szSpan.className = "mono muted";
      szSpan.textContent = fmtBytes(item.size_bytes || 0);
      row.append(pSpan, szSpan);
      targetsEl.appendChild(row);
    }

    if (estimate.rebuild_commands && estimate.rebuild_commands.length > 0) {
      notesEl.textContent = `Rebuild notes (~${estimate.estimated_rebuild_minutes} min): ${estimate.rebuild_commands.join(" | ")}`;
    } else {
      notesEl.textContent =
        "Stage 1 Preview verified. Review paths and mode badges above, then click 'Stage 2: Confirm & Clean'.";
    }

    panel.classList.remove("hidden");
  }

  async function stageItemAndPreview(node, mode) {
    if (!stageNodeInCollector(node)) return;
    state.manualDeleteMode = mode;
    $("manualDeleteModeSelect").value = mode;
    state.previewInspected = false;
    state.previewSignature = null;
    updateStagingBar();
    const bar = $("stagingWorkflowBar");
    if (bar && bar.scrollIntoView) bar.scrollIntoView({ behavior: "smooth", block: "nearest" });
    await previewClean();
  }

  function renderRules() {
    const grid = $("rulesGrid");
    clearEl(grid);
    const rules = getMergedRules();
    for (const r of rules) {
      const card = document.createElement("div");
      card.className = "rule-card";

      const head = document.createElement("div");
      head.className = "rule-head";
      const titleBox = document.createElement("div");
      const strong = document.createElement("strong");
      strong.textContent = r.name;
      const cat = document.createElement("div");
      cat.className = "muted";
      cat.textContent = `${r.category} • ${fmtBytes(r.size_bytes)} (${r.file_count} files)`;
      titleBox.append(strong, cat);

      const badgesWrap = document.createElement("div");
      badgesWrap.className = "rule-badges";
      badgesWrap.appendChild(createBadge("Verified Rule", "badge-verified-rule"));
      badgesWrap.appendChild(
        createBadge(r.delete_mode, r.delete_mode === "permanent" ? "badge-perm" : "badge-bin")
      );
      head.append(titleBox, badgesWrap);

      const desc = document.createElement("p");
      desc.className = "muted";
      desc.style.margin = "0";
      desc.textContent = r.description;

      const pathEl = document.createElement("div");
      pathEl.className = "mono muted truncate";
      pathEl.style.fontSize = "0.75rem";
      pathEl.textContent = r.target_path;
      pathEl.title = r.target_path;

      const ctrls = document.createElement("div");
      ctrls.className = "rule-controls";

      const scanLbl = document.createElement("label");
      scanLbl.className = "toggle-inline";
      const scanCb = document.createElement("input");
      scanCb.type = "checkbox";
      scanCb.checked = r.enabled_scan;
      scanCb.onchange = () => updateRule(r.id, { enabled_scan: scanCb.checked });
      scanLbl.append(scanCb, document.createTextNode(" Scan"));

      const manLbl = document.createElement("label");
      manLbl.className = "toggle-inline";
      const manCb = document.createElement("input");
      manCb.type = "checkbox";
      manCb.checked = r.enabled_manual;
      manCb.onchange = () => updateRule(r.id, { enabled_manual: manCb.checked });
      manLbl.append(manCb, document.createTextNode(" Quick Clean"));

      const stageLbl = document.createElement("label");
      stageLbl.className = "toggle-inline";
      const stageCb = document.createElement("input");
      stageCb.type = "checkbox";
      stageCb.checked = state.checkedRuleIds.has(r.id);
      stageCb.onchange = () => {
        if (stageCb.checked) state.checkedRuleIds.add(r.id);
        else state.checkedRuleIds.delete(r.id);
        updateStagingBar();
      };
      stageLbl.append(stageCb, document.createTextNode(" Stage"));

      ctrls.append(scanLbl, manLbl, stageLbl);
      card.append(head, desc, pathEl, ctrls);
      grid.appendChild(card);
    }
  }

  function renderAuditLogs() {
    const tbody = $("auditBody");
    clearEl(tbody);
    if (!state.auditLogs || state.auditLogs.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6;
      td.className = "muted";
      td.textContent = "No cleanup runs logged yet.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    for (const log of state.auditLogs) {
      const tr = document.createElement("tr");
      const cells = [
        new Date(log.created_at).toLocaleString(),
        log.trigger_source,
        log.summary,
        fmtBytes(log.bytes_freed),
        String(log.removed_count),
        String(log.skipped_locked_count),
      ];
      cells.forEach((txt, idx) => {
        const td = document.createElement("td");
        if (idx >= 3) td.className = "num mono";
        td.textContent = txt;
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    }
  }

  async function loadState() {
    hideError();
    try {
      const data = await apiFetch("/api/v1/state");
      state.rules = data.rules || [];
      state.settings = data.settings;
      state.snapshot = data.latest_scan;
      state.auditLogs = data.audit_logs || [];
      state.defaultHome = data.default_browse_path;

      renderDrives(data.drives);
      renderSummary();
      renderRules();
      renderAuditLogs();
      renderCollectorShelf();

      if (state.snapshot && (state.isTopSummary || !state.currentBrowsePath)) {
        renderExplorerRows(
          state.snapshot.top_items,
          "Top Detected Bloat (Home & AppData)",
          null,
          true
        );
      } else if (!state.snapshot) {
        renderExplorerRows([], "Click 'Scan System Now' to inspect bloat", null, true);
      }
      refreshAiStatus();
    } catch (err) {
      showError(err.message, loadState);
    }
  }

  async function browsePath(targetPath) {
    hideError();
    try {
      const url = targetPath
        ? `/api/v1/browse?path=${encodeURIComponent(targetPath)}`
        : "/api/v1/browse";
      const data = await apiFetch(url);
      renderExplorerRows(data.children, data.current_path, data.parent_path, false);
    } catch (err) {
      showError(err.message, () => browsePath(targetPath));
    }
  }

  async function updateRule(ruleId, patch) {
    hideError();
    try {
      const updated = await apiFetch(`/api/v1/rules/${encodeURIComponent(ruleId)}`, {
        method: "PATCH",
        body: JSON.stringify(patch),
      });
      state.rules = state.rules.map((r) => (r.id === ruleId ? updated : r));
      if (state.snapshot && state.snapshot.rules) {
        state.snapshot.rules = state.snapshot.rules.map((r) =>
          r.id === ruleId
            ? Object.assign({}, r, updated, { size_bytes: r.size_bytes, file_count: r.file_count })
            : r
        );
      }
      if (patch.enabled_manual === false) {
        state.checkedRuleIds.delete(ruleId);
      }
      renderSummary();
      renderRules();
    } catch (err) {
      showError(err.message, () => loadState());
    }
  }

  async function runClean(payload) {
    hideError();
    try {
      const res = await apiFetch("/api/v1/clean", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      state.collectorItems.clear();
      state.checkedExplorerPaths.clear();
      state.checkedRuleIds.clear();
      state.previewInspected = false;
      state.previewSignature = null;
      state.lastPreviewEstimate = null;
      $("cleanPreviewPanel").classList.add("hidden");
      renderCollectorShelf();
      showResult(
        `Cleaned ${res.total_removed_count} items (${fmtBytes(res.total_bytes_freed)} freed, ${res.total_skipped_locked} locked/skipped).`
      );
      await startScan();
    } catch (err) {
      showError(err.message, () => runClean(payload));
    }
  }

  async function startScan() {
    hideError();
    const btn = $("scanBtn");
    const progCard = $("scanProgressCard");
    btn.disabled = true;
    progCard.classList.remove("hidden");
    $("progressBar").style.width = "5%";

    try {
      const resp = await fetch("/api/v1/scan/stream", {
        method: "POST",
        headers: { "X-Purger-Token": TOKEN },
      });
      if (!resp.ok || !resp.body) {
        throw new Error(await parseErrorResponse(resp));
      }
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let sawSnapshot = false;
      const prevBrowse = !state.isTopSummary && state.currentBrowsePath ? state.currentBrowsePath : null;

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const frames = buffer.split("\n\n");
        buffer = frames.pop() || "";

        for (const frame of frames) {
          let ev = "message";
          let dataStr = "";
          for (const line of frame.split("\n")) {
            if (line.startsWith("event:")) ev = line.slice(6).trim();
            if (line.startsWith("data:")) dataStr += line.slice(5).trim();
          }
          if (!dataStr) continue;
          const payload = JSON.parse(dataStr);
          if (ev === "progress") {
            const pct = Math.min(100, Math.round((payload.step / Math.max(1, payload.total)) * 100));
            $("progressBar").style.width = `${pct}%`;
            $("progressCount").textContent = `${payload.step} / ${payload.total}`;
            $("progressPath").textContent = payload.label;
          } else if (ev === "snapshot") {
            sawSnapshot = true;
            state.snapshot = payload;
            renderDrives(payload.drives);
            renderSummary();
            renderRules();
            if (!prevBrowse) {
              renderExplorerRows(
                payload.top_items,
                "Top Detected Bloat (Home & AppData)",
                null,
                true
              );
            }
          } else if (ev === "error") {
            const code = payload.code ? `[${payload.code}] ` : "";
            throw new Error(`${code}${payload.detail || "Scan stream error"}`);
          }
        }
      }
      if (!sawSnapshot) {
        throw new Error("Scan stream closed before delivering a completed snapshot.");
      }
      await loadState();
      if (prevBrowse) {
        await browsePath(prevBrowse);
      }
    } catch (err) {
      showError(err.message, startScan);
    } finally {
      btn.disabled = false;
      progCard.classList.add("hidden");
    }
  }

  function switchTab(tabName) {
    document.querySelectorAll(".tab").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tabName);
    });
    document.querySelectorAll(".panel").forEach((p) => p.classList.add("hidden"));
    $(`tab-${tabName}`).classList.remove("hidden");
  }

  document.querySelectorAll(".tab").forEach((tabBtn) => {
    tabBtn.addEventListener("click", () => {
      switchTab(tabBtn.dataset.tab);
      if (tabBtn.dataset.tab === "ai") refreshAiStatus();
    });
  });

  async function refreshAiStatus() {
    const chip = $("aiStatusChip");
    const sel = $("aiModelSelect");
    try {
      const st = await apiFetch("/api/v1/ai/status");
      if (st.ollama_reachable && st.model_ready) {
        chip.textContent = `Ollama Ready (${st.configured_model})`;
      } else if (st.ollama_reachable && st.installed_models.length > 0) {
        chip.textContent = `Default Missing (using picker / pull ${st.configured_model})`;
      } else if (st.ollama_reachable) {
        chip.textContent = `Model Missing (${st.configured_model})`;
      } else {
        chip.textContent = "AI Offline (Ollama not running)";
      }
      chip.title = st.reason;
      if (sel) {
        const prev = sel.value;
        clearEl(sel);
        const models = st.installed_models || [];
        if (models.length === 0) {
          const opt = document.createElement("option");
          opt.value = "";
          opt.textContent = st.configured_model;
          sel.appendChild(opt);
          sel.disabled = true;
        } else {
          for (const m of models) {
            const opt = document.createElement("option");
            opt.value = m;
            opt.textContent = m;
            sel.appendChild(opt);
          }
          sel.disabled = false;
          if (prev && models.includes(prev)) {
            sel.value = prev;
          } else if (models.includes(st.configured_model)) {
            sel.value = st.configured_model;
          } else {
            sel.value = models[0];
          }
        }
      }
    } catch (err) {
      chip.textContent = "AI Status Error";
      showError(err && err.message ? err.message : "Failed checking AI status.", refreshAiStatus);
    }
  }

  function appendInlineRich(parent, line) {
    const tokenRe = /(\*\*[^*]+\*\*|`[^`]+`)/g;
    let lastIdx = 0;
    let match;
    while ((match = tokenRe.exec(line)) !== null) {
      if (match.index > lastIdx) {
        parent.appendChild(document.createTextNode(line.slice(lastIdx, match.index)));
      }
      const tok = match[0];
      if (tok.startsWith("**")) {
        const strong = document.createElement("strong");
        strong.textContent = tok.slice(2, -2);
        parent.appendChild(strong);
      } else {
        const code = document.createElement("code");
        code.textContent = tok.slice(1, -1);
        parent.appendChild(code);
      }
      lastIdx = tokenRe.lastIndex;
    }
    if (lastIdx < line.length) {
      parent.appendChild(document.createTextNode(line.slice(lastIdx)));
    }
  }

  function renderFormattedAnswer(container, text, modelName = null) {
    clearEl(container);
    if (modelName) {
      const tag = document.createElement("div");
      tag.className = "ai-model-tag muted mono";
      tag.textContent = `Model: ${modelName}`;
      container.appendChild(tag);
    }
    const lines = String(text || "").split(/\r?\n/);
    let listEl = null;
    for (const rawLine of lines) {
      const trimmed = rawLine.trim();
      if (!trimmed) {
        listEl = null;
        continue;
      }
      if (/^#{1,4}\s+/.test(trimmed)) {
        listEl = null;
        const h = document.createElement("h4");
        appendInlineRich(h, trimmed.replace(/^#{1,4}\s+/, ""));
        container.appendChild(h);
      } else if (/^[-*•]\s+/.test(trimmed)) {
        if (!listEl) {
          listEl = document.createElement("ul");
          container.appendChild(listEl);
        }
        const li = document.createElement("li");
        appendInlineRich(li, trimmed.replace(/^[-*•]\s+/, ""));
        listEl.appendChild(li);
      } else {
        listEl = null;
        const p = document.createElement("p");
        appendInlineRich(p, trimmed);
        container.appendChild(p);
      }
    }
  }

  function renderAiResponse(res) {
    $("aiResultWrap").classList.remove("hidden");
    renderFormattedAnswer($("aiAnswerText"), res.answer, res.model || null);

    const warnBox = $("aiWarningsBox");
    clearEl(warnBox);
    if (res.warnings && res.warnings.length > 0) {
      const title = document.createElement("strong");
      title.textContent = "Guard & Runtime Notes: ";
      warnBox.append(title, document.createTextNode(res.warnings.join(" | ")));
      warnBox.classList.remove("hidden");
    } else {
      warnBox.classList.add("hidden");
    }

    const inspBox = $("aiInspectCard");
    clearEl(inspBox);
    if (res.inspection) {
      const i = res.inspection;
      const head = document.createElement("strong");
      head.textContent = `Metadata Inspection: ${i.path}`;
      const meta = document.createElement("div");
      meta.className = "muted";
      meta.textContent = `${fmtBytes(i.total_bytes)} (${i.file_count} files) • ${
        i.protected ? `Protected: ${i.protection_reason}` : "Reviewable"
      } • Types: ${(i.top_extensions || []).join(", ") || "none"}`;
      inspBox.append(head, meta);
      inspBox.classList.remove("hidden");
    } else {
      inspBox.classList.add("hidden");
    }

    const relBox = $("aiRelocCard");
    clearEl(relBox);
    if (res.relocations && res.relocations.length > 0) {
      const head = document.createElement("strong");
      head.textContent = "Suggested Cache/Model Relocations (Preserve Data, Free Primary Drive):";
      relBox.appendChild(head);
      for (const rel of res.relocations) {
        const row = document.createElement("div");
        row.style.marginTop = "0.4rem";
        const lbl = document.createElement("div");
        lbl.textContent = `${rel.tool_name} (${fmtBytes(rel.current_bytes)}) -> ${rel.target_root}`;
        const cmd = document.createElement("div");
        cmd.className = "mono muted";
        cmd.style.fontSize = "0.76rem";
        cmd.textContent = rel.command_hint;
        row.append(lbl, cmd);
        relBox.appendChild(row);
      }
      relBox.classList.remove("hidden");
    } else {
      relBox.classList.add("hidden");
    }

    const traceBox = $("aiTraceDetails");
    const traceList = $("aiTraceList");
    clearEl(traceList);
    if (res.trace && res.trace.length > 0) {
      for (const step of res.trace) {
        const line = document.createElement("div");
        line.textContent = `[${step.status.toUpperCase()}] ${step.step}: ${step.detail}`;
        traceList.appendChild(line);
      }
      traceBox.classList.remove("hidden");
    } else {
      traceBox.classList.add("hidden");
    }

    const planBox = $("aiPlanCard");
    clearEl(planBox);
    if (res.proposed_plan) {
      const plan = res.proposed_plan;
      const head = document.createElement("strong");
      head.textContent = "Proposed Safe Cleanup Plan (Requires Your Confirmation)";
      const detail = document.createElement("p");
      detail.className = "muted";
      detail.textContent = `Snapshot ${plan.scan_id}: Rules=[${plan.rule_ids.join(", ") || "none"}], Manual Paths (${plan.manual_delete_mode})=[${plan.manual_paths.join(", ") || "none"}]`;
      const approveBtn = document.createElement("button");
      approveBtn.type = "button";
      approveBtn.className = "btn btn-danger btn-small";
      approveBtn.textContent = "Approve & Execute Plan";
      approveBtn.onclick = async () => {
        let br;
        try {
          br = await apiFetch("/api/v1/dev/blast-radius", {
            method: "POST",
            body: JSON.stringify(plan),
          });
        } catch (err) {
          showError(err && err.message ? err.message : "Blast-radius verification failed.");
          return;
        }
        const extraNote = `\n\nBlast-Radius Preview: ${br.safe_summary}`;
        openConfirm(
          "Execute AI-Proposed Plan",
          `Run validated cleanup for ${plan.rule_ids.length} rule(s) and ${plan.manual_paths.length} manual path(s)?${extraNote}`,
          () => runClean(plan)
        );
      };
      planBox.append(head, detail, approveBtn);
      planBox.classList.remove("hidden");
    } else {
      planBox.classList.add("hidden");
    }
  }

  async function askPurger(question, targetPath = null, modelOverride = null) {
    hideError();
    const btn = $("aiAskBtn");
    btn.disabled = true;
    btn.textContent = "Thinking...";
    const sel = $("aiModelSelect");
    const chosenModel = (modelOverride || (sel && sel.value) || "").trim() || null;
    try {
      const res = await apiFetch("/api/v1/ai/ask", {
        method: "POST",
        body: JSON.stringify({
          question,
          target_path: targetPath && targetPath.trim() ? targetPath.trim() : null,
          model: chosenModel,
        }),
      });
      renderAiResponse(res);
      await refreshAiStatus();
    } catch (err) {
      showError(err.message, () => askPurger(question, targetPath, chosenModel));
    } finally {
      btn.disabled = false;
      btn.textContent = "Ask Purger";
    }
  }

  function askAboutPath(targetPath) {
    switchTab("ai");
    const q = `What is inside "${targetPath}" and is it safe to clean or move?`;
    $("aiQuestionInput").value = q;
    $("aiPathInput").value = targetPath;
    askPurger(q, targetPath);
  }

  $("aiForm").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const q = $("aiQuestionInput").value.trim();
    if (q.length < 2) {
      showError("Enter at least 2 characters for an AI question.");
      return;
    }
    askPurger(q, $("aiPathInput").value);
  });

  async function runSecurityDevAudit() {
    hideError();
    const btn = $("runSecDevAuditBtn");
    btn.disabled = true;
    btn.textContent = "Auditing...";
    const days = Math.max(1, Number($("staleDaysInput").value || 60));
    try {
      const [pers, secs, stale, plat, orph, xrepo, forecast, sysSpace, cyber] = await Promise.all([
        apiFetch("/api/v1/security/persistence"),
        apiFetch("/api/v1/security/secrets"),
        apiFetch(`/api/v1/dev/stale?stale_days=${encodeURIComponent(days)}`),
        apiFetch("/api/v1/dev/platform-bloat"),
        apiFetch("/api/v1/security/orphans"),
        apiFetch("/api/v1/dev/cross-repo"),
        apiFetch("/api/v1/ai/forecast"),
        apiFetch("/api/v1/system/space?top_processes=8"),
        apiFetch("/api/v1/security/cybershield"),
      ]);
      renderSystemSpace(sysSpace);
      renderCybershield(cyber);

      $("persistenceSummary").textContent = pers.summary;
      const pBody = $("persistenceBody");
      clearEl(pBody);
      for (const it of pers.items || []) {
        const tr = document.createElement("tr");
        const tdName = document.createElement("td");
        tdName.style.maxWidth = "180px";
        tdName.textContent = it.name;

        const tdScope = document.createElement("td");
        tdScope.style.whiteSpace = "nowrap";
        const isSysDaemon =
          it.scope === "system" ||
          ["launchd", "scheduled_task", "systemd_user"].includes(it.kind);
        tdScope.appendChild(
          createBadge(
            isSysDaemon ? "System Daemon" : "Installed App",
            isSysDaemon ? "badge-system-daemon" : "badge-installed-app"
          )
        );
        const scopeTxt = document.createElement("div");
        scopeTxt.className = "muted";
        scopeTxt.style.fontSize = "0.73rem";
        scopeTxt.textContent = `${it.scope} • ${it.kind}`;
        tdScope.appendChild(scopeTxt);

        const tdCmd = document.createElement("td");
        tdCmd.className = "mono muted truncate";
        tdCmd.style.maxWidth = "250px";
        tdCmd.textContent = it.command;
        tdCmd.title = it.command;

        const tdRisk = document.createElement("td");
        tdRisk.style.maxWidth = "230px";
        const badge = document.createElement("span");
        badge.className = `badge ${it.risk_level === "high" ? "badge-perm" : it.risk_level === "warning" ? "badge-bin" : "badge-locked"}`;
        badge.textContent = it.risk_level.toUpperCase();
        tdRisk.appendChild(badge);
        if (it.risk_reason) {
          const rTxt = document.createElement("div");
          rTxt.className = "muted";
          rTxt.style.fontSize = "0.74rem";
          rTxt.textContent = it.risk_reason;
          tdRisk.appendChild(rTxt);
        }

        const tdAct = document.createElement("td");
        tdAct.className = "actions-col";
        const expBtn = document.createElement("button");
        expBtn.type = "button";
        expBtn.className = "btn btn-ghost btn-small";
        expBtn.textContent = "Explain";
        expBtn.onclick = async () => {
          try {
            const exp = await apiFetch("/api/v1/security/persistence/explain", {
              method: "POST",
              body: JSON.stringify({
                name: it.name,
                command: it.command,
                target_path: it.target_path,
                scope: it.scope,
                risk_level: it.risk_level,
                risk_reason: it.risk_reason,
              }),
            });
            $("persistenceExplainText").textContent =
              `[${exp.verdict}] ${exp.name}${exp.model ? ` (${exp.model})` : ""}: ${exp.explanation}`;
            $("persistenceExplainBox").classList.remove("hidden");
            $("dismissExplainBtn").onclick = () =>
              $("persistenceExplainBox").classList.add("hidden");
            showResult(`[${exp.verdict}] ${exp.name}: ${exp.explanation}`);
          } catch (e) {
            showError(e.message);
          }
        };
        tdAct.appendChild(expBtn);
        if (it.can_disable) {
          const tBtn = document.createElement("button");
          tBtn.type = "button";
          tBtn.className = "btn btn-ghost btn-small";
          tBtn.style.marginLeft = "0.35rem";
          tBtn.textContent = it.enabled ? "Disable" : "Re-enable";
          tBtn.onclick = async () => {
            try {
              const r = await apiFetch("/api/v1/security/persistence/toggle", {
                method: "POST",
                body: JSON.stringify({ location: it.location, enable: !it.enabled }),
              });
              showResult(r.message);
              await runSecurityDevAudit();
            } catch (e) {
              showError(e.message);
            }
          };
          tdAct.appendChild(tBtn);
        } else {
          const lock = document.createElement("span");
          lock.className = "muted";
          lock.style.marginLeft = "0.35rem";
          lock.textContent = it.scope === "system" ? "System (Read-Only)" : "Read-Only";
          tdAct.appendChild(lock);
        }
        tr.append(tdName, tdScope, tdCmd, tdRisk, tdAct);
        pBody.appendChild(tr);
      }

      $("secretsSummary").textContent = secs.summary;
      const sBody = $("secretsBody");
      clearEl(sBody);
      if (!secs.findings || secs.findings.length === 0) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 4;
        td.className = "muted";
        td.textContent = "No exposed secrets found in scanned history/env/SSH keys.";
        tr.appendChild(td);
        sBody.appendChild(tr);
      } else {
        for (const f of secs.findings) {
          const tr = document.createElement("tr");
          const tdRule = document.createElement("td");
          tdRule.textContent = f.rule_name;
          if (f.playbook && f.playbook.length > 0) {
            const pb = document.createElement("div");
            pb.className = "muted";
            pb.style.fontSize = "0.72rem";
            pb.textContent = f.playbook.join(" ");
            tdRule.appendChild(pb);
          }
          const tdFile = document.createElement("td");
          tdFile.className = "mono muted";
          tdFile.textContent = f.line_number ? `${f.file_path}:${f.line_number}` : f.file_path;
          const tdMatch = document.createElement("td");
          tdMatch.className = "mono";
          tdMatch.textContent = f.redacted_preview;
          const tdAct = document.createElement("td");
          tdAct.className = "actions-col";
          if (f.remediation_action === "scrub_history_line" || f.remediation_action === "fix_permissions") {
            const fixBtn = document.createElement("button");
            fixBtn.type = "button";
            fixBtn.className = "btn btn-warn btn-small";
            fixBtn.textContent = f.remediation_action === "scrub_history_line" ? "Scrub Line" : "Chmod 600";
            fixBtn.onclick = () =>
              openConfirm(
                "Remediate Secret Finding",
                `${f.description}\nTarget: ${f.file_path}`,
                async () => {
                  const res = await apiFetch("/api/v1/security/secrets/remediate", {
                    method: "POST",
                    body: JSON.stringify({
                      file_path: f.file_path,
                      action: f.remediation_action,
                      line_number: f.line_number,
                    }),
                  });
                  showResult(res.message);
                  await runSecurityDevAudit();
                }
              );
            tdAct.appendChild(fixBtn);
          } else {
            const man = document.createElement("span");
            man.className = "muted";
            man.textContent = "Rotate manually";
            tdAct.appendChild(man);
          }
          tr.append(tdRule, tdFile, tdMatch, tdAct);
          sBody.appendChild(tr);
        }
      }

      $("staleSummary").textContent = `${stale.summary} Total: ${fmtBytes(stale.total_bytes)}`;
      const stBody = $("staleBody");
      clearEl(stBody);
      if (!stale.artifacts || stale.artifacts.length === 0) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 5;
        td.className = "muted";
        td.textContent = `No stale dev artifacts older than ${days} days found.`;
        tr.appendChild(td);
        stBody.appendChild(tr);
      } else {
        for (const a of stale.artifacts) {
          const tr = document.createElement("tr");
          const tdPath = document.createElement("td");
          tdPath.className = "mono";
          tdPath.textContent = a.path;
          const tdMan = document.createElement("td");
          tdMan.textContent = a.manifest_file;
          const tdAge = document.createElement("td");
          tdAge.className = "num mono";
          tdAge.textContent = `${a.days_stale}d`;
          const tdSz = document.createElement("td");
          tdSz.className = "num mono";
          tdSz.textContent = fmtBytes(a.size_bytes);
          const tdAct = document.createElement("td");
          tdAct.className = "actions-col";
          const recBtn = document.createElement("button");
          recBtn.type = "button";
          recBtn.className = "btn btn-warn btn-small";
          recBtn.textContent = "Recycle Bin";
          recBtn.onclick = () =>
            openConfirm(
              "Recycle Stale Dev Artifact",
              `Move "${a.path}" (${fmtBytes(a.size_bytes)}, ${a.days_stale}d stale) to OS Recycle Bin? Reinstall later from ${a.manifest_file}.`,
              async () => {
                const res = await apiFetch("/api/v1/dev/stale/clean", {
                  method: "POST",
                  body: JSON.stringify({ artifact_paths: [a.path], stale_days_threshold: days }),
                });
                showResult(`Recycled ${res.total_removed_count} files (${fmtBytes(res.total_bytes_freed)} freed).`);
                await runSecurityDevAudit();
              }
            );
          tdAct.appendChild(recBtn);
          tr.append(tdPath, tdMan, tdAge, tdSz, tdAct);
          stBody.appendChild(tr);
        }
      }

      $("platformBloatSummary").textContent = `${plat.summary} Measured: ${fmtBytes(plat.total_bytes)}`;
      const pbBody = $("platformBloatBody");
      clearEl(pbBody);
      if (!plat.items || plat.items.length === 0) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 3;
        td.className = "muted";
        td.textContent = "No Docker/WSL/Xcode/Podman virtual disks detected.";
        tr.appendChild(td);
        pbBody.appendChild(tr);
      } else {
        for (const pb of plat.items) {
          const tr = document.createElement("tr");
          const tdName = document.createElement("td");
          tdName.textContent = `${pb.provider.toUpperCase()} • ${pb.name}`;
          const tdHint = document.createElement("td");
          tdHint.className = "muted mono";
          tdHint.textContent = pb.command_hint ? `${pb.reclaimable_hint} | ${pb.command_hint}` : pb.reclaimable_hint;
          const tdSz = document.createElement("td");
          tdSz.className = "num mono";
          tdSz.textContent = pb.size_bytes > 0 ? fmtBytes(pb.size_bytes) : "--";
          tr.append(tdName, tdHint, tdSz);
          pbBody.appendChild(tr);
        }
      }

      $("orphansSummary").textContent = `${orph.summary} Total: ${fmtBytes(orph.total_bytes)}`;
      const oBody = $("orphansBody");
      clearEl(oBody);
      if (!orph.orphans || orph.orphans.length === 0) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 5;
        td.className = "muted";
        td.textContent = "No unreferenced old app leftovers detected.";
        tr.appendChild(td);
        oBody.appendChild(tr);
      } else {
        for (const o of orph.orphans) {
          const tr = document.createElement("tr");
          const tdFolder = document.createElement("td");
          tdFolder.className = "mono";
          tdFolder.textContent = o.path;

          const tdReason = document.createElement("td");
          tdReason.className = "muted";
          tdReason.appendChild(createBadge("Installed App", "badge-installed-app"));
          const rSpan = document.createElement("div");
          rSpan.style.marginTop = "0.2rem";
          rSpan.textContent = o.reason;
          tdReason.appendChild(rSpan);

          const tdAge = document.createElement("td");
          tdAge.className = "num mono";
          tdAge.textContent = `${o.days_untouched}d`;
          const tdSz = document.createElement("td");
          tdSz.className = "num mono";
          tdSz.textContent = fmtBytes(o.size_bytes);
          const tdAct = document.createElement("td");
          tdAct.className = "actions-col";
          const oBtn = document.createElement("button");
          oBtn.type = "button";
          oBtn.className = "btn btn-warn btn-small";
          oBtn.textContent = "Recycle Bin";
          oBtn.onclick = () =>
            openConfirm(
              "Recycle Orphaned App Leftover",
              `Move "${o.path}" (${fmtBytes(o.size_bytes)}) to OS Recycle Bin?`,
              async () => {
                const res = await apiFetch("/api/v1/security/orphans/recycle", {
                  method: "POST",
                  body: JSON.stringify({ paths: [o.path] }),
                });
                showResult(`Recycled ${res.total_removed_count} items (${fmtBytes(res.total_bytes_freed)} freed).`);
                await runSecurityDevAudit();
              }
            );
          tdAct.appendChild(oBtn);
          tr.append(tdFolder, tdReason, tdAge, tdSz, tdAct);
          oBody.appendChild(tr);
        }
      }

      $("forecastSummary").textContent = forecast.weekly_digest;
      const xrEl = $("crossRepoList");
      clearEl(xrEl);
      if (xrepo.clusters && xrepo.clusters.length > 0) {
        for (const c of xrepo.clusters) {
          const row = document.createElement("div");
          row.textContent = `[${c.ecosystem.toUpperCase()}] ${c.project_count} projects using ${fmtBytes(c.total_bytes)} (est. savings ${fmtBytes(c.estimated_savings_bytes)}) — ${c.recommendation}`;
          xrEl.appendChild(row);
        }
      } else {
        xrEl.textContent = xrepo.summary;
      }
    } catch (err) {
      showError(err.message, runSecurityDevAudit);
    } finally {
      btn.disabled = false;
      btn.textContent = "Run Security & Dev Audit";
    }
  }

  function renderSystemSpace(space) {
    $("systemSpaceSummary").textContent = space.summary || "No space data returned.";
    const tipsEl = $("systemSpaceTips");
    clearEl(tipsEl);
    for (const tip of space.recommendations || []) {
      const div = document.createElement("div");
      div.textContent = `• ${tip}`;
      tipsEl.appendChild(div);
    }
    const vBody = $("systemSpaceVolumesBody");
    clearEl(vBody);
    const vols = space.apfs_volumes || [];
    if (!vols.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "muted";
      td.textContent = "No separate APFS volume breakdown on this platform.";
      tr.appendChild(td);
      vBody.appendChild(tr);
    } else {
      for (const v of vols) {
        const tr = document.createElement("tr");
        const tdName = document.createElement("td");
        tdName.textContent = v.name;
        const tdRole = document.createElement("td");
        tdRole.className = "mono";
        tdRole.textContent = `${v.role} (${v.device})`;
        const tdMount = document.createElement("td");
        tdMount.className = "mono muted";
        tdMount.textContent = v.mount_point || "unmounted";
        const tdSize = document.createElement("td");
        tdSize.className = "num mono";
        tdSize.textContent = fmtBytes(v.consumed_bytes);
        const tdShare = document.createElement("td");
        tdShare.className = "num mono";
        tdShare.textContent = `${Number(v.share_pct).toFixed(2)}%`;
        tr.append(tdName, tdRole, tdMount, tdSize, tdShare);
        vBody.appendChild(tr);
      }
    }

    const pBody = $("systemSpaceProcsBody");
    clearEl(pBody);
    const procs = space.top_memory_processes || [];
    if (!procs.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 4;
      td.className = "muted";
      td.textContent = "No readable process memory rows.";
      tr.appendChild(td);
      pBody.appendChild(tr);
    } else {
      for (const p of procs) {
        const tr = document.createElement("tr");
        const tdN = document.createElement("td");
        tdN.textContent = p.name;
        const tdPid = document.createElement("td");
        tdPid.className = "num mono";
        tdPid.textContent = String(p.pid);
        const tdRss = document.createElement("td");
        tdRss.className = "num mono";
        tdRss.textContent = fmtBytes(p.rss_bytes);
        const tdPct = document.createElement("td");
        tdPct.className = "num mono";
        tdPct.textContent = `${Number(p.memory_pct).toFixed(1)}%`;
        tr.append(tdN, tdPid, tdRss, tdPct);
        pBody.appendChild(tr);
      }
    }
  }

  function renderCybershield(cyber) {
    $("cybershieldSummary").textContent = cyber.summary || "No Cybershield data returned.";
    const warnEl = $("cybershieldWarnings");
    clearEl(warnEl);
    for (const w of cyber.warnings || []) {
      const div = document.createElement("div");
      div.textContent = `Warning: ${w}`;
      warnEl.appendChild(div);
    }

    const dBody = $("cybershieldDefensesBody");
    clearEl(dBody);
    for (const d of cyber.defenses || []) {
      const tr = document.createElement("tr");
      const tdC = document.createElement("td");
      tdC.textContent = d.component;
      const tdS = document.createElement("td");
      const badgeCls =
        d.status === "enabled"
          ? "badge-verified-rule"
          : d.status === "disabled"
          ? "badge-danger"
          : "badge-system-daemon";
      tdS.appendChild(createBadge(d.status, badgeCls));
      const tdD = document.createElement("td");
      tdD.className = "mono muted";
      tdD.textContent = d.detail;
      tr.append(tdC, tdS, tdD);
      dBody.appendChild(tr);
    }

    const dlBody = $("cybershieldDownloadsBody");
    clearEl(dlBody);
    const dls = cyber.download_risks || [];
    if (!dls.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 4;
      td.className = "muted";
      td.textContent = "Zero risky Downloads flagged.";
      tr.appendChild(td);
      dlBody.appendChild(tr);
    } else {
      for (const item of dls) {
        const tr = document.createElement("tr");
        const tdF = document.createElement("td");
        tdF.className = "mono";
        tdF.textContent = item.filename;
        const tdR = document.createElement("td");
        tdR.appendChild(
          createBadge(item.risk_level, item.risk_level === "high" ? "badge-danger" : "badge-warn")
        );
        const tdWhy = document.createElement("td");
        tdWhy.textContent = (item.reasons || []).join(" ");
        const tdSz = document.createElement("td");
        tdSz.className = "num mono";
        tdSz.textContent = fmtBytes(item.size_bytes);
        tr.append(tdF, tdR, tdWhy, tdSz);
        dlBody.appendChild(tr);
      }
    }

    const eBody = $("cybershieldExtensionsBody");
    clearEl(eBody);
    const exts = cyber.browser_extensions || [];
    if (!exts.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 4;
      td.className = "muted";
      td.textContent = "No Chromium browser extensions detected.";
      tr.appendChild(td);
      eBody.appendChild(tr);
    } else {
      for (const ext of exts) {
        const tr = document.createElement("tr");
        const tdN = document.createElement("td");
        tdN.textContent = `${ext.browser} — ${ext.name}`;
        const tdV = document.createElement("td");
        tdV.className = "mono";
        tdV.textContent = ext.version;
        const tdR = document.createElement("td");
        tdR.appendChild(
          createBadge(
            ext.risk_level,
            ext.risk_level === "high"
              ? "badge-danger"
              : ext.risk_level === "medium"
              ? "badge-warn"
              : "badge-verified-rule"
          )
        );
        const tdP = document.createElement("td");
        tdP.className = "mono muted";
        tdP.textContent = (ext.high_risk_permissions || []).join(", ") || "none";
        tr.append(tdN, tdV, tdR, tdP);
        eBody.appendChild(tr);
      }
    }
  }

  $("refreshSpaceBtn").onclick = async () => {
    hideError();
    const btn = $("refreshSpaceBtn");
    btn.disabled = true;
    try {
      const space = await apiFetch("/api/v1/system/space?top_processes=8");
      renderSystemSpace(space);
    } catch (err) {
      showError(err.message);
    } finally {
      btn.disabled = false;
    }
  };

  $("runCybershieldBtn").onclick = async () => {
    hideError();
    const btn = $("runCybershieldBtn");
    btn.disabled = true;
    try {
      const cyber = await apiFetch("/api/v1/security/cybershield");
      renderCybershield(cyber);
    } catch (err) {
      showError(err.message);
    } finally {
      btn.disabled = false;
    }
  };

  $("checkArchiveBtn").onclick = async () => {
    hideError();
    const pathVal = $("archivePathInput").value.trim();
    if (!pathVal) {
      showError("Enter a path to a .zip or .tar archive inside your home directory.");
      return;
    }
    const btn = $("checkArchiveBtn");
    btn.disabled = true;
    try {
      const report = await apiFetch(
        `/api/v1/security/archive-check?path=${encodeURIComponent(pathVal)}`
      );
      const outEl = $("archiveSafetyResult");
      clearEl(outEl);
      const headline = document.createElement("div");
      headline.className = "mono";
      headline.textContent = report.summary;
      outEl.appendChild(headline);
      for (const f of report.findings || []) {
        const line = document.createElement("div");
        line.textContent = `[!] ${f}`;
        outEl.appendChild(line);
      }
      for (const w of report.warnings || []) {
        const line = document.createElement("div");
        line.textContent = `Warning: ${w}`;
        outEl.appendChild(line);
      }
    } catch (err) {
      showError(err.message);
    } finally {
      btn.disabled = false;
    }
  };

  $("runSecDevAuditBtn").onclick = runSecurityDevAudit;

  $("scanDupBtn").onclick = async () => {
    hideError();
    const dBtn = $("scanDupBtn");
    dBtn.disabled = true;
    try {
      const pVal = $("dupPathInput").value.trim();
      const url = pVal ? `/api/v1/dev/duplicates?path=${encodeURIComponent(pVal)}` : "/api/v1/dev/duplicates";
      const dup = await apiFetch(url);
      $("dupSummary").textContent = `${dup.summary} Potential savings: ${fmtBytes(dup.total_reclaimable_bytes)}`;
      const resEl = $("dupResults");
      clearEl(resEl);
      for (const g of (dup.exact_groups || []).slice(0, 6)) {
        const line = document.createElement("div");
        line.className = "mono";
        line.textContent = `[EXACT ${fmtBytes(g.reclaimable_bytes)}] ${g.paths.join(" == ")}`;
        resEl.appendChild(line);
      }
      for (const n of (dup.near_duplicates || []).slice(0, 6)) {
        const line = document.createElement("div");
        line.textContent = `[${n.kind}] ${n.duplicate_or_archive_path} (${fmtBytes(n.reclaimable_bytes)}) — ${n.reason}`;
        resEl.appendChild(line);
      }
    } catch (err) {
      showError(err.message);
    } finally {
      dBtn.disabled = false;
    }
  };

  async function compileRuleAction(save) {
    hideError();
    const instruction = $("nlRuleInput").value.trim();
    if (instruction.length < 4) {
      showError("Enter at least 4 characters describing the rule target path or keyword.");
      return;
    }
    try {
      const res = await apiFetch("/api/v1/ai/compile-rule", {
        method: "POST",
        body: JSON.stringify({ instruction, save }),
      });
      $("nlRulePreviewBox").textContent = res.protected
        ? `Blocked by PathGuard: ${res.protection_reason} (${res.target_path})`
        : `${res.saved ? "Saved!" : "Preview:"} "${res.name}" -> ${res.target_path} (${fmtBytes(res.preview_bytes)}, ${res.preview_files} files, mode=${res.delete_mode})`;
      if (res.saved) await loadState();
    } catch (err) {
      showError(err.message);
    }
  }
  $("nlRulePreviewBtn").onclick = () => compileRuleAction(false);
  $("nlRuleForm").addEventListener("submit", (ev) => {
    ev.preventDefault();
    compileRuleAction(true);
  });

  $("refreshCommunityBtn").onclick = async () => {
    hideError();
    try {
      const items = await apiFetch("/api/v1/rules/community");
      const box = $("communityRulesList");
      clearEl(box);
      for (const c of items) {
        const row = document.createElement("div");
        row.style.marginBottom = "0.4rem";
        const lbl = document.createElement("span");
        lbl.textContent = `[${c.platform_id}] ${c.name} (${c.relative_path}) — ${c.verified_safe ? "Verified Safe" : "Blocked"} `;
        row.appendChild(lbl);
        if (c.verified_safe) {
          const iBtn = document.createElement("button");
          iBtn.type = "button";
          iBtn.className = "btn btn-ghost btn-small";
          iBtn.textContent = "Install (if same OS)";
          iBtn.onclick = async () => {
            try {
              const installed = await apiFetch(`/api/v1/rules/community/${encodeURIComponent(c.id)}/install`, { method: "POST" });
              showResult(`Installed community rule '${installed.name}'.`);
              await loadState();
            } catch (e) {
              showError(e.message);
            }
          };
          row.appendChild(iBtn);
        }
        box.appendChild(row);
      }
    } catch (err) {
      showError(err.message);
    }
  };

  $("aiReportBtn").onclick = async () => {
    hideError();
    const rBtn = $("aiReportBtn");
    rBtn.disabled = true;
    try {
      const rep = await apiFetch("/api/v1/ai/report", {
        method: "POST",
        body: JSON.stringify({ include_llm_summary: true }),
      });
      $("aiReportPre").textContent = rep.markdown;
      $("aiReportCard").classList.remove("hidden");
      $("downloadReportBtn").onclick = () => {
        const blob = new Blob([rep.markdown], { type: "text/markdown" });
        const href = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = href;
        a.download = "purger-security-storage-report.md";
        a.click();
        setTimeout(() => URL.revokeObjectURL(href), 1000);
      };
    } catch (err) {
      showError(err.message);
    } finally {
      rBtn.disabled = false;
    }
  };

  document.querySelectorAll(".ai-preset").forEach((pBtn) => {
    pBtn.addEventListener("click", () => {
      $("aiQuestionInput").value = pBtn.dataset.prompt;
      askPurger(pBtn.dataset.prompt, $("aiPathInput").value);
    });
  });

  $("scanBtn").onclick = startScan;
  $("retryBtn").onclick = () => state.lastAction && state.lastAction();
  $("dismissResultBtn").onclick = () => $("resultBanner").classList.add("hidden");
  $("upDirBtn").onclick = () => !state.isTopSummary && state.parentBrowsePath && browsePath(state.parentBrowsePath);
  $("sunburstZoomOutBtn").onclick = () => !state.isTopSummary && state.parentBrowsePath && browsePath(state.parentBrowsePath);
  $("homeDirBtn").onclick = () => browsePath(state.defaultHome || "");
  $("refreshExploreBtn").onclick = () => {
    if (!state.isTopSummary && state.currentBrowsePath) {
      browsePath(state.currentBrowsePath);
    } else {
      loadState();
    }
  };

  $("collectorClearBtn").onclick = () => {
    state.collectorItems.clear();
    renderCollectorShelf();
    renderExplorerTableOnly();
  };

  $("manualDeleteModeSelect").onchange = (ev) => {
    const val = ev.target.value === "permanent" ? "permanent" : "recycle_bin";
    state.manualDeleteMode = val;
    updateStagingBar();
  };

  $("previewCleanBtn").onclick = previewClean;
  $("dismissPreviewBtn").onclick = () => $("cleanPreviewPanel").classList.add("hidden");

  $("executeStagedCleanBtn").onclick = () => {
    if (!state.snapshot) return;
    const sel = computeCleanSelection();
    if (sel.selectedCount === 0 || !state.previewInspected || state.previewSignature !== sel.signature) {
      showError("Stage 1 Preview must be inspected for the active selection before cleaning.");
      updateStagingBar();
      return;
    }
    const ruleSummary = sel.selectedRules.map((r) => `• [Rule:${r.delete_mode}] ${r.name} (${fmtBytes(r.size_bytes || 0)})`);
    const manualSummary = sel.manualItems.map((m) => `• [${state.manualDeleteMode}] ${m.path} (${fmtBytes(m.size_bytes || 0)})`);
    const lines = [...ruleSummary, ...manualSummary].slice(0, 12).join("\n");
    const extra = sel.selectedCount > 12 ? `\n...and ${sel.selectedCount - 12} more target(s).` : "";

    openConfirm(
      "Stage 2: Confirm & Execute Cleanup",
      `Execute verified cleanup for ${sel.selectedCount} target(s) totaling ${fmtBytes(sel.selectedTotalBytes)}?\n\n${lines}${extra}`,
      () =>
        runClean({
          scan_id: state.snapshot.scan_id,
          rule_ids: sel.selectedRuleIds,
          manual_paths: sel.manualPaths,
          manual_delete_mode: state.manualDeleteMode,
        })
    );
  };

  // Route Clean Enabled Rules strictly through Stage-1 Preview (NO direct bypass)
  $("cleanEnabledBtn").onclick = async () => {
    if (!state.snapshot) return;
    const enabled = getMergedRules().filter((r) => r.enabled_manual && (r.size_bytes || 0) > 0);
    if (enabled.length === 0) {
      showError("No enabled cache rules have reclaimable bytes to clean.");
      return;
    }
    state.checkedRuleIds = new Set(enabled.map((r) => r.id));
    renderRules();
    switchTab("explorer");
    updateStagingBar();
    const bar = $("stagingWorkflowBar");
    if (bar && bar.scrollIntoView) bar.scrollIntoView({ behavior: "smooth", block: "nearest" });
    await previewClean();
  };

  $("weeklyScheduleToggle").onchange = async (ev) => {
    const enabled = ev.target.checked;
    try {
      const res = await apiFetch(`/api/v1/scheduler/sync?enabled=${enabled}`, { method: "POST" });
      state.settings = res.settings;
      renderSummary();
      showResult(res.message);
    } catch (err) {
      ev.target.checked = !enabled;
      showError(err.message);
    }
  };

  loadState();
})();
