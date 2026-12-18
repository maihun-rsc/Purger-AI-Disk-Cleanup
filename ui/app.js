(() => {
  const TOKEN = window.__PURGER_TOKEN__ || "";
  const state = {
    snapshot: null,
    rules: [],
    settings: null,
    auditLogs: [],
    currentBrowsePath: null,
    parentBrowsePath: null,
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

  function clearEl(el) {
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

  function renderExplorerRows(nodes, currentPath, parentPath) {
    state.currentBrowsePath = currentPath || null;
    state.parentBrowsePath = parentPath || null;
    $("breadcrumbs").textContent = currentPath || "Top detected heavy folders";
    $("upDirBtn").disabled = !parentPath;

    const tbody = $("explorerBody");
    clearEl(tbody);

    if (!nodes || nodes.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "muted";
      td.textContent = "No items above 0 bytes here. Click 'Scan System Now' to inspect your drive.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const node of nodes) {
      const tr = document.createElement("tr");

      const tdLoc = document.createElement("td");
      tdLoc.style.maxWidth = "400px";
      if (node.is_dir) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "link-btn";
        btn.textContent = node.name || node.path;
        btn.title = node.path;
        btn.onclick = () => browsePath(node.path);
        tdLoc.appendChild(btn);
      } else {
        const span = document.createElement("span");
        span.textContent = node.name;
        tdLoc.appendChild(span);
      }
      const subPath = document.createElement("div");
      subPath.className = "muted mono";
      subPath.style.fontSize = "0.75rem";
      subPath.textContent = node.path;
      tdLoc.appendChild(subPath);

      const tdSize = document.createElement("td");
      tdSize.className = "num mono";
      tdSize.textContent = fmtBytes(node.size_bytes);

      const tdFiles = document.createElement("td");
      tdFiles.className = "num mono";
      tdFiles.textContent = String(node.file_count);

      const tdStatus = document.createElement("td");
      if (node.protected) {
        const b = document.createElement("span");
        b.className = "badge badge-locked";
        b.textContent = "Protected";
        b.title = node.protection_reason || "Protected directory";
        tdStatus.appendChild(b);
        if (node.protection_reason) {
          const reasonEl = document.createElement("div");
          reasonEl.className = "muted";
          reasonEl.style.fontSize = "0.73rem";
          reasonEl.textContent = node.protection_reason;
          tdStatus.appendChild(reasonEl);
        }
      } else if (node.matched_rule_id) {
        const b = document.createElement("span");
        b.className = "badge badge-rule";
        b.textContent = `Rule: ${node.matched_rule_id}`;
        tdStatus.appendChild(b);
      } else {
        const b = document.createElement("span");
        b.className = "muted";
        b.textContent = "Reviewable";
        tdStatus.appendChild(b);
      }

      const tdAct = document.createElement("td");
      tdAct.className = "actions-col";
      const explainBtn = document.createElement("button");
      explainBtn.type = "button";
      explainBtn.className = "btn btn-ghost btn-small";
      explainBtn.textContent = "Explain";
      explainBtn.onclick = () => askAboutPath(node.path);
      tdAct.appendChild(explainBtn);

      if (!node.protected && state.snapshot) {
        const binBtn = document.createElement("button");
        binBtn.type = "button";
        binBtn.className = "btn btn-warn btn-small";
        binBtn.style.marginLeft = "0.35rem";
        binBtn.textContent = "Recycle Bin";
        binBtn.onclick = () =>
          openConfirm(
            "Move to Recycle Bin",
            `Move "${node.path}" (${fmtBytes(node.size_bytes)}) to OS Recycle Bin?`,
            () => runClean({ scan_id: state.snapshot.scan_id, manual_paths: [node.path], manual_delete_mode: "recycle_bin" })
          );

        const permBtn = document.createElement("button");
        permBtn.type = "button";
        permBtn.className = "btn btn-ghost btn-small";
        permBtn.style.marginLeft = "0.35rem";
        permBtn.textContent = "Delete";
        permBtn.onclick = () =>
          openConfirm(
            "Permanent Delete",
            `Permanently delete "${node.path}" (${fmtBytes(node.size_bytes)})? This bypasses Recycle Bin.`,
            () => runClean({ scan_id: state.snapshot.scan_id, manual_paths: [node.path], manual_delete_mode: "permanent" })
          );

        tdAct.append(binBtn, permBtn);
      } else {
        const lockTxt = document.createElement("span");
        lockTxt.className = "muted";
        lockTxt.style.marginLeft = "0.45rem";
        lockTxt.textContent = node.protected ? "Locked" : "Scan first";
        tdAct.appendChild(lockTxt);
      }

      tr.append(tdLoc, tdSize, tdFiles, tdStatus, tdAct);
      tbody.appendChild(tr);
    }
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

      const modeBadge = document.createElement("span");
      modeBadge.className = `badge ${r.delete_mode === "permanent" ? "badge-perm" : "badge-bin"}`;
      modeBadge.textContent = r.delete_mode === "permanent" ? "Permanent" : "Recycle Bin";
      head.append(titleBox, modeBadge);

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

      ctrls.append(scanLbl, manLbl);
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
      if (state.snapshot && !state.currentBrowsePath) {
        renderExplorerRows(state.snapshot.top_items, "Top Detected Bloat (Home & AppData)", null);
      } else if (!state.snapshot) {
        renderExplorerRows([], "Click 'Scan System Now' to inspect bloat", null);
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
      renderExplorerRows(data.children, data.current_path, data.parent_path);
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
          r.id === ruleId ? Object.assign({}, r, updated, { size_bytes: r.size_bytes, file_count: r.file_count }) : r
        );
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
      const prevBrowse = state.parentBrowsePath !== null ? state.currentBrowsePath : null;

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
              renderExplorerRows(payload.top_items, "Top Detected Bloat (Home & AppData)", null);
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
      const [pers, secs, stale, plat, orph, xrepo, forecast] = await Promise.all([
        apiFetch("/api/v1/security/persistence"),
        apiFetch("/api/v1/security/secrets"),
        apiFetch(`/api/v1/dev/stale?stale_days=${encodeURIComponent(days)}`),
        apiFetch("/api/v1/dev/platform-bloat"),
        apiFetch("/api/v1/security/orphans"),
        apiFetch("/api/v1/dev/cross-repo"),
        apiFetch("/api/v1/ai/forecast"),
      ]);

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
        tdScope.textContent = `${it.scope} • ${it.kind}`;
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
          tdReason.textContent = o.reason;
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
  $("upDirBtn").onclick = () => state.parentBrowsePath && browsePath(state.parentBrowsePath);
  $("homeDirBtn").onclick = () => browsePath(state.defaultHome || "");

  $("cleanEnabledBtn").onclick = () => {
    if (!state.snapshot) return;
    const enabled = getMergedRules().filter((r) => r.enabled_manual && (r.size_bytes || 0) > 0);
    if (enabled.length === 0) {
      showError("No enabled cache rules have reclaimable bytes to clean.");
      return;
    }
    const total = enabled.reduce((s, r) => s + r.size_bytes, 0);
    const names = enabled.map((r) => `• ${r.name} (${fmtBytes(r.size_bytes)})`).join("\n");
    openConfirm(
      "Clean Enabled Cache Rules",
      `Proceed cleaning ${enabled.length} rule(s) totaling ${fmtBytes(total)}?\n\n${names}`,
      () =>
        runClean({
          scan_id: state.snapshot.scan_id,
          rule_ids: enabled.map((r) => r.id),
        })
    );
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
