/* SOC Log Sentinel — Triage Console client. Zero external dependencies. */
(() => {
  "use strict";

  const SEV_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
  const CLOSED_STATES = new Set(["RESOLVED", "FALSE_POSITIVE"]);
  const SORT_LABELS = {
    triage: "Severity + Oldest Unresolved",
    age: "Age (Oldest First)",
    rule: "Rule ID",
    host: "Host / IP",
  };

  const state = {
    allAlerts: [],
    filteredAlerts: [],
    triageState: {},
    meta: { dataset: "", scanned_at: "", raw_lines: 0, total_events: 0 },
    selectedIndex: -1,
    openAlertKey: null,
    sortBy: "triage",
    severityFilter: "ALL",
    stateFilter: "ALL",
    searchQuery: "",
    pendingConfirm: null,
    isLoading: false,
    errorInfo: null,
  };

  const el = {
    datasetSelect: document.getElementById("dataset-select"),
    fileInput: document.getElementById("file-input"),
    cntOpen: document.getElementById("cnt-open"),
    cntCrit: document.getElementById("cnt-crit"),
    cntHigh: document.getElementById("cnt-high"),
    cntMed: document.getElementById("cnt-med"),
    cntLow: document.getElementById("cnt-low"),
    activeSortLabel: document.getElementById("active-sort-label"),
    searchInput: document.getElementById("search-input"),
    shortcutsBtn: document.getElementById("shortcuts-btn"),
    exportJsonBtn: document.getElementById("export-json-btn"),
    sortSelect: document.getElementById("sort-select"),
    severityFilter: document.getElementById("severity-filter"),
    stateFilter: document.getElementById("state-filter"),
    activeChips: document.getElementById("active-chips"),
    tzTag: document.getElementById("tz-tag"),
    queueScroll: document.getElementById("queue-scroll"),
    queueBody: document.getElementById("queue-body"),
    stateContainer: document.getElementById("state-container"),
    workspace: document.querySelector(".workspace"),
    panel: document.getElementById("investigation-panel"),
    closePanelBtn: document.getElementById("close-panel-btn"),
    invSevWrap: document.getElementById("inv-sev-wrap"),
    invTitle: document.getElementById("inv-title"),
    invMeta: document.getElementById("inv-meta"),
    invEvidenceText: document.getElementById("inv-evidence-text"),
    invLogLine: document.getElementById("inv-log-line"),
    invContextList: document.getElementById("inv-context-list"),
    invEnrichment: document.getElementById("inv-enrichment"),
    invTimeline: document.getElementById("inv-timeline"),
    invVerdict: document.getElementById("inv-verdict"),
    invOwner: document.getElementById("inv-owner"),
    invNotes: document.getElementById("inv-notes"),
    invActionSelect: document.getElementById("inv-action-select"),
    invSaveBtn: document.getElementById("inv-save-btn"),
    confirmBar: document.getElementById("confirm-bar"),
    confirmMsg: document.getElementById("confirm-msg"),
    confirmYes: document.getElementById("confirm-yes"),
    confirmNo: document.getElementById("confirm-no"),
    shortcutDialog: document.getElementById("shortcut-dialog"),
    closeShortcutsBtn: document.getElementById("close-shortcuts-btn"),
  };

  function alertKey(a) {
    return `${a.rule_id}|${a.host}|${a.source_ip}|${a.user}`;
  }

  function getRecord(a) {
    const raw = state.triageState[alertKey(a)] || {};
    const status = raw.status === "OPEN" ? "NEW" : (raw.status || "NEW");
    return {
      status,
      verdict: raw.verdict || "",
      owner: raw.owner || "",
      notes: raw.notes || "",
      next_action: raw.next_action || "",
    };
  }

  function escapeHtml(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function parseTimestampMs(ts) {
    if (!ts) return 0;
    // Syslog format like "Dec 10 07:28:51" (no year) -> attach current UTC year explicitly
    const syslogMatch = String(ts).match(/^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})$/);
    if (syslogMatch) {
      const year = new Date().getUTCFullYear();
      const parsed = Date.parse(`${syslogMatch[1]} ${syslogMatch[2]}, ${year} ${syslogMatch[3]} UTC`);
      return Number.isNaN(parsed) ? 0 : parsed;
    }
    const direct = Date.parse(ts);
    return Number.isNaN(direct) ? 0 : direct;
  }

  function formatTimestamp(ts) {
    const ms = parseTimestampMs(ts);
    if (!ms) return String(ts || "--");
    const d = new Date(ms);
    const hh = String(d.getUTCHours()).padStart(2, "0");
    const mm = String(d.getUTCMinutes()).padStart(2, "0");
    const mon = d.toLocaleString("en-US", { month: "short", timeZone: "UTC" });
    const day = String(d.getUTCDate()).padStart(2, "0");
    const diffMin = Math.max(0, Math.round((Date.now() - ms) / 60000));
    let rel;
    if (diffMin < 60) rel = `${diffMin}m ago`;
    else if (diffMin < 1440) rel = `${Math.round(diffMin / 60)}h ago`;
    else rel = `${Math.round(diffMin / 1440)}d ago`;
    return `${mon} ${day} ${hh}:${mm} · ${rel}`;
  }

  function updateHeaderCounts() {
    let open = 0;
    let crit = 0;
    let high = 0;
    let med = 0;
    let low = 0;
    for (const a of state.allAlerts) {
      const rec = getRecord(a);
      if (!CLOSED_STATES.has(rec.status)) {
        open++;
        if (a.severity === "CRITICAL") crit++;
        else if (a.severity === "HIGH") high++;
        else if (a.severity === "MEDIUM") med++;
        else low++;
      }
    }
    el.cntOpen.textContent = String(open);
    el.cntCrit.textContent = String(crit);
    el.cntHigh.textContent = String(high);
    el.cntMed.textContent = String(med);
    el.cntLow.textContent = String(low);
    el.activeSortLabel.textContent = SORT_LABELS[state.sortBy] || state.sortBy;
  }

  function renderFilterChips() {
    const chips = [];
    if (state.severityFilter !== "ALL") {
      chips.push({ key: "severity", label: `Severity: ${state.severityFilter}` });
    }
    if (state.stateFilter !== "ALL") {
      chips.push({ key: "state", label: `State: ${state.stateFilter.replace("_", " ")}` });
    }
    if (state.searchQuery.trim()) {
      chips.push({ key: "search", label: `Search: "${state.searchQuery.trim()}"` });
    }
    el.activeChips.innerHTML = chips
      .map(
        (c) =>
          `<span class="filter-chip">${escapeHtml(c.label)} <button type="button" data-clear="${c.key}" aria-label="Remove ${escapeHtml(c.label)} filter">×</button></span>`
      )
      .join("");
  }

  function applyFiltersAndSort() {
    const q = state.searchQuery.trim().toLowerCase();
    const filtered = state.allAlerts.filter((a) => {
      if (state.severityFilter !== "ALL" && a.severity !== state.severityFilter) return false;
      const rec = getRecord(a);
      if (state.stateFilter !== "ALL" && rec.status !== state.stateFilter) return false;
      if (q) {
        const hay = `${a.rule_id} ${a.title} ${a.mitre_technique} ${a.host} ${a.source_ip} ${a.user} ${rec.owner}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    filtered.sort((a, b) => {
      if (state.sortBy === "age") {
        return parseTimestampMs(a.timestamp) - parseTimestampMs(b.timestamp);
      }
      if (state.sortBy === "rule") {
        return a.rule_id.localeCompare(b.rule_id) || parseTimestampMs(a.timestamp) - parseTimestampMs(b.timestamp);
      }
      if (state.sortBy === "host") {
        const ha = `${a.host} ${a.source_ip}`;
        const hb = `${b.host} ${b.source_ip}`;
        return ha.localeCompare(hb);
      }
      // Default triage sort: severity descending, unresolved before resolved, oldest first
      const sevDiff = (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0);
      if (sevDiff !== 0) return sevDiff;
      const closedA = CLOSED_STATES.has(getRecord(a).status) ? 1 : 0;
      const closedB = CLOSED_STATES.has(getRecord(b).status) ? 1 : 0;
      if (closedA !== closedB) return closedA - closedB;
      return parseTimestampMs(a.timestamp) - parseTimestampMs(b.timestamp);
    });

    state.filteredAlerts = filtered;
    if (state.selectedIndex >= filtered.length) {
      state.selectedIndex = filtered.length ? 0 : -1;
    }
    updateHeaderCounts();
    renderFilterChips();
    renderQueueRows();
  }

  function formatAccountLabel(userStr, isCompact) {
    const parts = String(userStr || "").split(",").map((s) => s.trim()).filter(Boolean);
    if (parts.length > 1) {
      return isCompact ? `${parts.length} accounts` : `${parts[0]} (+${parts.length - 1})`;
    }
    return parts[0] || "--";
  }

  function buildRowHtml(a, idx) {
    const rec = getRecord(a);
    const isCompact = el.workspace.classList.contains("workspace--panel-open");
    const mitreId = String(a.mitre_technique || "").split(" ")[0];
    const hostIp = isCompact ? (a.source_ip || a.host) : (a.source_ip ? `${a.host} · ${a.source_ip}` : a.host);
    const acctDisplay = formatAccountLabel(a.user, isCompact);
    const stateLabel = rec.status.replace("_", " ");
    const ownerLabel = rec.owner ? rec.owner : "Unassigned";
    const ownerInitials = rec.owner ? rec.owner : "--";
    const selectedClass = idx === state.selectedIndex ? " is-selected" : "";
    return `<tr class="queue-row queue-row--${escapeHtml(a.severity)}${selectedClass}" data-index="${idx}" tabindex="-1">
      <td><span class="sev-chip sev-chip--${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span></td>
      <td class="mono">${escapeHtml(a.rule_id)}</td>
      <td class="cell-name" title="${escapeHtml(a.title)}">${escapeHtml(a.title)}</td>
      <td class="mono cell-muted cell-mitre" title="${escapeHtml(a.mitre_technique)}">${escapeHtml(mitreId)}</td>
      <td class="mono cell-muted" title="${escapeHtml(a.host)} ${escapeHtml(a.source_ip)}">${escapeHtml(hostIp)}</td>
      <td class="mono" title="${escapeHtml(a.user)}">${escapeHtml(acctDisplay)}</td>
      <td class="cell-time" title="${escapeHtml(a.timestamp)}">${escapeHtml(formatTimestamp(a.timestamp))}</td>
      <td><span class="state-pill state-pill--${escapeHtml(rec.status)}">${escapeHtml(stateLabel)}</span><span class="owner-badge" title="Owner: ${escapeHtml(ownerLabel)}">${escapeHtml(ownerInitials)}</span></td>
      <td class="mono cell-muted cell-owner">${escapeHtml(ownerLabel)}</td>
    </tr>`;
  }

  const ROW_HEIGHT = 34;
  const OVERSCAN = 12;
  const SEARCH_DEBOUNCE_MS = 150;
  let searchTimer = null;
  let scrollRaf = null;

  function renderLoadingSkeleton() {
    el.stateContainer.innerHTML = "";
    const rows = [];
    for (let i = 0; i < 10; i++) {
      rows.push(
        `<tr class="queue-row" aria-hidden="true">${'<td><span class="skeleton-bar"></span></td>'.repeat(9)}</tr>`
      );
    }
    el.queueBody.innerHTML = rows.join("");
  }

  function renderErrorState(err) {
    el.queueBody.innerHTML = "";
    const endpoint = err.endpoint || "/api/analyze";
    const reproduce = err.reproduce || "python3 src/detector.py --input datasets/raw/OpenSSH_2k.log --out-dir output";
    el.stateContainer.innerHTML = `<div class="state-banner" role="alert">
      <h2>Failed to load or analyze dataset</h2>
      <p><strong>Error:</strong> ${escapeHtml(err.error || "Unexpected server error")}</p>
      <p><strong>Endpoint:</strong> <span class="mono">${escapeHtml(endpoint)}</span></p>
      <p><strong>Reproduce locally:</strong></p>
      <code>${escapeHtml(reproduce)}</code>
    </div>`;
  }

  function renderEmptyState() {
    el.queueBody.innerHTML = "";
    const ds = state.meta.dataset || "Selected dataset";
    const scannedAt = state.meta.scanned_at || "just now";
    const rawLines = state.meta.raw_lines || 0;
    const totalEvents = state.meta.total_events || 0;

    let meaning;
    if (state.allAlerts.length > 0) {
      meaning = `${state.allAlerts.length} alert(s) exist in this dataset, but none match the active search or filter criteria. Clear one or more filter chips above to view them.`;
    } else if (totalEvents === 0) {
      meaning = `Zero lines matched the parser's supported telemetry formats (Windows Security JSON/CSV, Linux SSH/PAM/sudo, or HTTP Combined Access Logs). "No alerts" here means this file's telemetry layer is not covered by SOC-001..SOC-010, not that the host is guaranteed clean.`;
    } else {
      meaning = `All ${totalEvents} normalized events were evaluated against SOC-001..SOC-010 and no rule threshold or pattern fired. Attacks outside those ten rules are not covered.`;
    }

    el.stateContainer.innerHTML = `<div class="state-banner" role="status">
      <h2>No alerts to triage</h2>
      <p><strong>Dataset scanned:</strong> <span class="mono">${escapeHtml(ds)}</span></p>
      <p><strong>Scanned at:</strong> <span class="mono">${escapeHtml(scannedAt)}</span> · <strong>Raw lines:</strong> <span class="mono">${rawLines.toLocaleString()}</span> · <strong>Normalized events:</strong> <span class="mono">${totalEvents.toLocaleString()}</span></p>
      <p>${escapeHtml(meaning)}</p>
    </div>`;
  }

  function renderQueueRows() {
    if (state.isLoading) {
      renderLoadingSkeleton();
      return;
    }
    if (state.errorInfo) {
      renderErrorState(state.errorInfo);
      return;
    }
    el.stateContainer.innerHTML = "";
    const total = state.filteredAlerts.length;
    if (!total) {
      renderEmptyState();
      return;
    }

    const scrollTop = el.queueScroll.scrollTop || 0;
    const viewportHeight = el.queueScroll.clientHeight || 800;
    const startIdx = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
    const visibleCount = Math.ceil(viewportHeight / ROW_HEIGHT) + OVERSCAN * 2;
    const endIdx = Math.min(total, startIdx + visibleCount);

    const topHeight = startIdx * ROW_HEIGHT;
    const bottomHeight = (total - endIdx) * ROW_HEIGHT;
    const parts = [];
    if (topHeight > 0) {
      parts.push(`<tr class="virtual-spacer" aria-hidden="true" style="height:${topHeight}px"><td colspan="9"></td></tr>`);
    }
    for (let i = startIdx; i < endIdx; i++) {
      parts.push(buildRowHtml(state.filteredAlerts[i], i));
    }
    if (bottomHeight > 0) {
      parts.push(`<tr class="virtual-spacer" aria-hidden="true" style="height:${bottomHeight}px"><td colspan="9"></td></tr>`);
    }
    el.queueBody.innerHTML = parts.join("");
  }

  el.queueScroll.addEventListener("scroll", () => {
    if (scrollRaf !== null) return;
    scrollRaf = window.requestAnimationFrame(() => {
      scrollRaf = null;
      renderQueueRows();
    });
  });

  async function analyzeRaw(raw, datasetLabel) {
    state.isLoading = true;
    state.errorInfo = null;
    closeInvestigationPanel();
    renderLoadingSkeleton();
    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ raw, dataset: datasetLabel, threshold: 4 }),
      });
      const data = await res.json();
      if (!res.ok || data.error) {
        state.isLoading = false;
        state.errorInfo = data;
        renderErrorState(data);
        return;
      }
      state.allAlerts = (data.report && data.report.alerts) || [];
      state.triageState = data.triage_state || {};
      state.meta = {
        dataset: (data.meta && data.meta.dataset) || datasetLabel,
        scanned_at: (data.meta && data.meta.scanned_at) || "",
        raw_lines: (data.meta && data.meta.raw_lines) || 0,
        total_events: (data.report && data.report.total_events) || 0,
      };
      state.selectedIndex = state.allAlerts.length ? 0 : -1;
      state.isLoading = false;
      applyFiltersAndSort();
    } catch (err) {
      state.isLoading = false;
      state.errorInfo = { error: String(err), endpoint: "/api/analyze" };
      renderErrorState(state.errorInfo);
    }
  }

  async function loadSampleDataset(kind) {
    state.isLoading = true;
    state.errorInfo = null;
    closeInvestigationPanel();
    renderLoadingSkeleton();
    try {
      const res = await fetch(`/api/sample?type=${encodeURIComponent(kind)}`);
      const data = await res.json();
      if (!res.ok || data.error) {
        state.isLoading = false;
        state.errorInfo = data;
        renderErrorState(data);
        return;
      }
      await analyzeRaw(data.raw, data.dataset || kind);
    } catch (err) {
      state.isLoading = false;
      state.errorInfo = { error: String(err), endpoint: `/api/sample?type=${kind}` };
      renderErrorState(state.errorInfo);
    }
  }

  // Event wiring
  el.datasetSelect.addEventListener("change", () => loadSampleDataset(el.datasetSelect.value));
  el.sortSelect.addEventListener("change", () => {
    state.sortBy = el.sortSelect.value;
    applyFiltersAndSort();
  });
  el.severityFilter.addEventListener("change", () => {
    state.severityFilter = el.severityFilter.value;
    applyFiltersAndSort();
  });
  el.stateFilter.addEventListener("change", () => {
    state.stateFilter = el.stateFilter.value;
    applyFiltersAndSort();
  });
  el.searchInput.addEventListener("input", () => {
    if (searchTimer !== null) window.clearTimeout(searchTimer);
    searchTimer = window.setTimeout(() => {
      searchTimer = null;
      state.searchQuery = el.searchInput.value;
      el.queueScroll.scrollTop = 0;
      applyFiltersAndSort();
    }, SEARCH_DEBOUNCE_MS);
  });
  el.activeChips.addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-clear]");
    if (!btn) return;
    const which = btn.getAttribute("data-clear");
    if (which === "severity") {
      state.severityFilter = "ALL";
      el.severityFilter.value = "ALL";
    } else if (which === "state") {
      state.stateFilter = "ALL";
      el.stateFilter.value = "ALL";
    } else if (which === "search") {
      state.searchQuery = "";
      el.searchInput.value = "";
    }
    applyFiltersAndSort();
  });
  el.fileInput.addEventListener("change", (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (ev) => analyzeRaw(String(ev.target.result || ""), file.name);
    reader.readAsText(file);
  });
  el.exportJsonBtn.addEventListener("click", () => window.open("/api/export?fmt=json", "_blank"));

  function highlightFragment(rawLine, alert) {
    let safe = escapeHtml(rawLine || alert.evidence || "");
    const tokens = [alert.source_ip, ...String(alert.user || "").split(",").map((u) => u.trim())]
      .filter((t) => t && t.length >= 2)
      .slice(0, 4);
    for (const tok of tokens) {
      const escapedTok = escapeHtml(tok).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      safe = safe.replace(new RegExp(escapedTok, "gi"), (m) => `<mark>${m}</mark>`);
    }
    return safe;
  }

  async function openInvestigationPanel(index) {
    const alert = state.filteredAlerts[index];
    if (!alert) return;
    const savedScroll = el.queueScroll.scrollTop;
    state.selectedIndex = index;
    state.openAlertKey = alertKey(alert);
    const rec = getRecord(alert);

    el.invSevWrap.innerHTML = `<span class="sev-chip sev-chip--${escapeHtml(alert.severity)}">${escapeHtml(alert.severity)}</span> <span class="mono" style="margin-left:6px;font-size:11px;color:var(--text-secondary);">${escapeHtml(alert.rule_id)}</span>`;
    el.invTitle.textContent = alert.title;
    el.invMeta.textContent = `${alert.mitre_tactic} | ${alert.mitre_technique} | ${alert.host}`;

    // Section 1: What fired & triggering log line
    el.invEvidenceText.textContent = alert.evidence;
    el.invLogLine.innerHTML = highlightFragment(alert.evidence, alert);

    // Section 2 & 4 placeholders while fetching entity context
    el.invContextList.innerHTML = "<li>Loading entity context...</li>";
    el.invTimeline.innerHTML = `<div class="timeline-item"><span class="timeline-dot"></span><span>Loading timeline...</span></div>`;

    // Section 3 placeholder while fetching enrichment
    el.invEnrichment.innerHTML = "<dt>Status</dt><dd>Querying local enrichment...</dd>";

    // Section 5 & 6: Verdict, initials, note, next action
    el.invVerdict.value = rec.verdict || "";
    el.invOwner.value = rec.owner || "";
    el.invNotes.value = rec.notes || "";
    el.invActionSelect.value = rec.next_action || "CONTAIN";

    el.panel.classList.remove("is-hidden");
    el.workspace.classList.add("workspace--panel-open");
    renderQueueRows();
    el.queueScroll.scrollTop = savedScroll;

    // Fetch entity context + enrichment in parallel
    const [ctxRes, enrRes] = await Promise.all([
      fetch(`/api/context?ip=${encodeURIComponent(alert.source_ip || "")}&host=${encodeURIComponent(alert.host || "")}&user=${encodeURIComponent(alert.user || "")}&limit=25`),
      fetch(`/api/enrich?ip=${encodeURIComponent(alert.source_ip || "")}&user=${encodeURIComponent(alert.user || "")}`),
    ]);

    if (state.openAlertKey !== alertKey(alert)) return;

    const ctxData = await ctxRes.json();
    const ctxEvents = ctxData.events || [];
    if (ctxEvents.length) {
      const triggerDetails = ctxEvents[0].details || ctxEvents[0].command_line || ctxEvents[0].http_path || alert.evidence;
      el.invLogLine.innerHTML = highlightFragment(triggerDetails, alert);
      el.invContextList.innerHTML = ctxEvents
        .slice(0, 12)
        .map(
          (ev) =>
            `<li><strong>${escapeHtml(ev.timestamp)}</strong> [${escapeHtml(ev.event_id)}] ${escapeHtml(ev.user)}@${escapeHtml(ev.host)} — ${escapeHtml(ev.details || ev.command_line || ev.http_path || ev.status)}</li>`
        )
        .join("");
      el.invTimeline.innerHTML = ctxEvents
        .slice(0, 8)
        .map(
          (ev) =>
            `<div class="timeline-item"><span class="timeline-dot"></span><span style="color:var(--text-muted);">${escapeHtml(ev.timestamp)}</span><span>${escapeHtml(ev.status || ev.event_id)} (${escapeHtml(ev.user)})</span></div>`
        )
        .join("");
    } else {
      el.invContextList.innerHTML = "<li>No additional surrounding events found for this entity in the current dataset.</li>";
      el.invTimeline.innerHTML = `<div class="timeline-item"><span class="timeline-dot"></span><span>${escapeHtml(alert.timestamp)} — Alert triggered (${escapeHtml(alert.rule_id)})</span></div>`;
    }

    const info = await enrRes.json();
    el.invEnrichment.innerHTML = `
      <dt>Source IP</dt><dd>${escapeHtml(info.ip || "--")}</dd>
      <dt>Scope</dt><dd>${escapeHtml(info.scope || "--")}</dd>
      <dt>Reverse DNS</dt><dd>${escapeHtml(info.rdns || "--")}</dd>
      <dt>Geolocation</dt><dd>${escapeHtml(info.geo || "--")}</dd>
      <dt>First Seen</dt><dd>${escapeHtml(info.first_seen || "N/A")}</dd>
      <dt>Last Seen</dt><dd>${escapeHtml(info.last_seen || "N/A")}</dd>
      <dt>Dataset Hits</dt><dd>${escapeHtml(String(info.ip_occurrences || 0))} IP events · ${escapeHtml((info.seen_on_hosts || []).join(", ") || "none")}</dd>
    `;
  }

  function closeInvestigationPanel() {
    const savedScroll = el.queueScroll.scrollTop;
    state.openAlertKey = null;
    el.panel.classList.add("is-hidden");
    el.workspace.classList.remove("workspace--panel-open");
    renderQueueRows();
    el.queueScroll.scrollTop = savedScroll;
  }

  async function persistTriageDecision(alert, patch) {
    const key = alertKey(alert);
    const existing = getRecord(alert);
    const payload = {
      key,
      status: patch.status !== undefined ? patch.status : existing.status,
      verdict: patch.verdict !== undefined ? patch.verdict : existing.verdict,
      owner: patch.owner !== undefined ? patch.owner : existing.owner,
      notes: patch.notes !== undefined ? patch.notes : existing.notes,
      next_action: patch.next_action !== undefined ? patch.next_action : existing.next_action,
    };
    const res = await fetch("/api/triage", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (res.ok && data.triage_state) {
      state.triageState = data.triage_state;
      const savedScroll = el.queueScroll.scrollTop;
      applyFiltersAndSort();
      el.queueScroll.scrollTop = savedScroll;
    }
  }

  function deriveStatusFromVerdictAction(verdict, action) {
    if (verdict === "FALSE_POSITIVE") return "FALSE_POSITIVE";
    if (action === "CLOSE") return "RESOLVED";
    if (verdict === "NEEDS_ESCALATION" || action === "ESCALATE") return "ACKNOWLEDGED";
    return "ACKNOWLEDGED";
  }

  el.queueBody.addEventListener("click", (e) => {
    const row = e.target.closest("tr.queue-row");
    if (!row) return;
    const idx = Number(row.getAttribute("data-index"));
    if (!Number.isNaN(idx)) openInvestigationPanel(idx);
  });

  el.closePanelBtn.addEventListener("click", closeInvestigationPanel);

  el.invSaveBtn.addEventListener("click", async () => {
    const alert = state.filteredAlerts.find((a) => alertKey(a) === state.openAlertKey);
    if (!alert) return;
    const verdict = el.invVerdict.value;
    const owner = el.invOwner.value.trim();
    const notes = el.invNotes.value.trim();
    const next_action = el.invActionSelect.value;
    const status = deriveStatusFromVerdictAction(verdict, next_action);
    await persistTriageDecision(alert, { status, verdict, owner, notes, next_action });
  });

  function openShortcutSheet() {
    el.shortcutDialog.classList.remove("is-hidden");
    el.closeShortcutsBtn.focus();
  }

  function closeShortcutSheet() {
    el.shortcutDialog.classList.add("is-hidden");
  }

  function requestStateConfirm(label, patch) {
    const alert = state.filteredAlerts[state.selectedIndex];
    if (!alert) return;
    state.pendingConfirm = { alert, patch };
    el.confirmMsg.textContent = `${label} ${alert.rule_id} (${alert.source_ip || alert.host})?`;
    el.confirmBar.classList.remove("is-hidden");
    el.confirmYes.focus();
  }

  function cancelConfirm() {
    state.pendingConfirm = null;
    el.confirmBar.classList.add("is-hidden");
  }

  async function executeConfirm() {
    if (!state.pendingConfirm) return;
    const { alert, patch } = state.pendingConfirm;
    cancelConfirm();
    await persistTriageDecision(alert, patch);
  }

  function ensureSelectionVisible() {
    const ROW_HEIGHT = 34;
    if (state.selectedIndex < 0) return;
    const rowTop = state.selectedIndex * ROW_HEIGHT;
    const rowBottom = rowTop + ROW_HEIGHT;
    const viewTop = el.queueScroll.scrollTop;
    const viewBottom = viewTop + el.queueScroll.clientHeight - 34;
    if (rowTop < viewTop) el.queueScroll.scrollTop = rowTop;
    else if (rowBottom > viewBottom) el.queueScroll.scrollTop = Math.max(0, rowBottom - el.queueScroll.clientHeight + 34);
  }

  el.shortcutsBtn.addEventListener("click", openShortcutSheet);
  el.closeShortcutsBtn.addEventListener("click", closeShortcutSheet);
  el.confirmYes.addEventListener("click", executeConfirm);
  el.confirmNo.addEventListener("click", cancelConfirm);

  document.addEventListener("keydown", (e) => {
    const tag = (e.target && e.target.tagName) ? e.target.tagName.toLowerCase() : "";
    const inInput = tag === "input" || tag === "textarea" || tag === "select";

    if (e.key === "Escape") {
      if (state.pendingConfirm) {
        e.preventDefault();
        cancelConfirm();
        return;
      }
      if (!el.shortcutDialog.classList.contains("is-hidden")) {
        e.preventDefault();
        closeShortcutSheet();
        return;
      }
      if (inInput) {
        e.target.blur();
        return;
      }
      if (!el.panel.classList.contains("is-hidden")) {
        e.preventDefault();
        closeInvestigationPanel();
      }
      return;
    }

    if (state.pendingConfirm && e.key === "Enter") {
      e.preventDefault();
      executeConfirm();
      return;
    }

    if (inInput) return;

    if (e.key === "?") {
      e.preventDefault();
      if (el.shortcutDialog.classList.contains("is-hidden")) openShortcutSheet();
      else closeShortcutSheet();
      return;
    }

    if (e.key === "/") {
      e.preventDefault();
      el.searchInput.focus();
      el.searchInput.select();
      return;
    }

    if (e.key === "j") {
      e.preventDefault();
      if (!state.filteredAlerts.length) return;
      state.selectedIndex = Math.min(state.filteredAlerts.length - 1, state.selectedIndex + 1);
      ensureSelectionVisible();
      renderQueueRows();
      return;
    }

    if (e.key === "k") {
      e.preventDefault();
      if (!state.filteredAlerts.length) return;
      state.selectedIndex = Math.max(0, state.selectedIndex - 1);
      ensureSelectionVisible();
      renderQueueRows();
      return;
    }

    if (e.key === "Enter" && state.selectedIndex >= 0) {
      e.preventDefault();
      openInvestigationPanel(state.selectedIndex);
      return;
    }

    if (e.key === "a") {
      e.preventDefault();
      requestStateConfirm("Acknowledge", { status: "ACKNOWLEDGED" });
      return;
    }
    if (e.key === "r") {
      e.preventDefault();
      requestStateConfirm("Resolve", { status: "RESOLVED", next_action: "CLOSE" });
      return;
    }
    if (e.key === "f") {
      e.preventDefault();
      requestStateConfirm("Mark False Positive", { status: "FALSE_POSITIVE", verdict: "FALSE_POSITIVE", next_action: "TUNE_RULE" });
      return;
    }
    if (e.key === "e") {
      e.preventDefault();
      requestStateConfirm("Escalate", { status: "ACKNOWLEDGED", verdict: "NEEDS_ESCALATION", next_action: "ESCALATE" });
    }
  });

  window.addEventListener("DOMContentLoaded", async () => {
    const qs = new URLSearchParams(window.location.search);
    const sample = qs.get("sample") || "openssh_real";
    if (el.datasetSelect.querySelector(`option[value="${sample}"]`)) {
      el.datasetSelect.value = sample;
    }
    await loadSampleDataset(sample);
    const openIdx = qs.get("open");
    if (openIdx !== null && state.filteredAlerts[Number(openIdx)]) {
      await openInvestigationPanel(Number(openIdx));
      if (qs.get("scroll") === "verdict") {
        const pb = document.querySelector(".panel-body");
        if (pb) pb.scrollTop = pb.scrollHeight;
      }
    }
    if (qs.get("shortcuts") === "1") {
      openShortcutSheet();
    }
  });
})();
