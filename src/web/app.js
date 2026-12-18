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
    const direct = Date.parse(ts);
    if (!Number.isNaN(direct)) return direct;
    // Syslog format like "Dec 10 07:28:51" -> parse with current year UTC
    const withYear = Date.parse(`${ts} ${new Date().getUTCFullYear()} UTC`);
    return Number.isNaN(withYear) ? 0 : withYear;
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

  function buildRowHtml(a, idx) {
    const rec = getRecord(a);
    const mitreId = String(a.mitre_technique || "").split(" ")[0];
    const hostIp = a.source_ip ? `${a.host} · ${a.source_ip}` : a.host;
    const stateLabel = rec.status.replace("_", " ");
    const ownerLabel = rec.owner ? rec.owner : "Unassigned";
    const selectedClass = idx === state.selectedIndex ? " is-selected" : "";
    return `<tr class="queue-row queue-row--${escapeHtml(a.severity)}${selectedClass}" data-index="${idx}" tabindex="-1">
      <td><span class="sev-chip sev-chip--${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span></td>
      <td class="mono">${escapeHtml(a.rule_id)}</td>
      <td title="${escapeHtml(a.title)}">${escapeHtml(a.title)}</td>
      <td class="mono cell-muted" title="${escapeHtml(a.mitre_technique)}">${escapeHtml(mitreId)}</td>
      <td class="mono cell-muted" title="${escapeHtml(hostIp)}">${escapeHtml(hostIp)}</td>
      <td class="mono" title="${escapeHtml(a.user)}">${escapeHtml(a.user)}</td>
      <td class="cell-time" title="${escapeHtml(a.timestamp)}">${escapeHtml(formatTimestamp(a.timestamp))}</td>
      <td><span class="state-pill state-pill--${escapeHtml(rec.status)}">${escapeHtml(stateLabel)}</span></td>
      <td class="mono cell-muted">${escapeHtml(ownerLabel)}</td>
    </tr>`;
  }

  function renderQueueRows() {
    el.stateContainer.innerHTML = "";
    if (!state.filteredAlerts.length) {
      el.queueBody.innerHTML = "";
      el.stateContainer.innerHTML = `<div class="state-banner"><h2>No alerts in queue</h2><p>Dataset: ${escapeHtml(state.meta.dataset || "None")} (${state.meta.total_events || 0} normalized events).</p></div>`;
      return;
    }
    el.queueBody.innerHTML = state.filteredAlerts.map((a, idx) => buildRowHtml(a, idx)).join("");
  }

  async function analyzeRaw(raw, datasetLabel) {
    state.isLoading = true;
    state.errorInfo = null;
    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ raw, dataset: datasetLabel, threshold: 4 }),
      });
      const data = await res.json();
      if (!res.ok || data.error) {
        state.errorInfo = data;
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
      applyFiltersAndSort();
    } finally {
      state.isLoading = false;
    }
  }

  async function loadSampleDataset(kind) {
    state.isLoading = true;
    try {
      const res = await fetch(`/api/sample?type=${encodeURIComponent(kind)}`);
      const data = await res.json();
      if (!res.ok || data.error) {
        state.errorInfo = data;
        return;
      }
      await analyzeRaw(data.raw, data.dataset || kind);
    } finally {
      state.isLoading = false;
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
    state.searchQuery = el.searchInput.value;
    applyFiltersAndSort();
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

  window.addEventListener("DOMContentLoaded", () => {
    const qs = new URLSearchParams(window.location.search);
    const sample = qs.get("sample") || "openssh_real";
    if (el.datasetSelect.querySelector(`option[value="${sample}"]`)) {
      el.datasetSelect.value = sample;
    }
    loadSampleDataset(sample);
  });
})();
