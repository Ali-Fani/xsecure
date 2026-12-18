// SPDX-License-Identifier: MIT

import {
  extractHost,
  formatBytesPerSec,
  registrableDomain,
} from "./shared.js";
import { t } from "./i18n.js";

const ui = {
  statusDot: document.getElementById("status-dot"),
  statusPill: document.getElementById("status-pill"),
  activeServerLine: document.getElementById("active-server-line"),
  trafficLine: document.getElementById("traffic-line"),
  connectBtn: document.getElementById("connect-btn"),
  bannerWarning: document.getElementById("banner-warning"),
  importBanner: document.getElementById("import-banner"),
  importTitle: document.getElementById("import-title"),
  importPreview: document.getElementById("import-preview"),
  importSubName: document.getElementById("import-sub-name"),
  importConfirm: document.getElementById("import-confirm"),
  importCancel: document.getElementById("import-cancel"),

  tabButtons: Array.from(document.querySelectorAll(".tab-btn")),
  tabSiteBadge: document.getElementById("tab-site-badge"),
  panelSite: document.getElementById("panel-site"),
  panelServers: document.getElementById("panel-servers"),
  panelSettings: document.getElementById("panel-settings"),

  routingSelect: document.getElementById("routing-select"),
  siteEmpty: document.getElementById("site-empty"),
  siteControls: document.getElementById("site-controls"),
  siteHost: document.getElementById("site-host"),
  siteRoutePill: document.getElementById("site-route-pill"),
  scopeDomainBtn: document.getElementById("scope-domain-btn"),
  scopeExactBtn: document.getElementById("scope-exact-btn"),
  siteRuleDetail: document.getElementById("site-rule-detail"),
  siteVpnBtn: document.getElementById("site-vpn-btn"),
  siteDirectBtn: document.getElementById("site-direct-btn"),
  siteFeedback: document.getElementById("site-feedback"),
  siteReloadBtn: document.getElementById("site-reload-btn"),

  siteMemoryBar: document.getElementById("site-memory-bar"),
  memorySummary: document.getElementById("memory-summary"),
  revertSiteBtn: document.getElementById("revert-site-btn"),

  inspectorCard: document.getElementById("inspector-card"),
  enableRelatedBtn: document.getElementById("enable-related-btn"),
  filterButtons: Array.from(document.querySelectorAll(".pill-filter")),
  selRecommendedBtn: document.getElementById("sel-recommended-btn"),
  selAllBtn: document.getElementById("sel-all-btn"),
  selNoneBtn: document.getElementById("sel-none-btn"),
  domainTree: document.getElementById("domain-tree"),
  companionsSection: document.getElementById("companions-section"),
  companionsChips: document.getElementById("companions-chips"),

  bulkBar: document.getElementById("bulk-bar"),
  bulkCount: document.getElementById("bulk-count"),
  bulkVpnBtn: document.getElementById("bulk-vpn-btn"),
  bulkDirectBtn: document.getElementById("bulk-direct-btn"),

  modeButtons: Array.from(document.querySelectorAll(".seg-mode-btn")),
  pingBtn: document.getElementById("ping-btn"),
  groupSelect: document.getElementById("group-select"),
  serverSearch: document.getElementById("server-search"),
  serverList: document.getElementById("server-list"),

  toggleBrowserOnly: document.getElementById("toggle-browser-only"),
  toggleWebRtc: document.getElementById("toggle-webrtc"),
  langBtn: document.getElementById("lang-btn"),
  nativeStatusText: document.getElementById("native-status-text"),
  extVersion: document.getElementById("ext-version"),
};

if (ui.extVersion && typeof chrome !== "undefined" && chrome.runtime?.getManifest) {
  const v = chrome.runtime.getManifest()?.version;
  if (v) ui.extVersion.textContent = `v${v}`;
}

let snapshot = null;
let selectedProfileId = "__auto__";
let userSelectedProfile = false;
let selectedGroup = "";
let pingResults = new Map();
let activeTab = null;
let activeSection = "site";
let exactScope = false;
let siteMatch = null;
let tabSummary = null;
let siteHistory = null;
let trackingEnabled = false;
let awaitingRestartFeedback = false;

let domainFilter = "all";
const selectedDomains = new Map(); // domain -> boolean
const expandedGroups = new Set();

function sendBg(msg) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(msg, (res) => {
      if (chrome.runtime.lastError) {
        resolve({ ok: false, error: chrome.runtime.lastError.message });
      } else {
        resolve(res || { ok: false, error: "Empty response" });
      }
    });
  });
}

function getLang() {
  return snapshot?.lang === "fa" ? "fa" : "en";
}

function setActiveTabSection(tabName) {
  activeSection = tabName;
  for (const btn of ui.tabButtons) {
    const isMatch = btn.dataset.tab === tabName;
    btn.classList.toggle("active", isMatch);
    btn.setAttribute("aria-selected", isMatch ? "true" : "false");
  }
  ui.panelSite.classList.toggle("hidden", tabName !== "site");
  ui.panelServers.classList.toggle("hidden", tabName !== "servers");
  ui.panelSettings.classList.toggle("hidden", tabName !== "settings");
  renderBulkBar();
}

function applyTranslations() {
  const lang = getLang();
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";

  for (const el of document.querySelectorAll("[data-i18n]")) {
    const key = el.getAttribute("data-i18n");
    if (key) el.textContent = t(lang, key);
  }
  ui.langBtn.textContent = t(lang, "langToggle");
  ui.serverSearch.placeholder = t(lang, "searchServers");
  ui.importSubName.placeholder = t(lang, "subNamePlaceholder");
  ui.scopeDomainBtn.classList.toggle("active", !exactScope);
  ui.scopeExactBtn.classList.toggle("active", exactScope);
}

function resolveActiveServerName() {
  const profiles = Array.isArray(snapshot?.profiles) ? snapshot.profiles : [];
  const activeId = snapshot?.status?.active_profile_id || selectedProfileId;
  if (!activeId || activeId === "__auto__") {
    return t(getLang(), "autoFastest");
  }
  const found = profiles.find((p) => p.id === activeId);
  return found ? (found.name || found.id) : activeId;
}

function renderStatus() {
  const lang = getLang();
  const pipeConnected = Boolean(snapshot?.pipeConnected);
  const st = snapshot?.status?.state || "stopped";
  const delay = snapshot?.status?.delay_ms;

  ui.statusPill.className = "pill";
  ui.statusDot.className = "status-dot";
  ui.connectBtn.className = "btn btn-connect";

  if (!pipeConnected) {
    ui.statusPill.classList.add("pill-muted");
    ui.statusDot.classList.add("dot-muted");
    ui.statusPill.textContent = snapshot?.nativeMissing
      ? t(lang, "statusNativeMissing")
      : t(lang, "statusPipeDown");
  } else if (st === "running") {
    ui.statusPill.classList.add("pill-green");
    ui.statusDot.classList.add("dot-green");
    ui.connectBtn.classList.add("is-connected");
    ui.statusPill.textContent =
      typeof delay === "number" && delay > 0
        ? `${t(lang, "statusRunning")} · ${delay} ms`
        : t(lang, "statusRunning");
  } else if (st === "starting" || st === "reconnecting") {
    ui.statusPill.classList.add("pill-amber");
    ui.statusDot.classList.add("dot-amber");
    ui.connectBtn.classList.add("is-busy");
    ui.statusPill.textContent =
      st === "reconnecting" ? t(lang, "statusReconnecting") : t(lang, "statusStarting");
  } else if (st === "failed") {
    ui.statusPill.classList.add("pill-red");
    ui.statusDot.classList.add("dot-red");
    ui.statusPill.textContent = t(lang, "statusFailed");
  } else {
    ui.statusPill.classList.add("pill-muted");
    ui.statusDot.classList.add("dot-muted");
    ui.statusPill.textContent = t(lang, "statusStopped");
  }

  ui.activeServerLine.textContent = resolveActiveServerName();
  const up = formatBytesPerSec(snapshot?.traffic?.up_bps);
  const down = formatBytesPerSec(snapshot?.traffic?.down_bps);
  ui.trafficLine.textContent = `${up} ↑ · ${down} ↓`;

  if (!pipeConnected) {
    ui.bannerWarning.textContent = t(lang, "pipeGuidance");
    ui.bannerWarning.classList.remove("hidden");
  } else if (st === "failed" && snapshot?.status?.detail) {
    ui.bannerWarning.textContent = snapshot.status.detail;
    ui.bannerWarning.classList.remove("hidden");
  } else {
    ui.bannerWarning.classList.add("hidden");
  }

  const isBusy = st === "running" || st === "starting" || st === "reconnecting";
  const ksBlocking = st === "failed" && Boolean(snapshot?.status?.kill_switch_blocking);
  ui.connectBtn.disabled = !pipeConnected;
  if (st === "running" || ksBlocking) {
    ui.connectBtn.textContent = t(lang, "disconnect");
  } else if (st === "starting" || st === "reconnecting") {
    ui.connectBtn.textContent = t(lang, "cancel");
  } else {
    ui.connectBtn.textContent = t(lang, "connect");
  }

  const currentMode = snapshot?.browserOnlyEnabled
    ? "browser_only"
    : snapshot?.status?.mode || snapshot?.lastMode || "tun";
  for (const btn of ui.modeButtons) {
    btn.classList.toggle("active", btn.dataset.mode === currentMode);
    btn.disabled = isBusy;
  }

  if (ui.nativeStatusText) {
    ui.nativeStatusText.textContent = pipeConnected
      ? t(lang, "nativeStatusOk")
      : t(lang, "nativeStatusDown");
  }
}

function renderPendingImport() {
  const lang = getLang();
  const pending = snapshot?.pendingImport;
  if (!pending) {
    ui.importBanner.classList.add("hidden");
    return;
  }
  ui.importBanner.classList.remove("hidden");
  if (pending.kind === "subscription") {
    ui.importTitle.textContent = t(lang, "importSubTitle");
    ui.importPreview.textContent = pending.url || "";
    ui.importSubName.classList.remove("hidden");
  } else {
    ui.importTitle.textContent = t(lang, "importProfileTitle");
    ui.importPreview.textContent = (pending.value || "").slice(0, 140);
    ui.importSubName.classList.add("hidden");
  }
}

function syncInitialSelectedProfile() {
  if (userSelectedProfile) return;
  if (snapshot?.status?.active_profile_id) {
    selectedProfileId = snapshot.status.active_profile_id;
  } else if (snapshot?.lastProfileId) {
    selectedProfileId = snapshot.lastProfileId;
  }
}

function renderServers() {
  const lang = getLang();
  const profiles = Array.isArray(snapshot?.profiles) ? snapshot.profiles : [];
  syncInitialSelectedProfile();

  const groups = Array.from(
    new Set(profiles.map((p) => p.group).filter((g) => typeof g === "string" && g))
  );

  const prevGroup = selectedGroup;
  ui.groupSelect.innerHTML = "";
  const allOpt = document.createElement("option");
  allOpt.value = "";
  allOpt.textContent = t(lang, "allGroups");
  ui.groupSelect.appendChild(allOpt);
  for (const g of groups) {
    const opt = document.createElement("option");
    opt.value = g;
    opt.textContent = g;
    ui.groupSelect.appendChild(opt);
  }
  ui.groupSelect.value = groups.includes(prevGroup) ? prevGroup : "";
  selectedGroup = ui.groupSelect.value;

  const query = ui.serverSearch.value.trim().toLowerCase();
  const filtered = profiles.filter((p) => {
    if (selectedGroup && p.group !== selectedGroup) return false;
    if (query) {
      const hay = `${p.name || ""} ${p.display || ""} ${p.group || ""} ${p.protocol || ""}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });

  ui.serverList.innerHTML = "";

  if (profiles.length >= 2 && !query) {
    const autoBtn = document.createElement("button");
    autoBtn.type = "button";
    autoBtn.className = `server-item${selectedProfileId === "__auto__" ? " active" : ""}`;
    const nameWrap = document.createElement("span");
    nameWrap.className = "server-name-wrap";
    const nameSpan = document.createElement("span");
    nameSpan.className = "server-name";
    nameSpan.textContent = t(lang, "autoFastest");
    nameWrap.appendChild(nameSpan);
    autoBtn.appendChild(nameWrap);
    autoBtn.addEventListener("click", () => {
      userSelectedProfile = true;
      selectedProfileId = "__auto__";
      renderServers();
      renderStatus();
    });
    ui.serverList.appendChild(autoBtn);
  }

  for (const p of filtered) {
    const item = document.createElement("button");
    item.type = "button";
    item.className = `server-item${selectedProfileId === p.id ? " active" : ""}`;

    const nameWrap = document.createElement("span");
    nameWrap.className = "server-name-wrap";

    if (p.protocol) {
      const proto = document.createElement("span");
      proto.className = "proto-tag";
      proto.textContent = p.protocol;
      nameWrap.appendChild(proto);
    }

    const nameSpan = document.createElement("span");
    nameSpan.className = "server-name";
    nameSpan.textContent = p.group ? `[${p.group}] ${p.name || p.id}` : p.name || p.id;
    nameWrap.appendChild(nameSpan);

    if (p.server && p.port) {
      item.title = `${p.server}:${p.port}`;
    }

    const pingSpan = document.createElement("span");
    pingSpan.className = "server-ping";
    const ping = pingResults.get(p.id);
    if (typeof ping === "number") {
      pingSpan.textContent = `${ping} ms`;
      pingSpan.classList.add(ping < 120 ? "ping-good" : ping < 280 ? "ping-med" : "ping-bad");
    } else if (typeof ping === "string") {
      pingSpan.textContent = ping;
      pingSpan.classList.add("ping-bad");
    }

    item.appendChild(nameWrap);
    item.appendChild(pingSpan);
    item.addEventListener("click", () => {
      userSelectedProfile = true;
      selectedProfileId = p.id;
      renderServers();
      renderStatus();
    });
    ui.serverList.appendChild(item);
  }
}

function renderRoutingProfiles() {
  const lang = getLang();
  const list = Array.isArray(snapshot?.routingProfiles) ? snapshot.routingProfiles : [];
  ui.routingSelect.innerHTML = "";
  if (list.length === 0) {
    const opt = document.createElement("option");
    opt.value = "";
    opt.textContent = t(lang, "noRoutingProfiles");
    ui.routingSelect.appendChild(opt);
    ui.routingSelect.disabled = true;
    return;
  }
  ui.routingSelect.disabled = !snapshot?.pipeConnected;
  for (const rp of list) {
    const opt = document.createElement("option");
    opt.value = rp.id;
    const mode = rp.split?.mode || "Off";
    opt.textContent = `${rp.name} (${mode})`;
    ui.routingSelect.appendChild(opt);
  }
  if (snapshot?.activeRoutingId) {
    ui.routingSelect.value = snapshot.activeRoutingId;
  }
}

function getCurrentSiteTarget() {
  const host = extractHost(activeTab?.url);
  if (!host) return null;
  return exactScope ? host : registrableDomain(host) || host;
}

function getCurrentSiteKey() {
  const host = extractHost(activeTab?.url);
  return host ? registrableDomain(host) || host : null;
}

function renderRoutePill(pillEl, outbound, compact = false) {
  const lang = getLang();
  pillEl.className = compact ? "pill pill-sm" : "pill";
  if (outbound === "proxy") {
    pillEl.classList.add("pill-green");
    pillEl.textContent = t(lang, "routeProxy");
  } else if (outbound === "direct") {
    pillEl.classList.add("pill-amber");
    pillEl.textContent = t(lang, "routeDirect");
  } else {
    pillEl.classList.add("pill-muted");
    pillEl.textContent = t(lang, "routeUnknown");
  }
}

function renderCurrentSite() {
  const lang = getLang();
  const target = getCurrentSiteTarget();
  if (!target) {
    ui.siteEmpty.classList.remove("hidden");
    ui.siteControls.classList.add("hidden");
    ui.inspectorCard.classList.add("hidden");
    ui.siteMemoryBar.classList.add("hidden");
    return;
  }
  ui.siteEmpty.classList.add("hidden");
  ui.siteControls.classList.remove("hidden");
  ui.inspectorCard.classList.remove("hidden");
  ui.siteHost.textContent = target;

  renderRoutePill(ui.siteRoutePill, siteMatch?.outbound);

  ui.siteRuleDetail.textContent = siteMatch?.rule
    ? `${t(lang, "rulePrefix")}: ${siteMatch.rule}`
    : `${t(lang, "rulePrefix")}: ${t(lang, "defaultRouteLabel")}`;

  const canEdit = Boolean(snapshot?.pipeConnected);
  ui.siteVpnBtn.disabled = !canEdit;
  ui.siteDirectBtn.disabled = !canEdit;
}

function renderSiteMemory() {
  const lang = getLang();
  const totalRules =
    (siteHistory?.added?.length || 0) + (siteHistory?.removed?.length || 0);
  if (!siteHistory || totalRules === 0 || !getCurrentSiteTarget()) {
    ui.siteMemoryBar.classList.add("hidden");
    return;
  }
  ui.siteMemoryBar.classList.remove("hidden");
  ui.memorySummary.textContent = `${totalRules} ${t(lang, "rulesSuffix")}`;
  const listText = [
    ...(siteHistory.added || []).map((d) => `+ ${d.Suffix || d.Exact || JSON.stringify(d)}`),
    ...(siteHistory.removed || []).map((d) => `- ${d.Suffix || d.Exact || JSON.stringify(d)}`),
  ].join("\n");
  ui.siteMemoryBar.title = listText;
  ui.revertSiteBtn.disabled = !snapshot?.pipeConnected;
}

function syncSelectionsWithSummary() {
  const groups = tabSummary?.groups || [];
  for (const g of groups) {
    if (!selectedDomains.has(g.domain)) {
      selectedDomains.set(g.domain, Boolean(g.recommendedSelected));
    }
  }
}

function getSelectedDomainList() {
  const groups = tabSummary?.groups || [];
  return groups
    .filter((g) => selectedDomains.get(g.domain))
    .map((g) => ({ target: g.domain, exact: false }));
}

function renderBulkBar() {
  const lang = getLang();
  if (activeSection !== "site" || !getCurrentSiteTarget()) {
    ui.bulkBar.classList.add("hidden");
    return;
  }
  const selected = getSelectedDomainList();
  if (selected.length === 0) {
    ui.bulkBar.classList.add("hidden");
    return;
  }
  ui.bulkBar.classList.remove("hidden");
  ui.bulkCount.textContent = `${t(lang, "routeSelectedPrefix")} ${selected.length} ${t(lang, "selectedSuffix")}`;
  const canEdit = Boolean(snapshot?.pipeConnected);
  ui.bulkVpnBtn.disabled = !canEdit;
  ui.bulkDirectBtn.disabled = !canEdit;
}

function renderDomainInspector() {
  const lang = getLang();
  ui.enableRelatedBtn.classList.toggle("hidden", trackingEnabled);

  const groups = tabSummary?.groups || [];
  const failedCount = tabSummary?.failedCount || 0;
  const conflictCount = groups.filter((g) => g.hasConflict).length;

  if (failedCount > 0) {
    ui.tabSiteBadge.textContent = String(failedCount);
    ui.tabSiteBadge.classList.remove("hidden");
  } else {
    ui.tabSiteBadge.classList.add("hidden");
  }

  for (const btn of ui.filterButtons) {
    const f = btn.dataset.filter;
    btn.classList.toggle("active", f === domainFilter);
    if (f === "all") btn.textContent = `${t(lang, "filterAll")} (${groups.length})`;
    if (f === "failed") btn.textContent = `${t(lang, "filterFailed")} (${failedCount})`;
    if (f === "conflicts") btn.textContent = `${t(lang, "filterConflicts")} (${conflictCount})`;
  }

  const visibleGroups = groups.filter((g) => {
    if (domainFilter === "failed") return g.failed;
    if (domainFilter === "conflicts") return g.hasConflict;
    return true;
  });

  ui.domainTree.innerHTML = "";
  if (visibleGroups.length === 0) {
    const empty = document.createElement("div");
    empty.className = "muted-text";
    empty.textContent = t(lang, "relatedEmpty");
    ui.domainTree.appendChild(empty);
  } else {
    for (const g of visibleGroups) {
      const block = document.createElement("div");
      block.className = `group-block${g.failed ? " is-failed" : ""}${g.hasConflict ? " is-conflict" : ""}`;

      const row = document.createElement("div");
      row.className = "group-row";

      const chk = document.createElement("input");
      chk.type = "checkbox";
      chk.className = "chk";
      chk.checked = Boolean(selectedDomains.get(g.domain));
      chk.addEventListener("change", () => {
        selectedDomains.set(g.domain, chk.checked);
        renderBulkBar();
      });

      const hasSubs = g.subdomains.length > 0;
      const expandBtn = document.createElement("button");
      expandBtn.type = "button";
      expandBtn.className = `expand-btn${hasSubs ? "" : " is-empty"}`;
      const isExpanded = expandedGroups.has(g.domain);
      expandBtn.textContent = isExpanded ? "▾" : "▸";
      expandBtn.addEventListener("click", () => {
        if (expandedGroups.has(g.domain)) expandedGroups.delete(g.domain);
        else expandedGroups.add(g.domain);
        renderDomainInspector();
      });

      const main = document.createElement("div");
      main.className = "group-main";

      const titleLine = document.createElement("div");
      titleLine.className = "group-title-line";
      const domSpan = document.createElement("span");
      domSpan.className = "group-domain";
      domSpan.textContent = g.domain;
      if (g.match?.rule) domSpan.title = `${t(lang, "rulePrefix")}: ${g.match.rule}`;
      titleLine.appendChild(domSpan);

      const metaLine = document.createElement("div");
      metaLine.className = "group-meta-line";
      const subCountTag = document.createElement("span");
      subCountTag.className = "tag-chip";
      subCountTag.textContent = `${g.subdomains.length} ${t(lang, "hostsSuffix")}`;
      metaLine.appendChild(subCountTag);

      if (g.isTracker) {
        const trTag = document.createElement("span");
        trTag.className = "tag-chip tag-tracker";
        trTag.textContent = t(lang, "trackerTag");
        metaLine.appendChild(trTag);
      }

      for (const ty of g.types.slice(0, 2)) {
        if (ty === "other") continue;
        const tyTag = document.createElement("span");
        tyTag.className = "tag-chip";
        tyTag.textContent = ty === "xmlhttprequest" ? "api" : ty;
        metaLine.appendChild(tyTag);
      }

      main.appendChild(titleLine);
      main.appendChild(metaLine);

      const pill = document.createElement("span");
      renderRoutePill(pill, g.match?.outbound, true);

      row.appendChild(chk);
      row.appendChild(expandBtn);
      row.appendChild(main);
      row.appendChild(pill);
      block.appendChild(row);

      if (hasSubs && isExpanded) {
        const subList = document.createElement("div");
        subList.className = "sub-list";
        for (const sub of g.subdomains) {
          const subRow = document.createElement("div");
          subRow.className = "sub-row";

          const subHost = document.createElement("span");
          subHost.className = `sub-host${sub.failed ? " is-failed" : ""}`;
          subHost.textContent = sub.host;
          if (sub.lastError) subHost.title = sub.lastError;

          const subActions = document.createElement("div");
          subActions.className = "sub-actions";

          const subPill = document.createElement("span");
          renderRoutePill(subPill, sub.match?.outbound, true);

          const desired = sub.match?.outbound === "direct" ? "proxy" : "direct";
          const flipBtn = document.createElement("button");
          flipBtn.type = "button";
          flipBtn.className = "btn-ghost";
          flipBtn.textContent = desired === "proxy" ? t(lang, "toVpnShort") : t(lang, "toDirectShort");
          flipBtn.disabled = !snapshot?.pipeConnected;
          flipBtn.addEventListener("click", async () => {
            await handleRouteSelections([{ target: sub.host, exact: true }], desired);
          });

          subActions.appendChild(subPill);
          subActions.appendChild(flipBtn);
          subRow.appendChild(subHost);
          subRow.appendChild(subActions);
          subList.appendChild(subRow);
        }
        block.appendChild(subList);
      }

      ui.domainTree.appendChild(block);
    }
  }

  // Companion suggestions
  const companions = tabSummary?.companions || [];
  if (companions.length === 0) {
    ui.companionsSection.classList.add("hidden");
  } else {
    ui.companionsSection.classList.remove("hidden");
    ui.companionsChips.innerHTML = "";
    for (const c of companions) {
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = "companion-chip";
      const desired = c.match?.outbound === "direct" ? "proxy" : "direct";
      chip.textContent = `+ ${c.domain}`;
      chip.title = desired === "proxy" ? t(lang, "btnViaVpn") : t(lang, "btnDirect");
      chip.disabled = !snapshot?.pipeConnected;
      chip.addEventListener("click", async () => {
        await handleRouteSelections([{ target: c.domain, exact: false }], desired);
      });
      ui.companionsChips.appendChild(chip);
    }
  }

  renderBulkBar();
}

function renderToggles() {
  ui.toggleBrowserOnly.checked = Boolean(snapshot?.browserOnlyEnabled);
  ui.toggleWebRtc.checked = Boolean(snapshot?.webrtcEnabled);
}

function renderAll() {
  applyTranslations();
  renderStatus();
  renderPendingImport();
  renderServers();
  renderRoutingProfiles();
  renderCurrentSite();
  renderSiteMemory();
  renderDomainInspector();
  renderToggles();
}

async function refreshTabDomains() {
  if (!activeTab?.id) return;
  const domRes = await sendBg({
    type: "getTabDomainSummary",
    tabId: activeTab.id,
    url: activeTab.url,
  });
  tabSummary = domRes.summary || null;
  trackingEnabled = Boolean(domRes.trackingEnabled);
  siteHistory = domRes.siteHistory || null;
  syncSelectionsWithSummary();
}

async function refreshSiteMatch() {
  const target = getCurrentSiteTarget();
  if (!target || !snapshot?.pipeConnected) {
    siteMatch = null;
    renderCurrentSite();
    renderSiteMemory();
    renderDomainInspector();
    return;
  }
  const res = await sendBg({
    type: "callNative",
    method: "routing.match",
    params: { host: target },
  });
  siteMatch = res.ok ? res.result : null;
  await refreshTabDomains();
  renderCurrentSite();
  renderSiteMemory();
  renderDomainInspector();
}

function showFeedbackApplied(applied, count, blocked = []) {
  const lang = getLang();
  if (count === 0 && blocked.length > 0) {
    ui.siteFeedback.textContent = `${t(lang, "coveredByRuleHint")}: ${blocked[0].rule}`;
    return;
  }
  if (count === 0) {
    ui.siteFeedback.textContent = t(lang, "feedbackNoChanges");
    return;
  }
  const countSuffix = count > 1 ? ` (${count} ${t(lang, "domainsSuffix")})` : "";
  if (applied === "live") {
    awaitingRestartFeedback = false;
    ui.siteFeedback.textContent = `${t(lang, "feedbackAppliedLive")}${countSuffix}`;
    if (ui.siteReloadBtn && activeTab?.id) ui.siteReloadBtn.classList.remove("hidden");
  } else if (applied === "restarting") {
    awaitingRestartFeedback = true;
    ui.siteFeedback.textContent = `${t(lang, "feedbackRestarting")}${countSuffix}`;
    if (ui.siteReloadBtn) ui.siteReloadBtn.classList.add("hidden");
  } else {
    awaitingRestartFeedback = false;
    ui.siteFeedback.textContent = `${t(lang, "feedbackNextConnect")}${countSuffix}`;
    if (ui.siteReloadBtn) ui.siteReloadBtn.classList.add("hidden");
  }
}

async function handleRouteSelections(selections, desiredOutbound) {
  const lang = getLang();
  ui.siteFeedback.textContent = t(lang, "feedbackApplying");
  if (ui.siteReloadBtn) ui.siteReloadBtn.classList.add("hidden");

  const res = await sendBg({
    type: "routeSelections",
    selections,
    desiredOutbound,
    tabId: activeTab?.id ?? null,
    siteKey: getCurrentSiteKey(),
  });
  if (res.snapshot) snapshot = res.snapshot;
  if (!res.ok) {
    if (res.action?.kind === "needs_profile") {
      ui.siteFeedback.textContent = t(lang, "needsProfileHint");
    } else if (res.action?.kind === "needs_profile_mode") {
      ui.siteFeedback.textContent = t(lang, "needsModeHint");
    } else {
      ui.siteFeedback.textContent = res.error || "Error";
    }
    return;
  }
  siteHistory = res.siteHistory || null;
  showFeedbackApplied(res.result?.applied, res.count || 0, res.blocked || []);
  renderRoutingProfiles();
  await refreshSiteMatch();
}

async function requestOptionalPermissions(perms) {
  try {
    if (await chrome.permissions.contains(perms)) return true;
    return await chrome.permissions.request(perms);
  } catch {
    return false;
  }
}

for (const btn of ui.tabButtons) {
  btn.addEventListener("click", () => {
    setActiveTabSection(btn.dataset.tab);
  });
}

for (const btn of ui.filterButtons) {
  btn.addEventListener("click", () => {
    domainFilter = btn.dataset.filter;
    renderDomainInspector();
  });
}

ui.selRecommendedBtn.addEventListener("click", () => {
  for (const g of tabSummary?.groups || []) {
    selectedDomains.set(g.domain, Boolean(g.recommendedSelected));
  }
  renderDomainInspector();
});

ui.selAllBtn.addEventListener("click", () => {
  for (const g of tabSummary?.groups || []) {
    selectedDomains.set(g.domain, true);
  }
  renderDomainInspector();
});

ui.selNoneBtn.addEventListener("click", () => {
  for (const g of tabSummary?.groups || []) {
    selectedDomains.set(g.domain, false);
  }
  renderDomainInspector();
});

ui.bulkVpnBtn.addEventListener("click", async () => {
  const list = getSelectedDomainList();
  if (list.length > 0) await handleRouteSelections(list, "proxy");
});

ui.bulkDirectBtn.addEventListener("click", async () => {
  const list = getSelectedDomainList();
  if (list.length > 0) await handleRouteSelections(list, "direct");
});

ui.revertSiteBtn.addEventListener("click", async () => {
  const site = getCurrentSiteKey();
  if (!site) return;
  const lang = getLang();
  ui.siteFeedback.textContent = t(lang, "feedbackApplying");
  const res = await sendBg({ type: "revertSiteRules", site });
  if (res.snapshot) snapshot = res.snapshot;
  if (!res.ok) {
    ui.siteFeedback.textContent = res.error || "Error";
    return;
  }
  siteHistory = null;
  ui.siteFeedback.textContent = `${t(lang, "feedbackReverted")} (${res.revertedCount})`;
  if (ui.siteReloadBtn && activeTab?.id) ui.siteReloadBtn.classList.remove("hidden");
  renderRoutingProfiles();
  await refreshSiteMatch();
});

ui.langBtn.addEventListener("click", async () => {
  const next = getLang() === "fa" ? "en" : "fa";
  const res = await sendBg({ type: "setLang", lang: next });
  if (res.ok && snapshot) {
    snapshot.lang = next;
    renderAll();
  }
});

ui.connectBtn.addEventListener("click", async () => {
  const st = snapshot?.status?.state || "stopped";
  const ksBlocking = st === "failed" && Boolean(snapshot?.status?.kill_switch_blocking);
  if (st === "running" || st === "starting" || st === "reconnecting" || ksBlocking) {
    const res = await sendBg({ type: "callNative", method: "disconnect", params: {} });
    if (res.snapshot) snapshot = res.snapshot;
  } else {
    const activeModeBtn = ui.modeButtons.find((b) => b.classList.contains("active"));
    const modeVal = activeModeBtn?.dataset.mode || "tun";
    const ipcMode = modeVal === "browser_only" ? "system_proxy" : modeVal;
    const res = await sendBg({
      type: "callNative",
      method: "connect",
      params: { profile_id: selectedProfileId || "__auto__", mode: ipcMode },
    });
    if (res.snapshot) snapshot = res.snapshot;
  }
  renderAll();
});

for (const btn of ui.modeButtons) {
  btn.addEventListener("click", async () => {
    const val = btn.dataset.mode;
    if (val === "browser_only") {
      const granted = await requestOptionalPermissions({ permissions: ["proxy"] });
      if (!granted) {
        ui.siteFeedback.textContent = t(getLang(), "permissionDenied");
        return;
      }
      await sendBg({ type: "setBrowserOnlyMode", enabled: true });
      if (snapshot) snapshot.browserOnlyEnabled = true;
    } else {
      await sendBg({ type: "setBrowserOnlyMode", enabled: false });
      if (snapshot) {
        snapshot.browserOnlyEnabled = false;
        snapshot.lastMode = val;
      }
    }
    renderStatus();
    renderToggles();
  });
}

ui.groupSelect.addEventListener("change", () => {
  selectedGroup = ui.groupSelect.value;
  renderServers();
});

ui.serverSearch.addEventListener("input", () => {
  renderServers();
});

ui.pingBtn.addEventListener("click", async () => {
  const ids = (snapshot?.profiles || []).slice(0, 200).map((p) => p.id);
  if (ids.length === 0) return;
  ui.pingBtn.disabled = true;
  ui.pingBtn.textContent = t(getLang(), "pinging");
  const res = await sendBg({
    type: "callNative",
    method: "profiles.ping",
    params: { ids },
  });
  ui.pingBtn.disabled = false;
  ui.pingBtn.textContent = t(getLang(), "pingBtn");
  if (res.ok && res.result) {
    if (Array.isArray(res.result)) {
      for (const entry of res.result) {
        if (!entry?.id) continue;
        if (typeof entry.ms === "number") pingResults.set(entry.id, entry.ms);
        else if (entry.error) pingResults.set(entry.id, "err");
      }
    } else if (typeof res.result === "object") {
      const results = res.result.results || res.result;
      if (results && typeof results === "object") {
        for (const [id, val] of Object.entries(results)) {
          if (typeof val === "number") pingResults.set(id, val);
          else if (val && typeof val.ms === "number") pingResults.set(id, val.ms);
          else if (val && val.error) pingResults.set(id, "err");
        }
      }
    }
    renderServers();
  }
});

ui.routingSelect.addEventListener("change", async () => {
  const lang = getLang();
  const id = ui.routingSelect.value || null;
  ui.siteFeedback.textContent = t(lang, "feedbackApplying");
  const res = await sendBg({
    type: "callNative",
    method: "routing.activate",
    params: { id },
  });
  if (res.snapshot) snapshot = res.snapshot;
  if (!res.ok) {
    ui.siteFeedback.textContent = res.error || "Error";
  } else {
    const applied = res.result?.applied;
    if (applied === "live") {
      awaitingRestartFeedback = false;
      ui.siteFeedback.textContent = t(lang, "feedbackAppliedLive");
    } else if (applied === "restarting") {
      awaitingRestartFeedback = true;
      ui.siteFeedback.textContent = t(lang, "feedbackRestarting");
    } else {
      awaitingRestartFeedback = false;
      ui.siteFeedback.textContent = t(lang, "feedbackNextConnect");
    }
  }
  renderRoutingProfiles();
  await refreshSiteMatch();
});

ui.scopeDomainBtn.addEventListener("click", async () => {
  if (!exactScope) return;
  exactScope = false;
  applyTranslations();
  renderCurrentSite();
  await refreshSiteMatch();
});

ui.scopeExactBtn.addEventListener("click", async () => {
  if (exactScope) return;
  exactScope = true;
  applyTranslations();
  renderCurrentSite();
  await refreshSiteMatch();
});

ui.siteVpnBtn.addEventListener("click", async () => {
  const target = getCurrentSiteTarget();
  if (!target) return;
  await handleRouteSelections([{ target, exact: exactScope }], "proxy");
});

ui.siteDirectBtn.addEventListener("click", async () => {
  const target = getCurrentSiteTarget();
  if (!target) return;
  await handleRouteSelections([{ target, exact: exactScope }], "direct");
});

ui.siteReloadBtn.addEventListener("click", async () => {
  if (!activeTab?.id || !chrome.tabs?.reload) return;
  await chrome.tabs.reload(activeTab.id);
  ui.siteReloadBtn.classList.add("hidden");
});

ui.enableRelatedBtn.addEventListener("click", async () => {
  // webRequest and <all_urls> are install-time permissions (see ADR 0009), so no prompt here.
  const res = await sendBg({ type: "enableTabDomainTracking" });
  trackingEnabled = Boolean(res.trackingEnabled);
  await refreshTabDomains();
  renderDomainInspector();
});

ui.toggleBrowserOnly.addEventListener("change", async () => {
  const enabled = ui.toggleBrowserOnly.checked;
  if (enabled) {
    const granted = await requestOptionalPermissions({ permissions: ["proxy"] });
    if (!granted) {
      ui.toggleBrowserOnly.checked = false;
      ui.siteFeedback.textContent = t(getLang(), "permissionDenied");
      return;
    }
  }
  await sendBg({ type: "setBrowserOnlyMode", enabled });
  if (snapshot) snapshot.browserOnlyEnabled = enabled;
  renderStatus();
});

ui.toggleWebRtc.addEventListener("change", async () => {
  const enabled = ui.toggleWebRtc.checked;
  if (enabled) {
    const granted = await requestOptionalPermissions({ permissions: ["privacy"] });
    if (!granted) {
      ui.toggleWebRtc.checked = false;
      ui.siteFeedback.textContent = t(getLang(), "permissionDenied");
      return;
    }
  }
  await sendBg({ type: "setWebRtcProtection", enabled });
  if (snapshot) snapshot.webrtcEnabled = enabled;
});

ui.importConfirm.addEventListener("click", async () => {
  const res = await sendBg({
    type: "confirmPendingImport",
    name: ui.importSubName.value,
  });
  if (res.snapshot) snapshot = res.snapshot;
  ui.importSubName.value = "";
  renderAll();
});

ui.importCancel.addEventListener("click", async () => {
  const res = await sendBg({ type: "cancelPendingImport" });
  if (res.snapshot) snapshot = res.snapshot;
  ui.importSubName.value = "";
  renderAll();
});

chrome.runtime.onMessage.addListener((msg) => {
  if (!msg || typeof msg !== "object" || !snapshot) return;
  if (msg.type === "xsecure:state") {
    snapshot.status = msg.status;
    renderStatus();
    if (awaitingRestartFeedback && msg.status?.state === "running") {
      awaitingRestartFeedback = false;
      ui.siteFeedback.textContent = t(getLang(), "feedbackAppliedLive");
      void refreshSiteMatch();
    }
  } else if (msg.type === "xsecure:traffic") {
    snapshot.traffic = msg.traffic;
    renderStatus();
  } else if (msg.type === "xsecure:snapshot") {
    snapshot = msg.snapshot;
    renderAll();
  } else if (msg.type === "xsecure:connection") {
    snapshot.pipeConnected = msg.pipeConnected;
    snapshot.nativeMissing = msg.nativeMissing;
    snapshot.lastError = msg.lastError;
    renderStatus();
  } else if (msg.type === "xsecure:tabUpdated" && msg.tabId === activeTab?.id) {
    void refreshTabDomains().then(() => {
      renderDomainInspector();
    });
  }
});

(async () => {
  const [snapRes, tabs] = await Promise.all([
    sendBg({ type: "getSnapshot" }),
    chrome.tabs.query({ active: true, currentWindow: true }),
  ]);
  snapshot = snapRes.snapshot || {};
  activeTab = tabs?.[0] || null;
  if (!extractHost(activeTab?.url)) {
    setActiveTabSection("servers");
  } else {
    setActiveTabSection("site");
  }
  await refreshTabDomains();
  renderAll();
  await refreshSiteMatch();
})();
