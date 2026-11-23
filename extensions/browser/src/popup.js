// SPDX-License-Identifier: MIT

import {
  extractHost,
  formatBytesPerSec,
  registrableDomain,
} from "./shared.js";
import { t } from "./i18n.js";

const ui = {
  langBtn: document.getElementById("lang-btn"),
  statusPill: document.getElementById("status-pill"),
  trafficLine: document.getElementById("traffic-line"),
  bannerWarning: document.getElementById("banner-warning"),
  importBanner: document.getElementById("import-banner"),
  importTitle: document.getElementById("import-title"),
  importPreview: document.getElementById("import-preview"),
  importSubName: document.getElementById("import-sub-name"),
  importConfirm: document.getElementById("import-confirm"),
  importCancel: document.getElementById("import-cancel"),
  connectBtn: document.getElementById("connect-btn"),
  modeSelect: document.getElementById("mode-select"),
  pingBtn: document.getElementById("ping-btn"),
  groupSelect: document.getElementById("group-select"),
  serverSearch: document.getElementById("server-search"),
  serverList: document.getElementById("server-list"),
  routingSelect: document.getElementById("routing-select"),
  scopeToggle: document.getElementById("scope-toggle"),
  siteEmpty: document.getElementById("site-empty"),
  siteControls: document.getElementById("site-controls"),
  siteHost: document.getElementById("site-host"),
  siteRoutePill: document.getElementById("site-route-pill"),
  siteRuleDetail: document.getElementById("site-rule-detail"),
  siteVpnBtn: document.getElementById("site-vpn-btn"),
  siteDirectBtn: document.getElementById("site-direct-btn"),
  siteFeedback: document.getElementById("site-feedback"),
  enableRelatedBtn: document.getElementById("enable-related-btn"),
  relatedList: document.getElementById("related-list"),
  toggleBrowserOnly: document.getElementById("toggle-browser-only"),
  toggleWebRtc: document.getElementById("toggle-webrtc"),
  extVersion: document.getElementById("ext-version"),
};

if (ui.extVersion && typeof chrome !== "undefined" && chrome.runtime?.getManifest) {
  const v = chrome.runtime.getManifest()?.version;
  if (v) ui.extVersion.textContent = `v${v}`;
}

let snapshot = null;
let selectedProfileId = "__auto__";
let selectedGroup = "";
let pingResults = new Map();
let activeTab = null;
let exactScope = false;
let siteMatch = null;
let relatedDomains = [];
let trackingEnabled = false;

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
  ui.scopeToggle.textContent = exactScope
    ? t(lang, "exactHost")
    : t(lang, "registrableDomain");
}

function renderStatus() {
  const lang = getLang();
  const pipeConnected = Boolean(snapshot?.pipeConnected);
  const st = snapshot?.status?.state || "stopped";
  const delay = snapshot?.status?.delay_ms;

  ui.statusPill.className = "pill";
  if (!pipeConnected) {
    ui.statusPill.classList.add("pill-muted");
    ui.statusPill.textContent = snapshot?.nativeMissing
      ? t(lang, "statusNativeMissing")
      : t(lang, "statusPipeDown");
  } else if (st === "running") {
    ui.statusPill.classList.add("pill-green");
    ui.statusPill.textContent =
      typeof delay === "number" && delay > 0
        ? `${t(lang, "statusRunning")} (${delay} ms)`
        : t(lang, "statusRunning");
  } else if (st === "starting" || st === "reconnecting") {
    ui.statusPill.classList.add("pill-amber");
    ui.statusPill.textContent =
      st === "reconnecting" ? t(lang, "statusReconnecting") : t(lang, "statusStarting");
  } else if (st === "failed") {
    ui.statusPill.classList.add("pill-red");
    ui.statusPill.textContent = t(lang, "statusFailed");
  } else {
    ui.statusPill.classList.add("pill-muted");
    ui.statusPill.textContent = t(lang, "statusStopped");
  }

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
  ui.connectBtn.disabled = !pipeConnected;
  if (st === "running") {
    ui.connectBtn.textContent = t(lang, "disconnect");
  } else if (st === "starting" || st === "reconnecting") {
    ui.connectBtn.textContent = t(lang, "cancel");
  } else {
    ui.connectBtn.textContent = t(lang, "connect");
  }

  if (snapshot?.browserOnlyEnabled) {
    ui.modeSelect.value = "browser_only";
  } else {
    ui.modeSelect.value = snapshot?.status?.mode || snapshot?.lastMode || "tun";
  }
  ui.modeSelect.disabled = isBusy;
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

function renderServers() {
  const lang = getLang();
  const profiles = Array.isArray(snapshot?.profiles) ? snapshot.profiles : [];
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
      const hay = `${p.name || ""} ${p.display || ""} ${p.group || ""}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });

  if (snapshot?.status?.active_profile_id) {
    selectedProfileId = snapshot.status.active_profile_id;
  } else if (snapshot?.lastProfileId) {
    selectedProfileId = snapshot.lastProfileId;
  }

  ui.serverList.innerHTML = "";

  if (profiles.length >= 2 && !query) {
    const autoBtn = document.createElement("button");
    autoBtn.type = "button";
    autoBtn.className = `server-item${selectedProfileId === "__auto__" ? " active" : ""}`;
    const nameSpan = document.createElement("span");
    nameSpan.className = "server-name";
    nameSpan.textContent = t(lang, "autoFastest");
    autoBtn.appendChild(nameSpan);
    autoBtn.addEventListener("click", () => {
      selectedProfileId = "__auto__";
      renderServers();
    });
    ui.serverList.appendChild(autoBtn);
  }

  for (const p of filtered) {
    const item = document.createElement("button");
    item.type = "button";
    item.className = `server-item${selectedProfileId === p.id ? " active" : ""}`;

    const nameSpan = document.createElement("span");
    nameSpan.className = "server-name";
    const baseLabel = p.protocol ? `${p.name || p.id} — ${p.protocol}` : p.name || p.id;
    nameSpan.textContent = p.group ? `[${p.group}] ${baseLabel}` : baseLabel;
    if (p.server && p.port) {
      item.title = `${p.server}:${p.port}`;
    }

    const pingSpan = document.createElement("span");
    pingSpan.className = "server-ping";
    const ping = pingResults.get(p.id);
    if (typeof ping === "number") {
      pingSpan.textContent = `${ping} ms`;
    } else if (typeof ping === "string") {
      pingSpan.textContent = ping;
    }

    item.appendChild(nameSpan);
    item.appendChild(pingSpan);
    item.addEventListener("click", () => {
      selectedProfileId = p.id;
      renderServers();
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

function renderCurrentSite() {
  const lang = getLang();
  const target = getCurrentSiteTarget();
  if (!target) {
    ui.siteEmpty.classList.remove("hidden");
    ui.siteControls.classList.add("hidden");
    return;
  }
  ui.siteEmpty.classList.add("hidden");
  ui.siteControls.classList.remove("hidden");
  ui.siteHost.textContent = target;

  ui.siteRoutePill.className = "pill";
  if (siteMatch?.outbound === "proxy") {
    ui.siteRoutePill.classList.add("pill-green");
    ui.siteRoutePill.textContent = t(lang, "routeProxy");
  } else if (siteMatch?.outbound === "direct") {
    ui.siteRoutePill.classList.add("pill-amber");
    ui.siteRoutePill.textContent = t(lang, "routeDirect");
  } else {
    ui.siteRoutePill.classList.add("pill-muted");
    ui.siteRoutePill.textContent = t(lang, "routeUnknown");
  }

  ui.siteRuleDetail.textContent = siteMatch?.rule
    ? `${t(lang, "rulePrefix")}: ${siteMatch.rule}`
    : "";

  const canEdit = Boolean(snapshot?.pipeConnected);
  ui.siteVpnBtn.disabled = !canEdit;
  ui.siteDirectBtn.disabled = !canEdit;
}

function renderRelatedDomains() {
  const lang = getLang();
  const currentHost = extractHost(activeTab?.url);
  ui.enableRelatedBtn.classList.toggle("hidden", trackingEnabled);

  const others = relatedDomains.filter((h) => h && h !== currentHost);
  ui.relatedList.innerHTML = "";
  if (others.length === 0) {
    const empty = document.createElement("div");
    empty.className = "muted-text";
    empty.textContent = t(lang, "relatedEmpty");
    ui.relatedList.appendChild(empty);
    return;
  }

  const activeProfile = (snapshot?.routingProfiles || []).find(
    (p) => p.id === snapshot?.activeRoutingId
  );
  const mode = activeProfile?.split?.mode || "Exclude";
  const desired = mode === "Include" ? "proxy" : "direct";
  const btnLabel = mode === "Include" ? t(lang, "addVpnShort") : t(lang, "addDirectShort");

  for (const host of others) {
    const row = document.createElement("div");
    row.className = "related-item";

    const hostSpan = document.createElement("span");
    hostSpan.className = "related-host";
    hostSpan.textContent = host;

    const addBtn = document.createElement("button");
    addBtn.type = "button";
    addBtn.className = "btn-ghost";
    addBtn.textContent = btnLabel;
    addBtn.disabled = !snapshot?.pipeConnected;
    addBtn.addEventListener("click", async () => {
      await handleRouteSite(`https://${host}/`, true, desired);
    });

    row.appendChild(hostSpan);
    row.appendChild(addBtn);
    ui.relatedList.appendChild(row);
  }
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
  renderRelatedDomains();
  renderToggles();
}

async function refreshSiteMatch() {
  const target = getCurrentSiteTarget();
  if (!target || !snapshot?.pipeConnected) {
    siteMatch = null;
    renderCurrentSite();
    return;
  }
  const res = await sendBg({
    type: "callNative",
    method: "routing.match",
    params: { host: target },
  });
  siteMatch = res.ok ? res.result : null;
  renderCurrentSite();
}

async function handleRouteSite(url, exact, desiredOutbound) {
  const lang = getLang();
  ui.siteFeedback.textContent = t(lang, "feedbackApplying");
  const res = await sendBg({
    type: "routeSite",
    url,
    exact,
    desiredOutbound,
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
  const applied = res.result?.applied;
  if (applied === "live") {
    ui.siteFeedback.textContent = t(lang, "feedbackAppliedLive");
  } else if (applied === "restarting") {
    ui.siteFeedback.textContent = t(lang, "feedbackApplying");
  } else {
    ui.siteFeedback.textContent = t(lang, "feedbackNextConnect");
  }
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
  if (st === "running" || st === "starting" || st === "reconnecting") {
    const res = await sendBg({ type: "callNative", method: "disconnect", params: {} });
    if (res.snapshot) snapshot = res.snapshot;
  } else {
    const modeVal = ui.modeSelect.value;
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

ui.modeSelect.addEventListener("change", async () => {
  const val = ui.modeSelect.value;
  if (val === "browser_only") {
    const granted = await requestOptionalPermissions({ permissions: ["proxy"] });
    if (!granted) {
      ui.siteFeedback.textContent = t(getLang(), "permissionDenied");
      ui.modeSelect.value = snapshot?.lastMode || "tun";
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
  renderToggles();
});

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
        if (typeof entry.ms === "number") {
          pingResults.set(entry.id, entry.ms);
        } else if (entry.error) {
          pingResults.set(entry.id, "err");
        }
      }
    } else if (typeof res.result === "object") {
      const results = res.result.results || res.result;
      if (results && typeof results === "object") {
        for (const [id, val] of Object.entries(results)) {
          if (typeof val === "number") {
            pingResults.set(id, val);
          } else if (val && typeof val.ms === "number") {
            pingResults.set(id, val.ms);
          } else if (val && val.error) {
            pingResults.set(id, "err");
          }
        }
      }
    }
    renderServers();
  }
});

ui.routingSelect.addEventListener("change", async () => {
  const id = ui.routingSelect.value || null;
  const res = await sendBg({
    type: "callNative",
    method: "routing.activate",
    params: { id },
  });
  if (res.snapshot) snapshot = res.snapshot;
  renderRoutingProfiles();
  await refreshSiteMatch();
});

ui.scopeToggle.addEventListener("click", async () => {
  exactScope = !exactScope;
  applyTranslations();
  renderCurrentSite();
  await refreshSiteMatch();
});

ui.siteVpnBtn.addEventListener("click", async () => {
  if (!activeTab?.url) return;
  await handleRouteSite(activeTab.url, exactScope, "proxy");
});

ui.siteDirectBtn.addEventListener("click", async () => {
  if (!activeTab?.url) return;
  await handleRouteSite(activeTab.url, exactScope, "direct");
});

ui.enableRelatedBtn.addEventListener("click", async () => {
  const granted = await requestOptionalPermissions({
    permissions: ["webRequest"],
    origins: ["<all_urls>"],
  });
  if (!granted) {
    ui.siteFeedback.textContent = t(getLang(), "permissionDenied");
    return;
  }
  const res = await sendBg({ type: "enableTabDomainTracking" });
  trackingEnabled = Boolean(res.trackingEnabled);
  if (activeTab?.id) {
    const domRes = await sendBg({ type: "getTabDomains", tabId: activeTab.id });
    relatedDomains = domRes.domains || [];
  }
  renderRelatedDomains();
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
  }
});

(async () => {
  const [snapRes, tabs] = await Promise.all([
    sendBg({ type: "getSnapshot" }),
    chrome.tabs.query({ active: true, currentWindow: true }),
  ]);
  snapshot = snapRes.snapshot || {};
  activeTab = tabs?.[0] || null;
  if (activeTab?.id) {
    const domRes = await sendBg({ type: "getTabDomains", tabId: activeTab.id });
    relatedDomains = domRes.domains || [];
    trackingEnabled = Boolean(domRes.trackingEnabled);
  }
  renderAll();
  await refreshSiteMatch();
})();
