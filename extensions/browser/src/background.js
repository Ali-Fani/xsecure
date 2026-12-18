// SPDX-License-Identifier: MIT

import {
  computeSiteAction,
  extractHost,
  isHttpsUrl,
  isLikelyTracker,
  isShareLink,
  mergeSiteRuleHistory,
  planBatchRouteActions,
  pruneSiteRuleHistory,
  registrableDomain,
  siteHistoryKey,
} from "./shared.js";
import { TabDomainTracker } from "./tab-tracker.js";
import { t } from "./i18n.js";

const NATIVE_HOST_NAME = "com.xsecure.native";
const RECONNECT_MIN_MS = 1000;
const RECONNECT_MAX_MS = 30000;

export const ALLOWED_NATIVE_METHODS = new Set([
  "status",
  "profiles.list",
  "profiles.ping",
  "profiles.urltest",
  "connect",
  "disconnect",
  "routing.list",
  "routing.activate",
  "routing.add_domains",
  "routing.remove_domains",
  "routing.match",
  "connections.list",
  "profiles.import",
  "subscriptions.add",
]);

const MENU_IDS = {
  ROUTE_VPN: "xsecure-route-vpn",
  ROUTE_DIRECT: "xsecure-route-direct",
  IMPORT_SHARE: "xsecure-import-share",
  ADD_SUB: "xsecure-add-sub",
};

/**
 * True when running inside Firefox, which exposes the `browser` global.
 * @returns {boolean}
 */
export function isFirefoxRuntime() {
  return typeof browser !== "undefined";
}

/**
 * Build the `proxy.settings` value used by browser-only SOCKS5 proxy mode.
 * Chromium expects a fixed_servers rule; Firefox expects a manual SOCKS config.
 * @param {number} port
 * @param {boolean} [firefox]
 */
export function buildBrowserOnlyProxyValue(port, firefox = isFirefoxRuntime()) {
  if (firefox) {
    return {
      proxyType: "manual",
      socks: `127.0.0.1:${port}`,
      socksVersion: 5,
      proxyDNS: true,
    };
  }
  return {
    mode: "fixed_servers",
    rules: {
      singleProxy: {
        scheme: "socks5",
        host: "127.0.0.1",
        port,
      },
      bypassList: ["127.0.0.1", "::1", "localhost"],
    },
  };
}

/**
 * Select the WebRTC IP handling policy. Non-proxied UDP may only be disabled
 * while browser-only proxy mode is actually active.
 * @param {boolean} browserOnlyActive
 */
export function chooseWebRtcIPHandlingPolicy(browserOnlyActive) {
  return browserOnlyActive ? "disable_non_proxied_udp" : "default_public_interface_only";
}

/**
 * Create a self-contained background controller bound to a `chrome`-compatible API object.
 * Exported so automated tests can exercise the full lifecycle with in-memory mocks.
 * @param {object} chromeApi
 */
export function createBackgroundController(chromeApi) {
  const tracker = new TabDomainTracker();

  const state = {
    port: null,
    pipeConnected: false,
    nativeMissing: false,
    lastError: null,
    reconnectDelayMs: RECONNECT_MIN_MS,
    reconnectTimer: null,
    nextRequestId: 1,
    pending: new Map(),

    status: null,
    traffic: { up_bps: 0, down_bps: 0 },
    profiles: [],
    routingProfiles: [],
    activeRoutingId: null,

    browserOnlyEnabled: false,
    proxyError: null,
    webrtcEnabled: false,
    lang: "en",
    lastProfileId: "__auto__",
    lastMode: "tun",
    pendingImport: null,
    siteRuleHistory: {},

    hangTimer: null,
    sessionSaveTimer: null,
    webRequestAttached: false,
  };

  function getSessionStorage() {
    return chromeApi.storage?.session || chromeApi.storage?.local;
  }

  async function loadTabSession() {
    if (!chromeApi.storage?.session) return;
    try {
      const data = await chromeApi.storage.session.get(["tabGroups"]);
      if (data.tabGroups) tracker.hydrate(data.tabGroups);
    } catch {
      // Ignore session storage errors.
    }
  }

  function saveTabSession() {
    if (!chromeApi.storage?.session) return;
    if (state.sessionSaveTimer) return;
    state.sessionSaveTimer = setTimeout(() => {
      state.sessionSaveTimer = null;
      try {
        void chromeApi.storage.session.set({
          tabGroups: tracker.serialize(),
        });
      } catch {
        // Ignore session storage write errors.
      }
    }, 300);
  }

  function updateTabFailedBadge(tabId) {
    if (typeof tabId !== "number" || tabId < 0 || !chromeApi.action) return;
    const isRunning = state.pipeConnected && state.status?.state === "running";
    const count = tracker.getFailedCount(tabId);
    try {
      if (isRunning && count > 0) {
        chromeApi.action.setBadgeText({ tabId, text: String(count) });
        chromeApi.action.setBadgeBackgroundColor({ tabId, color: "#dc2626" });
      } else {
        chromeApi.action.setBadgeText({ tabId, text: "" });
      }
    } catch {
      // Tab may have been closed.
    }
  }

  function clearAllTabBadges() {
    for (const tabId of tracker.getAllTabIds()) {
      updateTabFailedBadge(tabId);
    }
  }

  async function loadSettings() {
    try {
      const stored = await chromeApi.storage.local.get([
        "browserOnlyEnabled",
        "webrtcEnabled",
        "lang",
        "lastProfileId",
        "lastMode",
        "siteRuleHistory",
      ]);
      state.browserOnlyEnabled = Boolean(stored.browserOnlyEnabled);
      state.webrtcEnabled = Boolean(stored.webrtcEnabled);
      state.lang = stored.lang === "fa" ? "fa" : "en";
      if (typeof stored.lastProfileId === "string" && stored.lastProfileId) {
        state.lastProfileId = stored.lastProfileId;
      }
      if (stored.lastMode === "tun" || stored.lastMode === "system_proxy") {
        state.lastMode = stored.lastMode;
      }
      if (stored.siteRuleHistory && typeof stored.siteRuleHistory === "object") {
        state.siteRuleHistory = pruneSiteRuleHistory(stored.siteRuleHistory);
      }
    } catch {
      // Ignore storage read failures on startup.
    }

    try {
      const session = await getSessionStorage().get(["pendingImport"]);
      if (session.pendingImport && typeof session.pendingImport === "object") {
        state.pendingImport = session.pendingImport;
      }
    } catch {
      // Ignore session storage failures.
    }
  }

  async function saveSiteRuleHistory() {
    state.siteRuleHistory = pruneSiteRuleHistory(state.siteRuleHistory);
    try {
      await chromeApi.storage.local.set({ siteRuleHistory: state.siteRuleHistory });
    } catch {
      // Ignore storage write failures.
    }
  }

  function recordSiteHistoryChange(profile, site, desiredOutbound, added, removed) {
    if (!profile?.id || !site) return null;
    if ((!added || added.length === 0) && (!removed || removed.length === 0)) {
      return state.siteRuleHistory[siteHistoryKey(profile.id, site)] || null;
    }
    const key = siteHistoryKey(profile.id, site);
    const merged = mergeSiteRuleHistory(state.siteRuleHistory[key], {
      site,
      profileId: profile.id,
      profileMode: profile.split?.mode || "",
      desiredOutbound,
      added: added || [],
      removed: removed || [],
    });
    if (merged) {
      state.siteRuleHistory[key] = merged;
    } else {
      delete state.siteRuleHistory[key];
    }
    void saveSiteRuleHistory();
    return merged;
  }

  async function savePendingImport(pendingImport) {
    state.pendingImport = pendingImport;
    try {
      const storage = getSessionStorage();
      if (pendingImport) {
        await storage.set({ pendingImport });
      } else {
        await storage.remove(["pendingImport"]);
      }
    } catch {
      // Ignore storage write failures.
    }
  }

  function broadcast(message) {
    try {
      const res = chromeApi.runtime.sendMessage(message);
      if (res && typeof res.catch === "function") {
        res.catch(() => {});
      }
    } catch {
      // Popup is closed.
    }
  }

  function updateBadge() {
    const lang = state.lang;
    let text = "";
    let color = "#64748b";
    let title = t(lang, "badgeStopped");

    if (!state.pipeConnected) {
      text = state.pendingImport ? "!" : "OFF";
      color = state.pendingImport ? "#d97706" : "#475569";
      title = t(lang, "badgePipeDown");
    } else {
      const st = state.status?.state || "stopped";
      if (st === "running") {
        const delay = state.status?.delay_ms;
        text = typeof delay === "number" && delay > 0 ? String(delay) : "ON";
        color = "#16a34a";
        title = t(lang, "badgeConnected");
      } else if (st === "starting" || st === "reconnecting") {
        text = "...";
        color = "#d97706";
        title = t(lang, "badgeConnecting");
      } else if (st === "failed") {
        text = "ERR";
        color = "#dc2626";
        title = t(lang, "badgeFailed");
      } else {
        text = state.pendingImport ? "!" : "";
        color = state.pendingImport ? "#d97706" : "#64748b";
        title = t(lang, "badgeStopped");
      }
    }

    try {
      chromeApi.action.setBadgeText({ text });
      chromeApi.action.setBadgeBackgroundColor({ color });
      chromeApi.action.setTitle({ title });
    } catch {
      // Ignore action API errors in headless/test contexts.
    }
    clearAllTabBadges();
  }

  async function hasPermission(perm) {
    try {
      return await chromeApi.permissions.contains({ permissions: [perm] });
    } catch {
      return false;
    }
  }

  function isBrowserOnlyProxyActive(port = state.status?.proxy_port) {
    return Boolean(
      state.browserOnlyEnabled &&
        state.pipeConnected &&
        state.status?.state === "running" &&
        typeof port === "number" &&
        port > 0
    );
  }

  function recordProxyFailure(detail) {
    const message = typeof detail === "string" && detail ? detail : "Proxy error";
    state.proxyError = message;
    state.lastError = message;
    state.browserOnlyEnabled = false;
    const base = state.status && typeof state.status === "object" ? state.status : {};
    state.status = { ...base, state: "failed", detail: message };
    updateBadge();
    broadcast({ type: "xsecure:state", status: state.status });
    broadcast({ type: "xsecure:snapshot", snapshot: buildSnapshot() });
  }

  async function syncBrowserOnlyProxy() {
    if (!chromeApi.proxy?.settings) return true;
    if (!(await hasPermission("proxy"))) return true;

    const port = state.status?.proxy_port;
    if (isBrowserOnlyProxyActive(port)) {
      try {
        await chromeApi.proxy.settings.set({
          value: buildBrowserOnlyProxyValue(port),
          scope: "regular",
        });
        state.proxyError = null;
        return true;
      } catch (err) {
        const detail =
          err instanceof Error ? err.message : String(err || "Proxy configuration failed");
        recordProxyFailure(`Proxy setup failed: ${detail}`);
        return false;
      }
    }

    try {
      await chromeApi.proxy.settings.clear({ scope: "regular" });
      state.proxyError = null;
    } catch {
      // Ignore clear errors.
    }
    return true;
  }

  async function syncWebRtcProtection() {
    if (!chromeApi.privacy?.network?.webRTCIPHandlingPolicy) return;
    if (!(await hasPermission("privacy"))) return;

    const policy = chooseWebRtcIPHandlingPolicy(
      state.webrtcEnabled && isBrowserOnlyProxyActive()
    );
    try {
      await chromeApi.privacy.network.webRTCIPHandlingPolicy.set({ value: policy });
    } catch {
      // Ignore privacy API differences.
    }
  }

  async function syncBrowserPolicies() {
    await Promise.all([syncBrowserOnlyProxy(), syncWebRtcProtection()]);
  }

  function clearPending(reason) {
    for (const [, entry] of state.pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(new Error(reason));
    }
    state.pending.clear();
  }

  function scheduleReconnect() {
    if (state.reconnectTimer) return;
    const delay = state.reconnectDelayMs;
    state.reconnectDelayMs = Math.min(state.reconnectDelayMs * 2, RECONNECT_MAX_MS);
    state.reconnectTimer = setTimeout(() => {
      state.reconnectTimer = null;
      connectNativePort();
    }, delay);
  }

  function markPipeDown(reason) {
    state.pipeConnected = false;
    state.lastError = reason || "service not running";
    state.status = { state: "stopped", detail: state.lastError };
    state.traffic = { up_bps: 0, down_bps: 0 };
    clearPending(state.lastError);
    updateBadge();
    void syncBrowserPolicies();
    broadcast({
      type: "xsecure:connection",
      pipeConnected: false,
      nativeMissing: false,
      lastError: state.lastError,
    });
  }

  function handleNativeMessage(msg) {
    if (!msg || typeof msg !== "object") return;

    if (msg.id !== undefined && msg.id !== null) {
      const entry = state.pending.get(msg.id);
      if (msg.error) {
        const errMsg = typeof msg.error === "string" ? msg.error : msg.error.message || "Native error";
        if (/service not running/i.test(errMsg)) {
          markPipeDown(errMsg);
        } else {
          state.pipeConnected = true;
          state.nativeMissing = false;
          state.reconnectDelayMs = RECONNECT_MIN_MS;
        }
        if (entry) {
          state.pending.delete(msg.id);
          clearTimeout(entry.timer);
          entry.reject(new Error(errMsg));
        }
      } else {
        state.pipeConnected = true;
        state.nativeMissing = false;
        state.reconnectDelayMs = RECONNECT_MIN_MS;
        if (entry) {
          state.pending.delete(msg.id);
          clearTimeout(entry.timer);
          entry.resolve(msg.result ?? null);
        }
      }
      return;
    }

    const eventName = msg.event || (msg.type === "event" ? msg.name : null);
    const data = msg.data ?? msg.params ?? null;

    if (eventName === "pipe" && data) {
      if (data.connected === false) {
        markPipeDown(data.detail || "service not running");
      } else if (data.connected === true) {
        state.pipeConnected = true;
        state.nativeMissing = false;
        state.lastError = null;
        state.reconnectDelayMs = RECONNECT_MIN_MS;
        updateBadge();
        broadcast({
          type: "xsecure:connection",
          pipeConnected: true,
          nativeMissing: false,
          lastError: null,
        });
        void refreshAll();
      }
      return;
    }

    if (eventName === "state" && data) {
      if (typeof data.detail === "string" && /service not running/i.test(data.detail)) {
        markPipeDown(data.detail);
        return;
      }
      state.pipeConnected = true;
      state.nativeMissing = false;
      state.reconnectDelayMs = RECONNECT_MIN_MS;
      state.status = data;
      updateBadge();
      void syncBrowserPolicies();
      broadcast({ type: "xsecure:state", status: state.status });
    } else if (eventName === "traffic" && data) {
      state.pipeConnected = true;
      state.nativeMissing = false;
      state.traffic = {
        up_bps: Number(data.up_bps) || 0,
        down_bps: Number(data.down_bps) || 0,
      };
      broadcast({ type: "xsecure:traffic", traffic: state.traffic });
    } else if (eventName === "routing") {
      void refreshRouting();
    }
  }

  function connectNativePort() {
    if (state.port) return;
    try {
      const port = chromeApi.runtime.connectNative(NATIVE_HOST_NAME);
      state.port = port;
      state.pipeConnected = true;
      state.nativeMissing = false;
      state.lastError = null;

      port.onMessage.addListener(handleNativeMessage);
      port.onDisconnect.addListener(() => {
        const errText = chromeApi.runtime.lastError?.message || "";
        state.port = null;
        state.pipeConnected = false;
        state.lastError = errText || "Disconnected from native host";
        state.nativeMissing = /not found|no such native|not registered/i.test(errText);
        clearPending(state.lastError);
        updateBadge();
        void syncBrowserPolicies();
        broadcast({
          type: "xsecure:connection",
          pipeConnected: false,
          nativeMissing: state.nativeMissing,
          lastError: state.lastError,
        });
        scheduleReconnect();
      });

      updateBadge();
      void refreshAll();
    } catch (err) {
      state.port = null;
      state.pipeConnected = false;
      state.lastError = err instanceof Error ? err.message : String(err);
      state.nativeMissing = /not found|no such native|not registered/i.test(state.lastError);
      updateBadge();
      scheduleReconnect();
    }
  }

  function callNative(method, params = {}, timeoutMs = 15000) {
    if (!ALLOWED_NATIVE_METHODS.has(method)) {
      return Promise.reject(new Error(`Method '${method}' is not allowed from browser extension`));
    }
    if (!state.port) {
      connectNativePort();
    }
    if (!state.port) {
      return Promise.reject(new Error(state.lastError || "Native host unavailable"));
    }

    const id = state.nextRequestId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        state.pending.delete(id);
        reject(new Error(`Native request '${method}' timed out`));
      }, timeoutMs);

      state.pending.set(id, { resolve, reject, timer });
      try {
        state.port.postMessage({ id, method, params: params ?? {} });
      } catch (err) {
        state.pending.delete(id);
        clearTimeout(timer);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  async function refreshRouting() {
    const res = await callNative("routing.list", {});
    if (res && typeof res === "object") {
      state.routingProfiles = Array.isArray(res.routing) ? res.routing : [];
      state.activeRoutingId = res.active ?? null;
    }
    return res;
  }

  async function refreshAll() {
    if (!state.port) return;
    try {
      const [status, profiles, routing] = await Promise.all([
        callNative("status", {}),
        callNative("profiles.list", {}),
        callNative("routing.list", {}),
      ]);
      if (status) state.status = status;
      if (Array.isArray(profiles)) state.profiles = profiles;
      if (routing && typeof routing === "object") {
        state.routingProfiles = Array.isArray(routing.routing) ? routing.routing : [];
        state.activeRoutingId = routing.active ?? null;
      }
      state.pipeConnected = true;
      state.lastError = null;
      updateBadge();
      await syncBrowserPolicies();
      broadcast({ type: "xsecure:snapshot", snapshot: buildSnapshot() });
    } catch (err) {
      state.lastError = err instanceof Error ? err.message : String(err);
      updateBadge();
    }
  }

  function buildSnapshot() {
    return {
      pipeConnected: state.pipeConnected,
      nativeMissing: state.nativeMissing,
      lastError: state.lastError,
      status: state.status,
      traffic: state.traffic,
      profiles: state.profiles,
      routingProfiles: state.routingProfiles,
      activeRoutingId: state.activeRoutingId,
      browserOnlyEnabled: state.browserOnlyEnabled,
      proxyError: state.proxyError,
      webrtcEnabled: state.webrtcEnabled,
      lang: state.lang,
      lastProfileId: state.lastProfileId,
      lastMode: state.lastMode,
      pendingImport: state.pendingImport,
      siteRuleHistory: state.siteRuleHistory,
    };
  }

  function getActiveRoutingProfile() {
    if (!state.activeRoutingId) return null;
    return state.routingProfiles.find((p) => p.id === state.activeRoutingId) || null;
  }

  function getSiteHistoryForUrl(url) {
    const host = extractHost(url);
    const site = host ? registrableDomain(host) || host : null;
    if (!site || !state.activeRoutingId) return null;
    return state.siteRuleHistory[siteHistoryKey(state.activeRoutingId, site)] || null;
  }

  function collectTabTargets(tabId, url, exact, includeRelated, extraHosts = []) {
    const mainHost = extractHost(url);
    if (!mainHost) return [];
    const toTarget = (h) => (exact ? h : registrableDomain(h) || h);
    const seen = new Set();
    const out = [];
    const push = (h) => {
      const target = toTarget(h);
      if (target && !seen.has(target)) {
        seen.add(target);
        out.push(target);
      }
    };
    push(mainHost);
    if (includeRelated) {
      if (typeof tabId === "number" && tabId >= 0) {
        const tracked = tracker.getFlatDomains(tabId);
        for (const h of tracked) {
          if (!isLikelyTracker(h)) push(h);
        }
      }
      if (Array.isArray(extraHosts)) {
        for (const h of extraHosts) {
          if (typeof h === "string" && h && !isLikelyTracker(h)) push(h);
        }
      }
    }
    return out;
  }

  async function applySelections(selections, desiredOutbound, tabId = null, siteKey = null) {
    if (!Array.isArray(selections) || selections.length === 0) {
      return { ok: false, error: "No domains selected" };
    }
    if (state.pipeConnected) {
      await refreshRouting().catch(() => {});
    }
    const activeProfile = getActiveRoutingProfile();
    const plan = planBatchRouteActions(activeProfile, selections, desiredOutbound);
    if (!plan.ok) {
      return { ok: false, action: plan.action };
    }

    let result = null;
    if (plan.toAdd.length > 0) {
      result = await callNative("routing.add_domains", {
        id: plan.id,
        domains: plan.toAdd,
      });
    }
    if (plan.toRemove.length > 0) {
      result = await callNative("routing.remove_domains", {
        id: plan.id,
        domains: plan.toRemove,
      });
    }

    let siteHistory = null;
    if (siteKey && (plan.toAdd.length > 0 || plan.toRemove.length > 0)) {
      siteHistory = recordSiteHistoryChange(
        activeProfile,
        siteKey,
        desiredOutbound,
        plan.toAdd,
        plan.toRemove
      );
    } else if (siteKey && activeProfile?.id) {
      siteHistory = state.siteRuleHistory[siteHistoryKey(activeProfile.id, siteKey)] || null;
    }

    if (typeof tabId === "number" && tabId >= 0) {
      tracker.clearFailed(tabId);
      updateTabFailedBadge(tabId);
      saveTabSession();
    }

    await refreshRouting().catch(() => {});
    return {
      ok: true,
      result,
      addedCount: plan.toAdd.length,
      removedCount: plan.toRemove.length,
      count: plan.toAdd.length + plan.toRemove.length,
      skippedCount: plan.alreadySatisfied.length,
      blocked: plan.blocked,
      siteHistory,
    };
  }

  async function routeSite(url, exact, desiredOutbound, tabId = null, includeRelated = true, extraHosts = []) {
    const mainHost = extractHost(url);
    if (!mainHost) {
      return { ok: false, error: "Unsupported URL" };
    }
    const targets = collectTabTargets(tabId, url, exact, includeRelated, extraHosts);
    if (targets.length === 0) {
      return { ok: false, error: "Unsupported URL" };
    }
    if (state.pipeConnected) {
      await refreshRouting().catch(() => {});
    }
    const activeProfile = getActiveRoutingProfile();
    const addMap = new Map();
    const removeMap = new Map();
    let primaryAction = null;
    const blocked = [];

    for (const tTarget of targets) {
      const action = computeSiteAction(activeProfile, tTarget, desiredOutbound, Boolean(exact));
      if (action.kind === "needs_profile" || action.kind === "needs_profile_mode") {
        return { ok: false, action };
      }
      if (action.kind === "remove" && action.coveredBy) {
        blocked.push({ target: tTarget, rule: action.coveredBy });
        continue;
      }
      if (!primaryAction) primaryAction = action;
      const bucket = action.kind === "add" ? addMap : removeMap;
      for (const d of action.domains || []) {
        const key = JSON.stringify(d);
        if (!bucket.has(key)) bucket.set(key, d);
      }
    }

    const toAdd = Array.from(addMap.values());
    const toRemove = Array.from(removeMap.values());

    if (toAdd.length === 0 && toRemove.length === 0 && blocked.length > 0) {
      return {
        ok: false,
        error: `Covered by rule: ${blocked[0].rule}`,
        blocked,
      };
    }

    let result = null;
    if (toAdd.length > 0) {
      result = await callNative("routing.add_domains", {
        id: primaryAction.id,
        domains: toAdd,
      });
    }
    if (toRemove.length > 0) {
      result = await callNative("routing.remove_domains", {
        id: primaryAction.id,
        domains: toRemove,
      });
    }

    const siteKey = registrableDomain(mainHost) || mainHost;
    const siteHistory = recordSiteHistoryChange(
      activeProfile,
      siteKey,
      desiredOutbound,
      toAdd,
      toRemove
    );

    if (typeof tabId === "number" && tabId >= 0) {
      tracker.clearFailed(tabId);
      updateTabFailedBadge(tabId);
      saveTabSession();
    }

    await refreshRouting().catch(() => {});
    return {
      ok: true,
      action: primaryAction,
      result,
      count: toAdd.length + toRemove.length,
      blocked,
      siteHistory,
    };
  }

  async function revertSiteRules(site, profileId = null) {
    const pid = profileId || state.activeRoutingId;
    if (!pid || !site) {
      return { ok: false, error: "No active routing profile or site" };
    }
    const key = siteHistoryKey(pid, site);
    const record = state.siteRuleHistory[key];
    if (!record) {
      return { ok: false, error: "No recorded rules to revert for this site" };
    }

    let result = null;
    if (Array.isArray(record.added) && record.added.length > 0) {
      result = await callNative("routing.remove_domains", {
        id: pid,
        domains: record.added,
      });
    }
    if (Array.isArray(record.removed) && record.removed.length > 0) {
      result = await callNative("routing.add_domains", {
        id: pid,
        domains: record.removed,
      });
    }

    const revertedCount = (record.added?.length || 0) + (record.removed?.length || 0);
    delete state.siteRuleHistory[key];
    await saveSiteRuleHistory();
    await refreshRouting().catch(() => {});

    return {
      ok: true,
      revertedCount,
      result,
    };
  }

  async function maybeNotify(title, message) {
    if (!chromeApi.notifications) return;
    if (!(await hasPermission("notifications"))) return;
    try {
      chromeApi.notifications.create({
        type: "basic",
        iconUrl: "icons/icon-128.png",
        title,
        message,
      });
    } catch {
      // Ignore notification errors.
    }
  }

  function ensureHangTimer() {
    if (state.hangTimer) return;
    state.hangTimer = setInterval(() => {
      if (tracker.inFlight.size === 0) {
        clearInterval(state.hangTimer);
        state.hangTimer = null;
        return;
      }
      const affected = tracker.checkHungRequests(Date.now(), 5000);
      if (affected.length > 0) {
        for (const tabId of affected) {
          updateTabFailedBadge(tabId);
          broadcast({ type: "xsecure:tabUpdated", tabId });
        }
        saveTabSession();
      }
    }, 1000);
  }

  async function attachWebRequestListenerIfPermitted() {
    if (state.webRequestAttached || !chromeApi.webRequest?.onBeforeRequest) return false;

    // webRequest is an install-time permission; the guard above covers missing APIs (tests, unusual hosts).
    try {
      const filter = { urls: ["<all_urls>"] };

      chromeApi.webRequest.onBeforeRequest.addListener((details) => {
        const { changed, reset } = tracker.onBeforeRequest({
          tabId: details.tabId,
          requestId: details.requestId,
          url: details.url,
          type: details.type,
        });
        ensureHangTimer();
        if (reset) {
          updateTabFailedBadge(details.tabId);
        }
        if (changed) {
          saveTabSession();
          broadcast({ type: "xsecure:tabUpdated", tabId: details.tabId });
        }
      }, filter);

      if (chromeApi.webRequest.onHeadersReceived) {
        chromeApi.webRequest.onHeadersReceived.addListener((details) => {
          tracker.onHeadersReceived({ requestId: details.requestId });
        }, filter);
      }

      if (chromeApi.webRequest.onBeforeRedirect) {
        chromeApi.webRequest.onBeforeRedirect.addListener((details) => {
          const { changed } = tracker.onBeforeRedirect({
            tabId: details.tabId,
            requestId: details.requestId,
            redirectUrl: details.redirectUrl,
            type: details.type,
          });
          if (changed) {
            saveTabSession();
            broadcast({ type: "xsecure:tabUpdated", tabId: details.tabId });
          }
        }, filter);
      }

      if (chromeApi.webRequest.onCompleted) {
        chromeApi.webRequest.onCompleted.addListener((details) => {
          tracker.onCompleted({ requestId: details.requestId });
        }, filter);
      }

      if (chromeApi.webRequest.onErrorOccurred) {
        chromeApi.webRequest.onErrorOccurred.addListener((details) => {
          const { failed } = tracker.onErrorOccurred({
            tabId: details.tabId,
            requestId: details.requestId,
            url: details.url,
            error: details.error,
          });
          if (failed) {
            updateTabFailedBadge(details.tabId);
            saveTabSession();
            broadcast({ type: "xsecure:tabUpdated", tabId: details.tabId });
          }
        }, filter);
      }

      state.webRequestAttached = true;
      return true;
    } catch {
      return false;
    }
  }

  function setupContextMenus() {
    if (!chromeApi.contextMenus) return;
    const lang = state.lang;
    chromeApi.contextMenus.removeAll(() => {
      chromeApi.contextMenus.create({
        id: MENU_IDS.ROUTE_VPN,
        title: t(lang, "menuRouteVpn"),
        contexts: ["page"],
      });
      chromeApi.contextMenus.create({
        id: MENU_IDS.ROUTE_DIRECT,
        title: t(lang, "menuRouteDirect"),
        contexts: ["page"],
      });
      chromeApi.contextMenus.create({
        id: MENU_IDS.IMPORT_SHARE,
        title: t(lang, "menuImportShare"),
        contexts: ["selection", "link"],
      });
      chromeApi.contextMenus.create({
        id: MENU_IDS.ADD_SUB,
        title: t(lang, "menuAddSub"),
        contexts: ["selection", "link"],
      });
    });
  }

  async function handleMessage(msg) {
    if (!msg || typeof msg !== "object") {
      return { ok: false, error: "Invalid message" };
    }

    switch (msg.type) {
      case "getSnapshot": {
        if (state.pipeConnected) {
          void refreshAll();
        } else {
          connectNativePort();
        }
        return { ok: true, snapshot: buildSnapshot() };
      }

      case "callNative": {
        const timeoutMs = msg.method === "connect" ? 90000 : msg.method === "profiles.ping" ? 30000 : 15000;
        const result = await callNative(msg.method, msg.params ?? {}, timeoutMs);
        if (msg.method === "connect" && msg.params) {
          if (typeof msg.params.profile_id === "string") {
            state.lastProfileId = msg.params.profile_id;
            await chromeApi.storage.local.set({ lastProfileId: state.lastProfileId });
          }
          if (msg.params.mode === "tun" || msg.params.mode === "system_proxy") {
            state.lastMode = msg.params.mode;
            await chromeApi.storage.local.set({ lastMode: state.lastMode });
          }
        }
        if (msg.method === "routing.activate") {
          await refreshRouting().catch(() => {});
        }
        if (msg.method === "profiles.list" && Array.isArray(result)) {
          state.profiles = result;
        }
        if (msg.method === "status" && result) {
          state.status = result;
          updateBadge();
        }
        return { ok: true, result, snapshot: buildSnapshot() };
      }

      case "setBrowserOnlyMode": {
        state.browserOnlyEnabled = Boolean(msg.enabled);
        await chromeApi.storage.local.set({ browserOnlyEnabled: state.browserOnlyEnabled });
        const applied = await syncBrowserOnlyProxy();
        if (!applied) {
          return {
            ok: false,
            error: state.proxyError || "Proxy setup failed",
            browserOnlyEnabled: state.browserOnlyEnabled,
            snapshot: buildSnapshot(),
          };
        }
        return { ok: true, browserOnlyEnabled: state.browserOnlyEnabled };
      }

      case "setWebRtcProtection": {
        state.webrtcEnabled = Boolean(msg.enabled);
        await chromeApi.storage.local.set({ webrtcEnabled: state.webrtcEnabled });
        await syncWebRtcProtection();
        return { ok: true, webrtcEnabled: state.webrtcEnabled };
      }

      case "setLang": {
        state.lang = msg.lang === "fa" ? "fa" : "en";
        await chromeApi.storage.local.set({ lang: state.lang });
        setupContextMenus();
        updateBadge();
        return { ok: true, lang: state.lang };
      }

      case "getTabDomains": {
        return {
          ok: true,
          domains: tracker.getFlatDomains(msg.tabId),
          failedDomains: tracker.getFlatFailedDomains(msg.tabId),
          trackingEnabled: state.webRequestAttached,
        };
      }

      case "getTabDomainSummary": {
        const activeProfile = getActiveRoutingProfile();
        return {
          ok: true,
          summary: tracker.getTabSummary(msg.tabId, msg.url, activeProfile),
          trackingEnabled: state.webRequestAttached,
          siteHistory: getSiteHistoryForUrl(msg.url),
        };
      }

      case "routeSelections": {
        const res = await applySelections(
          msg.selections,
          msg.desiredOutbound,
          typeof msg.tabId === "number" ? msg.tabId : null,
          typeof msg.siteKey === "string" ? msg.siteKey : null
        );
        return { ...res, snapshot: buildSnapshot() };
      }

      case "revertSiteRules": {
        const res = await revertSiteRules(msg.site, msg.profileId || null);
        return { ...res, snapshot: buildSnapshot() };
      }

      case "routeHosts": {
        const hosts = Array.isArray(msg.hosts) ? msg.hosts : [];
        const exact = Boolean(msg.exact);
        const selections = [];
        const seen = new Set();
        for (const h of hosts) {
          if (typeof h !== "string" || !h) continue;
          const target = exact ? h : registrableDomain(h) || h;
          if (target && !seen.has(target)) {
            seen.add(target);
            selections.push({ target, exact });
          }
        }
        const res = await applySelections(
          selections,
          msg.desiredOutbound,
          typeof msg.tabId === "number" ? msg.tabId : null,
          typeof msg.siteKey === "string" ? msg.siteKey : null
        );
        return { ...res, snapshot: buildSnapshot() };
      }

      case "enableTabDomainTracking": {
        const attached = await attachWebRequestListenerIfPermitted();
        return { ok: true, trackingEnabled: attached };
      }

      case "routeSite": {
        const res = await routeSite(
          msg.url,
          Boolean(msg.exact),
          msg.desiredOutbound,
          typeof msg.tabId === "number" ? msg.tabId : null,
          msg.includeRelated !== false,
          Array.isArray(msg.extraHosts) ? msg.extraHosts : []
        );
        return { ...res, snapshot: buildSnapshot() };
      }

      case "confirmPendingImport": {
        const item = state.pendingImport;
        await savePendingImport(null);
        updateBadge();
        if (!item) {
          return { ok: false, error: "No pending import" };
        }
        if (item.kind === "profile") {
          const res = await callNative("profiles.import", { text: item.value });
          await refreshAll().catch(() => {});
          return { ok: true, result: res, snapshot: buildSnapshot() };
        }
        if (item.kind === "subscription") {
          const name = (msg.name || "").trim().slice(0, 64) || "Subscription";
          const res = await callNative("subscriptions.add", {
            name,
            url: item.url,
          });
          await refreshAll().catch(() => {});
          return { ok: true, result: res, snapshot: buildSnapshot() };
        }
        return { ok: false, error: "Unknown pending import kind" };
      }

      case "cancelPendingImport": {
        await savePendingImport(null);
        updateBadge();
        return { ok: true, snapshot: buildSnapshot() };
      }

      default:
        return { ok: false, error: `Unknown message type: ${msg.type}` };
    }
  }

  function registerListeners() {
    chromeApi.proxy?.onProxyError?.addListener?.((details) => {
      const detail =
        (typeof details === "string" ? details : details?.details || details?.error) ||
        "Proxy error";
      recordProxyFailure(String(detail));
    });

    if (chromeApi.tabs?.onRemoved) {
      chromeApi.tabs.onRemoved.addListener((tabId) => {
        tracker.clearTab(tabId);
        saveTabSession();
      });
    }

    if (chromeApi.runtime?.onInstalled) {
      chromeApi.runtime.onInstalled.addListener(() => {
        setupContextMenus();
      });
    }

    if (chromeApi.contextMenus?.onClicked) {
      chromeApi.contextMenus.onClicked.addListener(async (info, tab) => {
        if (info.menuItemId === MENU_IDS.ROUTE_VPN || info.menuItemId === MENU_IDS.ROUTE_DIRECT) {
          const targetUrl = info.pageUrl || tab?.url;
          const desired = info.menuItemId === MENU_IDS.ROUTE_VPN ? "proxy" : "direct";
          try {
            const res = await routeSite(targetUrl, false, desired, tab?.id ?? null, true);
            if (res.ok) {
              const suffix = res.count > 1 ? ` (${res.count} domains)` : "";
              await maybeNotify("XSecure", `${extractHost(targetUrl)} -> ${desired}${suffix}`);
            } else {
              await maybeNotify("XSecure", res.error || t(state.lang, "needsProfileHint"));
            }
          } catch (err) {
            await maybeNotify("XSecure", err instanceof Error ? err.message : String(err));
          }
          return;
        }

        const candidate = (info.linkUrl || info.selectionText || "").trim();
        if (info.menuItemId === MENU_IDS.IMPORT_SHARE) {
          if (!isShareLink(candidate)) {
            await maybeNotify("XSecure", "Selected text is not a recognized share link.");
            return;
          }
          await savePendingImport({ kind: "profile", value: candidate });
          updateBadge();
          if (chromeApi.action?.openPopup) {
            chromeApi.action.openPopup().catch(() => {});
          }
          return;
        }

        if (info.menuItemId === MENU_IDS.ADD_SUB) {
          if (!isHttpsUrl(candidate)) {
            await maybeNotify("XSecure", "Subscriptions require an https:// URL.");
            return;
          }
          await savePendingImport({ kind: "subscription", url: candidate });
          updateBadge();
          if (chromeApi.action?.openPopup) {
            chromeApi.action.openPopup().catch(() => {});
          }
        }
      });
    }

    if (chromeApi.commands?.onCommand) {
      chromeApi.commands.onCommand.addListener(async (command) => {
        if (command !== "toggle-connection") return;
        const st = state.status?.state || "stopped";
        if (st === "running" || st === "starting" || st === "reconnecting") {
          await callNative("disconnect", {}).catch(() => {});
        } else {
          const mode = state.browserOnlyEnabled ? "system_proxy" : state.lastMode;
          await callNative("connect", {
            profile_id: state.lastProfileId || "__auto__",
            mode,
          }).catch(() => {});
        }
      });
    }

    if (chromeApi.runtime?.onMessage) {
      chromeApi.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
        handleMessage(msg)
          .then((res) => sendResponse(res))
          .catch((err) => {
            sendResponse({
              ok: false,
              error: err instanceof Error ? err.message : String(err),
            });
          });
        return true;
      });
    }
  }

  async function init() {
    registerListeners();
    await Promise.all([loadSettings(), loadTabSession()]);
    await attachWebRequestListenerIfPermitted();
    updateBadge();
    connectNativePort();
  }

  return {
    state,
    tracker,
    init,
    handleMessage,
    callNative,
    refreshAll,
    refreshRouting,
    routeSite,
    applySelections,
    revertSiteRules,
    buildSnapshot,
    updateBadge,
    markPipeDown,
    attachWebRequestListenerIfPermitted,
    dispose() {
      if (state.hangTimer) {
        clearInterval(state.hangTimer);
        state.hangTimer = null;
      }
      if (state.reconnectTimer) {
        clearTimeout(state.reconnectTimer);
        state.reconnectTimer = null;
      }
      if (state.sessionSaveTimer) {
        clearTimeout(state.sessionSaveTimer);
        state.sessionSaveTimer = null;
      }
      clearPending("Disposed");
    },
  };
}

if (typeof chrome !== "undefined" && chrome.runtime?.onMessage) {
  const controller = createBackgroundController(chrome);
  void controller.init();
}
