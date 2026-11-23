// SPDX-License-Identifier: MIT

import {
  computeSiteAction,
  extractHost,
  isHttpsUrl,
  isShareLink,
  registrableDomain,
} from "./shared.js";
import { t } from "./i18n.js";

const NATIVE_HOST_NAME = "com.xsecure.native";
const MAX_TAB_DOMAINS = 50;
const RECONNECT_MIN_MS = 1000;
const RECONNECT_MAX_MS = 30000;

const ALLOWED_NATIVE_METHODS = new Set([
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
  webrtcEnabled: false,
  lang: "en",
  lastProfileId: "__auto__",
  lastMode: "tun",
  pendingImport: null,

  tabDomains: new Map(),
  webRequestAttached: false,
};

function getSessionStorage() {
  return chrome.storage.session || chrome.storage.local;
}

async function loadSettings() {
  try {
    const stored = await chrome.storage.local.get([
      "browserOnlyEnabled",
      "webrtcEnabled",
      "lang",
      "lastProfileId",
      "lastMode",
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
    const res = chrome.runtime.sendMessage(message);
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
    chrome.action.setBadgeText({ text });
    chrome.action.setBadgeBackgroundColor({ color });
    chrome.action.setTitle({ title });
  } catch {
    // Ignore action API errors in headless/test contexts.
  }
}

async function hasPermission(perm) {
  try {
    return await chrome.permissions.contains({ permissions: [perm] });
  } catch {
    return false;
  }
}

async function syncBrowserOnlyProxy() {
  if (!chrome.proxy?.settings) return;
  if (!(await hasPermission("proxy"))) return;

  const isRunning = state.pipeConnected && state.status?.state === "running";
  const port = state.status?.proxy_port;
  if (state.browserOnlyEnabled && isRunning && typeof port === "number" && port > 0) {
    try {
      await chrome.proxy.settings.set({
        value: {
          mode: "fixed_servers",
          rules: {
            singleProxy: {
              scheme: "socks5",
              host: "127.0.0.1",
              port,
            },
            bypassList: ["127.0.0.1", "::1", "localhost"],
          },
        },
        scope: "regular",
      });
    } catch {
      // Ignore proxy API differences across browsers.
    }
  } else {
    try {
      await chrome.proxy.settings.clear({ scope: "regular" });
    } catch {
      // Ignore clear errors.
    }
  }
}

async function syncWebRtcProtection() {
  if (!chrome.privacy?.network?.webRTCIPHandlingPolicy) return;
  if (!(await hasPermission("privacy"))) return;

  const isRunning = state.pipeConnected && state.status?.state === "running";
  try {
    if (state.webrtcEnabled && isRunning) {
      await chrome.privacy.network.webRTCIPHandlingPolicy.set({
        value: "disable_non_proxied_udp",
      });
    } else {
      await chrome.privacy.network.webRTCIPHandlingPolicy.clear({});
    }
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
  }
}

function connectNativePort() {
  if (state.port) return;
  try {
    const port = chrome.runtime.connectNative(NATIVE_HOST_NAME);
    state.port = port;
    state.pipeConnected = true;
    state.nativeMissing = false;
    state.lastError = null;

    port.onMessage.addListener(handleNativeMessage);
    port.onDisconnect.addListener(() => {
      const errText = chrome.runtime.lastError?.message || "";
      state.port = null;
      state.pipeConnected = false;
      state.lastError = errText || "Disconnected from native host";
      state.nativeMissing =
        /not found|no such native|not registered/i.test(errText);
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
    webrtcEnabled: state.webrtcEnabled,
    lang: state.lang,
    lastProfileId: state.lastProfileId,
    lastMode: state.lastMode,
    pendingImport: state.pendingImport,
  };
}

function getActiveRoutingProfile() {
  if (!state.activeRoutingId) return null;
  return state.routingProfiles.find((p) => p.id === state.activeRoutingId) || null;
}

async function routeSite(url, exact, desiredOutbound) {
  const host = extractHost(url);
  if (!host) {
    return { ok: false, error: "Unsupported URL" };
  }
  const target = exact ? host : registrableDomain(host) || host;
  if (state.routingProfiles.length === 0 && state.pipeConnected) {
    try {
      await refreshRouting();
    } catch {
      // Ignore refresh failure; handled below.
    }
  }
  const activeProfile = getActiveRoutingProfile();
  const action = computeSiteAction(activeProfile, target, desiredOutbound, Boolean(exact));
  if (action.kind === "needs_profile" || action.kind === "needs_profile_mode") {
    return { ok: false, action };
  }

  const method = action.kind === "add" ? "routing.add_domains" : "routing.remove_domains";
  const result = await callNative(method, {
    id: action.id,
    domains: action.domains,
  });
  await refreshRouting().catch(() => {});
  return { ok: true, action, result };
}

async function maybeNotify(title, message) {
  if (!chrome.notifications) return;
  if (!(await hasPermission("notifications"))) return;
  try {
    chrome.notifications.create({
      type: "basic",
      iconUrl: "icons/icon-128.png",
      title,
      message,
    });
  } catch {
    // Ignore notification errors.
  }
}

async function attachWebRequestListenerIfPermitted() {
  if (state.webRequestAttached || !chrome.webRequest?.onBeforeRequest) return false;
  if (!(await hasPermission("webRequest"))) return false;

  chrome.webRequest.onBeforeRequest.addListener(
    (details) => {
      if (details.tabId < 0) return;
      const host = extractHost(details.url);
      if (!host) return;
      if (details.type === "main_frame") {
        state.tabDomains.set(details.tabId, new Set([host]));
        return;
      }
      let set = state.tabDomains.get(details.tabId);
      if (!set) {
        set = new Set();
        state.tabDomains.set(details.tabId, set);
      }
      if (set.size < MAX_TAB_DOMAINS) {
        set.add(host);
      }
    },
    { urls: ["<all_urls>"] }
  );

  state.webRequestAttached = true;
  return true;
}

function setupContextMenus() {
  if (!chrome.contextMenus) return;
  const lang = state.lang;
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: MENU_IDS.ROUTE_VPN,
      title: t(lang, "menuRouteVpn"),
      contexts: ["page"],
    });
    chrome.contextMenus.create({
      id: MENU_IDS.ROUTE_DIRECT,
      title: t(lang, "menuRouteDirect"),
      contexts: ["page"],
    });
    chrome.contextMenus.create({
      id: MENU_IDS.IMPORT_SHARE,
      title: t(lang, "menuImportShare"),
      contexts: ["selection", "link"],
    });
    chrome.contextMenus.create({
      id: MENU_IDS.ADD_SUB,
      title: t(lang, "menuAddSub"),
      contexts: ["selection", "link"],
    });
  });
}

chrome.runtime.onInstalled.addListener(() => {
  setupContextMenus();
});

if (chrome.contextMenus?.onClicked) {
  chrome.contextMenus.onClicked.addListener(async (info, tab) => {
    if (info.menuItemId === MENU_IDS.ROUTE_VPN || info.menuItemId === MENU_IDS.ROUTE_DIRECT) {
      const targetUrl = info.pageUrl || tab?.url;
      const desired = info.menuItemId === MENU_IDS.ROUTE_VPN ? "proxy" : "direct";
      try {
        const res = await routeSite(targetUrl, false, desired);
        if (res.ok) {
          await maybeNotify("xsecure", `${extractHost(targetUrl)} -> ${desired}`);
        } else {
          await maybeNotify("xsecure", t(state.lang, "needsProfileHint"));
        }
      } catch (err) {
        await maybeNotify("xsecure", err instanceof Error ? err.message : String(err));
      }
      return;
    }

    const candidate = (info.linkUrl || info.selectionText || "").trim();
    if (info.menuItemId === MENU_IDS.IMPORT_SHARE) {
      if (!isShareLink(candidate)) {
        await maybeNotify("xsecure", "Selected text is not a recognized share link.");
        return;
      }
      await savePendingImport({ kind: "profile", value: candidate });
      updateBadge();
      if (chrome.action?.openPopup) {
        chrome.action.openPopup().catch(() => {});
      }
      return;
    }

    if (info.menuItemId === MENU_IDS.ADD_SUB) {
      if (!isHttpsUrl(candidate)) {
        await maybeNotify("xsecure", "Subscriptions require an https:// URL.");
        return;
      }
      await savePendingImport({ kind: "subscription", url: candidate });
      updateBadge();
      if (chrome.action?.openPopup) {
        chrome.action.openPopup().catch(() => {});
      }
    }
  });
}

if (chrome.tabs?.onRemoved) {
  chrome.tabs.onRemoved.addListener((tabId) => {
    state.tabDomains.delete(tabId);
  });
}

if (chrome.commands?.onCommand) {
  chrome.commands.onCommand.addListener(async (command) => {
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

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    if (!msg || typeof msg !== "object") {
      sendResponse({ ok: false, error: "Invalid message" });
      return;
    }

    switch (msg.type) {
      case "getSnapshot": {
        if (state.pipeConnected) {
          void refreshAll();
        } else {
          connectNativePort();
        }
        sendResponse({ ok: true, snapshot: buildSnapshot() });
        break;
      }

      case "callNative": {
        const timeoutMs = msg.method === "profiles.ping" ? 30000 : 15000;
        const result = await callNative(msg.method, msg.params ?? {}, timeoutMs);
        if (msg.method === "connect" && msg.params) {
          if (typeof msg.params.profile_id === "string") {
            state.lastProfileId = msg.params.profile_id;
            await chrome.storage.local.set({ lastProfileId: state.lastProfileId });
          }
          if (msg.params.mode === "tun" || msg.params.mode === "system_proxy") {
            state.lastMode = msg.params.mode;
            await chrome.storage.local.set({ lastMode: state.lastMode });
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
        sendResponse({ ok: true, result, snapshot: buildSnapshot() });
        break;
      }

      case "setBrowserOnlyMode": {
        state.browserOnlyEnabled = Boolean(msg.enabled);
        await chrome.storage.local.set({ browserOnlyEnabled: state.browserOnlyEnabled });
        await syncBrowserOnlyProxy();
        sendResponse({ ok: true, browserOnlyEnabled: state.browserOnlyEnabled });
        break;
      }

      case "setWebRtcProtection": {
        state.webrtcEnabled = Boolean(msg.enabled);
        await chrome.storage.local.set({ webrtcEnabled: state.webrtcEnabled });
        await syncWebRtcProtection();
        sendResponse({ ok: true, webrtcEnabled: state.webrtcEnabled });
        break;
      }

      case "setLang": {
        state.lang = msg.lang === "fa" ? "fa" : "en";
        await chrome.storage.local.set({ lang: state.lang });
        setupContextMenus();
        updateBadge();
        sendResponse({ ok: true, lang: state.lang });
        break;
      }

      case "getTabDomains": {
        const set = state.tabDomains.get(msg.tabId);
        sendResponse({
          ok: true,
          domains: set ? Array.from(set) : [],
          trackingEnabled: state.webRequestAttached,
        });
        break;
      }

      case "enableTabDomainTracking": {
        const attached = await attachWebRequestListenerIfPermitted();
        sendResponse({ ok: true, trackingEnabled: attached });
        break;
      }

      case "routeSite": {
        const res = await routeSite(msg.url, Boolean(msg.exact), msg.desiredOutbound);
        sendResponse({ ...res, snapshot: buildSnapshot() });
        break;
      }

      case "confirmPendingImport": {
        const item = state.pendingImport;
        await savePendingImport(null);
        updateBadge();
        if (!item) {
          sendResponse({ ok: false, error: "No pending import" });
          break;
        }
        if (item.kind === "profile") {
          const res = await callNative("profiles.import", { text: item.value });
          await refreshAll().catch(() => {});
          sendResponse({ ok: true, result: res, snapshot: buildSnapshot() });
          break;
        }
        if (item.kind === "subscription") {
          const name = (msg.name || "").trim().slice(0, 64) || "Subscription";
          const res = await callNative("subscriptions.add", {
            name,
            url: item.url,
          });
          await refreshAll().catch(() => {});
          sendResponse({ ok: true, result: res, snapshot: buildSnapshot() });
          break;
        }
        sendResponse({ ok: false, error: "Unknown pending import kind" });
        break;
      }

      case "cancelPendingImport": {
        await savePendingImport(null);
        updateBadge();
        sendResponse({ ok: true, snapshot: buildSnapshot() });
        break;
      }

      default:
        sendResponse({ ok: false, error: `Unknown message type: ${msg.type}` });
    }
  })().catch((err) => {
    sendResponse({
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    });
  });
  return true;
});

(async () => {
  await loadSettings();
  await attachWebRequestListenerIfPermitted();
  updateBadge();
  connectNativePort();
})();
