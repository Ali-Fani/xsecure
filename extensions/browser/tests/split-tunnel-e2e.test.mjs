// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import test from "node:test";

import { createBackgroundController } from "../src/background.js";

/**
 * Create an in-memory mock of Chrome extension APIs and a stateful mock
 * of the `com.xsecure.native` host + service routing store.
 */
function createMockEnv({ initialRoutingProfiles, initialActiveRoutingId = null, initialStatus = { state: "running", mode: "tun", delay_ms: 42 } }) {
  const localStore = {};
  const sessionStore = {};
  // Chrome manifest: proxy is install-time, so it is granted by default.
  const grantedPerms = new Set(["nativeMessaging", "storage", "activeTab", "contextMenus", "webRequest", "proxy"]);

  const listeners = {
    webRequestBefore: [],
    webRequestHeaders: [],
    webRequestRedirect: [],
    webRequestCompleted: [],
    webRequestError: [],
    tabRemoved: [],
    runtimeMessage: [],
    portMessage: [],
    portDisconnect: [],
  };

  const tabBadges = new Map();
  let globalBadge = { text: "", color: "", title: "" };

  const routingProfiles = structuredClone(initialRoutingProfiles);
  let activeRoutingId = initialActiveRoutingId;
  let status = structuredClone(initialStatus);
  const nativeCalls = [];

  const mockPort = {
    onMessage: { addListener: (fn) => listeners.portMessage.push(fn) },
    onDisconnect: { addListener: (fn) => listeners.portDisconnect.push(fn) },
    postMessage(msg) {
      nativeCalls.push(msg);
      const reply = (result, error = null) => {
        queueMicrotask(() => {
          for (const fn of listeners.portMessage) {
            fn(error ? { id: msg.id, error } : { id: msg.id, result });
          }
        });
      };

      switch (msg.method) {
        case "status":
          reply(status);
          break;
        case "profiles.list":
          reply([{ id: "p1", name: "Frankfurt", protocol: "vless" }]);
          break;
        case "routing.list":
          reply({ routing: structuredClone(routingProfiles), active: activeRoutingId });
          break;
        case "routing.activate":
          activeRoutingId = msg.params?.id ?? null;
          reply({ applied: status.state === "running" ? "live" : "next_connect" });
          break;
        case "routing.add_domains": {
          const pid = msg.params?.id || activeRoutingId;
          const rp = routingProfiles.find((r) => r.id === pid);
          if (!rp) return reply(null, "unknown routing profile");
          for (const d of msg.params?.domains || []) {
            if (!rp.split.domains.some((x) => JSON.stringify(x) === JSON.stringify(d))) {
              rp.split.domains.push(d);
            }
          }
          reply({ applied: status.state === "running" ? "live" : "next_connect" });
          break;
        }
        case "routing.remove_domains": {
          const pid = msg.params?.id || activeRoutingId;
          const rp = routingProfiles.find((r) => r.id === pid);
          if (!rp) return reply(null, "unknown routing profile");
          const toRemove = new Set((msg.params?.domains || []).map((d) => JSON.stringify(d)));
          rp.split.domains = rp.split.domains.filter((d) => !toRemove.has(JSON.stringify(d)));
          reply({ applied: status.state === "running" ? "live" : "next_connect" });
          break;
        }
        case "disconnect":
          status = { state: "stopped" };
          reply({ ok: true });
          queueMicrotask(() => {
            for (const fn of listeners.portMessage) {
              fn({ event: "state", data: status });
            }
          });
          break;
        default:
          reply(null, `Unhandled mock method: ${msg.method}`);
      }
    },
  };

  const chromeApi = {
    runtime: {
      lastError: null,
      connectNative: () => mockPort,
      sendMessage: () => Promise.resolve(),
      onMessage: { addListener: (fn) => listeners.runtimeMessage.push(fn) },
      onInstalled: { addListener: () => {} },
    },
    storage: {
      local: {
        get: async (keys) => {
          const out = {};
          for (const k of keys) if (k in localStore) out[k] = structuredClone(localStore[k]);
          return out;
        },
        set: async (obj) => {
          Object.assign(localStore, structuredClone(obj));
        },
      },
      session: {
        get: async (keys) => {
          const out = {};
          for (const k of keys) if (k in sessionStore) out[k] = structuredClone(sessionStore[k]);
          return out;
        },
        set: async (obj) => {
          Object.assign(sessionStore, structuredClone(obj));
        },
        remove: async (keys) => {
          for (const k of keys) delete sessionStore[k];
        },
      },
    },
    permissions: {
      contains: async ({ permissions }) => permissions.every((p) => grantedPerms.has(p)),
    },
    action: {
      setBadgeText: ({ tabId, text }) => {
        if (typeof tabId === "number") {
          const cur = tabBadges.get(tabId) || {};
          tabBadges.set(tabId, { ...cur, text });
        } else {
          globalBadge.text = text;
        }
      },
      setBadgeBackgroundColor: ({ tabId, color }) => {
        if (typeof tabId === "number") {
          const cur = tabBadges.get(tabId) || {};
          tabBadges.set(tabId, { ...cur, color });
        } else {
          globalBadge.color = color;
        }
      },
      setTitle: ({ title }) => {
        globalBadge.title = title;
      },
    },
    webRequest: {
      onBeforeRequest: { addListener: (fn) => listeners.webRequestBefore.push(fn) },
      onHeadersReceived: { addListener: (fn) => listeners.webRequestHeaders.push(fn) },
      onBeforeRedirect: { addListener: (fn) => listeners.webRequestRedirect.push(fn) },
      onCompleted: { addListener: (fn) => listeners.webRequestCompleted.push(fn) },
      onErrorOccurred: { addListener: (fn) => listeners.webRequestError.push(fn) },
    },
    tabs: {
      onRemoved: { addListener: (fn) => listeners.tabRemoved.push(fn) },
    },
    contextMenus: {
      removeAll: (cb) => cb?.(),
      create: () => {},
      onClicked: { addListener: () => {} },
    },
    commands: {
      onCommand: { addListener: () => {} },
    },
  };

  return {
    chromeApi,
    localStore,
    tabBadges,
    getGlobalBadge: () => globalBadge,
    getRoutingProfiles: () => routingProfiles,
    getNativeCalls: () => nativeCalls,
    emitRequest(details) {
      for (const fn of listeners.webRequestBefore) fn(details);
    },
    emitError(details) {
      for (const fn of listeners.webRequestError) fn(details);
    },
  };
}

test("E2E: Exclude mode multi-domain selective routing + rule memory + one-click revert", async () => {
  const env = createMockEnv({
    initialRoutingProfiles: [
      {
        id: "rp-ex",
        name: "Default Exclude",
        split: { mode: "Exclude", ips: [], domains: [], geoip: [], geosite: [] },
      },
    ],
    initialActiveRoutingId: "rp-ex",
  });

  const ctrl = createBackgroundController(env.chromeApi);
  await ctrl.init();
  // Allow initial refreshAll microtasks to settle
  await new Promise((r) => setTimeout(r, 20));

  const tabId = 5;
  env.emitRequest({ tabId, requestId: "1", url: "https://www.youtube.com/watch?v=1", type: "main_frame" });
  env.emitRequest({ tabId, requestId: "2", url: "https://i.ytimg.com/vi/1/hq.jpg", type: "image" });
  env.emitRequest({ tabId, requestId: "3", url: "https://rr1---sn-a.googlevideo.com/video", type: "media" });
  env.emitRequest({ tabId, requestId: "4", url: "https://googleads.g.doubleclick.net/ad.js", type: "script" });

  // 1. Popup requests grouped summary
  const sumRes = await ctrl.handleMessage({
    type: "getTabDomainSummary",
    tabId,
    url: "https://www.youtube.com/watch?v=1",
  });
  assert.equal(sumRes.ok, true);
  assert.equal(sumRes.summary.groups.length, 4);

  // 2. Select youtube.com, ytimg.com, googlevideo.com (excluding doubleclick.net) -> Direct
  const routeRes = await ctrl.handleMessage({
    type: "routeSelections",
    tabId,
    siteKey: "youtube.com",
    desiredOutbound: "direct",
    selections: [
      { target: "youtube.com", exact: false },
      { target: "ytimg.com", exact: false },
      { target: "googlevideo.com", exact: false },
    ],
  });
  assert.equal(routeRes.ok, true);
  assert.equal(routeRes.addedCount, 3);
  assert.equal(routeRes.result.applied, "live");

  const rp = env.getRoutingProfiles()[0];
  assert.deepEqual(rp.split.domains, [
    { Suffix: "youtube.com" },
    { Suffix: "ytimg.com" },
    { Suffix: "googlevideo.com" },
  ]);

  // 3. Rule memory is recorded and persisted
  assert.ok(routeRes.siteHistory);
  assert.equal(routeRes.siteHistory.added.length, 3);
  assert.ok(env.localStore.siteRuleHistory["rp-ex::youtube.com"]);

  // 4. One-click revert restores original clean domain list and clears history
  const revertRes = await ctrl.handleMessage({
    type: "revertSiteRules",
    site: "youtube.com",
  });
  assert.equal(revertRes.ok, true);
  assert.equal(revertRes.revertedCount, 3);
  assert.deepEqual(env.getRoutingProfiles()[0].split.domains, []);
  assert.equal(env.localStore.siteRuleHistory["rp-ex::youtube.com"], undefined);

  ctrl.dispose();
});

test("E2E: Include mode failed CDN recovery, tab badge lifecycle, and disconnect badge cleanup", async () => {
  const env = createMockEnv({
    initialRoutingProfiles: [
      {
        id: "rp-in",
        name: "Work Include",
        split: { mode: "Include", ips: [], domains: [], geoip: [], geosite: [] },
      },
    ],
    initialActiveRoutingId: "rp-in",
  });

  const ctrl = createBackgroundController(env.chromeApi);
  await ctrl.init();
  await new Promise((r) => setTimeout(r, 20));

  const tabId = 9;
  env.emitRequest({ tabId, requestId: "m1", url: "https://app.example.com/", type: "main_frame" });
  env.emitRequest({ tabId, requestId: "c1", url: "https://cdn.example-assets.net/app.js", type: "script" });
  env.emitError({
    tabId,
    requestId: "c1",
    url: "https://cdn.example-assets.net/app.js",
    error: "net::ERR_TIMED_OUT",
  });

  // Red tab badge should be "1"
  assert.equal(env.tabBadges.get(tabId)?.text, "1");

  // Route failed domain via VPN
  const fixRes = await ctrl.handleMessage({
    type: "routeSelections",
    tabId,
    siteKey: "example.com",
    desiredOutbound: "proxy",
    selections: [{ target: "example-assets.net", exact: false }],
  });
  assert.equal(fixRes.ok, true);
  assert.equal(fixRes.addedCount, 1);
  assert.equal(env.tabBadges.get(tabId)?.text, "");

  // Trigger another failure and verify disconnect clears tab failed badge
  env.emitError({
    tabId,
    requestId: "c2",
    url: "https://media.example-assets.net/v.mp4",
    error: "net::ERR_CONNECTION_RESET",
  });
  assert.equal(env.tabBadges.get(tabId)?.text, "1");

  await ctrl.handleMessage({ type: "callNative", method: "disconnect", params: {} });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(env.tabBadges.get(tabId)?.text, "");

  ctrl.dispose();
});

test("E2E: Off mode / missing profile never calls routing.upsert, and native allowlist is enforced", async () => {
  const env = createMockEnv({
    initialRoutingProfiles: [
      { id: "rp-off", name: "Off", split: { mode: "Off", ips: [], domains: [], geoip: [], geosite: [] } },
    ],
    initialActiveRoutingId: "rp-off",
  });

  const ctrl = createBackgroundController(env.chromeApi);
  await ctrl.init();
  await new Promise((r) => setTimeout(r, 20));

  const res = await ctrl.handleMessage({
    type: "routeSelections",
    siteKey: "example.com",
    desiredOutbound: "direct",
    selections: [{ target: "example.com", exact: false }],
  });
  assert.equal(res.ok, false);
  assert.equal(res.action.kind, "needs_profile_mode");

  // Ensure routing.upsert was never sent
  assert.equal(
    env.getNativeCalls().some((c) => c.method === "routing.upsert"),
    false
  );

  // Disallowed native method must reject
  await assert.rejects(
    () => ctrl.callNative("profiles.export", {}),
    /not allowed/i
  );

  ctrl.dispose();
});
