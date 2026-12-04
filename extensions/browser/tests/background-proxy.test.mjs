// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import test from "node:test";

import {
  buildBrowserOnlyProxyValue,
  chooseWebRtcIPHandlingPolicy,
  createBackgroundController,
} from "../src/background.js";

/**
 * Minimal Chrome-compatible mock for proxy/privacy policy tests, following the
 * in-memory mock-chrome pattern used by the other background tests.
 */
function createProxyMockEnv({ proxySetError = null } = {}) {
  const proxyListeners = [];
  const proxySets = [];
  const privacySets = [];
  const messages = [];

  const chromeApi = {
    runtime: {
      lastError: null,
      connectNative: () => {
        throw new Error("native disabled in proxy test");
      },
      sendMessage: (msg) => {
        messages.push(msg);
        return Promise.resolve();
      },
      onMessage: { addListener: () => {} },
      onInstalled: { addListener: () => {} },
    },
    storage: {
      local: {
        get: async () => ({}),
        set: async () => {},
      },
      session: {
        get: async () => ({}),
        set: async () => {},
        remove: async () => {},
      },
    },
    permissions: {
      contains: async () => true,
    },
    action: {
      setBadgeText: () => {},
      setBadgeBackgroundColor: () => {},
      setTitle: () => {},
    },
    proxy: {
      settings: {
        set: async (opts) => {
          proxySets.push(opts);
          if (proxySetError) throw new Error(proxySetError);
        },
        clear: async () => {},
      },
      onProxyError: {
        addListener: (fn) => proxyListeners.push(fn),
      },
    },
    privacy: {
      network: {
        webRTCIPHandlingPolicy: {
          set: async (opts) => {
            privacySets.push(opts.value);
          },
          clear: async () => {},
        },
      },
    },
  };

  return { chromeApi, proxyListeners, proxySets, privacySets, messages };
}

test("buildBrowserOnlyProxyValue returns the Firefox manual SOCKS shape", () => {
  assert.deepEqual(buildBrowserOnlyProxyValue(1080, true), {
    proxyType: "manual",
    socks: "127.0.0.1:1080",
    socksVersion: 5,
    proxyDNS: true,
  });
});

test("buildBrowserOnlyProxyValue returns the Chromium fixed_servers shape", () => {
  assert.deepEqual(buildBrowserOnlyProxyValue(1080, false), {
    mode: "fixed_servers",
    rules: {
      singleProxy: {
        scheme: "socks5",
        host: "127.0.0.1",
        port: 1080,
      },
      bypassList: ["127.0.0.1", "::1", "localhost"],
    },
  });
});

test("chooseWebRtcIPHandlingPolicy only disables non-proxied UDP when proxy is active", () => {
  assert.equal(chooseWebRtcIPHandlingPolicy(true), "disable_non_proxied_udp");
  assert.equal(chooseWebRtcIPHandlingPolicy(false), "default_public_interface_only");
});

test("proxy.settings.set failure is surfaced and browser-only mode is not reported on", async () => {
  const env = createProxyMockEnv({ proxySetError: "proxy permission denied" });
  const ctrl = createBackgroundController(env.chromeApi);
  await ctrl.init();
  ctrl.state.pipeConnected = true;
  ctrl.state.status = { state: "running", proxy_port: 1080 };

  const res = await ctrl.handleMessage({ type: "setBrowserOnlyMode", enabled: true });

  assert.equal(res.ok, false);
  assert.equal(res.browserOnlyEnabled, false);
  assert.equal(ctrl.state.browserOnlyEnabled, false);
  assert.equal(ctrl.state.status.state, "failed");
  assert.match(ctrl.state.status.detail, /proxy permission denied/i);
  assert.match(ctrl.state.proxyError, /proxy permission denied/i);
  assert.equal(env.proxySets.length, 1);
  assert.equal(env.proxySets[0].value.mode, "fixed_servers");

  ctrl.dispose();
});

test("proxy.onProxyError details are recorded in the shared state", async () => {
  const env = createProxyMockEnv();
  const ctrl = createBackgroundController(env.chromeApi);
  await ctrl.init();

  assert.equal(env.proxyListeners.length, 1);
  env.proxyListeners[0]({ details: "SOCKS5 connection refused" });

  assert.equal(ctrl.state.proxyError, "SOCKS5 connection refused");
  assert.equal(ctrl.state.status.state, "failed");
  assert.match(ctrl.state.status.detail, /SOCKS5 connection refused/i);

  ctrl.dispose();
});

test("WebRTC policy tracks browser-only proxy activity", async () => {
  const env = createProxyMockEnv();
  const ctrl = createBackgroundController(env.chromeApi);
  await ctrl.init();
  ctrl.state.pipeConnected = true;
  ctrl.state.status = { state: "running", proxy_port: 1080 };

  ctrl.state.browserOnlyEnabled = true;
  await ctrl.handleMessage({ type: "setWebRtcProtection", enabled: true });
  assert.equal(env.privacySets.at(-1), "disable_non_proxied_udp");

  ctrl.state.browserOnlyEnabled = false;
  await ctrl.handleMessage({ type: "setWebRtcProtection", enabled: true });
  assert.equal(env.privacySets.at(-1), "default_public_interface_only");

  ctrl.dispose();
});
