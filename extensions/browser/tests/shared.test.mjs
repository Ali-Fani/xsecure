// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  computeSiteAction,
  extractHost,
  formatBytesPerSec,
  isHttpsUrl,
  isShareLink,
  registrableDomain,
} from "../src/shared.js";
import { t } from "../src/i18n.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

test("extractHost handles http/https, ports, IPv6, and rejects internal URLs", () => {
  assert.equal(extractHost("https://Example.COM:8443/path?a=1"), "example.com");
  assert.equal(extractHost("http://sub.domain.org/"), "sub.domain.org");
  assert.equal(extractHost("http://[::1]:8080/test"), "::1");
  assert.equal(extractHost("https://[2001:db8::1]/"), "2001:db8::1");
  assert.equal(extractHost("http://127.0.0.1:9090/"), "127.0.0.1");

  assert.equal(extractHost("chrome://extensions"), null);
  assert.equal(extractHost("about:blank"), null);
  assert.equal(extractHost("moz-extension://abc/popup.html"), null);
  assert.equal(extractHost("edge://settings"), null);
  assert.equal(extractHost("file:///C:/test.html"), null);
  assert.equal(extractHost(""), null);
  assert.equal(extractHost(null), null);
});

test("registrableDomain handles IPs, single-label, standard, and ccTLD SLDs", () => {
  assert.equal(registrableDomain("192.168.1.1"), "192.168.1.1");
  assert.equal(registrableDomain("2001:db8::1"), "2001:db8::1");
  assert.equal(registrableDomain("localhost"), "localhost");
  assert.equal(registrableDomain("example.com"), "example.com");
  assert.equal(registrableDomain("www.example.com"), "example.com");
  assert.equal(registrableDomain("a.b.c.example.com"), "example.com");

  assert.equal(registrableDomain("news.bbc.co.uk"), "bbc.co.uk");
  assert.equal(registrableDomain("shop.org.uk"), "shop.org.uk");
  assert.equal(registrableDomain("api.site.com.au"), "site.com.au");
  assert.equal(registrableDomain("cdn.foo.net.au"), "foo.net.au");
  assert.equal(registrableDomain("www.yahoo.co.jp"), "yahoo.co.jp");
  assert.equal(registrableDomain("mail.ne.jp"), "mail.ne.jp");
  assert.equal(registrableDomain("portal.ut.ac.ir"), "ut.ac.ir");
  assert.equal(registrableDomain("bank.co.ir"), "bank.co.ir");
  assert.equal(registrableDomain("ngo.org.ir"), "ngo.org.ir");
  assert.equal(registrableDomain("sub.uol.com.br"), "uol.com.br");
  assert.equal(registrableDomain("app.hurriyet.com.tr"), "hurriyet.com.tr");
});

test("computeSiteAction handles Off/none without routing.upsert", () => {
  const noProfile = computeSiteAction(null, "example.com", "proxy", false);
  assert.equal(noProfile.kind, "needs_profile");

  const offProfile = { id: "r1", name: "Default", split: { mode: "Off", domains: [] } };
  const offRes = computeSiteAction(offProfile, "example.com", "direct", false);
  assert.equal(offRes.kind, "needs_profile_mode");
  assert.equal(offRes.id, "r1");
});

test("computeSiteAction maps Exclude and Include modes accurately", () => {
  const excludeProfile = {
    id: "ex1",
    name: "Exclude",
    split: {
      mode: "Exclude",
      domains: [{ Suffix: "example.com" }, { Exact: "api.example.com" }],
    },
  };

  assert.deepEqual(computeSiteAction(excludeProfile, "other.com", "direct", false), {
    kind: "add",
    id: "ex1",
    domains: [{ Suffix: "other.com" }],
  });

  assert.deepEqual(computeSiteAction(excludeProfile, "other.com", "direct", true), {
    kind: "add",
    id: "ex1",
    domains: [{ Exact: "other.com" }],
  });

  assert.deepEqual(computeSiteAction(excludeProfile, "example.com", "proxy", false), {
    kind: "remove",
    id: "ex1",
    domains: [{ Suffix: "example.com" }],
  });

  assert.deepEqual(computeSiteAction(excludeProfile, "fresh.com", "proxy", false), {
    kind: "remove",
    id: "ex1",
    domains: [{ Suffix: "fresh.com" }],
  });

  const includeProfile = {
    id: "in1",
    name: "Include",
    split: {
      mode: "Include",
      domains: [{ Exact: "blocked.org" }],
    },
  };

  assert.deepEqual(computeSiteAction(includeProfile, "blocked.org", "proxy", false), {
    kind: "add",
    id: "in1",
    domains: [{ Suffix: "blocked.org" }],
  });

  assert.deepEqual(computeSiteAction(includeProfile, "blocked.org", "direct", true), {
    kind: "remove",
    id: "in1",
    domains: [{ Exact: "blocked.org" }],
  });
});

test("isShareLink and isHttpsUrl validate context menu candidates", () => {
  const validLinks = [
    "vless://uuid@example.com:443#name",
    "vmess://eyJhZGQiOiIxLjIuMy40In0=",
    "trojan://pass@example.com:443",
    "ss://YWVzLTEyOC1nY206cGFzcw@1.2.3.4:8388",
    "hysteria2://auth@example.com:443",
    "hy2://auth@example.com:443",
    "tuic://uuid:pass@example.com:443",
    "wireguard://priv@1.2.3.4:51820",
    "ssh://user@example.com:22",
    "anytls://pass@example.com:443",
    "shadowtls://pass@example.com:443",
    "socks5://127.0.0.1:1080",
  ];
  for (const link of validLinks) {
    assert.equal(isShareLink(link), true, `Expected share link: ${link}`);
  }
  assert.equal(isShareLink("https://example.com/sub"), false);
  assert.equal(isShareLink("vless://"), false);
  assert.equal(isShareLink("not a link"), false);

  assert.equal(isHttpsUrl("https://example.com/sub.txt"), true);
  assert.equal(isHttpsUrl("http://example.com/sub.txt"), false);
  assert.equal(isHttpsUrl("vless://abc"), false);
});

test("formatBytesPerSec and i18n strings work for EN and FA", () => {
  assert.equal(formatBytesPerSec(0), "0 B/s");
  assert.equal(formatBytesPerSec(1536), "1.5 KB/s");
  assert.equal(formatBytesPerSec(2 * 1024 * 1024), "2.0 MB/s");

  assert.equal(t("en", "btnViaVpn"), "Via VPN");
  assert.equal(t("fa", "btnViaVpn"), "از طریق VPN");
});

test("manifests and generated PNG icons are valid", () => {
  const chromeManifest = JSON.parse(
    fs.readFileSync(path.join(ROOT, "manifest.chrome.json"), "utf8")
  );
  const firefoxManifest = JSON.parse(
    fs.readFileSync(path.join(ROOT, "manifest.firefox.json"), "utf8")
  );

  assert.equal(chromeManifest.manifest_version, 3);
  assert.equal(chromeManifest.background.service_worker, "background.js");
  assert.equal(chromeManifest.permissions.includes("proxy"), true);
  assert.equal(chromeManifest.optional_permissions.includes("proxy"), false);
  assert.equal(typeof chromeManifest.key, "string");
  const keyHash = crypto
    .createHash("sha256")
    .update(Buffer.from(chromeManifest.key, "base64"))
    .digest();
  let derivedId = "";
  for (let i = 0; i < 16; i++) {
    const b = keyHash[i];
    derivedId +=
      String.fromCharCode(97 + (b >> 4)) + String.fromCharCode(97 + (b & 0xf));
  }
  assert.equal(derivedId, "oinemcpmkkflojighiaoanmgghbfnkma");
  assert.equal(firefoxManifest.manifest_version, 3);
  assert.deepEqual(firefoxManifest.background.scripts, ["background.js"]);
  assert.equal(
    firefoxManifest.browser_specific_settings.gecko.id,
    "xsecure@xsecure.local"
  );

  for (const size of [16, 48, 128]) {
    const buf = fs.readFileSync(path.join(ROOT, "src", "icons", `icon-${size}.png`));
    assert.deepEqual(
      Array.from(buf.subarray(0, 8)),
      [137, 80, 78, 71, 13, 10, 26, 10]
    );
    assert.equal(buf.subarray(12, 16).toString("ascii"), "IHDR");
    assert.equal(buf.readUInt32BE(16), size);
    assert.equal(buf.readUInt32BE(20), size);
  }
});
