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
  getCompanionDomains,
  isBenignWebRequestError,
  isHttpsUrl,
  isLikelyTracker,
  isShareLink,
  matchHostLocally,
  mergeSiteRuleHistory,
  planBatchRouteActions,
  pruneSiteRuleHistory,
  registrableDomain,
  siteHistoryKey,
} from "../src/shared.js";
import { STRINGS, t } from "../src/i18n.js";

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
  assert.equal(registrableDomain("news.gov.ir"), "news.gov.ir");
  assert.equal(registrableDomain("sub.uol.com.br"), "uol.com.br");
  assert.equal(registrableDomain("app.hurriyet.com.tr"), "hurriyet.com.tr");
  assert.equal(registrableDomain("shop.co.id"), "shop.co.id");
});

test("computeSiteAction handles Off/none without routing.upsert and detects covering rules", () => {
  const noProfile = computeSiteAction(null, "example.com", "proxy", false);
  assert.equal(noProfile.kind, "needs_profile");

  const offProfile = { id: "r1", name: "Default", split: { mode: "Off", domains: [] } };
  const offRes = computeSiteAction(offProfile, "example.com", "direct", false);
  assert.equal(offRes.kind, "needs_profile_mode");
  assert.equal(offRes.id, "r1");

  const coveredProfile = {
    id: "ex-cov",
    name: "Exclude",
    split: {
      mode: "Exclude",
      domains: [{ Suffix: "example.com" }],
      geoip: [],
      geosite: [],
    },
  };
  const covRes = computeSiteAction(coveredProfile, "api.example.com", "proxy", true);
  assert.equal(covRes.kind, "remove");
  assert.equal(covRes.coveredBy, "suffix:example.com");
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
    domains: [{ Suffix: "example.com" }, { Exact: "api.example.com" }],
  });

  assert.deepEqual(computeSiteAction(excludeProfile, "api.example.com", "proxy", true), {
    kind: "remove",
    id: "ex1",
    domains: [{ Exact: "api.example.com" }],
  });

  const ytProfile = {
    id: "ex2",
    name: "ExcludeYT",
    split: {
      mode: "Exclude",
      domains: [
        { Exact: "i.ytimg.com" },
        { Suffix: "cdn.ytimg.com" },
        { Suffix: "other.com" },
      ],
    },
  };

  assert.deepEqual(computeSiteAction(ytProfile, "ytimg.com", "proxy", false), {
    kind: "remove",
    id: "ex2",
    domains: [{ Exact: "i.ytimg.com" }, { Suffix: "cdn.ytimg.com" }],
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

test("planBatchRouteActions deduplicates, skips already-satisfied, and reports blocked rules", () => {
  const excludeProfile = {
    id: "ex1",
    name: "Exclude",
    split: {
      mode: "Exclude",
      domains: [{ Suffix: "direct-already.com" }, { Suffix: "parent.org" }],
      geosite: [],
      geoip: [],
    },
  };

  const planDirect = planBatchRouteActions(
    excludeProfile,
    [
      { target: "direct-already.com", exact: false },
      { target: "youtube.com", exact: false },
      { target: "youtube.com", exact: false },
      { target: "ytimg.com", exact: false },
    ],
    "direct"
  );
  assert.equal(planDirect.ok, true);
  assert.deepEqual(planDirect.alreadySatisfied, ["direct-already.com"]);
  assert.deepEqual(planDirect.toAdd, [{ Suffix: "youtube.com" }, { Suffix: "ytimg.com" }]);
  assert.deepEqual(planDirect.toRemove, []);
  assert.deepEqual(planDirect.blocked, []);

  const planProxyBlocked = planBatchRouteActions(
    excludeProfile,
    [{ target: "sub.parent.org", exact: true }],
    "proxy"
  );
  assert.equal(planProxyBlocked.ok, true);
  assert.deepEqual(planProxyBlocked.toRemove, []);
  assert.deepEqual(planProxyBlocked.blocked, [
    { target: "sub.parent.org", rule: "suffix:parent.org" },
  ]);
});

test("mergeSiteRuleHistory merges additions, cancels inverse operations, and prunes", () => {
  const rec1 = mergeSiteRuleHistory(null, {
    site: "youtube.com",
    profileId: "ex1",
    profileMode: "Exclude",
    desiredOutbound: "direct",
    added: [{ Suffix: "youtube.com" }, { Suffix: "ytimg.com" }],
    removed: [],
    now: 1000,
  });
  assert.equal(rec1.added.length, 2);
  assert.equal(rec1.removed.length, 0);

  // Removing ytimg.com cancels it out of added
  const rec2 = mergeSiteRuleHistory(rec1, {
    site: "youtube.com",
    profileId: "ex1",
    profileMode: "Exclude",
    desiredOutbound: "proxy",
    added: [],
    removed: [{ Suffix: "ytimg.com" }],
    now: 2000,
  });
  assert.deepEqual(rec2.added, [{ Suffix: "youtube.com" }]);
  assert.deepEqual(rec2.removed, []);

  // Removing the last rule returns null (back to clean state)
  const rec3 = mergeSiteRuleHistory(rec2, {
    site: "youtube.com",
    profileId: "ex1",
    profileMode: "Exclude",
    desiredOutbound: "proxy",
    added: [],
    removed: [{ Suffix: "youtube.com" }],
    now: 3000,
  });
  assert.equal(rec3, null);

  const hist = {
    [siteHistoryKey("p", "a.com")]: { updatedAt: 10 },
    [siteHistoryKey("p", "b.com")]: { updatedAt: 30 },
    [siteHistoryKey("p", "c.com")]: { updatedAt: 20 },
  };
  const pruned = pruneSiteRuleHistory(hist, 2);
  assert.deepEqual(Object.keys(pruned).sort(), ["p::b.com", "p::c.com"]);
});

test("isShareLink and isHttpsUrl validate context menu candidates including awg://", () => {
  const validLinks = [
    "vless://uuid@example.com:443#name",
    "vmess://eyJhZGQiOiIxLjIuMy40In0=",
    "trojan://pass@example.com:443",
    "ss://YWVzLTEyOC1nY206cGFzcw@1.2.3.4:8388",
    "hysteria2://auth@example.com:443",
    "hy2://auth@example.com:443",
    "tuic://uuid:pass@example.com:443",
    "wireguard://priv@1.2.3.4:51820",
    "awg://priv@1.2.3.4:51820",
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

test("companions and tracker heuristics work", () => {
  const ytComp = getCompanionDomains("www.youtube.com");
  assert.equal(ytComp.includes("ytimg.com"), true);
  assert.equal(ytComp.includes("googlevideo.com"), true);
  assert.deepEqual(getCompanionDomains("example.org"), []);

  assert.equal(isLikelyTracker("ads.doubleclick.net"), true);
  assert.equal(isLikelyTracker("www.googletagmanager.com"), true);
  assert.equal(isLikelyTracker("i.ytimg.com"), false);
});

test("formatBytesPerSec and i18n EN/FA parity", () => {
  assert.equal(formatBytesPerSec(0), "0 B/s");
  assert.equal(formatBytesPerSec(1536), "1.5 KB/s");
  assert.equal(formatBytesPerSec(2 * 1024 * 1024), "2.0 MB/s");

  assert.equal(t("en", "btnViaVpn"), "Via VPN");
  assert.equal(t("fa", "btnViaVpn"), "از طریق VPN");

  const enKeys = Object.keys(STRINGS.en).sort();
  const faKeys = Object.keys(STRINGS.fa).sort();
  assert.deepEqual(enKeys, faKeys, "EN and FA dictionaries must have identical keys");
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

test("matchHostLocally mirrors Rust split_tunnel::match_host including IPs, Regex, GeoIP/GeoSite", () => {
  const excludeProfile = {
    id: "ex1",
    split: {
      mode: "Exclude",
      ips: ["192.168.0.0/16", "2001:db8::/32"],
      domains: [{ Suffix: "youtube.com" }, { Exact: "i.ytimg.com" }, { Keyword: "tracker" }],
    },
  };
  assert.deepEqual(matchHostLocally(excludeProfile, "www.youtube.com."), {
    outbound: "direct",
    rule: "suffix:youtube.com",
  });
  assert.deepEqual(matchHostLocally(excludeProfile, "www.youtube.com:443"), {
    outbound: "direct",
    rule: "suffix:youtube.com",
  });
  assert.deepEqual(matchHostLocally(excludeProfile, "i.ytimg.com"), {
    outbound: "direct",
    rule: "exact:i.ytimg.com",
  });
  assert.deepEqual(matchHostLocally(excludeProfile, "s.ytimg.com"), {
    outbound: "proxy",
    rule: null,
  });
  assert.deepEqual(matchHostLocally(excludeProfile, "ads.tracker.net"), {
    outbound: "direct",
    rule: "keyword:tracker",
  });
  assert.deepEqual(matchHostLocally(excludeProfile, "192.168.10.5"), {
    outbound: "direct",
    rule: "ip:192.168.0.0/16",
  });
  assert.deepEqual(matchHostLocally(excludeProfile, "[2001:db8::42]:443"), {
    outbound: "direct",
    rule: "ip:2001:db8::/32",
  });

  const regexAndGeoProfile = {
    id: "rg1",
    split: {
      mode: "Exclude",
      ips: [],
      domains: [{ Regex: "^ads\\..*" }],
      geoip: ["ir"],
      geosite: ["category-ads-all"],
    },
  };
  assert.deepEqual(matchHostLocally(regexAndGeoProfile, "example.com"), {
    outbound: "unknown",
    rule: "regex:^ads\\..*",
  });

  const geoOnlyProfile = {
    id: "geo1",
    split: {
      mode: "Include",
      ips: [],
      domains: [],
      geoip: ["ir"],
      geosite: ["youtube"],
    },
  };
  assert.deepEqual(matchHostLocally(geoOnlyProfile, "youtube.com"), {
    outbound: "unknown",
    rule: "geoip:ir,geosite:youtube",
  });

  const includeProfile = {
    id: "in1",
    split: { mode: "Include", domains: [{ Suffix: "github.com" }] },
  };
  assert.equal(matchHostLocally(includeProfile, "api.github.com").outbound, "proxy");
  assert.equal(matchHostLocally(includeProfile, "example.com").outbound, "direct");
  assert.equal(matchHostLocally(null, "example.com").outbound, "proxy");

  // Built-in Bypass LAN preset uses geoip: ["private"], which must not force "unknown" for domains.
  const bypassLanPreset = {
    id: "bypass-lan",
    split: {
      mode: "Exclude",
      ips: ["10.0.0.0/8", "192.168.0.0/16"],
      domains: [{ Suffix: "local" }],
      geoip: ["private"],
      geosite: [],
    },
  };
  assert.deepEqual(matchHostLocally(bypassLanPreset, "example.com"), {
    outbound: "proxy",
    rule: null,
  });
  assert.deepEqual(matchHostLocally(bypassLanPreset, "172.16.0.5"), {
    outbound: "direct",
    rule: "private",
  });

  assert.equal(isBenignWebRequestError("net::ERR_BLOCKED_BY_CLIENT", "https://ads.example.com"), true);
  assert.equal(isBenignWebRequestError("net::ERR_CONNECTION_RESET", "chrome://settings"), true);
  assert.equal(isBenignWebRequestError("net::ERR_CONNECTION_RESET", "http://127.0.0.1:8080"), true);
  assert.equal(isBenignWebRequestError("net::ERR_TIMED_OUT", "https://i.ytimg.com/vi/abc/hq.jpg"), false);
});
