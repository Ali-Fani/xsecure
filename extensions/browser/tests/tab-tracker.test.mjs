// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import test from "node:test";

import { MAX_SUBDOMAINS_PER_GROUP, TabDomainTracker } from "../src/tab-tracker.js";

test("TabDomainTracker groups subdomains, sorts by priority, and filters trackers from recommendations", () => {
  const tracker = new TabDomainTracker();
  const tabId = 10;

  tracker.onBeforeRequest({
    tabId,
    requestId: "r1",
    url: "https://www.youtube.com/watch?v=123",
    type: "main_frame",
    now: 1000,
  });
  tracker.onBeforeRequest({
    tabId,
    requestId: "r2",
    url: "https://i.ytimg.com/vi/123/hqdefault.jpg",
    type: "image",
    now: 1010,
  });
  tracker.onBeforeRequest({
    tabId,
    requestId: "r3",
    url: "https://s.ytimg.com/yts/js/base.js",
    type: "script",
    now: 1020,
  });
  tracker.onBeforeRequest({
    tabId,
    requestId: "r4",
    url: "https://rr1---sn-a.googlevideo.com/videoplayback",
    type: "media",
    now: 1030,
  });
  tracker.onBeforeRequest({
    tabId,
    requestId: "r5",
    url: "https://googleads.g.doubleclick.net/pagead/id",
    type: "script",
    now: 1040,
  });

  const activeProfile = {
    id: "ex1",
    split: {
      mode: "Exclude",
      domains: [{ Suffix: "googlevideo.com" }],
    },
  };

  const summary = tracker.getTabSummary(tabId, "https://www.youtube.com/watch?v=123", activeProfile);
  assert.equal(summary.mainHost, "www.youtube.com");
  assert.equal(summary.mainDomain, "youtube.com");
  assert.equal(summary.mainMatch.outbound, "proxy");
  assert.equal(summary.groups.length, 4);

  // Main site comes first (no failed groups yet)
  assert.equal(summary.groups[0].domain, "youtube.com");
  assert.equal(summary.groups[0].isMainSite, true);
  assert.equal(summary.groups[0].recommendedSelected, true);

  // googlevideo.com conflicts with main site (direct vs proxy) -> sorted ahead of non-conflicting
  const gvGroup = summary.groups.find((g) => g.domain === "googlevideo.com");
  assert.equal(gvGroup.hasConflict, true);
  assert.equal(gvGroup.recommendedSelected, true);

  // ytimg.com has 2 subdomains
  const ytimgGroup = summary.groups.find((g) => g.domain === "ytimg.com");
  assert.equal(ytimgGroup.subdomains.length, 2);
  assert.equal(ytimgGroup.recommendedSelected, true);

  // doubleclick.net is marked tracker, sorted last, and NOT recommendedSelected
  const lastGroup = summary.groups[summary.groups.length - 1];
  assert.equal(lastGroup.domain, "doubleclick.net");
  assert.equal(lastGroup.isTracker, true);
  assert.equal(lastGroup.recommendedSelected, false);

  // Unobserved companion domain ggpht.com / youtu.be surfaced in companions
  const companionNames = summary.companions.map((c) => c.domain);
  assert.equal(companionNames.includes("ggpht.com"), true);
  assert.equal(companionNames.includes("ytimg.com"), false);
});

test("TabDomainTracker prevents ephemeral CDN subdomains from evicting other registrable domains", () => {
  const tracker = new TabDomainTracker();
  const tabId = 22;

  tracker.onBeforeRequest({
    tabId,
    requestId: "main",
    url: "https://www.youtube.com/",
    type: "main_frame",
  });

  // Flood 50 ephemeral subdomains under googlevideo.com
  for (let i = 0; i < 50; i++) {
    tracker.onBeforeRequest({
      tabId,
      requestId: `gv-${i}`,
      url: `https://rr${i}---sn-xyz.googlevideo.com/chunk`,
      type: "media",
    });
  }

  tracker.onBeforeRequest({
    tabId,
    requestId: "api",
    url: "https://api.other-service.com/v1",
    type: "xmlhttprequest",
  });

  const summary = tracker.getTabSummary(tabId, "https://www.youtube.com/", null);
  const gv = summary.groups.find((g) => g.domain === "googlevideo.com");
  const other = summary.groups.find((g) => g.domain === "other-service.com");
  assert.ok(gv, "googlevideo.com group should exist");
  assert.equal(gv.subdomains.length, MAX_SUBDOMAINS_PER_GROUP);
  assert.ok(other, "other-service.com must NOT be evicted by CDN subdomain flood");
});

test("TabDomainTracker tracks redirects, failures, hung timeouts, and resets on navigation", () => {
  const tracker = new TabDomainTracker();
  const tabId = 33;

  tracker.onBeforeRequest({
    tabId,
    requestId: "nav1",
    url: "https://youtu.be/abc",
    type: "main_frame",
    now: 1000,
  });
  tracker.onBeforeRedirect({
    tabId,
    requestId: "nav1",
    redirectUrl: "https://www.youtube.com/watch?v=abc",
    type: "main_frame",
    now: 1010,
  });
  tracker.onHeadersReceived({ requestId: "nav1" });
  tracker.onCompleted({ requestId: "nav1" });

  // Hung request (> 5s without headers)
  tracker.onBeforeRequest({
    tabId,
    requestId: "hung1",
    url: "https://i.ytimg.com/vi/abc/hq.jpg",
    type: "image",
    now: 2000,
  });
  const affected = tracker.checkHungRequests(7500, 5000);
  assert.deepEqual(affected, [tabId]);
  assert.equal(tracker.getFailedCount(tabId), 1);

  // Explicit connection error
  tracker.onBeforeRequest({
    tabId,
    requestId: "err1",
    url: "https://rr1.googlevideo.com/video",
    type: "media",
    now: 3000,
  });
  const errRes = tracker.onErrorOccurred({
    tabId,
    requestId: "err1",
    url: "https://rr1.googlevideo.com/video",
    error: "net::ERR_CONNECTION_RESET",
  });
  assert.equal(errRes.failed, true);
  assert.equal(tracker.getFailedCount(tabId), 2);

  // Benign adblock error is ignored
  const benign = tracker.onErrorOccurred({
    tabId,
    requestId: "ad1",
    url: "https://ads.example.com/ad.js",
    error: "net::ERR_BLOCKED_BY_CLIENT",
  });
  assert.equal(benign.failed, false);

  // Round-trip serialization
  const raw = tracker.serialize();
  const restored = new TabDomainTracker();
  restored.hydrate(raw);
  assert.equal(restored.getFailedCount(tabId), 2);
  assert.equal(restored.getFlatDomains(tabId).includes("www.youtube.com"), true);

  // Main-frame navigation resets tab groups and failures
  tracker.onBeforeRequest({
    tabId,
    requestId: "nav2",
    url: "https://github.com/torvalds",
    type: "main_frame",
    now: 9000,
  });
  assert.equal(tracker.getFailedCount(tabId), 0);
  assert.deepEqual(tracker.getFlatDomains(tabId), ["github.com"]);
});
