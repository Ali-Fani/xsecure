// SPDX-License-Identifier: MIT

import {
  extractHost,
  getCompanionDomains,
  isBenignWebRequestError,
  isLikelyTracker,
  matchHostLocally,
  registrableDomain,
} from "./shared.js";

export const MAX_GROUPS_PER_TAB = 60;
export const MAX_SUBDOMAINS_PER_GROUP = 20;

const FUNCTIONAL_TYPES = new Set([
  "main_frame",
  "sub_frame",
  "script",
  "xmlhttprequest",
  "fetch",
  "media",
  "websocket",
]);

function hasFunctionalType(types) {
  for (const ty of types) {
    if (FUNCTIONAL_TYPES.has(ty)) return true;
  }
  return false;
}

/**
 * Tracks per-tab domains grouped by registrable domain, along with
 * subdomains, resource types, redirect targets, and failure/timeout states.
 * Pure JS with zero `chrome.*` dependencies for straightforward testing.
 */
export class TabDomainTracker {
  constructor() {
    /** @type {Map<number, Map<string, { domain: string, subdomains: Map<string, { host: string, count: number, types: Set<string>, failed: boolean, lastError: string | null }>, failed: boolean, firstSeenAt: number, requestCount: number }>>} */
    this.tabGroups = new Map();
    /** @type {Map<string, { tabId: number, host: string, domain: string, startTime: number, headersReceived: boolean, timedOut: boolean }>} */
    this.inFlight = new Map();
  }

  /**
   * Record a host observation on `tabId`.
   * @param {number} tabId
   * @param {string} host
   * @param {string} type
   * @param {number} now
   * @returns {boolean} true if a new host or type was added
   */
  recordHost(tabId, host, type = "other", now = Date.now()) {
    if (typeof tabId !== "number" || tabId < 0 || !host) return false;
    const domain = registrableDomain(host) || host;

    let groups = this.tabGroups.get(tabId);
    if (!groups) {
      groups = new Map();
      this.tabGroups.set(tabId, groups);
    }

    let group = groups.get(domain);
    let changed = false;
    if (!group) {
      if (groups.size >= MAX_GROUPS_PER_TAB) return false;
      group = {
        domain,
        subdomains: new Map(),
        failed: false,
        firstSeenAt: now,
        requestCount: 0,
      };
      groups.set(domain, group);
      changed = true;
    }

    group.requestCount += 1;
    let sub = group.subdomains.get(host);
    if (!sub) {
      if (group.subdomains.size < MAX_SUBDOMAINS_PER_GROUP) {
        sub = {
          host,
          count: 1,
          types: new Set(type ? [type] : []),
          failed: false,
          lastError: null,
        };
        group.subdomains.set(host, sub);
        changed = true;
      }
    } else {
      sub.count += 1;
      if (type && !sub.types.has(type)) {
        sub.types.add(type);
        changed = true;
      }
    }

    return changed;
  }

  /**
   * Mark a host (and its registrable domain group) as failed on `tabId`.
   * @param {number} tabId
   * @param {string} host
   * @param {string | null} error
   * @returns {boolean} true if newly marked failed
   */
  recordFailedHost(tabId, host, error = null) {
    if (typeof tabId !== "number" || tabId < 0 || !host) return false;
    const domain = registrableDomain(host) || host;

    let groups = this.tabGroups.get(tabId);
    if (!groups) {
      groups = new Map();
      this.tabGroups.set(tabId, groups);
    }

    let group = groups.get(domain);
    if (!group) {
      if (groups.size >= MAX_GROUPS_PER_TAB) return false;
      group = {
        domain,
        subdomains: new Map(),
        failed: false,
        firstSeenAt: Date.now(),
        requestCount: 1,
      };
      groups.set(domain, group);
    }

    let newlyFailed = !group.failed;
    group.failed = true;

    let sub = group.subdomains.get(host);
    if (!sub && group.subdomains.size < MAX_SUBDOMAINS_PER_GROUP) {
      sub = {
        host,
        count: 1,
        types: new Set(),
        failed: false,
        lastError: null,
      };
      group.subdomains.set(host, sub);
    }
    if (sub) {
      if (!sub.failed) newlyFailed = true;
      sub.failed = true;
      if (error) sub.lastError = error;
    }

    return newlyFailed;
  }

  onBeforeRequest({ tabId, requestId, url, type = "other", now = Date.now() }) {
    if (typeof tabId !== "number" || tabId < 0) return { changed: false, reset: false };
    const host = extractHost(url);
    if (!host) return { changed: false, reset: false };
    const domain = registrableDomain(host) || host;

    let reset = false;
    if (type === "main_frame") {
      this.tabGroups.delete(tabId);
      for (const [reqId, req] of this.inFlight.entries()) {
        if (req.tabId === tabId) this.inFlight.delete(reqId);
      }
      reset = true;
    }

    if (requestId !== undefined && requestId !== null) {
      this.inFlight.set(String(requestId), {
        tabId,
        host,
        domain,
        startTime: now,
        headersReceived: false,
        timedOut: false,
      });
    }

    const changed = this.recordHost(tabId, host, type, now);
    return { changed: changed || reset, reset };
  }

  onBeforeRedirect({ tabId, requestId, redirectUrl, type = "other", now = Date.now() }) {
    const target = redirectUrl || "";
    if (target.startsWith("data:") || target.startsWith("about:")) {
      if (requestId !== undefined && requestId !== null) {
        this.inFlight.delete(String(requestId));
      }
      return { changed: false };
    }
    if (typeof tabId !== "number" || tabId < 0) return { changed: false };
    const host = extractHost(target);
    if (!host) return { changed: false };
    const changed = this.recordHost(tabId, host, type, now);
    return { changed };
  }

  onHeadersReceived({ requestId }) {
    if (requestId === undefined || requestId === null) return;
    const req = this.inFlight.get(String(requestId));
    if (req) req.headersReceived = true;
  }

  onCompleted({ requestId }) {
    if (requestId === undefined || requestId === null) return;
    this.inFlight.delete(String(requestId));
  }

  onErrorOccurred({ tabId, requestId, url, error }) {
    const key = requestId !== undefined && requestId !== null ? String(requestId) : null;
    const req = key ? this.inFlight.get(key) : null;
    if (key) this.inFlight.delete(key);

    if (typeof tabId !== "number" || tabId < 0) return { failed: false };
    if (isBenignWebRequestError(error, url)) return { failed: false };
    if (error === "net::ERR_ABORTED" && !req?.timedOut) return { failed: false };

    const host = req?.host || extractHost(url);
    if (!host) return { failed: false };
    const failed = this.recordFailedHost(tabId, host, error || "failed");
    return { failed, host };
  }

  /**
   * Check all in-flight requests and mark any exceeding `thresholdMs` without headers as failed.
   * @param {number} now
   * @param {number} thresholdMs
   * @returns {number[]} affected tabIds
   */
  checkHungRequests(now = Date.now(), thresholdMs = 5000) {
    const affectedTabs = new Set();
    for (const req of this.inFlight.values()) {
      if (!req.headersReceived && !req.timedOut && now - req.startTime >= thresholdMs) {
        req.timedOut = true;
        if (this.recordFailedHost(req.tabId, req.host, "timeout")) {
          affectedTabs.add(req.tabId);
        }
      }
    }
    return Array.from(affectedTabs);
  }

  clearTab(tabId) {
    this.tabGroups.delete(tabId);
    for (const [reqId, req] of this.inFlight.entries()) {
      if (req.tabId === tabId) this.inFlight.delete(reqId);
    }
  }

  clearFailed(tabId) {
    const groups = this.tabGroups.get(tabId);
    if (!groups) return;
    for (const group of groups.values()) {
      group.failed = false;
      for (const sub of group.subdomains.values()) {
        sub.failed = false;
        sub.lastError = null;
      }
    }
  }

  getFailedCount(tabId) {
    const groups = this.tabGroups.get(tabId);
    if (!groups) return 0;
    let count = 0;
    for (const group of groups.values()) {
      if (group.failed) count += 1;
    }
    return count;
  }

  getAllTabIds() {
    return Array.from(this.tabGroups.keys());
  }

  getFlatDomains(tabId) {
    const groups = this.tabGroups.get(tabId);
    if (!groups) return [];
    const out = [];
    for (const group of groups.values()) {
      for (const host of group.subdomains.keys()) {
        out.push(host);
      }
    }
    return out;
  }

  getFlatFailedDomains(tabId) {
    const groups = this.tabGroups.get(tabId);
    if (!groups) return [];
    const out = [];
    for (const group of groups.values()) {
      for (const sub of group.subdomains.values()) {
        if (sub.failed) out.push(sub.host);
      }
    }
    return out;
  }

  /**
   * Return a rich, priority-sorted domain summary for `tabId` and `mainUrl`.
   * @param {number} tabId
   * @param {string | null | undefined} mainUrl
   * @param {object | null | undefined} activeProfile
   */
  getTabSummary(tabId, mainUrl, activeProfile) {
    const mainHost = extractHost(mainUrl);
    const mainDomain = mainHost ? registrableDomain(mainHost) || mainHost : null;
    const mainMatch = mainHost ? matchHostLocally(activeProfile, mainHost) : { outbound: "unknown", rule: null };

    const groupsMap = this.tabGroups.get(tabId);
    const rawGroups = groupsMap ? Array.from(groupsMap.values()) : [];

    let failedCount = 0;
    let totalDomains = 0;
    const observedDomains = new Set();

    const groups = rawGroups.map((g) => {
      observedDomains.add(g.domain);
      const isMainSite = Boolean(mainDomain && g.domain === mainDomain);
      const isTracker = !isMainSite && isLikelyTracker(g.domain);
      const match = matchHostLocally(activeProfile, g.domain);
      const hasConflict =
        !isMainSite &&
        (mainMatch.outbound === "proxy" || mainMatch.outbound === "direct") &&
        match.outbound !== "unknown" &&
        match.outbound !== mainMatch.outbound;

      const typeSet = new Set();
      const subdomains = Array.from(g.subdomains.values())
        .map((s) => {
          for (const ty of s.types) typeSet.add(ty);
          totalDomains += 1;
          return {
            host: s.host,
            count: s.count,
            types: Array.from(s.types),
            failed: s.failed,
            lastError: s.lastError,
            match: matchHostLocally(activeProfile, s.host),
          };
        })
        .sort((a, b) => {
          if (a.failed !== b.failed) return a.failed ? -1 : 1;
          if (a.host === mainHost) return -1;
          if (b.host === mainHost) return 1;
          return b.count - a.count;
        });

      if (g.failed) failedCount += 1;

      const functional = hasFunctionalType(typeSet);
      const recommendedSelected = Boolean(isMainSite || g.failed || (!isTracker && functional));

      return {
        domain: g.domain,
        isMainSite,
        isTracker,
        failed: g.failed,
        hasConflict,
        requestCount: g.requestCount,
        types: Array.from(typeSet),
        match,
        recommendedSelected,
        subdomains,
      };
    });

    groups.sort((a, b) => {
      if (a.failed !== b.failed) return a.failed ? -1 : 1;
      if (a.isMainSite !== b.isMainSite) return a.isMainSite ? -1 : 1;
      if (a.hasConflict !== b.hasConflict) return a.hasConflict ? -1 : 1;
      if (a.isTracker !== b.isTracker) return a.isTracker ? 1 : -1;
      const aFunc = hasFunctionalType(a.types);
      const bFunc = hasFunctionalType(b.types);
      if (aFunc !== bFunc) return aFunc ? -1 : 1;
      return b.requestCount - a.requestCount;
    });

    const companions = mainDomain
      ? getCompanionDomains(mainDomain)
          .filter((d) => !observedDomains.has(d))
          .map((d) => ({
            domain: d,
            match: matchHostLocally(activeProfile, d),
          }))
      : [];

    return {
      mainHost,
      mainDomain,
      mainMatch,
      groups,
      companions,
      failedCount,
      totalDomains,
    };
  }

  serialize() {
    const out = {};
    for (const [tabId, groups] of this.tabGroups.entries()) {
      if (!groups || groups.size === 0) continue;
      out[String(tabId)] = Array.from(groups.values()).map((g) => ({
        domain: g.domain,
        failed: g.failed,
        firstSeenAt: g.firstSeenAt,
        requestCount: g.requestCount,
        subdomains: Array.from(g.subdomains.values()).map((s) => ({
          host: s.host,
          count: s.count,
          types: Array.from(s.types),
          failed: s.failed,
          lastError: s.lastError,
        })),
      }));
    }
    return out;
  }

  hydrate(raw) {
    this.tabGroups.clear();
    if (!raw || typeof raw !== "object") return;
    for (const [k, arr] of Object.entries(raw)) {
      const tabId = Number(k);
      if (!Number.isInteger(tabId) || tabId < 0 || !Array.isArray(arr)) continue;
      const groups = new Map();
      for (const g of arr) {
        if (!g || typeof g.domain !== "string" || !g.domain) continue;
        const subdomains = new Map();
        if (Array.isArray(g.subdomains)) {
          for (const s of g.subdomains) {
            if (!s || typeof s.host !== "string" || !s.host) continue;
            subdomains.set(s.host, {
              host: s.host,
              count: Number(s.count) || 1,
              types: new Set(Array.isArray(s.types) ? s.types : []),
              failed: Boolean(s.failed),
              lastError: typeof s.lastError === "string" ? s.lastError : null,
            });
          }
        }
        groups.set(g.domain, {
          domain: g.domain,
          subdomains,
          failed: Boolean(g.failed),
          firstSeenAt: Number(g.firstSeenAt) || Date.now(),
          requestCount: Number(g.requestCount) || 1,
        });
      }
      if (groups.size > 0) this.tabGroups.set(tabId, groups);
    }
  }
}
