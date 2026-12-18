// SPDX-License-Identifier: MIT

const TWO_LABEL_SLDS = new Set([
  "co.uk",
  "org.uk",
  "ac.uk",
  "gov.uk",
  "com.au",
  "net.au",
  "org.au",
  "edu.au",
  "co.jp",
  "ne.jp",
  "or.jp",
  "ac.jp",
  "go.jp",
  "ac.ir",
  "co.ir",
  "org.ir",
  "net.ir",
  "gov.ir",
  "id.ir",
  "com.br",
  "org.br",
  "net.br",
  "com.tr",
  "org.tr",
  "net.tr",
  "co.nz",
  "co.za",
  "com.cn",
  "com.tw",
  "com.hk",
  "co.kr",
  "com.mx",
  "com.sg",
  "co.in",
  "com.ua",
  "co.id",
  "com.ar",
  "com.sa",
  "com.eg",
  "com.pk",
  "com.my",
  "com.vn",
  "co.th",
  "co.il",
  "com.pl",
  "com.ru",
  "spb.ru",
  "msk.ru",
]);

const SHARE_SCHEMES = [
  "vless",
  "vmess",
  "trojan",
  "ss",
  "ssr",
  "hysteria",
  "hysteria2",
  "hy2",
  "tuic",
  "wireguard",
  "wg",
  "awg",
  "ssh",
  "anytls",
  "shadowtls",
  "socks",
  "socks5",
  "mieru",
  "naive+https",
  "naive+quic",
];

/**
 * Curated companion domains for high-traffic multi-domain services.
 * Surfaced as optional quick-add suggestions alongside live webRequest discovery.
 */
export const COMPANION_DOMAINS = {
  "youtube.com": ["ytimg.com", "googlevideo.com", "ggpht.com", "youtu.be"],
  "youtu.be": ["youtube.com", "ytimg.com", "googlevideo.com", "ggpht.com"],
  "github.com": ["githubusercontent.com", "githubassets.com"],
  "x.com": ["twimg.com", "t.co"],
  "twitter.com": ["twimg.com", "t.co", "x.com"],
  "reddit.com": ["redd.it", "redditstatic.com", "redditmedia.com"],
  "twitch.tv": ["ttvnw.net", "jtvnw.net"],
  "discord.com": ["discordapp.com", "discordapp.net", "discord.gg"],
  "instagram.com": ["cdninstagram.com", "fbcdn.net"],
  "facebook.com": ["fbcdn.net", "fbsbx.com"],
  "spotify.com": ["scdn.co", "spotifycdn.com"],
  "steampowered.com": ["steamstatic.com", "steamcontent.com", "steamcommunity.com"],
  "steamcommunity.com": ["steamstatic.com", "steamcontent.com", "steampowered.com"],
  "telegram.org": ["t.me", "cdn-telegram.org"],
  "t.me": ["telegram.org", "cdn-telegram.org"],
  "netflix.com": ["nflxvideo.net", "nflximg.net", "nflxext.com"],
  "wikipedia.org": ["wikimedia.org"],
};

const TRACKER_DOMAINS = new Set([
  "doubleclick.net",
  "googlesyndication.com",
  "google-analytics.com",
  "googletagmanager.com",
  "googletagservices.com",
  "facebook.net",
  "scorecardresearch.com",
  "hotjar.com",
  "clarity.ms",
  "sentry.io",
  "segment.io",
  "mixpanel.com",
  "amplitude.com",
  "adnxs.com",
  "criteo.com",
  "taboola.com",
  "outbrain.com",
  "quantserve.com",
  "newrelic.com",
  "nr-data.net",
  "datadoghq.com",
]);

/**
 * Normalize a hostname by trimming whitespace, stripping brackets or `:port`,
 * removing trailing dots, and lowercasing.
 * @param {string} host
 * @returns {string}
 */
export function normalizeHost(host) {
  if (typeof host !== "string") return "";
  let h = host.trim().toLowerCase();
  if (!h) return "";
  if (h.startsWith("[")) {
    const closeIdx = h.indexOf("]");
    if (closeIdx !== -1) {
      h = h.slice(1, closeIdx);
    }
  } else {
    const colonIdx = h.lastIndexOf(":");
    if (colonIdx > 0 && h.indexOf(":") === colonIdx) {
      const portPart = h.slice(colonIdx + 1);
      if (/^\d+$/.test(portPart)) {
        h = h.slice(0, colonIdx);
      }
    }
  }
  while (h.endsWith(".")) {
    h = h.slice(0, -1);
  }
  return h;
}

/**
 * Parse an IPv4 address string into a 32-bit unsigned integer, or null.
 * @param {string} str
 * @returns {number | null}
 */
function parseIpv4(str) {
  const parts = str.split(".");
  if (parts.length !== 4) return null;
  let acc = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    acc = (acc * 256) + n;
  }
  return acc >>> 0;
}

/**
 * Parse an IPv6 address string into a 128-bit BigInt, or null.
 * @param {string} str
 * @returns {bigint | null}
 */
function parseIpv6(str) {
  if (!str.includes(":")) return null;
  const zoneIdx = str.indexOf("%");
  const clean = zoneIdx >= 0 ? str.slice(0, zoneIdx) : str;
  const halves = clean.split("::");
  if (halves.length > 2) return null;

  const parseSide = (side) => {
    if (!side) return [];
    const tokens = side.split(":");
    const out = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes(".") && i === tokens.length - 1) {
        const v4 = parseIpv4(tok);
        if (v4 === null) return null;
        out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        if (!/^[0-9a-f]{1,4}$/i.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };

  const left = parseSide(halves[0]);
  if (left === null) return null;

  let groups;
  if (halves.length === 2) {
    const right = parseSide(halves[1]);
    if (right === null) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...new Array(missing).fill(0), ...right];
  } else {
    if (left.length !== 8) return null;
    groups = left;
  }

  let acc = 0n;
  for (const g of groups) {
    acc = (acc << 16n) | BigInt(g);
  }
  return acc;
}

/**
 * Check if `host` (normalized IP literal) falls inside `cidr`.
 * @param {string} host
 * @param {string} cidr
 * @returns {boolean}
 */
function ipInCidr(host, cidr) {
  if (typeof cidr !== "string") return false;
  const slashIdx = cidr.indexOf("/");
  const netStr = (slashIdx >= 0 ? cidr.slice(0, slashIdx) : cidr).trim();
  const prefixStr = slashIdx >= 0 ? cidr.slice(slashIdx + 1).trim() : null;

  const ipV4 = parseIpv4(host);
  const netV4 = parseIpv4(netStr);
  if (ipV4 !== null && netV4 !== null) {
    const prefix = prefixStr === null ? 32 : Number(prefixStr);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32 || prefixStr === "") return false;
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    return ((ipV4 & mask) >>> 0) === ((netV4 & mask) >>> 0);
  }

  const ipV6 = parseIpv6(host);
  const netV6 = parseIpv6(netStr);
  if (ipV6 !== null && netV6 !== null) {
    const prefix = prefixStr === null ? 128 : Number(prefixStr);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128 || prefixStr === "") return false;
    const shift = BigInt(128 - prefix);
    const mask = prefix === 0 ? 0n : (((1n << 128n) - 1n) >> shift) << shift;
    return (ipV6 & mask) === (netV6 & mask);
  }

  return false;
}

function isPrivateIp(host) {
  const v4 = parseIpv4(host);
  if (v4 !== null) {
    const a = (v4 >>> 24) & 0xff;
    const b = (v4 >>> 16) & 0xff;
    return (
      a === 10 ||
      a === 127 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 169 && b === 254)
    );
  }
  const v6 = parseIpv6(host);
  if (v6 !== null) {
    if (v6 === 1n) return true; // ::1
    const top16 = Number((v6 >> 112n) & 0xffffn);
    if ((top16 & 0xfe00) === 0xfc00) return true; // fc00::/7
    if ((top16 & 0xffc0) === 0xfe80) return true; // fe80::/10
  }
  return false;
}

/**
 * Return true if the normalized host is an IPv4 or IPv6 literal.
 * @param {string} host
 * @returns {boolean}
 */
export function isIpLiteral(host) {
  const h = normalizeHost(host);
  if (!h) return false;
  return parseIpv4(h) !== null || parseIpv6(h) !== null;
}

/**
 * Extract a normalized hostname from an http: or https: URL.
 * Returns null for internal/unsupported schemes (chrome:, about:, moz-extension:, etc.).
 * @param {string | null | undefined} url
 * @returns {string | null}
 */
export function extractHost(url) {
  if (typeof url !== "string") return null;
  const trimmed = url.trim();
  if (!trimmed) return null;
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return null;
  }
  const host = normalizeHost(parsed.hostname);
  return host || null;
}

/**
 * Compute the registrable domain for a hostname, returning IP literals and
 * single-label hosts as-is, and preserving common two-label ccTLD SLDs.
 * @param {string} host
 * @returns {string | null}
 */
export function registrableDomain(host) {
  const h = normalizeHost(host);
  if (!h) return null;
  if (isIpLiteral(h)) return h;
  const labels = h.split(".").filter(Boolean);
  if (labels.length === 0) return null;
  if (labels.length <= 2) return labels.join(".");
  const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  if (TWO_LABEL_SLDS.has(lastTwo) && labels.length >= 3) {
    return labels.slice(-3).join(".");
  }
  return labels.slice(-2).join(".");
}

/**
 * Return curated companion domains for a registrable domain (excluding itself).
 * @param {string | null | undefined} hostOrDomain
 * @returns {string[]}
 */
export function getCompanionDomains(hostOrDomain) {
  const reg = registrableDomain(hostOrDomain || "");
  if (!reg) return [];
  const list = COMPANION_DOMAINS[reg];
  return Array.isArray(list) ? [...list] : [];
}

/**
 * Return true if the registrable domain is a common ad/analytics/telemetry tracker.
 * Used only as a default-selection heuristic so trackers are not auto-checked.
 * @param {string | null | undefined} hostOrDomain
 * @returns {boolean}
 */
export function isLikelyTracker(hostOrDomain) {
  const reg = registrableDomain(hostOrDomain || "");
  if (!reg) return false;
  return TRACKER_DOMAINS.has(reg);
}

/**
 * Find existing Exact/Suffix matchers in a routing profile's domain list
 * that correspond to the target domain/host.
 * @param {Array<Record<string, string>> | undefined} domains
 * @param {string} target
 * @param {boolean} exact
 * @returns {Array<Record<string, string>>}
 */
function findMatchingMatchers(domains, target, exact) {
  if (!Array.isArray(domains)) return [];
  const matchesTarget = (host) =>
    exact ? host === target : host === target || host.endsWith(`.${target}`);
  return domains.filter((entry) => {
    if (!entry || typeof entry !== "object") return false;
    if (typeof entry.Exact === "string" && matchesTarget(normalizeHost(entry.Exact))) {
      return true;
    }
    if (typeof entry.Suffix === "string" && matchesTarget(normalizeHost(entry.Suffix).replace(/^\.+/, ""))) {
      return true;
    }
    return false;
  });
}

/**
 * Check whether removing `domainsToRemove` still leaves `target` covered by
 * a broader rule (parent Suffix, Keyword, Regex, IP, GeoIP, or GeoSite).
 * @param {object} activeProfile
 * @param {string} target
 * @param {Array<Record<string, string>>} domainsToRemove
 * @param {"proxy" | "direct"} matchedOut
 * @returns {string | null}
 */
function findCoveringRuleAfterRemoval(activeProfile, target, domainsToRemove, matchedOut) {
  const removeKeys = new Set(domainsToRemove.map((d) => JSON.stringify(d)));
  const remainingDomains = (activeProfile.split?.domains || []).filter(
    (d) => !removeKeys.has(JSON.stringify(d))
  );
  const simulated = {
    ...activeProfile,
    split: {
      ...activeProfile.split,
      domains: remainingDomains,
    },
  };
  const rem = matchHostLocally(simulated, target);
  if (rem.rule && (rem.outbound === matchedOut || rem.outbound === "unknown")) {
    return rem.rule;
  }
  return null;
}

/**
 * Translate a "Via VPN" / "Direct" site action against the active routing profile.
 * Never emits routing.upsert (which is denied by the native host allowlist).
 * @param {object | null | undefined} activeProfile
 * @param {string} domainOrHost
 * @param {"proxy" | "direct"} desiredOutbound
 * @param {boolean} exact
 * @returns {object}
 */
export function computeSiteAction(activeProfile, domainOrHost, desiredOutbound, exact) {
  const target = normalizeHost(domainOrHost);
  if (!target) {
    throw new Error("Invalid domain or host");
  }
  if (desiredOutbound !== "proxy" && desiredOutbound !== "direct") {
    throw new Error(`Invalid desiredOutbound: ${desiredOutbound}`);
  }
  const matcher = exact ? { Exact: target } : { Suffix: target };

  if (!activeProfile) {
    return {
      kind: "needs_profile",
      reason: "no_active_profile",
      matcher,
    };
  }

  const mode = activeProfile.split?.mode ?? "Off";
  if (mode === "Off") {
    return {
      kind: "needs_profile_mode",
      id: activeProfile.id,
      name: activeProfile.name,
      reason: "mode_off",
      matcher,
    };
  }

  if (mode !== "Exclude" && mode !== "Include") {
    return {
      kind: "needs_profile_mode",
      id: activeProfile.id,
      name: activeProfile.name,
      reason: "unsupported_mode",
      matcher,
    };
  }

  const existing = findMatchingMatchers(activeProfile.split?.domains, target, Boolean(exact));
  const domainsToRemove = existing.length > 0 ? existing : [matcher];
  const isAdd =
    (mode === "Exclude" && desiredOutbound === "direct") ||
    (mode === "Include" && desiredOutbound === "proxy");

  if (isAdd) {
    return { kind: "add", id: activeProfile.id, domains: [matcher] };
  }

  const matchedOut = mode === "Exclude" ? "direct" : "proxy";
  const action = { kind: "remove", id: activeProfile.id, domains: domainsToRemove };
  if (existing.length === 0) {
    const coveredBy = findCoveringRuleAfterRemoval(activeProfile, target, domainsToRemove, matchedOut);
    if (coveredBy) {
      action.coveredBy = coveredBy;
    }
  }
  return action;
}

/**
 * Plan a deduplicated batch routing edit across multiple selected domains/hosts.
 * Skips targets already routed to `desiredOutbound` and reports covering rules.
 * @param {object | null | undefined} activeProfile
 * @param {Array<{ target: string, exact?: boolean }>} selections
 * @param {"proxy" | "direct"} desiredOutbound
 * @returns {object}
 */
export function planBatchRouteActions(activeProfile, selections, desiredOutbound) {
  if (!activeProfile) {
    return { ok: false, action: { kind: "needs_profile", reason: "no_active_profile" } };
  }
  const mode = activeProfile.split?.mode ?? "Off";
  if (mode !== "Exclude" && mode !== "Include") {
    return {
      ok: false,
      action: {
        kind: "needs_profile_mode",
        id: activeProfile.id,
        name: activeProfile.name,
        reason: mode === "Off" ? "mode_off" : "unsupported_mode",
      },
    };
  }

  const addMap = new Map();
  const removeMap = new Map();
  const alreadySatisfied = [];
  const blocked = [];

  for (const item of selections || []) {
    const target = normalizeHost(item?.target || "");
    if (!target) continue;
    const exact = Boolean(item?.exact);

    const current = matchHostLocally(activeProfile, target);
    if (current.outbound === desiredOutbound) {
      alreadySatisfied.push(target);
      continue;
    }

    const action = computeSiteAction(activeProfile, target, desiredOutbound, exact);
    if (action.kind === "remove" && action.coveredBy) {
      blocked.push({ target, rule: action.coveredBy });
      continue;
    }
    const bucket = action.kind === "add" ? addMap : removeMap;
    for (const d of action.domains || []) {
      const key = JSON.stringify(d);
      if (!bucket.has(key)) bucket.set(key, d);
    }
  }

  return {
    ok: true,
    id: activeProfile.id,
    mode,
    toAdd: Array.from(addMap.values()),
    toRemove: Array.from(removeMap.values()),
    alreadySatisfied,
    blocked,
  };
}

/**
 * Return true if text looks like a supported proxy/VPN share link.
 * @param {string | null | undefined} text
 * @returns {boolean}
 */
export function isShareLink(text) {
  if (typeof text !== "string") return false;
  const trimmed = text.trim();
  if (!trimmed || /\s/.test(trimmed)) return false;
  const lower = trimmed.toLowerCase();
  return SHARE_SCHEMES.some((scheme) => {
    const prefix = `${scheme}://`;
    return lower.startsWith(prefix) && trimmed.length > prefix.length;
  });
}

/**
 * Return true if text is a valid https:// URL.
 * @param {string | null | undefined} text
 * @returns {boolean}
 */
export function isHttpsUrl(text) {
  if (typeof text !== "string") return false;
  const trimmed = text.trim();
  if (!trimmed || /\s/.test(trimmed)) return false;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === "https:" && parsed.hostname.length > 0;
  } catch {
    return false;
  }
}

/**
 * Format bytes per second into a compact human-readable rate.
 * @param {number | null | undefined} bps
 * @returns {string}
 */
export function formatBytesPerSec(bps) {
  const n = typeof bps === "number" && Number.isFinite(bps) && bps >= 0 ? bps : 0;
  if (n < 1024) return `${Math.round(n)} B/s`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB/s`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB/s`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB/s`;
}

/**
 * Evaluate how `host` routes under `activeProfile` using local split-tunnel rules
 * (mirrors `xsecure_core::split_tunnel::match_host`).
 * @param {object | null | undefined} activeProfile
 * @param {string | null | undefined} host
 * @returns {{ outbound: "proxy" | "direct" | "unknown", rule: string | null }}
 */
export function matchHostLocally(activeProfile, host) {
  const norm = normalizeHost(host);
  if (!norm) return { outbound: "unknown", rule: null };
  const mode = activeProfile?.split?.mode ?? "Off";
  if (!activeProfile || mode === "Off") {
    return { outbound: "proxy", rule: null };
  }
  if (mode !== "Exclude" && mode !== "Include") {
    return { outbound: "unknown", rule: null };
  }
  const [matchedOut, defaultOut] = mode === "Exclude" ? ["direct", "proxy"] : ["proxy", "direct"];

  if (isIpLiteral(norm)) {
    const ips = Array.isArray(activeProfile.split?.ips) ? activeProfile.split.ips : [];
    for (const cidr of ips) {
      if (ipInCidr(norm, cidr)) {
        return { outbound: matchedOut, rule: `ip:${cidr}` };
      }
    }
  }

  let firstRegex = null;
  const domains = Array.isArray(activeProfile.split?.domains) ? activeProfile.split.domains : [];
  for (const d of domains) {
    if (!d || typeof d !== "object") continue;
    if (typeof d.Exact === "string") {
      const v = normalizeHost(d.Exact);
      if (v && norm === v) return { outbound: matchedOut, rule: `exact:${d.Exact}` };
    } else if (typeof d.Suffix === "string") {
      const v = normalizeHost(d.Suffix).replace(/^\.+/, "");
      if (v && (norm === v || norm.endsWith(`.${v}`))) {
        return { outbound: matchedOut, rule: `suffix:${d.Suffix}` };
      }
    } else if (typeof d.Keyword === "string") {
      const v = d.Keyword.trim().toLowerCase();
      if (v && norm.includes(v)) return { outbound: matchedOut, rule: `keyword:${d.Keyword}` };
    } else if (typeof d.Regex === "string" && firstRegex === null) {
      firstRegex = d.Regex;
    }
  }

  if (firstRegex !== null) {
    return { outbound: "unknown", rule: `regex:${firstRegex}` };
  }

  const geoip = (Array.isArray(activeProfile.split?.geoip) ? activeProfile.split.geoip : []).filter(
    (g) => g !== "private"
  );
  const geosite = Array.isArray(activeProfile.split?.geosite) ? activeProfile.split.geosite : [];
  if (geoip.length > 0 || geosite.length > 0) {
    const parts = [
      ...geoip.map((g) => `geoip:${g}`),
      ...geosite.map((g) => `geosite:${g}`),
    ];
    return { outbound: "unknown", rule: parts.join(",") };
  }

  if (isIpLiteral(norm) && isPrivateIp(norm)) {
    return { outbound: "direct", rule: "private" };
  }

  return { outbound: defaultOut, rule: null };
}

/**
 * Return true if a `webRequest.onErrorOccurred` error/URL represents benign or
 * ad-blocker/internal browser behavior rather than a network/routing failure.
 * @param {string | null | undefined} error
 * @param {string | null | undefined} url
 * @returns {boolean}
 */
export function isBenignWebRequestError(error, url) {
  const err = typeof error === "string" ? error : "";
  const u = typeof url === "string" ? url : "";
  if (err === "net::ERR_INCOMPLETE_CHUNKED_ENCODING") return true;
  if (err.includes("BLOCKED")) return true;
  if (err.startsWith("net::ERR_FILE_")) return true;
  if (err.startsWith("NS_ERROR_ABORT")) return true;
  if (
    u.startsWith("file:") ||
    u.startsWith("chrome") ||
    u.startsWith("about:") ||
    u.startsWith("moz-") ||
    u.includes("://127.0.0.1")
  ) {
    return true;
  }
  return false;
}

/**
 * Build a stable storage key for per-site extension rule memory.
 * @param {string} profileId
 * @param {string} site
 * @returns {string}
 */
export function siteHistoryKey(profileId, site) {
  return `${profileId || ""}::${normalizeHost(site)}`;
}

/**
 * Merge newly added/removed domain matchers into an existing per-site rule record.
 * Cancels out inverse operations; returns `null` if no net changes remain.
 * @param {object | null | undefined} existing
 * @param {{ site: string, profileId: string, profileMode?: string, desiredOutbound?: string, added?: Array, removed?: Array, now?: number }} update
 * @returns {object | null}
 */
export function mergeSiteRuleHistory(existing, update) {
  const addedMap = new Map();
  const removedMap = new Map();

  for (const d of existing?.added || []) {
    addedMap.set(JSON.stringify(d), d);
  }
  for (const d of existing?.removed || []) {
    removedMap.set(JSON.stringify(d), d);
  }

  for (const d of update.added || []) {
    const key = JSON.stringify(d);
    if (removedMap.has(key)) {
      removedMap.delete(key);
    } else {
      addedMap.set(key, d);
    }
  }

  for (const d of update.removed || []) {
    const key = JSON.stringify(d);
    if (addedMap.has(key)) {
      addedMap.delete(key);
    } else {
      removedMap.set(key, d);
    }
  }

  if (addedMap.size === 0 && removedMap.size === 0) {
    return null;
  }

  return {
    site: normalizeHost(update.site || existing?.site || ""),
    profileId: update.profileId || existing?.profileId || "",
    profileMode: update.profileMode || existing?.profileMode || "",
    lastOutbound: update.desiredOutbound || existing?.lastOutbound || "",
    added: Array.from(addedMap.values()),
    removed: Array.from(removedMap.values()),
    updatedAt: update.now ?? Date.now(),
  };
}

/**
 * Prune oldest entries from `siteRuleHistory` when exceeding `maxEntries`.
 * @param {Record<string, object>} historyObj
 * @param {number} maxEntries
 * @returns {Record<string, object>}
 */
export function pruneSiteRuleHistory(historyObj, maxEntries = 200) {
  if (!historyObj || typeof historyObj !== "object") return {};
  const entries = Object.entries(historyObj).filter(([, v]) => v && typeof v === "object");
  if (entries.length <= maxEntries) {
    return Object.fromEntries(entries);
  }
  entries.sort((a, b) => (b[1].updatedAt || 0) - (a[1].updatedAt || 0));
  return Object.fromEntries(entries.slice(0, maxEntries));
}
