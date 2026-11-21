// SPDX-License-Identifier: MIT

const TWO_LABEL_SLDS = new Set([
  "co.uk",
  "org.uk",
  "ac.uk",
  "gov.uk",
  "com.au",
  "net.au",
  "org.au",
  "co.jp",
  "ne.jp",
  "or.jp",
  "ac.ir",
  "co.ir",
  "org.ir",
  "net.ir",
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
 * Normalize a hostname by trimming whitespace, stripping IPv6 brackets,
 * removing trailing dots, and lowercasing.
 * @param {string} host
 * @returns {string}
 */
export function normalizeHost(host) {
  if (typeof host !== "string") return "";
  let h = host.trim().toLowerCase();
  if (h.startsWith("[") && h.endsWith("]")) {
    h = h.slice(1, -1);
  }
  while (h.endsWith(".")) {
    h = h.slice(0, -1);
  }
  return h;
}

/**
 * Return true if the normalized host is an IPv4 or IPv6 literal.
 * @param {string} host
 * @returns {boolean}
 */
export function isIpLiteral(host) {
  const h = normalizeHost(host);
  if (!h) return false;
  if (h.includes(":")) return true;
  const parts = h.split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => {
    if (!/^\d{1,3}$/.test(p)) return false;
    const n = Number(p);
    return n >= 0 && n <= 255;
  });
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
 * Find existing Exact/Suffix matchers in a routing profile's domain list
 * that correspond to the target domain/host.
 * @param {Array<Record<string, string>> | undefined} domains
 * @param {string} target
 * @returns {Array<Record<string, string>>}
 */
function findMatchingMatchers(domains, target) {
  if (!Array.isArray(domains)) return [];
  return domains.filter((entry) => {
    if (!entry || typeof entry !== "object") return false;
    if (typeof entry.Exact === "string" && normalizeHost(entry.Exact) === target) {
      return true;
    }
    if (typeof entry.Suffix === "string" && normalizeHost(entry.Suffix) === target) {
      return true;
    }
    return false;
  });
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

  const existing = findMatchingMatchers(activeProfile.split?.domains, target);
  const domainsToRemove = existing.length > 0 ? existing : [matcher];

  if (mode === "Exclude") {
    if (desiredOutbound === "proxy") {
      return { kind: "remove", id: activeProfile.id, domains: domainsToRemove };
    }
    return { kind: "add", id: activeProfile.id, domains: [matcher] };
  }

  if (mode === "Include") {
    if (desiredOutbound === "proxy") {
      return { kind: "add", id: activeProfile.id, domains: [matcher] };
    }
    return { kind: "remove", id: activeProfile.id, domains: domainsToRemove };
  }

  return {
    kind: "needs_profile_mode",
    id: activeProfile.id,
    name: activeProfile.name,
    reason: "unsupported_mode",
    matcher,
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
