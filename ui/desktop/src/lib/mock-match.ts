// SPDX-License-Identifier: MIT

/**
 * The preview backend's route test over the standard lists and named groups. When rules overlap the
 * more specific one wins (exact > longer suffix > shorter suffix > keyword or regex; longest address
 * prefix), and an exact tie between different routes goes Direct.
 */

import type { DomainMatch, RouteMatchResult, RouteTarget, SplitTunnel } from "./ipc-types";

/** Larger wins, compared left to right. */
type Score = [kind: number, length: number];

const bare = (s: string) => s.trim().toLowerCase().replace(/^\.|\.$/g, "");

function domainScore(d: DomainMatch, host: string): Score | null {
  if ("Exact" in d) return host === bare(d.Exact) ? [3, 0] : null;
  if ("Suffix" in d) {
    const s = bare(d.Suffix);
    return host === s || host.endsWith(`.${s}`) ? [2, s.length] : null;
  }
  if ("Keyword" in d) return host.includes(d.Keyword.toLowerCase()) ? [1, 0] : null;
  try {
    return new RegExp(d.Regex, "i").test(host) ? [1, 0] : null;
  } catch {
    return null;
  }
}

/** The address as a string of bits, or null when `s` is not one. */
function bits(s: string): string | null {
  const bin = (n: number, width: number) => n.toString(2).padStart(width, "0");
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(s)) {
    const parts = s.split(".").map(Number);
    return parts.every((n) => n < 256) ? parts.map((n) => bin(n, 8)).join("") : null;
  }
  if (!s.includes(":") || !/^[0-9a-f:]+$/i.test(s)) return null;
  const [head, tail] = s.split("::").map((h) => (h ? h.split(":") : []));
  const groups = tail ? [...head, ...Array<string>(Math.max(0, 8 - head.length - tail.length)).fill("0"), ...tail] : head;
  return groups.length === 8 ? groups.map((g) => bin(parseInt(g, 16), 16)).join("") : null;
}

function ipScore(entry: string, host: string): Score | null {
  const [addr, prefix] = entry.split("/");
  const net = bits(addr);
  const ip = bits(host);
  if (!net || !ip || net.length !== ip.length) return null;
  const length = prefix === undefined ? net.length : Number(prefix);
  return ip.slice(0, length) === net.slice(0, length) ? [4, length] : null;
}

export function bestRule(split: SplitTunnel, host: string, standardOut: string): RouteMatchResult | null {
  const out = (t: RouteTarget) => (t === "Proxy" ? "proxy" : "direct");
  let best: { score: Score; result: RouteMatchResult } | null = null;
  const offer = (score: Score | null, result: RouteMatchResult) => {
    if (!score) return;
    const diff = best ? score[0] - best.score[0] || score[1] - best.score[1] : 1;
    if (diff > 0 || (diff === 0 && result.outbound === "direct" && best!.result.outbound !== "direct")) {
      best = { score, result };
    }
  };
  const lists = (domains: DomainMatch[], ips: string[], domainOut: string, ipOut: string, group?: string) => {
    const tag = group === undefined ? {} : { group };
    for (const d of domains) {
      const [type, value] = Object.entries(d)[0] as [string, string];
      offer(domainScore(d, host), { outbound: domainOut, rule: `${type.toLowerCase()}:${value}`, ...tag });
    }
    for (const ip of ips) offer(ipScore(ip, host), { outbound: ipOut, rule: `ip:${ip}`, ...tag });
  };

  const std = (key: "domains" | "ips") => {
    const g = split.rule_groups?.[key];
    return { on: g?.enabled !== false, out: g?.target ? out(g.target) : standardOut };
  };
  const domains = std("domains");
  const ips = std("ips");
  lists(domains.on ? split.domains : [], ips.on ? split.ips : [], domains.out, ips.out);
  for (const g of split.groups ?? []) {
    if (g.enabled !== false) lists(g.domains, g.ips, out(g.target), out(g.target), g.name);
  }
  return (best as { result: RouteMatchResult } | null)?.result ?? null;
}
