// SPDX-License-Identifier: MIT

import type { DomainMatch } from "./ipc-types";

/** Turns pasted text into split-tunnel rules. It never guesses: unclear input gets an error key. */

export type RuleValue = { kind: "domain"; domain: DomainMatch } | { kind: "ip"; ip: string };

export interface ParsedEntry {
  raw: string;
  rule?: RuleValue;
  /** Translation key; set when `rule` is not. */
  error?: string;
  /** True when "Include subdomains" decides between Suffix and Exact for this entry. */
  plainHost?: boolean;
}

export interface PlannedEntry extends ParsedEntry {
  /** Already saved, or listed earlier in the same text. */
  duplicate: boolean;
}

const MAX_REGEX_CHARS = 1024;
const SCHEME = /^[a-z][a-z0-9+.-]*:\/\//i;
const PREFIX = /^(exact|suffix|keyword|regex):/i;

function isIpv4(s: string): boolean {
  const parts = s.split(".");
  // No leading zeros: the service rejects them.
  return parts.length === 4 && parts.every((p) => /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/.test(p));
}

function isIpv6(s: string): boolean {
  const halves = s.split("::");
  if (halves.length > 2) return false;
  const groups = halves.map((h) => (h ? h.split(":") : []));
  const all = groups.flat();
  let count = all.length;
  // A dotted IPv4 tail is allowed only at the very end and takes two groups.
  if (all.length && all[all.length - 1].includes(".") && s.endsWith(all[all.length - 1])) {
    if (!isIpv4(all.pop()!)) return false;
    count += 1;
  }
  if (!all.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) return false;
  return halves.length === 2 ? count <= 7 : count === 8;
}

export function isIpOrCidr(s: string): boolean {
  const slash = s.indexOf("/");
  const addr = slash < 0 ? s : s.slice(0, slash);
  const v4 = isIpv4(addr);
  if (!v4 && !isIpv6(addr)) return false;
  if (slash < 0) return true;
  const prefix = s.slice(slash + 1);
  return /^\d+$/.test(prefix) && Number(prefix) <= (v4 ? 32 : 128);
}

const validPort = (p: string) => /^\d{1,5}$/.test(p) && Number(p) <= 65535;

type Result = Omit<ParsedEntry, "raw">;
const fail = (error: string): Result => ({ error });
const ipRule = (ip: string): Result => ({ rule: { kind: "ip", ip } });

/** Lowercase ASCII (punycode) form of a host name without wildcard or trailing dot, else null. */
function asciiName(name: string): string | null {
  // The length guard keeps a pasted blob from reaching the URL parser.
  if (!name || name.length > 1000 || /[\s/\\?#@:%[\]<>^|"'`{}()=&+,;!$*~]/.test(name)) return null;
  let host = name;
  // eslint-disable-next-line no-control-regex
  if (/[^\x00-\x7f]/.test(name)) {
    try {
      host = new URL(`http://${name}`).hostname;
    } catch {
      return null;
    }
  }
  host = host.toLowerCase().replace(/\.$/, "");
  const labels = host.split(".");
  const ok =
    host.length <= 253 && labels.every((l) => /^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/.test(l));
  // A numeric last label is a mistyped address, never a domain.
  if (!ok || /^(\d+|0x[0-9a-f]*)$/.test(labels[labels.length - 1])) return null;
  return host;
}

function parseHost(input: string, includeSubdomains: boolean): Result {
  const wildcard = /^(\*\.|\.)/.exec(input)?.[0] ?? "";
  const name = input.slice(wildcard.length).replace(/[.。]$/, "");
  const host = asciiName(name);
  if (!host) return fail(/^[\d.]+$/.test(name) ? "split_err_ip" : "split_err_host");
  if (wildcard) return { rule: { kind: "domain", domain: { Suffix: host } } };
  if (!host.includes(".")) return { rule: { kind: "domain", domain: { Exact: host } } };
  return {
    rule: { kind: "domain", domain: includeSubdomains ? { Suffix: host } : { Exact: host } },
    plainHost: true,
  };
}

/** An address, or a host name, each optionally with a port. */
function parseAddress(token: string, includeSubdomains: boolean): Result {
  if (token.startsWith("[")) {
    const m = /^\[([^\]]*)\](?::(\d+))?$/.exec(token);
    return m && isIpv6(m[1]) && (m[2] === undefined || validPort(m[2])) ? ipRule(m[1]) : fail("split_err_ip");
  }
  if (isIpOrCidr(token)) return ipRule(token);
  const colons = token.split(":").length - 1;
  if (colons > 1) return fail("split_err_ip");
  let host = token;
  if (colons === 1) {
    const [h, port] = token.split(":");
    if (!validPort(port)) return fail("split_err_host");
    if (isIpv4(h)) return ipRule(h);
    host = h;
  }
  if (/^[\d.]+(\/.*)?$/.test(host)) return fail("split_err_ip");
  return parseHost(host, includeSubdomains);
}

/** Only the host of a URL is kept: never credentials, path or query. */
function parseUrl(url: string, includeSubdomains: boolean): Result {
  const authority = url.replace(SCHEME, "").split(/[/\\?#]/)[0];
  let host = authority.slice(authority.lastIndexOf("@") + 1);
  try {
    host = decodeURIComponent(host);
  } catch {
    return fail("split_err_host");
  }
  if (!host || host.includes("/")) return fail("split_err_host");
  return parseAddress(host, includeSubdomains);
}

function parseRegex(value: string): Result {
  if (!value) return fail("split_err_prefix");
  // The engine has no look-around or back-references, and allows inline flags JavaScript lacks.
  if ([...value].length > MAX_REGEX_CHARS || /\(\?<?[=!]|\\[1-9]/.test(value)) return fail("split_err_regex");
  try {
    new RegExp(value.replace(/\(\?[imsUux-]+\)/g, "").replace(/\(\?[imsUux-]+:/g, "(?:").replace(/\(\?P</g, "(?<"));
  } catch {
    return fail("split_err_regex");
  }
  return { rule: { kind: "domain", domain: { Regex: value } } };
}

function parsePrefixed(prefix: string, value: string): Result {
  if (!value) return fail("split_err_prefix");
  if (prefix === "keyword") return { rule: { kind: "domain", domain: { Keyword: value } } };
  const wildcard = /^(\*\.|\.)/.exec(value)?.[0] ?? "";
  if (prefix === "exact" && wildcard) return fail("split_err_exact_dot");
  const host = asciiName(value.slice(wildcard.length).replace(/\.$/, ""));
  if (!host) return fail("split_err_host");
  return { rule: { kind: "domain", domain: prefix === "exact" ? { Exact: host } : { Suffix: host } } };
}

function parseToken(token: string, includeSubdomains: boolean): Result {
  if (SCHEME.test(token)) return parseUrl(token, includeSubdomains);
  const slash = token.indexOf("/");
  if (slash >= 0 && !isIpOrCidr(token)) {
    const head = token.slice(0, slash);
    if (isIpv4(head) || head.includes(":")) return fail("split_err_ip");
    if (/^[\d.]+$/.test(head)) return fail("split_err_ip");
    // A lone trailing slash is harmless; a path without a scheme is ambiguous.
    return slash === token.length - 1 ? parseAddress(head, includeSubdomains) : fail("split_err_path");
  }
  return parseAddress(token, includeSubdomains);
}

/** Splits one whitespace-free chunk at commas, leaving commas inside a URL alone. */
function splitCommas(chunk: string): Array<{ text: string; at: number }> {
  const url = chunk.search(/[a-z][a-z0-9+.-]{0,30}:\/\//i);
  const head = url < 0 ? chunk : chunk.slice(0, url);
  const pieces = head.split(/[,،]/);
  if (url >= 0) {
    const tail = chunk.slice(url).split(/[,،](?=[a-z][a-z0-9+.-]{0,30}:\/\/)/i);
    // Text glued to the front of a URL without a comma stays with it, and fails there.
    const glued = pieces.pop()!;
    tail[0] = glued + tail[0];
    pieces.push(...tail);
  }
  let at = 0;
  return pieces.map((text) => {
    const piece = { text, at };
    at += text.length + 1;
    return piece;
  });
}

export function parseRules(input: string, includeSubdomains = true): ParsedEntry[] {
  const out: ParsedEntry[] = [];
  for (const line of input.split(/\r\n|\r|\n/)) {
    let pending = "";
    chunks: for (const chunk of line.matchAll(/\S+/g)) {
      for (const { text, at } of splitCommas(chunk[0])) {
        if (!text) continue;
        const prefix = pending || (PREFIX.exec(text)?.[1].toLowerCase() ?? "");
        const value = pending ? text : text.slice(prefix ? prefix.length + 1 : 0);
        if (prefix === "regex") {
          // A pattern may hold commas and spaces, so it takes the rest of its line.
          const rest = line.slice(chunk.index + at + (pending ? 0 : 6)).trim();
          out.push({ raw: `regex:${rest}`, ...parseRegex(rest) });
          pending = "";
          break chunks;
        }
        if (prefix && !value) {
          pending = prefix;
          continue;
        }
        if (prefix) out.push({ raw: `${prefix}:${value}`, ...parsePrefixed(prefix, value) });
        else out.push({ raw: text, ...parseToken(text, includeSubdomains) });
        pending = "";
      }
    }
    if (pending) out.push({ raw: `${pending}:`, error: "split_err_prefix" });
  }
  return out;
}

export function domainKey(d: DomainMatch): string {
  const [type, value] = Object.entries(d)[0] as [string, string];
  let v = value.trim().toLowerCase();
  if (type === "Suffix") v = v.replace(/^\./, "");
  if (type === "Suffix" || type === "Exact") v = v.replace(/\.$/, "");
  return `${type}:${v}`;
}

export const ipKey = (ip: string) => ip.trim().toLowerCase();

/** Marks the entries that are already saved or repeated. */
export function planRules(
  entries: ParsedEntry[],
  saved: { domains: DomainMatch[]; ips: string[] }
): PlannedEntry[] {
  const domains = new Set(saved.domains.map(domainKey));
  const ips = new Set(saved.ips.map(ipKey));
  return entries.map((e) => {
    if (!e.rule) return { ...e, duplicate: false };
    const [set, key] =
      e.rule.kind === "ip" ? [ips, ipKey(e.rule.ip)] : [domains, domainKey(e.rule.domain)];
    const duplicate = set.has(key);
    set.add(key);
    return { ...e, duplicate };
  });
}
