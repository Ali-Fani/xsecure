// SPDX-License-Identifier: MIT

import type { AppMatch, AppRoute, DomainMatch, RouteTarget, SplitMode, SplitTunnel } from "./ipc-types";

export interface AppPreset {
  id: string;
  label: string;
  exeName: string;
  defaultTarget: RouteTarget;
}

export const APP_PRESETS: AppPreset[] = [
  { id: "discord", label: "Discord", exeName: "Discord.exe", defaultTarget: "Proxy" },
  { id: "telegram", label: "Telegram", exeName: "Telegram.exe", defaultTarget: "Proxy" },
  { id: "chrome", label: "Chrome", exeName: "chrome.exe", defaultTarget: "Proxy" },
  { id: "steam", label: "Steam", exeName: "steam.exe", defaultTarget: "Direct" },
];

export function matcherValue(m: AppMatch): string {
  return "Name" in m ? m.Name : m.Path;
}

export function isExactPathMatcher(m: AppMatch): boolean {
  return "Path" in m;
}

export function extractBaseName(pathOrName: string): string {
  const parts = pathOrName.split(/[\\/]/);
  return parts[parts.length - 1] || pathOrName;
}

export function matcherKey(m: AppMatch): string {
  return extractBaseName(matcherValue(m)).toLowerCase();
}

export function defaultRouteForMode(mode: SplitMode): RouteTarget {
  return mode === "Include" ? "Direct" : "Proxy";
}

export function modeForDefaultRoute(target: RouteTarget): SplitMode {
  return target === "Direct" ? "Include" : "Exclude";
}

/**
 * Normalizes a SplitTunnel so the visual canvas always operates on `app_routes`,
 * seamlessly migrating legacy `apps` entries when `app_routes` is empty/missing.
 */
export function normalizeAppRoutes(split: SplitTunnel): AppRoute[] {
  const result: AppRoute[] = [];
  const seen = new Set<string>();
  for (const r of split.app_routes ?? []) {
    const k = matcherKey(r.matcher);
    if (!seen.has(k)) {
      seen.add(k);
      result.push(r);
    }
  }
  const legacyTarget: RouteTarget = split.mode === "Include" ? "Proxy" : "Direct";
  for (const m of split.apps ?? []) {
    const k = matcherKey(m);
    if (!seen.has(k)) {
      seen.add(k);
      result.push({ matcher: m, target: legacyTarget });
    }
  }
  return result;
}

/**
 * Projects `app_routes` back onto both `app_routes` and legacy `apps` so older
 * rule consumers and the new `app_routes`-aware sing-box builder stay aligned.
 */
export function withAppRoutes(split: SplitTunnel, routes: AppRoute[]): SplitTunnel {
  const legacyTarget: RouteTarget = split.mode === "Include" ? "Proxy" : "Direct";
  const legacyApps = routes
    .filter((r) => r.target === legacyTarget)
    .map((r) => r.matcher);
  return {
    ...split,
    app_routes: routes,
    apps: legacyApps,
  };
}

export function togglePresetRoute(
  routes: AppRoute[],
  preset: AppPreset
): AppRoute[] {
  const key = preset.exeName.toLowerCase();
  const exists = routes.some((r) => matcherKey(r.matcher) === key);
  if (exists) {
    return routes.filter((r) => matcherKey(r.matcher) !== key);
  }
  return [
    ...routes,
    { matcher: { Name: preset.exeName }, target: preset.defaultTarget },
  ];
}

export function formatDomainMatch(d: DomainMatch): string {
  if ("Exact" in d) return `exact:${d.Exact}`;
  if ("Suffix" in d) return `suffix:${d.Suffix}`;
  if ("Keyword" in d) return `keyword:${d.Keyword}`;
  return `regex:${d.Regex}`;
}

export function parseDomainLine(line: string): DomainMatch | null {
  const t = line.trim();
  if (!t) return null;
  if (t.startsWith("exact:")) return { Exact: t.slice(6).trim() };
  if (t.startsWith("suffix:")) return { Suffix: t.slice(7).trim() };
  if (t.startsWith("keyword:")) return { Keyword: t.slice(8).trim() };
  if (t.startsWith("regex:")) return { Regex: t.slice(6).trim() };
  return { Exact: t };
}
