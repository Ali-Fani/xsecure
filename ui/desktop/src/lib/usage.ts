// SPDX-License-Identifier: MIT

import type { AppUsage, DailyUsage, PathBytes } from "./ipc-types";

export type AppRange = "session" | "last_7d" | "last_30d" | "all_time";
export type PathFilter = "all" | "tunnel" | "direct";

export const tunnelBytes = (p: PathBytes) => p.tunnel_up + p.tunnel_down;
export const directBytes = (p: PathBytes) => p.direct_up + p.direct_down;

/** Traffic whose path was not observed. Never negative. */
export function unidentifiedBytes(total: number, paths: PathBytes): number {
  return Math.max(0, total - tunnelBytes(paths) - directBytes(paths));
}

export interface CalendarDay {
  date: string;
  usage: DailyUsage | null;
}

/** The last `count` UTC calendar days ending today, oldest first, including empty ones. */
export function calendarDays(daily: DailyUsage[], count: number, now = new Date()): CalendarDay[] {
  const byDate = new Map(daily.map((d) => [d.date, d]));
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  return Array.from({ length: count }, (_, i) => {
    const date = new Date(today - (count - 1 - i) * 86_400_000).toISOString().slice(0, 10);
    return { date, usage: byDate.get(date) ?? null };
  });
}

/** Round up to 1, 2 or 5 times a power of ten within the binary unit, for a clean axis. */
export function niceByteMax(max: number): number {
  if (max <= 0) return 1024;
  const unit = 1024 ** Math.max(0, Math.floor(Math.log(max) / Math.log(1024)));
  const v = max / unit;
  const step = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 1024].find((s) => s >= v) ?? 1024;
  return step * unit;
}

export interface AppRow {
  app: string;
  tunnel: number;
  direct: number;
  total: number;
  /** The amount the current path filter ranks and draws by. */
  shown: number;
}

export function appRows(apps: AppUsage[], range: AppRange, filter: PathFilter): AppRow[] {
  return apps
    .map((a) => {
      const tunnel = tunnelBytes(a[range]);
      const direct = directBytes(a[range]);
      const total = tunnel + direct;
      const shown = filter === "tunnel" ? tunnel : filter === "direct" ? direct : total;
      return { app: a.app, tunnel, direct, total, shown };
    })
    .filter((r) => r.shown > 0)
    .sort((a, b) => b.shown - a.shown || a.app.localeCompare(b.app));
}
