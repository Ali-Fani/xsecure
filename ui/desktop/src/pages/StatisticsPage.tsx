// SPDX-License-Identifier: MIT

import { useMemo, useState } from "react";
import { ArrowDown, ArrowUp, BarChart3, Clock, RotateCcw, Server } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { useApp } from "@/state/app-state";
import { useI18n } from "@/i18n";
import { formatBytes, formatDuration, formatTemplate } from "@/lib/format";

export function StatisticsPage() {
  const { t } = useI18n();
  const { usage, resetUsage } = useApp();
  const [range, setRange] = useState<7 | 30>(7);

  const chartDays = useMemo(() => {
    const daily = usage?.daily ?? [];
    return daily.slice(-range);
  }, [range, usage?.daily]);

  const maxDayTotal = useMemo(() => {
    let m = 1;
    for (const d of chartDays) {
      m = Math.max(m, d.up_bytes + d.down_bytes);
    }
    return m;
  }, [chartDays]);

  const sortedProfiles = useMemo(() => {
    return [...(usage?.by_profile ?? [])].sort(
      (a, b) => b.up_bytes + b.down_bytes - (a.up_bytes + a.down_bytes)
    );
  }, [usage?.by_profile]);

  const sessionTotal = (usage?.session_up_bytes ?? 0) + (usage?.session_down_bytes ?? 0);
  const allTimeTotal = (usage?.all_time_up_bytes ?? 0) + (usage?.all_time_down_bytes ?? 0);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight">{t("stats_title")}</h1>
          <p className="text-sm text-muted-foreground">{t("stats_subtitle")}</p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void resetUsage("session")}>
            <RotateCcw className="h-3.5 w-3.5" />
            {t("stats_reset_session")}
          </Button>
          <AlertDialog>
            <AlertDialogTrigger asChild>
              <Button variant="destructive" size="sm" data-testid="stats-reset-all-trigger">
                <RotateCcw className="h-3.5 w-3.5" />
                {t("stats_reset_all")}
              </Button>
            </AlertDialogTrigger>
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle>{t("stats_reset_title")}</AlertDialogTitle>
                <AlertDialogDescription>{t("stats_reset_desc")}</AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel>{t("btn_cancel")}</AlertDialogCancel>
                <AlertDialogAction
                  data-testid="stats-reset-all-confirm"
                  onClick={() => void resetUsage("all_time")}
                >
                  {t("stats_reset_confirm")}
                </AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>
        </div>
      </div>

      {/* Session & All-Time Cards */}
      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base">{t("stats_session")}</CardTitle>
            <CardDescription className="flex items-center gap-1.5">
              <Clock className="h-3.5 w-3.5" />
              {t("stats_duration")}: {formatDuration(usage?.session_duration_secs ?? 0)}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <p className="text-3xl font-bold tabular-nums" data-testid="stats-session-total">
              {formatBytes(sessionTotal)}
            </p>
            <div className="flex items-center gap-4 text-sm text-muted-foreground tabular-nums">
              <span className="inline-flex items-center gap-1">
                <ArrowDown className="h-4 w-4 text-vpn" />
                {t("home_download")}: {formatBytes(usage?.session_down_bytes ?? 0)}
              </span>
              <span className="inline-flex items-center gap-1">
                <ArrowUp className="h-4 w-4 text-direct" />
                {t("home_upload")}: {formatBytes(usage?.session_up_bytes ?? 0)}
              </span>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between">
              <CardTitle className="text-base">{t("stats_all_time")}</CardTitle>
              <Badge variant="secondary" className="tabular-nums">
                {formatTemplate(t("stats_total_sessions"), usage?.total_sessions ?? 0)}
              </Badge>
            </div>
            <CardDescription className="flex items-center gap-1.5">
              <Clock className="h-3.5 w-3.5" />
              {t("stats_duration")}: {formatDuration(usage?.all_time_duration_secs ?? 0)}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <p className="text-3xl font-bold tabular-nums" data-testid="stats-all-time-total">
              {formatBytes(allTimeTotal)}
            </p>
            <div className="flex items-center gap-4 text-sm text-muted-foreground tabular-nums">
              <span className="inline-flex items-center gap-1">
                <ArrowDown className="h-4 w-4 text-vpn" />
                {t("home_download")}: {formatBytes(usage?.all_time_down_bytes ?? 0)}
              </span>
              <span className="inline-flex items-center gap-1">
                <ArrowUp className="h-4 w-4 text-direct" />
                {t("home_upload")}: {formatBytes(usage?.all_time_up_bytes ?? 0)}
              </span>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* 7d / 30d Stacked SVG Bar Chart */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <BarChart3 className="h-4 w-4 text-primary" />
              <CardTitle className="text-base">{t("stats_daily_chart")}</CardTitle>
            </div>
            <div className="flex items-center gap-1.5">
              <Button
                size="sm"
                variant={range === 7 ? "default" : "outline"}
                onClick={() => setRange(7)}
              >
                {t("stats_range_7d")}
              </Button>
              <Button
                size="sm"
                variant={range === 30 ? "default" : "outline"}
                onClick={() => setRange(30)}
              >
                {t("stats_range_30d")}
              </Button>
            </div>
          </div>
          <div className="flex items-center gap-4 text-xs text-muted-foreground pt-1">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-sm bg-vpn" />
              {t("home_download")}
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-sm bg-direct" />
              {t("home_upload")}
            </span>
          </div>
        </CardHeader>
        <CardContent>
          {chartDays.length === 0 ? (
            <p className="py-10 text-center text-sm text-muted-foreground">
              {t("stats_empty_chart")}
            </p>
          ) : (
            <div className="w-full overflow-x-auto">
              <svg
                role="img"
                aria-label={t("stats_daily_chart")}
                viewBox="0 0 640 220"
                className="w-full h-56"
              >
                {/* Horizontal gridlines */}
                {[0, 0.25, 0.5, 0.75, 1].map((f) => {
                  const y = 180 - f * 155;
                  return (
                    <g key={f}>
                      <line
                        x1="48"
                        x2="630"
                        y1={y}
                        y2={y}
                        stroke="currentColor"
                        strokeOpacity={0.1}
                        strokeWidth={1}
                      />
                      {(f === 0.5 || f === 1) && (
                        <text
                          x="42"
                          y={y + 4}
                          textAnchor="end"
                          fill="currentColor"
                          fillOpacity={0.5}
                          fontSize="10"
                        >
                          {formatBytes(maxDayTotal * f)}
                        </text>
                      )}
                    </g>
                  );
                })}

                {chartDays.map((day, idx) => {
                  const chartWidth = 576;
                  const slot = chartWidth / chartDays.length;
                  const barW = Math.max(6, Math.min(34, slot * 0.68));
                  const x = 52 + idx * slot + (slot - barW) / 2;
                  const downH = (day.down_bytes / maxDayTotal) * 155;
                  const upH = (day.up_bytes / maxDayTotal) * 155;
                  const downY = 180 - downH;
                  const upY = downY - upH;
                  const showLabel =
                    chartDays.length <= 10 || idx % 5 === 0 || idx === chartDays.length - 1;

                  return (
                    <g key={day.date}>
                      <title>{`${day.date} — ↓ ${formatBytes(day.down_bytes)} / ↑ ${formatBytes(day.up_bytes)}`}</title>
                      <rect
                        x={x}
                        y={downY}
                        width={barW}
                        height={Math.max(0, downH)}
                        rx={3}
                        fill="var(--vpn)"
                      />
                      <rect
                        x={x}
                        y={upY}
                        width={barW}
                        height={Math.max(0, upH)}
                        rx={3}
                        fill="var(--direct)"
                      />
                      {showLabel && (
                        <text
                          x={x + barW / 2}
                          y={202}
                          textAnchor="middle"
                          fill="currentColor"
                          fillOpacity={0.55}
                          fontSize="10"
                        >
                          {day.date.slice(5)}
                        </text>
                      )}
                    </g>
                  );
                })}
              </svg>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Per-Server Usage Breakdown */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex items-center gap-2">
            <Server className="h-4 w-4 text-primary" />
            <CardTitle className="text-base">{t("stats_per_server")}</CardTitle>
          </div>
        </CardHeader>
        <CardContent>
          {sortedProfiles.length === 0 ? (
            <p className="py-8 text-center text-sm text-muted-foreground">
              {t("stats_empty_servers")}
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b text-xs text-muted-foreground">
                    <th className="pb-2 pe-3 text-start font-medium">{t("stats_col_server")}</th>
                    <th className="pb-2 px-3 text-end font-medium">{t("stats_col_download")}</th>
                    <th className="pb-2 px-3 text-end font-medium">{t("stats_col_upload")}</th>
                    <th className="pb-2 px-3 text-end font-medium">{t("stats_col_total")}</th>
                    <th className="pb-2 ps-3 text-end font-medium">{t("stats_col_duration")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y">
                  {sortedProfiles.map((p) => (
                    <tr key={p.profile_id} className="hover:bg-muted/40">
                      <td className="py-2.5 pe-3 font-medium">{p.name}</td>
                      <td className="py-2.5 px-3 text-end tabular-nums text-vpn">
                        {formatBytes(p.down_bytes)}
                      </td>
                      <td className="py-2.5 px-3 text-end tabular-nums text-direct">
                        {formatBytes(p.up_bytes)}
                      </td>
                      <td className="py-2.5 px-3 text-end tabular-nums font-semibold">
                        {formatBytes(p.down_bytes + p.up_bytes)}
                      </td>
                      <td className="py-2.5 ps-3 text-end tabular-nums text-muted-foreground">
                        {formatDuration(p.duration_secs)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
