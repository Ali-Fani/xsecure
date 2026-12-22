// SPDX-License-Identifier: MIT

import { useMemo, useRef, useState } from "react";
import { BarChart3 } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Bytes, Segmented, SERIES_FILL, Swatch, type Segment, type SeriesKey } from "@/components/stats/parts";
import { useI18n } from "@/i18n";
import { formatBytes } from "@/lib/format";
import { Grow } from "@/lib/motion";
import type { DailyUsage } from "@/lib/ipc-types";
import {
  calendarDays,
  directBytes,
  niceByteMax,
  tunnelBytes,
  unidentifiedBytes,
  type CalendarDay,
} from "@/lib/usage";
import { cn } from "@/lib/utils";

type Metric = "paths" | "io";

function daySegments(day: CalendarDay, metric: Metric): Segment[] {
  const u = day.usage;
  if (!u) return [];
  if (metric === "io") {
    return [
      { series: "down", value: u.down_bytes },
      { series: "up", value: u.up_bytes },
    ];
  }
  const total = u.up_bytes + u.down_bytes;
  if (!u.paths) return [{ series: "unidentified", value: total }];
  return [
    { series: "tunnel", value: tunnelBytes(u.paths) },
    { series: "direct", value: directBytes(u.paths) },
    { series: "unidentified", value: unidentifiedBytes(total, u.paths) },
  ];
}

/** Older days carry no split at all (an all-zero `paths` on a day with traffic). */
function isNotSplit(u: DailyUsage): boolean {
  return !u.paths || tunnelBytes(u.paths) + directBytes(u.paths) === 0;
}

export function DailyChart({ daily, hasPaths }: { daily: DailyUsage[]; hasPaths: boolean }) {
  const { t, language, isRtl } = useI18n();
  const [range, setRange] = useState<7 | 30>(7);
  const [chosenMetric, setMetric] = useState<Metric>("paths");
  const [active, setActive] = useState<number | null>(null);
  const [tabStop, setTabStop] = useState<number | null>(null);
  const columns = useRef<(HTMLButtonElement | null)[]>([]);
  const metric: Metric = hasPaths ? chosenMetric : "io";

  const days = calendarDays(daily, range);
  const totals = days.map((d) => (d.usage ? d.usage.up_bytes + d.usage.down_bytes : 0));
  const max = niceByteMax(Math.max(0, ...totals));
  const empty = totals.every((v) => v === 0);
  const stop = Math.min(tabStop ?? range - 1, range - 1);

  const dateFormat = useMemo(
    () =>
      new Intl.DateTimeFormat(language === "fa" ? "fa-IR-u-nu-latn" : "en-US", {
        month: "short",
        day: "numeric",
        timeZone: "UTC",
      }),
    [language]
  );
  const dayName = (date: string) => dateFormat.format(new Date(`${date}T00:00:00Z`));

  const seriesLabel: Record<SeriesKey, string> = {
    tunnel: t("path_tunnel"),
    direct: t("path_direct"),
    unidentified: t("path_unidentified"),
    down: t("home_download"),
    up: t("home_upload"),
  };
  const legend: SeriesKey[] = metric === "paths" ? ["tunnel", "direct", "unidentified"] : ["down", "up"];

  /** Rows shown in the tooltip and read out for a day. */
  const describe = (day: CalendarDay): { series?: SeriesKey; label: string; value?: number }[] => {
    if (!day.usage) return [{ label: t("chart_no_traffic") }];
    const total = day.usage.up_bytes + day.usage.down_bytes;
    if (metric === "paths" && total > 0 && isNotSplit(day.usage)) {
      return [{ series: "unidentified", label: t("path_not_split"), value: total }];
    }
    return daySegments(day, metric)
      .filter((s) => s.series !== "unidentified" || s.value > 0)
      .map((s) => ({ series: s.series, label: seriesLabel[s.series], value: s.value }));
  };

  const onKey = (e: React.KeyboardEvent, i: number) => {
    const forward = isRtl ? "ArrowLeft" : "ArrowRight";
    const back = isRtl ? "ArrowRight" : "ArrowLeft";
    let next: number;
    if (e.key === forward) next = Math.min(range - 1, i + 1);
    else if (e.key === back) next = Math.max(0, i - 1);
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = range - 1;
    else return;
    e.preventDefault();
    setTabStop(next);
    columns.current[next]?.focus();
  };

  const tip = active != null && active < days.length ? days[active] : null;
  const tipPosition = (i: number): React.CSSProperties => {
    const center = ((i + 0.5) / range) * 100;
    if (center < 25) return { insetInlineStart: `${(i / range) * 100}%` };
    if (center > 75) return { insetInlineEnd: `${((range - i - 1) / range) * 100}%` };
    // Centered columns: both insets plus auto margins keep this direction-neutral.
    return {
      insetInlineStart: `${center - 25}%`,
      insetInlineEnd: `${75 - center}%`,
      marginInline: "auto",
    };
  };

  return (
    <Card>
      <CardHeader className="space-y-3 pb-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <BarChart3 className="h-4 w-4 text-primary" />
            <CardTitle className="text-base">{t("stats_daily_chart")}</CardTitle>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {hasPaths && (
              <Segmented<Metric>
                label={t("chart_metric")}
                value={metric}
                onChange={setMetric}
                options={[
                  { value: "paths", label: t("chart_by_path"), testId: "chart-metric-paths" },
                  { value: "io", label: t("chart_by_direction"), testId: "chart-metric-io" },
                ]}
              />
            )}
            <Segmented<7 | 30>
              label={t("chart_range")}
              value={range}
              onChange={(v) => {
                setRange(v);
                setActive(null);
                setTabStop(null);
              }}
              options={[
                { value: 7, label: t("stats_range_7d"), testId: "chart-range-7" },
                { value: 30, label: t("stats_range_30d"), testId: "chart-range-30" },
              ]}
            />
          </div>
        </div>
        <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground" data-testid="chart-legend">
          {legend.map((s) => (
            <li key={s} className="inline-flex items-center gap-1.5">
              <Swatch series={s} />
              {seriesLabel[s]}
            </li>
          ))}
        </ul>
      </CardHeader>
      <CardContent>
        <div className="grid grid-cols-[3.75rem_minmax(0,1fr)] gap-x-2">
          <div className="relative h-44 text-end text-[10px] text-muted-foreground" aria-hidden>
            {!empty &&
              [1, 0.5, 0].map((f) => (
                <bdi
                  key={f}
                  dir="ltr"
                  className="absolute end-0 -translate-y-1/2 tabular-nums"
                  style={{ top: `${(1 - f) * 100}%` }}
                >
                  {f === 0 ? "0" : formatBytes(max * f)}
                </bdi>
              ))}
          </div>

          <div className="relative h-44" onPointerLeave={() => setActive(null)}>
            <svg
              role="img"
              aria-label={t("stats_daily_chart")}
              className="absolute inset-0 h-full w-full overflow-visible text-border"
            >
              {["0%", "50%", "100%"].map((y) => (
                <line key={y} x1="0" x2="100%" y1={y} y2={y} stroke="currentColor" strokeWidth={1} />
              ))}
            </svg>
            <div className="absolute inset-0 flex">
              {days.map((day, i) => (
                <button
                  key={day.date}
                  ref={(el) => {
                    columns.current[i] = el;
                  }}
                  type="button"
                  data-testid="chart-day"
                  data-date={day.date}
                  tabIndex={i === stop ? 0 : -1}
                  aria-label={`${dayName(day.date)}: ${describe(day)
                    .map((r) => (r.value == null ? r.label : `${r.label} ${formatBytes(r.value)}`))
                    .join(", ")}`}
                  onPointerEnter={() => setActive(i)}
                  onFocus={() => {
                    setActive(i);
                    setTabStop(i);
                  }}
                  onBlur={() => setActive(null)}
                  onKeyDown={(e) => onKey(e, i)}
                  className={cn(
                    "flex h-full min-w-0 flex-1 cursor-default items-end justify-center rounded-sm px-px outline-none focus-visible:ring-2 focus-visible:ring-ring",
                    active === i && "bg-muted/60"
                  )}
                >
                  <Grow
                    as="span"
                    dimension="height"
                    from="0%"
                    value={`${(totals[i] / max) * 100}%`}
                    className="flex w-[70%] max-w-6 flex-col-reverse gap-0.5 overflow-hidden rounded-t-[4px]"
                    style={{ minHeight: totals[i] > 0 ? 3 : 0 }}
                  >
                    {daySegments(day, metric)
                      .filter((s) => s.value > 0)
                      .map((s) => (
                        <Grow
                          as="span"
                          dimension="flexGrow"
                          value={s.value}
                          key={s.series}
                          data-series={s.series}
                          className={cn("min-h-px w-full", SERIES_FILL[s.series])}
                          style={{ flexBasis: 0 }}
                        />
                      ))}
                  </Grow>
                </button>
              ))}
            </div>
            {empty && (
              <p className="pointer-events-none absolute inset-0 flex items-center justify-center px-4 text-center text-sm text-muted-foreground">
                {t("stats_empty_chart")}
              </p>
            )}
            {tip && (
              <div
                role="tooltip"
                data-testid="chart-tooltip"
                className="pointer-events-none absolute top-0 z-10 w-max rounded-lg border bg-popover px-3 py-2 text-xs text-popover-foreground shadow-md"
                style={tipPosition(active!)}
              >
                <p className="mb-1 font-semibold">{dayName(tip.date)}</p>
                {describe(tip).map((r) => (
                  <p key={r.label} className="flex items-center gap-1.5">
                    {r.series && <Swatch series={r.series} />}
                    <span className="text-muted-foreground">{r.label}</span>
                    {r.value != null && <Bytes value={r.value} className="ms-auto ps-3 font-semibold" />}
                  </p>
                ))}
              </div>
            )}
          </div>

          <span />
          <div className="mt-1.5 flex h-4 text-[10px] text-muted-foreground" aria-hidden>
            {days.map((day, i) => (
              <span key={day.date} className="relative min-w-0 flex-1">
                {(range === 7 || (range - 1 - i) % 6 === 0) && (
                  <span className="absolute start-1/2 -translate-x-1/2 whitespace-nowrap rtl:translate-x-1/2">
                    {dayName(day.date)}
                  </span>
                )}
              </span>
            ))}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
