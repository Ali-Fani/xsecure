// SPDX-License-Identifier: MIT

import { useRef, useState } from "react";
import { AppWindow, CircleHelp, Ellipsis, Info, Search, SearchX } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Bytes, Segmented, SplitBar, Swatch } from "@/components/stats/parts";
import { useI18n } from "@/i18n";
import { appLabel, OTHER_APPS, UNKNOWN_APP } from "@/lib/app-names";
import { formatTemplate } from "@/lib/format";
import { useFlip } from "@/lib/motion";
import type { AppUsage } from "@/lib/ipc-types";
import { appRows, type AppRange, type AppRow, type PathFilter } from "@/lib/usage";
import { cn } from "@/lib/utils";

const TOP = 8;
const COLUMNS = "grid grid-cols-[minmax(0,1fr)_4.75rem_4.75rem_5rem] items-center gap-x-2";

/**
 * Keeps the previous row order while `hold` is true, so live refreshes never move a row from
 * under the pointer. A change of `viewKey` (range, filter, search) always re-sorts.
 */
function useStableOrder(rows: AppRow[], viewKey: string, hold: boolean): AppRow[] {
  const previous = useRef<{ key: string; order: string[] }>({ key: "", order: [] });
  let result = rows;
  if (hold && previous.current.key === viewKey) {
    const rank = new Map(previous.current.order.map((app, i) => [app, i]));
    result = [...rows].sort(
      (a, b) => (rank.get(a.app) ?? rank.size) - (rank.get(b.app) ?? rank.size)
    );
  }
  previous.current = { key: viewKey, order: result.map((r) => r.app) };
  return result;
}

function AppTile({ app, name }: { app: string; name: string }) {
  return (
    <span
      aria-hidden
      className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-muted text-sm font-semibold"
    >
      {app === UNKNOWN_APP ? (
        <CircleHelp className="h-4 w-4 text-muted-foreground" />
      ) : app === OTHER_APPS ? (
        <Ellipsis className="h-4 w-4 text-muted-foreground" />
      ) : (
        name.charAt(0).toUpperCase()
      )}
    </span>
  );
}

interface Props {
  /** Absent when the service is too old to record apps. */
  apps?: AppUsage[];
  /** Note about the current connection (no per-app data, or proxy-only coverage). */
  note?: string | null;
  connected: boolean;
}

export function AppsCard({ apps, note, connected }: Props) {
  const { t } = useI18n();
  const [range, setRange] = useState<AppRange>("session");
  const [filter, setFilter] = useState<PathFilter>("all");
  const [query, setQuery] = useState("");
  const [showAll, setShowAll] = useState(false);
  const [hold, setHold] = useState(false);

  const q = query.trim().toLowerCase();
  const sorted = appRows(apps ?? [], range, filter).filter(
    (r) => !q || appLabel(r.app, t).toLowerCase().includes(q) || r.app.includes(q)
  );
  const rows = useStableOrder(sorted, `${range}|${filter}|${q}`, hold);
  const list = useFlip<HTMLUListElement>();
  const top = Math.max(0, ...rows.map((r) => r.shown));
  const visible = showAll || q ? rows : rows.slice(0, TOP);

  const column = (value: number, path: PathFilter) => (
    <Bytes
      value={value}
      className={cn(
        "text-end text-xs",
        filter !== "all" && filter !== path ? "text-muted-foreground/60" : "text-foreground"
      )}
    />
  );

  const empty = (icon: React.ReactNode, text: string, testId: string) => (
    <div
      data-testid={testId}
      className="flex flex-col items-center gap-2 py-10 text-center text-sm text-muted-foreground"
    >
      {icon}
      <p className="max-w-sm">{text}</p>
    </div>
  );

  return (
    <Card data-testid="apps-card">
      <CardHeader className="space-y-3 pb-3">
        <div className="flex items-center gap-2">
          <AppWindow className="h-4 w-4 text-primary" />
          <CardTitle className="text-base">{t("apps_title")}</CardTitle>
        </div>
        {apps && (
          <div className="flex flex-wrap items-center gap-2">
            <Segmented<AppRange>
              label={t("chart_range")}
              value={range}
              onChange={setRange}
              options={[
                { value: "session", label: t("apps_range_session"), testId: "apps-range-session" },
                { value: "last_7d", label: t("apps_range_7d"), testId: "apps-range-7d" },
                { value: "last_30d", label: t("apps_range_30d"), testId: "apps-range-30d" },
                { value: "all_time", label: t("apps_range_all"), testId: "apps-range-all" },
              ]}
            />
            <Segmented<PathFilter>
              label={t("apps_filter")}
              value={filter}
              onChange={setFilter}
              options={[
                { value: "all", label: t("apps_filter_all"), testId: "apps-filter-all" },
                { value: "tunnel", label: t("path_tunnel"), testId: "apps-filter-tunnel" },
                { value: "direct", label: t("path_direct"), testId: "apps-filter-direct" },
              ]}
            />
            <div className="relative min-w-40 flex-1">
              <Search className="pointer-events-none absolute start-2.5 top-2 h-4 w-4 text-muted-foreground" />
              <Input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={t("apps_search")}
                aria-label={t("apps_search")}
                data-testid="apps-search"
                className="h-8 ps-8"
              />
            </div>
          </div>
        )}
        {note && (
          <p
            data-testid="apps-note"
            className="flex items-start gap-2 rounded-lg bg-muted/60 px-3 py-2 text-xs text-muted-foreground"
          >
            <Info className="mt-px h-3.5 w-3.5 shrink-0" />
            {note}
          </p>
        )}
      </CardHeader>
      <CardContent>
        {!apps ? (
          empty(<AppWindow className="h-6 w-6" />, t("apps_old_service"), "apps-old-service")
        ) : rows.length === 0 ? (
          q ? (
            empty(<SearchX className="h-6 w-6" />, t("apps_no_match"), "apps-no-match")
          ) : (
            empty(
              <AppWindow className="h-6 w-6" />,
              t(!connected && range === "session" ? "apps_empty_disconnected" : "apps_empty"),
              "apps-empty"
            )
          )
        ) : (
          <>
            <div aria-hidden className={cn(COLUMNS, "border-b pb-2 text-xs text-muted-foreground")}>
              <span>{t("apps_col_app")}</span>
              <span className="flex items-center justify-end gap-1.5">
                <Swatch series="tunnel" />
                {t("path_tunnel")}
              </span>
              <span className="flex items-center justify-end gap-1.5">
                <Swatch series="direct" />
                {t("path_direct")}
              </span>
              <span className="text-end">{t("stats_col_total")}</span>
            </div>
            <ul
              ref={list}
              className="relative divide-y"
              onPointerEnter={() => setHold(true)}
              onPointerLeave={() => setHold(false)}
            >
              {visible.map((r) => {
                const name = appLabel(r.app, t);
                const special = r.app === UNKNOWN_APP || r.app === OTHER_APPS;
                return (
                  <li
                    key={r.app || "unknown"}
                    data-testid="app-row"
                    data-app={r.app}
                    data-flip-key={r.app}
                    className="py-2.5"
                  >
                    <div className={COLUMNS}>
                      <div className="flex min-w-0 items-center gap-2.5">
                        <AppTile app={r.app} name={name} />
                        <div className="min-w-0">
                          <p className="truncate text-sm font-medium" title={name}>
                            {name}
                          </p>
                          {!special && (
                            <p className="truncate text-xs text-muted-foreground" title={r.app}>
                              <bdi dir="ltr">{r.app}</bdi>
                            </p>
                          )}
                        </div>
                      </div>
                      <span className="text-end">
                        <span className="sr-only">{t("path_tunnel")} </span>
                        {column(r.tunnel, "tunnel")}
                      </span>
                      <span className="text-end">
                        <span className="sr-only">{t("path_direct")} </span>
                        {column(r.direct, "direct")}
                      </span>
                      <span className="text-end">
                        <span className="sr-only">{t("stats_col_total")} </span>
                        <Bytes value={r.total} className="text-sm font-semibold" />
                      </span>
                    </div>
                    <SplitBar
                      className="mt-1.5 h-1.5"
                      max={top}
                      segments={[
                        { series: "tunnel", value: filter === "direct" ? 0 : r.tunnel },
                        { series: "direct", value: filter === "tunnel" ? 0 : r.direct },
                      ]}
                    />
                  </li>
                );
              })}
            </ul>
            {!q && rows.length > TOP && (
              <div className="pt-2 text-center">
                <Button
                  variant="ghost"
                  size="sm"
                  data-testid="apps-show-all"
                  aria-expanded={showAll}
                  onClick={() => setShowAll((v) => !v)}
                >
                  {showAll ? t("apps_show_less") : formatTemplate(t("apps_show_all"), rows.length)}
                </Button>
              </div>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}
