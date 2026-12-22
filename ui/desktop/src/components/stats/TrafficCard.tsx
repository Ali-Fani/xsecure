// SPDX-License-Identifier: MIT

import { ArrowDown, ArrowUp, Clock } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Bytes, SplitBar, Swatch, type Segment } from "@/components/stats/parts";
import { useI18n } from "@/i18n";
import { formatDuration } from "@/lib/format";
import type { PathBytes } from "@/lib/ipc-types";
import { directBytes, tunnelBytes, unidentifiedBytes } from "@/lib/usage";

interface Props {
  title: string;
  badge?: React.ReactNode;
  durationSecs: number;
  down: number;
  up: number;
  /** Absent on older services: the card then shows totals only. */
  paths?: PathBytes;
  testId: string;
}

export function TrafficCard({ title, badge, durationSecs, down, up, paths, testId }: Props) {
  const { t } = useI18n();
  const total = down + up;

  const segments: Segment[] = paths
    ? [
        { series: "tunnel", value: tunnelBytes(paths) },
        { series: "direct", value: directBytes(paths) },
        { series: "unidentified", value: unidentifiedBytes(total, paths) },
      ]
    : [];
  const labels: Record<string, string> = {
    tunnel: t("path_tunnel"),
    direct: t("path_direct"),
    unidentified: t("path_unidentified"),
  };

  return (
    <Card>
      <CardHeader className="pb-2">
        <div className="flex min-h-6 items-center justify-between gap-2">
          <CardTitle className="text-base">{title}</CardTitle>
          {badge}
        </div>
        <CardDescription className="flex items-center gap-1.5">
          <Clock className="h-3.5 w-3.5" />
          {t("stats_duration")}: {formatDuration(durationSecs)}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
          <p className="text-3xl font-bold tracking-tight" data-testid={testId}>
            <Bytes value={total} />
          </p>
          <p className="flex items-center gap-3 text-xs text-muted-foreground">
            <span className="inline-flex items-center gap-1">
              <ArrowDown className="h-3.5 w-3.5" aria-hidden />
              <span className="sr-only">{t("home_download")}</span>
              <Bytes value={down} />
            </span>
            <span className="inline-flex items-center gap-1">
              <ArrowUp className="h-3.5 w-3.5" aria-hidden />
              <span className="sr-only">{t("home_upload")}</span>
              <Bytes value={up} />
            </span>
          </p>
        </div>
        {paths && (
          <>
            <SplitBar segments={segments} />
            <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs" data-testid={`${testId}-paths`}>
              {segments
                .filter((s) => s.series !== "unidentified" || s.value > 0)
                .map((s) => (
                  <li key={s.series} className="inline-flex items-center gap-1.5">
                    <Swatch series={s.series} />
                    <span className="text-muted-foreground">{labels[s.series]}</span>
                    <Bytes value={s.value} className="font-semibold" />
                  </li>
                ))}
            </ul>
          </>
        )}
      </CardContent>
    </Card>
  );
}
