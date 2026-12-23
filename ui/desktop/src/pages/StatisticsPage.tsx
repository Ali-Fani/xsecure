// SPDX-License-Identifier: MIT

import { RotateCcw } from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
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
import { AppsCard } from "@/components/stats/AppsCard";
import { DailyChart } from "@/components/stats/DailyChart";
import { ServerTable } from "@/components/stats/ServerTable";
import { TrafficCard } from "@/components/stats/TrafficCard";
import { useApp } from "@/state/app-state";
import { useI18n } from "@/i18n";
import { formatTemplate } from "@/lib/format";

export function StatisticsPage() {
  const { t } = useI18n();
  const { usage, usageFailed, resetUsage, status, profiles } = useApp();

  const connected = status.state === "running";
  const activeId = status.resolved_profile_id ?? status.active_profile_id;
  const activeProtocol = profiles.find((profile) => profile.id === activeId)?.protocol;
  const note = !connected
    ? null
    : status.engine === "kernel-tunnel" || activeProtocol === "openvpn"
    ? t("apps_note_kernel")
    : status.mode === "system_proxy"
    ? t("apps_note_proxy")
    : null;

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

      {!usage ? (
        usageFailed ? (
          <Card>
            <CardContent className="p-10 text-center text-sm text-muted-foreground" data-testid="stats-unavailable">
              {t("stats_unavailable")}
            </CardContent>
          </Card>
        ) : (
          <div
            role="status"
            aria-label={t("stats_loading")}
            data-testid="stats-loading"
            className="grid gap-4 md:grid-cols-2"
          >
            {["h-44", "h-44", "h-72 md:col-span-2"].map((size, i) => (
              <div key={i} className={`animate-pulse rounded-xl bg-muted motion-reduce:animate-none ${size}`} />
            ))}
          </div>
        )
      ) : (
        <>
          <div className="grid gap-4 md:grid-cols-2">
            <TrafficCard
              testId="stats-session-total"
              title={t("stats_session")}
              durationSecs={usage.session_duration_secs}
              down={usage.session_down_bytes}
              up={usage.session_up_bytes}
              paths={usage.session_paths}
            />
            <TrafficCard
              testId="stats-all-time-total"
              title={t("stats_all_time")}
              badge={
                <Badge variant="secondary" className="tabular-nums">
                  {formatTemplate(t("stats_total_sessions"), usage.total_sessions)}
                </Badge>
              }
              durationSecs={usage.all_time_duration_secs}
              down={usage.all_time_down_bytes}
              up={usage.all_time_up_bytes}
              paths={usage.all_time_paths}
            />
          </div>

          <DailyChart daily={usage.daily} hasPaths={usage.all_time_paths !== undefined} />

          <AppsCard apps={usage.by_app} note={note} connected={connected} />

          <ServerTable servers={usage.by_profile} tunnelOnly={usage.all_time_paths !== undefined} />
        </>
      )}
    </div>
  );
}
