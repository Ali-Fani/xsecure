// SPDX-License-Identifier: MIT

import {
  Activity,
  ArrowDown,
  ArrowUp,
  Clock,
  Download,
  Gauge,
  Loader2,
  Power,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  UserCheck,
  X,
} from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { PathBar } from "@/components/PathBar";
import { ServerOriginBadge } from "@/components/ServerOriginBadge";
import { ServerPicker } from "@/components/ServerPicker";
import { SignalBars } from "@/components/SignalBars";
import { useApp } from "@/state/app-state";
import { useI18n } from "@/i18n";
import { formatBytes, formatDuration, formatRate, formatTemplate } from "@/lib/format";
import type { Mode } from "@/lib/ipc";
import { effectiveServerId, isAuto } from "@/lib/auto";
import { AUTO_PROFILE_ID } from "@/lib/ipc-types";
import { isStable } from "@/lib/quality";
import { getServerOrigin } from "@/lib/server-origin";
import { rememberSettingsTab } from "@/pages/settings/tab-memory";

export function HomePage() {
  const { t } = useI18n();
  const {
    status,
    traffic,
    profiles,
    connections,
    switchingTargetId,
    lastError,
    clearError,
    updateInfo,
    setUpdateDialogOpen,
    selectedProfileId,
    selectedMode,
    setSelectedMode,
    isUserMode,
    uptimeSeconds,
    connect,
    disconnect,
    upgradeToService,
    setPage,
  } = useApp();

  const isConnected = status.state === "running";
  const isSwitching = status.state === "switching" || switchingTargetId !== null;
  const isBusy =
    status.state === "starting" ||
    status.state === "reconnecting" ||
    isSwitching;

  // Strictly bind hero display to service's confirmed truth when connected.
  const serverId = effectiveServerId(status);
  const activeProfile = serverId ? profiles.find((p) => p.id === serverId) ?? null : null;
  const activeOrigin = activeProfile ? getServerOrigin(activeProfile, t) : null;
  const auto = isAuto(status);
  const autoSelected = !status.active_profile_id && selectedProfileId === AUTO_PROFILE_ID;
  const choosing = auto && status.state === "starting";
  const quality = auto && isConnected ? status.quality ?? null : null;

  const stateLabel =
    status.state === "running"
      ? t("state_running")
      : status.state === "starting"
      ? t("state_starting")
      : status.state === "switching"
      ? t("state_switching")
      : status.state === "reconnecting"
      ? t("state_reconnecting")
      : status.state === "failed"
      ? t("state_failed")
      : t("state_stopped");

  const handleModeChange = (nextMode: Mode) => {
    if (isUserMode && nextMode === "tun") return;
    setSelectedMode(nextMode);
  };

  const handlePrimaryAction = () => {
    if (isConnected || status.state === "starting" || status.state === "reconnecting") {
      void disconnect();
    } else {
      void connect(selectedProfileId ?? profiles[0]?.id, selectedMode);
    }
  };

  return (
    <div className="space-y-5">
      {/* Update Banner */}
      {updateInfo?.available && updateInfo.latest_version && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-primary/30 bg-primary/10 px-4 py-2.5 text-sm">
          <div className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-primary shrink-0" />
            <span>
              {formatTemplate(
                t("updates_available_banner"),
                updateInfo.latest_version,
                updateInfo.channel === "beta"
                  ? t("updates_channel_beta")
                  : t("updates_channel_stable")
              )}
            </span>
          </div>
          <Button size="sm" variant="default" onClick={() => setUpdateDialogOpen(true)}>
            <Download className="h-3.5 w-3.5" />
            {t("updates_view_notes")}
          </Button>
        </div>
      )}

      {/* Kill Switch Blocking Banner */}
      {status.kill_switch_blocking && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-destructive/40 bg-destructive/15 px-4 py-3 text-sm">
          <div className="flex items-start gap-2.5">
            <ShieldAlert className="h-5 w-5 text-destructive shrink-0 mt-0.5" />
            <div>
              <p className="font-semibold text-destructive">{t("ks_blocking_title")}</p>
              <p className="text-xs text-muted-foreground">{t("ks_blocking_message")}</p>
            </div>
          </div>
          <Button size="sm" variant="destructive" onClick={() => void disconnect()}>
            {t("btn_unblock")}
          </Button>
        </div>
      )}

      {/* Concise Error Banner */}
      {lastError && !status.kill_switch_blocking && (
        <div
          role="alert"
          className="flex items-center justify-between gap-3 rounded-xl border border-destructive/35 bg-destructive/10 px-4 py-2.5 text-sm text-destructive"
        >
          <span className="truncate">{lastError}</span>
          <button
            type="button"
            onClick={clearError}
            aria-label={t("home_dismiss")}
            className="rounded-md p-1 hover:bg-destructive/15 cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

      {/* Hero Connection Card */}
      <Card
        className={`relative overflow-hidden border transition-colors ${
          isConnected
            ? "border-vpn/40 bg-gradient-to-br from-vpn/10 via-card to-card"
            : isSwitching
            ? "border-warning/40 bg-gradient-to-br from-warning/10 via-card to-card"
            : "bg-card"
        }`}
      >
        {choosing && <span className="progress-sweep" aria-hidden />}
        <CardContent className="p-6">
          <div className="flex flex-col gap-6 md:flex-row md:items-center md:justify-between">
            <div className="min-w-0 flex-1 space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <Badge
                  variant={
                    isConnected
                      ? "vpn"
                      : isSwitching || status.state === "starting"
                      ? "warning"
                      : status.state === "failed"
                      ? "destructive"
                      : "secondary"
                  }
                >
                  <span
                    className={`h-2 w-2 rounded-full ${
                      isConnected
                        ? "bg-vpn animate-pulse"
                        : isBusy
                        ? "bg-warning animate-pulse"
                        : status.state === "failed"
                        ? "bg-destructive"
                        : "bg-muted-foreground"
                    }`}
                  />
                  {stateLabel}
                </Badge>

                {/* Hybrid mode pill */}
                <button
                  type="button"
                  onClick={() => {
                    if (isUserMode) return void upgradeToService();
                    rememberSettingsTab("system");
                    setPage("settings");
                  }}
                  className="inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium transition-colors hover:bg-accent cursor-pointer"
                >
                  {isUserMode ? (
                    <>
                      <UserCheck className="h-3.5 w-3.5 text-direct" />
                      <span>{t("hybrid_user_mode")}</span>
                      <span className="text-primary underline-offset-2 hover:underline">
                        · {t("hybrid_upgrade_btn")}
                      </span>
                    </>
                  ) : (
                    <>
                      <ShieldCheck className="h-3.5 w-3.5 text-vpn" />
                      <span>{t("hybrid_service_mode")}</span>
                    </>
                  )}
                </button>

                {status.tcp_only && isConnected && (
                  <Badge variant="outline">{t("tcp_only_badge")}</Badge>
                )}
              </div>

              <div className="flex min-h-8 min-w-0 flex-wrap items-center gap-2">
                <h1
                  key={choosing ? "choosing" : serverId ?? "none"}
                  data-testid="hero-server-name"
                  dir="auto"
                  className="fade-in truncate rtl:text-right text-2xl font-bold tracking-tight"
                  aria-live="polite"
                >
                  {choosing
                    ? t("auto_finding")
                    : activeProfile
                    ? activeProfile.name
                    : auto
                    ? t("auto_name")
                    : isConnected && status.active_profile_id
                    ? status.active_profile_id
                    : t("home_ready_to_connect")}
                </h1>
                {(auto || autoSelected) && (
                  <Badge variant="vpn" data-testid="hero-auto-badge">
                    <Sparkles className="h-3 w-3" />
                    {t("auto_badge")}
                  </Badge>
                )}
                {!choosing && activeOrigin && (
                  <ServerOriginBadge origin={activeOrigin} testId="hero-server-origin" />
                )}
              </div>

              <div className="flex h-5 min-w-0 items-center gap-3 text-sm text-muted-foreground">
                {auto && !choosing ? (
                  <>
                    <p className="min-w-0 truncate" data-testid="hero-auto-line">
                      {status.auto_candidates != null && status.auto_candidates > 1
                        ? formatTemplate(t("auto_best_of"), status.auto_candidates)
                        : t("auto_chosen")}
                      {quality && ` · ${formatTemplate(t("unit_ms"), quality.delay_ms)}`}
                      {quality && (
                        // The signal bars carry this word too, so it gives way on narrow windows.
                        <span className="hidden lg:inline">
                          {` · ${t(isStable(quality) ? "auto_stable" : "auto_unstable")}`}
                        </span>
                      )}
                      {status.mode === "system_proxy" && status.proxy_port && (
                        <bdi dir="ltr">{` · 127.0.0.1:${status.proxy_port}`}</bdi>
                      )}
                    </p>
                    {quality && <SignalBars quality={quality} />}
                  </>
                ) : (
                  <p className="truncate">
                    {choosing
                      ? t("auto_finding_sub")
                      : activeProfile
                      ? `${activeProfile.server}:${activeProfile.port} · ${activeProfile.protocol.toUpperCase()}${
                          status.mode === "system_proxy" && status.proxy_port
                            ? ` · 127.0.0.1:${status.proxy_port}`
                            : ""
                        }`
                      : autoSelected
                      ? t("auto_ready_sub")
                      : t("home_select_server")}
                  </p>
                )}
              </div>
            </div>

            <div className="flex items-center gap-3 shrink-0">
              <Button
                size="lg"
                variant={isConnected ? "destructive" : "default"}
                className="min-w-40 h-12 rounded-xl font-semibold shadow-sm"
                onClick={handlePrimaryAction}
                disabled={isSwitching}
              >
                {isBusy ? (
                  <Loader2 className="h-5 w-5 animate-spin" />
                ) : (
                  <Power className="h-5 w-5" />
                )}
                {isConnected
                  ? t("btn_disconnect")
                  : status.state === "starting" || status.state === "reconnecting"
                  ? t("btn_cancel")
                  : t("btn_connect")}
              </Button>
            </div>
          </div>

          {/* Path (entry and exit) + Mode Selector */}
          <div className="mt-6 space-y-4 border-t pt-5">
            <PathBar>
              {profiles.length > 0 ? (
                <ServerPicker disabled={isSwitching} />
              ) : (
                <Button
                  variant="outline"
                  className="min-h-[54px] w-full justify-start text-muted-foreground"
                  onClick={() => setPage("servers")}
                >
                  {t("home_no_servers")}
                </Button>
              )}
            </PathBar>

            <div className="space-y-1.5">
              <span className="block text-xs font-medium text-muted-foreground">
                {t("home_mode")}
              </span>
              <div className="grid grid-cols-2 gap-2">
                <Button
                  variant={selectedMode === "tun" ? "default" : "outline"}
                  className="justify-center"
                  disabled={isUserMode || isConnected}
                  title={isUserMode ? t("hybrid_requires_service") : undefined}
                  onClick={() => handleModeChange("tun")}
                >
                  <Shield className="h-4 w-4" />
                  {t("home_mode_tun")}
                </Button>
                <Button
                  variant={selectedMode === "system_proxy" ? "default" : "outline"}
                  className="justify-center"
                  disabled={isConnected}
                  onClick={() => handleModeChange("system_proxy")}
                >
                  <Activity className="h-4 w-4" />
                  {t("home_mode_proxy")}
                </Button>
              </div>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* KPI Tiles */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardContent className="p-4 flex items-center justify-between">
            <div className="space-y-1">
              <p className="text-xs text-muted-foreground">{t("home_kpi_speed")}</p>
              <p className="text-lg font-semibold tabular-nums flex items-center gap-1.5">
                <ArrowDown className="h-4 w-4 text-vpn" />
                <bdi dir="ltr">{formatRate(traffic.down_bps)}</bdi>
              </p>
              <p className="text-xs text-muted-foreground tabular-nums flex items-center gap-1">
                <ArrowUp className="h-3 w-3 text-direct" />
                <bdi dir="ltr">{formatRate(traffic.up_bps)}</bdi>
              </p>
            </div>
            <Gauge className="h-5 w-5 text-muted-foreground/60" />
          </CardContent>
        </Card>

        <Card>
          <CardContent className="p-4 flex items-center justify-between">
            <div className="space-y-1">
              <p className="text-xs text-muted-foreground">{t("home_session_traffic")}</p>
              <p className="text-lg font-semibold tabular-nums">
                <bdi dir="ltr">
                  {formatBytes((traffic.session_down ?? traffic.down_total) + (traffic.session_up ?? traffic.up_total))}
                </bdi>
              </p>
              <p className="text-xs text-muted-foreground tabular-nums">
                <bdi dir="ltr">
                  ↓ {formatBytes(traffic.session_down ?? traffic.down_total)} · ↑{" "}
                  {formatBytes(traffic.session_up ?? traffic.up_total)}
                </bdi>
              </p>
            </div>
            <Activity className="h-5 w-5 text-muted-foreground/60" />
          </CardContent>
        </Card>

        <Card>
          <CardContent className="p-4 flex items-center justify-between">
            <div className="space-y-1">
              <p className="text-xs text-muted-foreground">{t("home_kpi_uptime")}</p>
              <p className="text-lg font-semibold tabular-nums">
                {isConnected ? formatDuration(uptimeSeconds) : "00:00"}
              </p>
              <p className="text-xs text-muted-foreground">{t("home_kpi_uptime_sub")}</p>
            </div>
            <Clock className="h-5 w-5 text-muted-foreground/60" />
          </CardContent>
        </Card>

        <Card>
          <CardContent className="p-4 flex items-center justify-between">
            <div className="space-y-1">
              <p className="text-xs text-muted-foreground">{t("home_kpi_latency")}</p>
              <p className="text-lg font-semibold tabular-nums">
                <bdi dir="ltr">
                  {quality
                    ? `${quality.delay_ms} ms`
                    : isConnected && status.delay_ms != null
                    ? `${status.delay_ms} ms`
                    : "—"}
                </bdi>
              </p>
              <p className="text-xs text-muted-foreground" data-testid="latency-sub">
                {quality
                  ? formatTemplate(t("latency_quality_sub"), quality.jitter_ms, quality.loss_pct)
                  : t("home_delay_sub")}
              </p>
            </div>
            <Shield className="h-5 w-5 text-muted-foreground/60" />
          </CardContent>
        </Card>
      </div>

      {/* Active Connections */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex items-center justify-between">
            <CardTitle className="text-base">{t("home_connections")}</CardTitle>
            <Badge variant="secondary" className="tabular-nums">
              {connections.length}
            </Badge>
          </div>
        </CardHeader>
        <CardContent>
          {connections.length === 0 ? (
            <p className="py-6 text-center text-sm text-muted-foreground">
              {t("home_no_connections")}
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b text-xs text-muted-foreground">
                    <th className="pb-2 pe-3 text-start font-medium">{t("home_conn_col_dest")}</th>
                    <th className="pb-2 pe-3 text-start font-medium">{t("home_conn_col_process")}</th>
                    <th className="pb-2 pe-3 text-start font-medium">{t("home_conn_col_rule")}</th>
                    <th className="pb-2 text-end font-medium">{t("home_conn_col_traffic")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y">
                  {connections.slice(0, 12).map((c) => (
                    <tr key={c.id} className="hover:bg-muted/40">
                      <td className="py-2 pe-3 font-mono text-xs truncate max-w-[240px]">
                        {c.host || c.dst_ip}:{c.dst_port}
                      </td>
                      <td className="py-2 pe-3 text-xs">{c.process || "—"}</td>
                      <td className="py-2 pe-3">
                        <Badge variant="outline" className="font-mono text-[11px]">
                          {c.rule || "default"}
                        </Badge>
                      </td>
                      <td className="py-2 text-end text-xs tabular-nums text-muted-foreground">
                        <bdi dir="ltr">
                          ↓ {formatBytes(c.download)} / ↑ {formatBytes(c.upload)}
                        </bdi>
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
