// SPDX-License-Identifier: MIT

import { useEffect, useState } from "react";
import { Bug, Loader2, RefreshCw, ShieldCheck, UserCheck } from "lucide-react";
import { toast } from "sonner";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Separator } from "@/components/ui/separator";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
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
import { ipc, type UpdateChannel } from "@/lib/ipc";
import { formatTemplate } from "@/lib/format";
import { releaseKind } from "@/lib/release";

export function SettingsPage() {
  const { t } = useI18n();
  const {
    hello,
    settings,
    uiSettings,
    serviceState,
    isUserMode,
    updateInfo,
    setUpdateDialogOpen,
    setBugDialogOpen,
    saveSettings,
    updateUiSettings,
    upgradeToService,
    refreshAll,
    checkForUpdates,
  } = useApp();

  const [proxyPort, setProxyPort] = useState(
    settings.proxy_port ? String(settings.proxy_port) : ""
  );
  const [proxyBypass, setProxyBypass] = useState(uiSettings.proxy_bypass);
  const [remoteDns, setRemoteDns] = useState(
    settings.remote_dns ?? "https://1.1.1.1/dns-query"
  );
  const [localDns, setLocalDns] = useState(settings.local_dns ?? "");
  const [geoipUrl, setGeoipUrl] = useState(settings.geoip_url ?? "");
  const [geositeUrl, setGeositeUrl] = useState(settings.geosite_url ?? "");
  const [checkingUpdates, setCheckingUpdates] = useState(false);
  const [sentryConfigured, setSentryConfigured] = useState(false);
  const [appVersion, setAppVersion] = useState<string | null>(null);

  useEffect(() => {
    setProxyPort(settings.proxy_port ? String(settings.proxy_port) : "");
    setRemoteDns(settings.remote_dns ?? "https://1.1.1.1/dns-query");
    setLocalDns(settings.local_dns ?? "");
    setGeoipUrl(settings.geoip_url ?? "");
    setGeositeUrl(settings.geosite_url ?? "");
  }, [settings]);

  useEffect(() => {
    setProxyBypass(uiSettings.proxy_bypass);
  }, [uiSettings.proxy_bypass]);

  useEffect(() => {
    void ipc.isSentryConfigured().then(setSentryConfigured).catch(() => {});
    void ipc.getAppVersion().then(setAppVersion).catch(() => {});
  }, []);

  const buildKind = appVersion ? releaseKind(appVersion) : null;

  const handleSaveProxy = async () => {
    const trimmed = proxyPort.trim();
    let parsed: number | null = null;
    if (trimmed) {
      const n = Number(trimmed);
      if (!Number.isInteger(n) || n < 1024 || n > 65535) {
        toast.error(t("settings_proxy_port_invalid"));
        return;
      }
      parsed = n;
    }
    await updateUiSettings({ proxy_bypass: proxyBypass });
    await saveSettings({ ...settings, proxy_port: parsed });
  };

  const handleSaveDns = async () => {
    await saveSettings({
      ...settings,
      remote_dns: remoteDns.trim() || "https://1.1.1.1/dns-query",
      local_dns: localDns.trim() || null,
      geoip_url: geoipUrl.trim() || null,
      geosite_url: geositeUrl.trim() || null,
    });
  };

  const handleCheckUpdates = async () => {
    setCheckingUpdates(true);
    try {
      const info = await checkForUpdates(uiSettings.update_channel, false);
      if (info?.available) {
        setUpdateDialogOpen(true);
      }
    } finally {
      setCheckingUpdates(false);
    }
  };

  const svcStateLabel =
    serviceState === "running"
      ? t("svc_state_running")
      : serviceState === "stopped"
      ? t("svc_state_stopped")
      : serviceState === "not_installed"
      ? t("svc_state_not_installed")
      : serviceState === "start_pending"
      ? t("svc_state_start_pending")
      : serviceState === "stop_pending"
      ? t("svc_state_stop_pending")
      : t("svc_state_unknown");

  return (
    <div className="space-y-5 max-w-3xl">
      {/* Service & Hybrid Mode */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle className="text-base">{t("settings_service_header")}</CardTitle>
            <Badge variant={isUserMode ? "direct" : "vpn"}>
              {isUserMode ? (
                <>
                  <UserCheck className="h-3.5 w-3.5" />
                  {t("hybrid_user_mode")}
                </>
              ) : (
                <>
                  <ShieldCheck className="h-3.5 w-3.5" />
                  {t("hybrid_service_mode")}
                </>
              )}
            </Badge>
          </div>
          <CardDescription>
            {isUserMode ? t("hybrid_user_mode_desc") : t("hybrid_service_mode_desc")}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 text-sm">
            <div className="space-y-0.5">
              <p className="font-medium">
                {t("svc_state_label")}: <span className="text-muted-foreground">{svcStateLabel}</span>
              </p>
              <p className="text-xs text-muted-foreground" title={t("settings_version_service_hint")}>
                {t("settings_version_service")}:{" "}
                <bdi dir="ltr">{hello?.service_version ?? t("settings_version_offline")}</bdi>
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              {isUserMode || serviceState === "not_installed" ? (
                <Button onClick={() => void upgradeToService()}>
                  {t("btn_svc_install_start")}
                </Button>
              ) : serviceState === "stopped" ? (
                <Button onClick={() => void ipc.serviceStart().then(refreshAll)}>
                  {t("btn_svc_start")}
                </Button>
              ) : (
                <>
                  <Button
                    variant="outline"
                    onClick={() => void ipc.serviceStop().then(refreshAll)}
                  >
                    {t("btn_svc_stop")}
                  </Button>
                  <AlertDialog>
                    <AlertDialogTrigger asChild>
                      <Button variant="destructive">{t("btn_svc_uninstall")}</Button>
                    </AlertDialogTrigger>
                    <AlertDialogContent>
                      <AlertDialogHeader>
                        <AlertDialogTitle>{t("svc_uninstall_title")}</AlertDialogTitle>
                        <AlertDialogDescription>
                          {t("svc_uninstall_confirm")}
                        </AlertDialogDescription>
                      </AlertDialogHeader>
                      <AlertDialogFooter>
                        <AlertDialogCancel>{t("btn_cancel")}</AlertDialogCancel>
                        <AlertDialogAction
                          onClick={() => void ipc.serviceUninstall().then(refreshAll)}
                        >
                          {t("btn_svc_uninstall")}
                        </AlertDialogAction>
                      </AlertDialogFooter>
                    </AlertDialogContent>
                  </AlertDialog>
                </>
              )}
            </div>
          </div>
          <p className="text-xs text-muted-foreground font-mono">{t("settings_pipe_note")}</p>
        </CardContent>
      </Card>

      {/* Updates Card */}
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between gap-2">
            <CardTitle className="text-base">{t("updates_header")}</CardTitle>
            <Badge
              data-testid="updates-build-badge"
              variant={
                buildKind === null ? "outline" : buildKind === "stable" ? "default" : "warning"
              }
            >
              {buildKind === null ? "…" : t(`updates_build_${buildKind}`)}
            </Badge>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div className="space-y-0.5">
              <Label>{t("updates_auto_check")}</Label>
              <p className="text-xs text-muted-foreground">{t("updates_auto_check_desc")}</p>
            </div>
            <Switch
              checked={uiSettings.auto_check_updates}
              onCheckedChange={(checked) =>
                void updateUiSettings({ auto_check_updates: checked })
              }
            />
          </div>
          <Separator />
          <div className="flex items-center justify-between gap-4">
            <div className="space-y-0.5">
              <Label>{t("updates_beta_channel")}</Label>
              <p className="text-xs text-muted-foreground">{t("updates_beta_channel_desc")}</p>
            </div>
            <Switch
              data-testid="updates-beta-switch"
              checked={uiSettings.update_channel === "beta"}
              onCheckedChange={(checked) =>
                void updateUiSettings({
                  update_channel: (checked ? "beta" : "stable") as UpdateChannel,
                  update_channel_chosen: true,
                })
              }
            />
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <div className="flex flex-wrap items-center gap-3">
              <span className="text-sm font-medium" data-testid="app-version">
                {t("updates_current_version")}: <bdi dir="ltr">{appVersion ?? "…"}</bdi>
              </span>
              {updateInfo?.available && updateInfo.latest_version && (
                <Button variant="secondary" size="sm" onClick={() => setUpdateDialogOpen(true)}>
                  {formatTemplate(t("updates_available_title"), updateInfo.latest_version)}
                </Button>
              )}
            </div>
            <Button variant="outline" disabled={checkingUpdates} onClick={() => void handleCheckUpdates()}>
              {checkingUpdates ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <RefreshCw className="h-4 w-4" />
              )}
              {checkingUpdates ? t("updates_checking") : t("updates_check_now")}
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* Network & TUN Settings (including tun_ipv6) */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("settings_tun_stack")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div className="space-y-0.5">
              <Label>{t("settings_ks")}</Label>
              <p className="text-xs text-muted-foreground">{t("settings_ks_desc")}</p>
            </div>
            <Switch
              disabled={isUserMode}
              checked={settings.kill_switch}
              onCheckedChange={(checked) =>
                void saveSettings({ ...settings, kill_switch: checked })
              }
            />
          </div>
          <Separator />
          <div className="flex items-center justify-between gap-4">
            <div className="space-y-0.5">
              <Label>{t("settings_allow_lan")}</Label>
              <p className="text-xs text-muted-foreground">{t("settings_allow_lan_desc")}</p>
            </div>
            <Switch
              checked={Boolean(settings.allow_lan)}
              onCheckedChange={(checked) =>
                void saveSettings({ ...settings, allow_lan: checked })
              }
            />
          </div>
          <Separator />
          <div className="flex items-center justify-between gap-4">
            <div className="space-y-0.5">
              <Label>{t("settings_autoconnect")}</Label>
              <p className="text-xs text-muted-foreground">{t("settings_autoconnect_desc")}</p>
            </div>
            <Switch
              disabled={isUserMode}
              checked={Boolean(settings.auto_connect)}
              onCheckedChange={(checked) =>
                void saveSettings({ ...settings, auto_connect: checked })
              }
            />
          </div>
          <Separator />
          <div className="space-y-1.5">
            <Label>{t("settings_tun_stack")}</Label>
            <p className="text-xs text-muted-foreground">{t("settings_tun_stack_desc")}</p>
            <Select
              value={settings.tun_stack ?? "mixed"}
              onValueChange={(val) => void saveSettings({ ...settings, tun_stack: val })}
            >
              <SelectTrigger className="max-w-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="mixed">{t("tun_stack_mixed")}</SelectItem>
                <SelectItem value="system">{t("tun_stack_system")}</SelectItem>
                <SelectItem value="gvisor">{t("tun_stack_gvisor")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <Separator />
          <div className="flex items-center justify-between gap-4">
            <div className="space-y-0.5">
              <Label htmlFor="tun-ipv6-switch">{t("settings_tun_ipv6")}</Label>
              <p className="text-xs text-muted-foreground">{t("settings_tun_ipv6_desc")}</p>
            </div>
            <Switch
              id="tun-ipv6-switch"
              data-testid="settings-tun-ipv6"
              checked={Boolean(settings.tun_ipv6)}
              onCheckedChange={(checked) =>
                void saveSettings({ ...settings, tun_ipv6: checked })
              }
            />
          </div>
        </CardContent>
      </Card>

      {/* System Proxy Settings */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("settings_proxy_header")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div className="space-y-0.5">
              <Label>{t("settings_auto_proxy")}</Label>
              <p className="text-xs text-muted-foreground">{t("settings_auto_proxy_desc")}</p>
            </div>
            <Switch
              checked={uiSettings.auto_system_proxy}
              onCheckedChange={(checked) =>
                void updateUiSettings({ auto_system_proxy: checked })
              }
            />
          </div>
          <div className="space-y-1.5">
            <Label>{t("settings_proxy_port")}</Label>
            <Input
              value={proxyPort}
              onChange={(e) => setProxyPort(e.target.value)}
              placeholder={t("settings_proxy_port_placeholder")}
              className="max-w-xs font-mono"
            />
            <p className="text-xs text-muted-foreground">{t("settings_proxy_port_desc")}</p>
          </div>
          <div className="space-y-1.5">
            <Label>{t("settings_proxy_bypass")}</Label>
            <Input
              value={proxyBypass}
              onChange={(e) => setProxyBypass(e.target.value)}
              className="font-mono text-xs"
            />
          </div>
          <Button variant="outline" onClick={() => void handleSaveProxy()}>
            {t("btn_save_proxy")}
          </Button>
        </CardContent>
      </Card>

      {/* DNS & Rule-Sets */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("settings_dns")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="space-y-1.5">
            <Label>{t("settings_remote_dns")}</Label>
            <Input value={remoteDns} onChange={(e) => setRemoteDns(e.target.value)} className="font-mono text-xs" />
          </div>
          <div className="space-y-1.5">
            <Label>{t("settings_local_dns")}</Label>
            <Input
              value={localDns}
              onChange={(e) => setLocalDns(e.target.value)}
              placeholder={t("settings_local_dns_placeholder")}
              className="font-mono text-xs"
            />
          </div>
          <div className="space-y-1.5">
            <Label>{t("settings_geoip_url")}</Label>
            <Input value={geoipUrl} onChange={(e) => setGeoipUrl(e.target.value)} className="font-mono text-xs" />
          </div>
          <div className="space-y-1.5">
            <Label>{t("settings_geosite_url")}</Label>
            <Input value={geositeUrl} onChange={(e) => setGeositeUrl(e.target.value)} className="font-mono text-xs" />
          </div>
          <Button variant="outline" onClick={() => void handleSaveDns()}>
            {t("btn_save_dns")}
          </Button>
        </CardContent>
      </Card>

      {/* Appearance & Language */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("settings_appearance")}</CardTitle>
        </CardHeader>
        <CardContent className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-1.5">
            <Label>{t("settings_language")}</Label>
            <Select
              value={uiSettings.language}
              onValueChange={(val) =>
                void updateUiSettings({ language: val as "en" | "fa" })
              }
            >
              <SelectTrigger data-testid="settings-language-select">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="en">English (LTR)</SelectItem>
                <SelectItem value="fa">فارسی (RTL)</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label>{t("theme_label")}</Label>
            <Select
              value={uiSettings.theme}
              onValueChange={(val) =>
                void updateUiSettings({ theme: val as "system" | "dark" | "light" })
              }
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="system">{t("theme_system")}</SelectItem>
                <SelectItem value="dark">{t("theme_dark")}</SelectItem>
                <SelectItem value="light">{t("theme_light")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </CardContent>
      </Card>

      {/* Tray, Startup & Notifications */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("settings_tray_header")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div className="space-y-0.5">
              <Label>{t("settings_minimize_tray")}</Label>
              <p className="text-xs text-muted-foreground">{t("settings_minimize_tray_desc")}</p>
            </div>
            <Switch
              checked={uiSettings.minimize_to_tray}
              onCheckedChange={(checked) =>
                void updateUiSettings({ minimize_to_tray: checked })
              }
            />
          </div>
          <Separator />
          <div className="flex items-center justify-between gap-4">
            <div className="space-y-0.5">
              <Label>{t("settings_autostart")}</Label>
              <p className="text-xs text-muted-foreground">{t("settings_autostart_desc")}</p>
            </div>
            <Switch
              checked={uiSettings.autostart}
              onCheckedChange={(checked) =>
                void updateUiSettings({ autostart: checked })
              }
            />
          </div>
          <Separator />
          <div className="flex items-center justify-between gap-4">
            <div className="space-y-0.5">
              <Label>{t("settings_notifications")}</Label>
              <p className="text-xs text-muted-foreground">{t("settings_notifications_desc")}</p>
            </div>
            <Switch
              checked={uiSettings.notifications}
              onCheckedChange={(checked) =>
                void updateUiSettings({ notifications: checked })
              }
            />
          </div>
        </CardContent>
      </Card>

      {/* Opt-in Sentry & Bug Report */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("settings_sentry_header")}</CardTitle>
          <CardDescription>
            {sentryConfigured
              ? t("settings_sentry_desc")
              : t("settings_sentry_desc_unconfigured")}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <Switch
              disabled={!sentryConfigured}
              checked={uiSettings.sentry_enabled}
              onCheckedChange={(checked) => {
                void updateUiSettings({ sentry_enabled: checked });
                toast.info(checked ? t("settings_sentry_on") : t("settings_sentry_off"));
              }}
            />
            <span className="text-sm">{t("settings_sentry_header")}</span>
          </div>
          <Button variant="outline" onClick={() => setBugDialogOpen(true)}>
            <Bug className="h-4 w-4" />
            {t("bug_btn_open")}
          </Button>
        </CardContent>
      </Card>
    </div>
  );
}
