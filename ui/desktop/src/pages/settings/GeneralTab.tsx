// SPDX-License-Identifier: MIT

import { useEffect, useState } from "react";
import { Bug, Loader2, RefreshCw } from "lucide-react";
import { toast } from "sonner";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Separator } from "@/components/ui/separator";
import { useApp } from "@/state/app-state";
import { useI18n } from "@/i18n";
import { ipc, type UpdateChannel } from "@/lib/ipc";
import { formatTemplate } from "@/lib/format";
import { releaseKind } from "@/lib/release";

/** Updates, tray and startup, error reporting. */
export function GeneralTab() {
  const { t } = useI18n();
  const {
    uiSettings,
    updateInfo,
    setUpdateDialogOpen,
    setBugDialogOpen,
    updateUiSettings,
    checkForUpdates,
  } = useApp();

  const [checkingUpdates, setCheckingUpdates] = useState(false);
  const [sentryConfigured, setSentryConfigured] = useState(false);
  const [appVersion, setAppVersion] = useState<string | null>(null);

  useEffect(() => {
    void ipc.isSentryConfigured().then(setSentryConfigured).catch(() => {});
    void ipc.getAppVersion().then(setAppVersion).catch(() => {});
  }, []);

  const buildKind = appVersion ? releaseKind(appVersion) : null;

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

  return (
    <>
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
    </>
  );
}
