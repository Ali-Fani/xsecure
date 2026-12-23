// SPDX-License-Identifier: MIT

import { ShieldCheck, UserCheck } from "lucide-react";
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
import { ipc } from "@/lib/ipc";

/** Service status and component version. */
export function SystemTab() {
  const { t } = useI18n();
  const { hello, serviceState, isUserMode, upgradeToService, refreshAll } = useApp();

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
  );
}
