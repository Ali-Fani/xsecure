// SPDX-License-Identifier: MIT

import { useEffect, useState } from "react";
import { Download, ShieldCheck, AlertTriangle } from "lucide-react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { useI18n } from "@/i18n";
import { ipc, type UpdateInfo } from "@/lib/ipc";
import { formatBytes, formatTemplate } from "@/lib/format";
import { toast } from "sonner";

export function UpdateDialog({
  open,
  onOpenChange,
  info,
  isConnected,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  info: UpdateInfo | null;
  isConnected: boolean;
}) {
  const { t } = useI18n();
  const [downloading, setDownloading] = useState(false);
  const [progress, setProgress] = useState<{ downloaded: number; total?: number | null }>({
    downloaded: 0,
    total: null,
  });

  useEffect(() => {
    if (!open) return;
    let unsub: (() => void) | undefined;
    void ipc
      .onUpdateProgress((p) => {
        setProgress({ downloaded: p.downloaded, total: p.total });
      })
      .then((u) => {
        unsub = u;
      });
    return () => {
      if (unsub) unsub();
    };
  }, [open]);

  if (!info) return null;

  const pct =
    progress.total && progress.total > 0
      ? Math.min(100, Math.round((progress.downloaded / progress.total) * 100))
      : null;

  const handleInstall = async () => {
    setDownloading(true);
    try {
      await ipc.downloadAndInstallUpdate(info.channel);
      toast.success(t("updates_ready"));
    } catch (e) {
      toast.error(formatTemplate(t("updates_error"), String(e)));
    } finally {
      setDownloading(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <ShieldCheck className="h-5 w-5 text-primary" />
            {formatTemplate(
              t("updates_available_title"),
              info.latest_version ?? info.current_version
            )}
          </DialogTitle>
          <DialogDescription className="flex items-center gap-2 pt-1">
            <span>
              {t("updates_current_version")}: {info.current_version}
            </span>
            <Badge variant={info.channel === "beta" ? "warning" : "default"}>
              {formatTemplate(
                t("updates_channel_badge"),
                info.channel === "beta"
                  ? t("updates_channel_beta")
                  : t("updates_channel_stable")
              )}
            </Badge>
          </DialogDescription>
        </DialogHeader>

        {info.notes && (
          <pre className="max-h-48 overflow-auto rounded-lg border bg-muted/40 p-3 text-xs font-mono whitespace-pre-wrap">
            {info.notes}
          </pre>
        )}

        {info.is_portable && (
          <div className="flex items-start gap-2 rounded-lg border border-warning/30 bg-warning/10 p-3 text-xs">
            <AlertTriangle className="h-4 w-4 shrink-0 text-warning mt-0.5" />
            <span>{t("updates_portable_note")}</span>
          </div>
        )}

        {isConnected && (
          <p className="text-xs text-muted-foreground">
            {t("updates_active_session_note")}
          </p>
        )}

        {downloading && (
          <div className="space-y-1.5">
            <div className="flex justify-between text-xs text-muted-foreground">
              <span>{t("updates_downloading")}</span>
              <span className="tabular-nums">
                {pct !== null
                  ? `${pct}%`
                  : formatBytes(progress.downloaded)}
              </span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-muted">
              <div
                className="h-full bg-primary transition-all duration-200"
                style={{ width: `${pct ?? 45}%` }}
              />
            </div>
          </div>
        )}

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("btn_cancel")}
          </Button>
          <Button onClick={handleInstall} disabled={downloading}>
            <Download className="h-4 w-4" />
            {info.is_portable
              ? t("updates_download_portable")
              : t("updates_download_install")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
