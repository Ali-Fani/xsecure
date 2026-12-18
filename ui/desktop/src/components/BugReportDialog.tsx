// SPDX-License-Identifier: MIT

import { useEffect, useState } from "react";
import { Bug, Copy, ExternalLink, Send } from "lucide-react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { useI18n } from "@/i18n";
import { ipc } from "@/lib/ipc";
import { formatTemplate } from "@/lib/format";
import { toast } from "sonner";

export function BugReportDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const { t } = useI18n();
  const [summary, setSummary] = useState("");
  const [description, setDescription] = useState("");
  const [email, setEmail] = useState("");
  const [attachLogs, setAttachLogs] = useState(true);
  const [diagnostics, setDiagnostics] = useState("");
  const [loadingDiag, setLoadingDiag] = useState(false);
  const [sentryConfigured, setSentryConfigured] = useState(false);
  const [sending, setSending] = useState(false);

  useEffect(() => {
    if (!open) return;
    let active = true;
    setLoadingDiag(true);
    void Promise.all([
      ipc.isSentryConfigured().catch(() => false),
      ipc.getScrubbedDiagnostics().catch(() => ""),
    ]).then(([configured, diag]) => {
      if (!active) return;
      setSentryConfigured(configured);
      setDiagnostics(diag);
      setLoadingDiag(false);
    });
    return () => {
      active = false;
    };
  }, [open]);

  const buildReportText = () => {
    const parts = [`# ${summary.trim() || "Bug report"}`];
    if (description.trim()) parts.push(description.trim());
    if (email.trim()) parts.push(`Contact: ${email.trim()}`);
    if (attachLogs && diagnostics) {
      parts.push("```\n" + diagnostics + "\n```");
    }
    return parts.join("\n\n");
  };

  const handleCopyDiagnostics = async () => {
    try {
      await navigator.clipboard.writeText(buildReportText());
      toast.success(t("bug_copied_title"), { description: t("bug_copied_body") });
    } catch {
      toast.error(t("profiles_clipboard_empty"));
    }
  };

  const handleSubmit = async () => {
    if (!summary.trim() && !description.trim()) {
      toast.error(t("bug_err_empty"));
      return;
    }
    if (!sentryConfigured) {
      await handleCopyDiagnostics();
      window.open("https://github.com/xsecure/xsecure/issues/new", "_blank", "noopener,noreferrer");
      onOpenChange(false);
      return;
    }
    setSending(true);
    try {
      const res = await ipc.sendBugReport(
        summary.trim(),
        description.trim(),
        email.trim(),
        attachLogs
      );
      if (res.sent) {
        toast.success(t("bug_sent_title"), {
          description: formatTemplate(t("bug_sent_body"), res.event_id ?? "ok"),
        });
        setSummary("");
        setDescription("");
        onOpenChange(false);
      } else {
        toast.error(formatTemplate(t("bug_send_failed"), res.error ?? "unknown"));
      }
    } catch (e) {
      toast.error(formatTemplate(t("bug_send_failed"), String(e)));
    } finally {
      setSending(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Bug className="h-5 w-5 text-primary" />
            {t("bug_dialog_title")}
          </DialogTitle>
          <DialogDescription>
            {sentryConfigured
              ? t("settings_sentry_desc")
              : t("bug_sentry_unconfigured_note")}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-3">
          <div className="space-y-1.5">
            <Label htmlFor="bug-summary">{t("bug_summary_label")}</Label>
            <Input
              id="bug-summary"
              value={summary}
              onChange={(e) => setSummary(e.target.value)}
              placeholder={t("bug_summary_placeholder")}
            />
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="bug-desc">{t("bug_desc_label")}</Label>
            <Textarea
              id="bug-desc"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder={t("bug_desc_placeholder")}
              rows={3}
            />
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="bug-email">{t("bug_email_label")}</Label>
            <Input
              id="bug-email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder={t("bug_email_placeholder")}
            />
          </div>

          <div className="flex items-center justify-between rounded-lg border px-3 py-2">
            <Label htmlFor="bug-attach" className="text-sm font-normal">
              {t("bug_attach_logs")}
            </Label>
            <Switch
              id="bug-attach"
              checked={attachLogs}
              onCheckedChange={setAttachLogs}
            />
          </div>

          {attachLogs && (
            <div className="space-y-1">
              <span className="text-xs font-medium text-muted-foreground">
                {t("bug_preview_header")}
              </span>
              <pre className="max-h-28 overflow-auto rounded-lg border bg-muted/40 p-2.5 text-[11px] font-mono text-muted-foreground whitespace-pre-wrap">
                {loadingDiag ? t("bug_preview_loading") : diagnostics}
              </pre>
            </div>
          )}
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={handleCopyDiagnostics}>
            <Copy className="h-4 w-4" />
            {t("bug_btn_copy_diag")}
          </Button>
          <Button onClick={handleSubmit} disabled={sending}>
            {sentryConfigured ? (
              <>
                <Send className="h-4 w-4" />
                {sending ? t("bug_sending") : t("bug_btn_send")}
              </>
            ) : (
              <>
                <ExternalLink className="h-4 w-4" />
                {t("bug_btn_github")}
              </>
            )}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
