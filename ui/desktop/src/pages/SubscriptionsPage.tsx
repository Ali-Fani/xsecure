// SPDX-License-Identifier: MIT

import { useState } from "react";
import { Loader2, Plus, RefreshCw, Rss, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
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
} from "@/components/ui/alert-dialog";
import { useApp } from "@/state/app-state";
import { useI18n } from "@/i18n";
import { ipc, type SubscriptionSummary } from "@/lib/ipc";
import { formatTemplate, formatUnixTime } from "@/lib/format";

export function SubscriptionsPage() {
  const { t } = useI18n();
  const { subscriptions, refreshSubscriptions, refreshProfiles } = useApp();

  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [userAgent, setUserAgent] = useState("");
  const [adding, setAdding] = useState(false);
  const [refreshingId, setRefreshingId] = useState<string | null>(null);
  const [removeTarget, setRemoveTarget] = useState<SubscriptionSummary | null>(null);

  const handleAdd = async () => {
    if (!name.trim() || !url.trim().toLowerCase().startsWith("https://")) {
      toast.error(t("subs_err_fields"));
      return;
    }
    setAdding(true);
    try {
      const id = await ipc.addSubscription(name.trim(), url.trim(), userAgent.trim() || undefined);
      setName("");
      setUrl("");
      setUserAgent("");
      const items = await ipc.refreshSubscriptions(id);
      await Promise.all([refreshSubscriptions(), refreshProfiles()]);
      const first = items[0];
      if (first?.error) {
        toast.warning(t("subs_added_failed") + first.error);
      } else {
        toast.success(formatTemplate(t("subs_added_fetched"), first?.profiles ?? 0));
      }
    } catch (e) {
      toast.error(String(e));
    } finally {
      setAdding(false);
    }
  };

  const handleRefresh = async (id?: string) => {
    setRefreshingId(id ?? "__all__");
    try {
      const items = await ipc.refreshSubscriptions(id ?? null);
      await Promise.all([refreshSubscriptions(), refreshProfiles()]);
      const failed = items.filter((i) => i.error);
      if (failed.length > 0) {
        toast.warning(
          formatTemplate(t("subs_some_failed"), failed.length, items.length) +
            (failed[0].error ?? "")
        );
      } else if (id) {
        toast.success(formatTemplate(t("subs_fetched"), items[0]?.profiles ?? 0));
      } else {
        toast.success(formatTemplate(t("subs_refreshed"), items.length));
      }
    } catch (e) {
      toast.error(String(e));
    } finally {
      setRefreshingId(null);
    }
  };

  const handleRemove = async () => {
    if (!removeTarget) return;
    try {
      await ipc.removeSubscription(removeTarget.id);
      await Promise.all([refreshSubscriptions(), refreshProfiles()]);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setRemoveTarget(null);
    }
  };

  return (
    <div className="space-y-5">
      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("subs_add_title")}</CardTitle>
          <CardDescription>{t("subs_add_desc")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid gap-3 md:grid-cols-3">
            <div className="space-y-1.5">
              <Label>{t("subs_name_label")}</Label>
              <Input
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={t("subs_aut_name")}
              />
            </div>
            <div className="space-y-1.5 md:col-span-2">
              <Label>{t("subs_url_label")}</Label>
              <Input
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://example.com/sub"
                className="font-mono"
              />
            </div>
          </div>
          <div className="flex flex-wrap items-end justify-between gap-3">
            <div className="space-y-1.5 flex-1 min-w-[200px] max-w-sm">
              <Label>{t("subs_ua_label")}</Label>
              <Input
                value={userAgent}
                onChange={(e) => setUserAgent(e.target.value)}
                placeholder={t("subs_aut_ua")}
              />
            </div>
            <div className="flex gap-2">
              <Button variant="outline" disabled={refreshingId !== null} onClick={() => void handleRefresh()}>
                {refreshingId === "__all__" ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <RefreshCw className="h-4 w-4" />
                )}
                {t("btn_refresh_all")}
              </Button>
              <Button disabled={adding} onClick={() => void handleAdd()}>
                {adding ? <Loader2 className="h-4 w-4 animate-spin" /> : <Plus className="h-4 w-4" />}
                {t("btn_add")}
              </Button>
            </div>
          </div>
        </CardContent>
      </Card>

      {subscriptions.length === 0 ? (
        <Card>
          <CardContent className="py-10 text-center text-sm text-muted-foreground">
            {t("subs_empty")}
          </CardContent>
        </Card>
      ) : (
        <div className="space-y-2.5">
          {subscriptions.map((sub) => {
            const updated = formatUnixTime(sub.last_updated_unix) || t("wire_never");
            const summary = sub.user_agent
              ? formatTemplate(
                  t("wire_sub_summary_ua"),
                  sub.host,
                  sub.profile_count,
                  sub.user_agent,
                  updated
                )
              : formatTemplate(t("wire_sub_summary"), sub.host, sub.profile_count, updated);

            return (
              <Card key={sub.id}>
                <CardContent className="p-4 flex flex-wrap items-center justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <div className="flex items-center gap-2">
                      <Rss className="h-4 w-4 text-primary shrink-0" />
                      <p className="font-semibold truncate">{sub.name}</p>
                      <Badge variant="secondary" className="tabular-nums">
                        {sub.profile_count}
                      </Badge>
                    </div>
                    <p className="text-xs text-muted-foreground font-mono truncate">{summary}</p>
                    {sub.last_error && (
                      <p className="text-xs text-destructive">{sub.last_error}</p>
                    )}
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={refreshingId !== null}
                      onClick={() => void handleRefresh(sub.id)}
                    >
                      {refreshingId === sub.id ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <RefreshCw className="h-3.5 w-3.5" />
                      )}
                      {t("btn_refresh")}
                    </Button>
                    <Button
                      variant="ghost"
                      size="icon"
                      aria-label={t("btn_remove")}
                      onClick={() => setRemoveTarget(sub)}
                    >
                      <Trash2 className="h-4 w-4 text-destructive" />
                    </Button>
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}

      <AlertDialog
        open={removeTarget !== null}
        onOpenChange={(open) => !open && setRemoveTarget(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("subs_remove_title")}</AlertDialogTitle>
            <AlertDialogDescription>
              {formatTemplate(
                t("subs_remove_content"),
                removeTarget?.name ?? "",
                removeTarget?.profile_count ?? 0
              )}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("btn_cancel")}</AlertDialogCancel>
            <AlertDialogAction onClick={() => void handleRemove()}>
              {t("btn_remove")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
