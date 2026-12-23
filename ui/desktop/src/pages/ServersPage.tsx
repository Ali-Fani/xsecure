// SPDX-License-Identifier: MIT

import React, { useCallback, useEffect, useRef, useState } from "react";
import { ClipboardPaste, FileUp } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { ServersListTab, GROUP_ALL } from "@/components/servers/ServersListTab";
import { SubscriptionsTab, type SubscriptionDraft } from "@/components/servers/SubscriptionsTab";
import { AddVpnTab } from "@/components/servers/AddVpnTab";
import { useApp, type ServersTab } from "@/state/app-state";
import { useI18n } from "@/i18n";
import { ipc } from "@/lib/ipc";
import { classifyClipboardText } from "@/lib/clipboard-import";
import { formatTemplate } from "@/lib/format";
import { needsOvpnAuth, withOvpnAuth } from "@/lib/ovpn-auth";
import { OvpnAuthDialog } from "@/components/servers/OvpnAuthDialog";

export function ServersPage() {
  const { t } = useI18n();
  const {
    profiles,
    subscriptions,
    serversTab,
    setServersTab,
    refreshProfiles,
    refreshSubscriptions,
    setSelectedProfileId,
  } = useApp();

  const tab = serversTab;
  const [groupFilter, setGroupFilter] = useState<string>(GROUP_ALL);
  const [draft, setDraft] = useState<SubscriptionDraft | null>(null);
  const [highlightId, setHighlightId] = useState<string | null>(null);
  const [refreshingSubs, setRefreshingSubs] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // An `.ovpn` import waiting for its username and password; `null` credentials means cancelled.
  const [ovpnAuth, setOvpnAuth] = useState<((creds: [string, string] | null) => void) | null>(null);

  const importText = useCallback(
    async (text: string): Promise<boolean> => {
      let body = text.trim();
      if (needsOvpnAuth(body)) {
        const creds = await new Promise<[string, string] | null>((resolve) => setOvpnAuth(() => resolve));
        setOvpnAuth(null);
        if (!creds) return false;
        body = withOvpnAuth(body, ...creds);
      }
      try {
        const res = await ipc.importProfiles(body);
        await refreshProfiles();
        if (res.added.length > 0) {
          toast.success(formatTemplate(t("profiles_added"), res.added.length));
        }
        if (res.duplicates && res.duplicates > 0) {
          toast.info(formatTemplate(t("profiles_duplicates"), res.duplicates));
        }
        if (res.errors.length > 0) {
          toast.error(formatTemplate(t("profiles_rejected"), res.errors.length, res.errors[0]));
        }
        if (res.added.length === 0 && res.errors.length === 0 && !res.duplicates) {
          toast.info(t("profiles_nothing_imported"));
        }
        return res.added.length > 0;
      } catch (e) {
        toast.error(String(e));
        return false;
      }
    },
    [refreshProfiles, t]
  );

  /** Reads clipboard text for an input field; surfaces read errors without logging contents. */
  const readClipboard = useCallback(async (): Promise<string | null> => {
    try {
      const text = await ipc.readClipboardText();
      if (!text.trim()) {
        toast.error(t("profiles_clipboard_empty"));
        return null;
      }
      return text;
    } catch {
      toast.error(t("clip_read_failed"));
      return null;
    }
  }, [t]);

  const importFromClipboard = useCallback(async () => {
    let text: string;
    try {
      text = await ipc.readClipboardText();
    } catch {
      toast.error(t("clip_read_failed"));
      return;
    }
    const res = classifyClipboardText(text);
    switch (res.kind) {
      case "empty":
        toast.error(t("profiles_clipboard_empty"));
        break;
      case "unrecognized":
        toast.error(t("clip_unrecognized"));
        break;
      case "subscription_url":
        // Never auto-fetch an untrusted URL: prefill and wait for explicit confirmation.
        setDraft({ url: res.url, name: res.suggestedName });
        setServersTab("subscriptions");
        toast.info(t("clip_sub_detected"));
        break;
      case "profiles":
        await importText(res.text);
        setServersTab("servers");
        break;
    }
  }, [importText, setServersTab, t]);

  // Ctrl+V anywhere on the page (outside editable fields) triggers smart import.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!(e.ctrlKey || e.metaKey) || e.key.toLowerCase() !== "v") return;
      const el = document.activeElement as HTMLElement | null;
      if (el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.isContentEditable)) return;
      e.preventDefault();
      void importFromClipboard();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [importFromClipboard]);

  const handleFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    e.target.value = "";
    await importText(text);
    setServersTab("servers");
  };

  const handleRefreshSubs = async () => {
    setRefreshingSubs(true);
    try {
      const items = await ipc.refreshSubscriptions(null);
      await Promise.all([refreshSubscriptions(), refreshProfiles()]);
      const failed = items.filter((i) => i.error);
      if (failed.length > 0) {
        toast.warning(formatTemplate(t("subs_some_failed"), failed.length, items.length) + (failed[0].error ?? ""));
      } else {
        toast.success(formatTemplate(t("subs_refreshed"), items.length));
      }
    } catch (e) {
      toast.error(String(e));
    } finally {
      setRefreshingSubs(false);
    }
  };

  const tabs: { id: ServersTab; label: string; count?: number }[] = [
    { id: "servers", label: t("tab_servers"), count: profiles.length },
    { id: "subscriptions", label: t("tab_subscriptions"), count: subscriptions.length },
    { id: "add", label: t("tab_add_vpn") },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          role="tablist"
          className="inline-flex items-center gap-1 rounded-full bg-muted/70 p-1"
        >
          {tabs.map((tb) => (
            <button
              key={tb.id}
              type="button"
              role="tab"
              aria-selected={tab === tb.id}
              data-testid={`servers-tab-${tb.id}`}
              onClick={() => setServersTab(tb.id)}
              className={`flex items-center gap-2 rounded-full px-4 py-1.5 text-sm font-medium transition-colors cursor-pointer ${
                tab === tb.id
                  ? "bg-background text-foreground shadow-sm"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              {tb.label}
              {tb.count !== undefined && (
                <Badge variant="secondary" className="tabular-nums px-1.5 py-0">
                  {tb.count}
                </Badge>
              )}
            </button>
          ))}
        </div>
        <div className="flex items-center gap-2">
          <Button data-testid="import-clipboard" onClick={() => void importFromClipboard()}>
            <ClipboardPaste className="h-4 w-4" />
            {t("btn_import_clipboard")}
          </Button>
          <Button variant="outline" onClick={() => fileInputRef.current?.click()}>
            <FileUp className="h-4 w-4" />
            {t("btn_import_file_short")}
          </Button>
          <input
            ref={fileInputRef}
            type="file"
            accept=".conf,.ovpn,.json,.txt"
            className="hidden"
            onChange={(e) => void handleFile(e)}
          />
        </div>
      </div>

      {tab === "servers" && (
        <ServersListTab
          groupFilter={groupFilter}
          onGroupFilterChange={setGroupFilter}
          highlightId={highlightId}
          onGoImportClipboard={() => void importFromClipboard()}
          onGoSubscriptions={() => setServersTab("subscriptions")}
          onGoAddVpn={() => setServersTab("add")}
          onRefreshSubs={handleRefreshSubs}
          refreshingSubs={refreshingSubs}
        />
      )}
      {tab === "subscriptions" && (
        <SubscriptionsTab
          draft={draft}
          onDraftConsumed={() => setDraft(null)}
          onViewServers={(sub) => {
            setGroupFilter(sub.name);
            setServersTab("servers");
          }}
        />
      )}
      {tab === "add" && (
        <AddVpnTab
          onImportText={async (text) => {
            if (!text.trim()) {
              toast.error(t("profiles_clipboard_empty"));
              return false;
            }
            const added = await importText(text);
            if (added) setServersTab("servers");
            return added;
          }}
          onPasteClipboard={readClipboard}
          onCustomAdded={async (id) => {
            await refreshProfiles();
            toast.success(t("addvpn_added"));
            setGroupFilter(GROUP_ALL);
            setSelectedProfileId(id);
            setHighlightId(id);
            setServersTab("servers");
          }}
        />
      )}
      {ovpnAuth && (
        <OvpnAuthDialog onSubmit={(u, p) => ovpnAuth([u, p])} onCancel={() => ovpnAuth(null)} />
      )}
    </div>
  );
}
