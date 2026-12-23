// SPDX-License-Identifier: MIT

import { useMemo, useState } from "react";
import {
  Settings2,
  CheckCircle2,
  ClipboardPaste,
  Copy,
  Gauge,
  Globe,
  LayoutGrid,
  List,
  Loader2,
  QrCode,
  RefreshCw,
  Rss,
  Search,
  Sparkles,
  Trash2,
  Waves,
  Zap,
} from "lucide-react";
import { ServerDetailModal } from "@/components/servers/ServerDetailModal";
import { toast } from "sonner";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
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
} from "@/components/ui/alert-dialog";
import { QrCodeModal } from "@/components/QrCodeModal";
import { QualityBadge } from "@/components/servers/QualityBadge";
import { QualityBar } from "@/components/servers/QualityBar";
import { QualityDrawer } from "@/components/servers/QualityDrawer";
import type { QualityProfile } from "@/lib/ip-quality";
import { useQuality } from "@/lib/useQuality";
import { useApp } from "@/state/app-state";
import { useI18n } from "@/i18n";
import { ipc, type PingEntry, type ProfileSummary } from "@/lib/ipc";
import { engineDisplayName, formatTemplate } from "@/lib/format";
import { latencyClass } from "@/lib/latency";
import { effectiveServerId, isAuto } from "@/lib/auto";
import { AutoServerCard } from "@/components/servers/AutoServerCard";

export const GROUP_ALL = "__all__";
export const GROUP_MANUAL = "__manual__";

type SortKey = "default" | "quality" | "ping" | "name" | "protocol";

interface Props {
  groupFilter: string;
  onGroupFilterChange: (g: string) => void;
  highlightId: string | null;
  onGoImportClipboard: () => void;
  onGoSubscriptions: () => void;
  onGoAddVpn: () => void;
  onRefreshSubs: () => Promise<void>;
  refreshingSubs: boolean;
}

export function ServersListTab({
  groupFilter,
  onGroupFilterChange,
  highlightId,
  onGoImportClipboard,
  onGoSubscriptions,
  onGoAddVpn,
  onRefreshSubs,
  refreshingSubs,
}: Props) {
  const { t } = useI18n();
  const {
    profiles,
    subscriptions,
    status,
    switchingTargetId,
    selectedProfileId,
    setSelectedProfileId,
    refreshProfiles,
    switchServer,
    pings,
    setPings,
    chain,
    chainItems,
  } = useApp();

  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<SortKey>("default");
  const [compact, setCompact] = useState(false);
  const [testing, setTesting] = useState(false);
  const [editId, setEditId] = useState<string | null>(null);
  const [qrState, setQrState] = useState({ open: false, title: "", link: "" });
  const [removeTarget, setRemoveTarget] = useState<ProfileSummary | null>(null);
  const [useCase, setUseCase] = useState<QualityProfile>("Balanced");
  const [detailId, setDetailId] = useState<string | null>(null);
  const { state: quality, byId, error: qualityError, start, cancel } = useQuality();
  const qualityOf = (id: string) => byId.get(id)?.reports[useCase];
  const hasScores = quality.results.some((r) => !r.error);

  const best = profiles
    .flatMap((p) => {
      const report = qualityOf(p.id);
      return report ? [{ id: p.id, name: p.name, report }] : [];
    })
    .sort((a, b) => b.report.final_score - a.report.final_score)[0] ?? null;

  const handleScore = async () => {
    await start(profiles.map((p) => p.id));
    setSort("quality");
  };

  const choose = (id: string) => {
    if (status.state === "running") void switchServer(id);
    else setSelectedProfileId(id);
  };
  const detailProfile = profiles.find((p) => p.id === detailId);

  const groupNames = useMemo(() => {
    const set = new Set<string>();
    subscriptions.forEach((s) => set.add(s.name));
    profiles.forEach((p) => {
      if (p.group) set.add(p.group);
    });
    return Array.from(set).sort();
  }, [profiles, subscriptions]);
  const hasManual = profiles.some((p) => !p.group);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = profiles.filter((p) => {
      if (groupFilter === GROUP_MANUAL && p.group) return false;
      if (groupFilter !== GROUP_ALL && groupFilter !== GROUP_MANUAL && p.group !== groupFilter) {
        return false;
      }
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        p.server.toLowerCase().includes(q) ||
        p.protocol.toLowerCase().includes(q) ||
        (p.engine ?? "").toLowerCase().includes(q) ||
        engineDisplayName(p.engine, t).toLowerCase().includes(q)
      );
    });
    const sorted = [...list];
    if (sort === "name") sorted.sort((a, b) => a.name.localeCompare(b.name));
    else if (sort === "protocol") sorted.sort((a, b) => a.protocol.localeCompare(b.protocol));
    else if (sort === "quality") {
      const key = (p: ProfileSummary) =>
        quality.results.find((r) => r.id === p.id)?.reports[useCase]?.final_score ?? -1;
      sorted.sort((a, b) => key(b) - key(a));
    } else if (sort === "ping") {
      const key = (p: ProfileSummary) => {
        const e = pings[p.id];
        return e && !e.error && e.ms != null ? e.ms : Number.POSITIVE_INFINITY;
      };
      sorted.sort((a, b) => key(a) - key(b));
    }
    return sorted;
  }, [groupFilter, profiles, query, sort, pings, quality, useCase, t]);

  const handleTest = async (urlTest: boolean) => {
    if (profiles.length === 0) return;
    setTesting(true);
    try {
      const ids = profiles.map((p) => p.id);
      const entries = urlTest ? await ipc.urlTestProfiles(ids) : await ipc.pingProfiles(ids);
      const map: Record<string, PingEntry> = {};
      entries.forEach((en) => {
        map[en.id] = en;
      });
      setPings(map);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setTesting(false);
    }
  };

  const handleCopyLink = async (p: ProfileSummary) => {
    try {
      const link = await ipc.exportProfile(p.id);
      await navigator.clipboard.writeText(link);
      toast.success(formatTemplate(t("profiles_copied_link"), p.name));
    } catch (e) {
      toast.error(String(e));
    }
  };

  const handleShowQr = async (p: ProfileSummary) => {
    try {
      const link = await ipc.exportProfile(p.id);
      setQrState({ open: true, title: p.name, link });
    } catch (e) {
      toast.error(String(e));
    }
  };

  const handleRemoveConfirm = async () => {
    if (!removeTarget) return;
    try {
      await ipc.removeProfile(removeTarget.id);
      await refreshProfiles();
    } catch (e) {
      toast.error(String(e));
    } finally {
      setRemoveTarget(null);
    }
  };

  if (profiles.length === 0) {
    const cards = [
      { icon: ClipboardPaste, title: t("empty_clip_title"), desc: t("empty_clip_desc"), act: onGoImportClipboard },
      { icon: Rss, title: t("empty_sub_title"), desc: t("empty_sub_desc"), act: onGoSubscriptions },
      { icon: Waves, title: t("empty_custom_title"), desc: t("empty_custom_desc"), act: onGoAddVpn },
    ];
    return (
      <div className="space-y-3" data-testid="servers-empty">
        <p className="text-center text-sm text-muted-foreground py-4">{t("profiles_empty")}</p>
        <div className="grid gap-3 md:grid-cols-3">
          {cards.map((c) => {
            const Icon = c.icon;
            return (
              <button
                key={c.title}
                type="button"
                onClick={c.act}
                className="rounded-xl border p-5 text-start hover:border-primary/60 hover:bg-accent transition-colors cursor-pointer"
              >
                <Icon className="h-6 w-6 text-primary mb-3" />
                <p className="font-semibold">{c.title}</p>
                <p className="text-xs text-muted-foreground mt-1">{c.desc}</p>
              </button>
            );
          })}
        </div>
      </div>
    );
  }

  const pill = (value: string, label: string) => (
    <button
      key={value}
      type="button"
      onClick={() => onGroupFilterChange(value)}
      className={`rounded-full px-3 py-1 text-xs font-medium transition-colors cursor-pointer ${
        groupFilter === value
          ? "bg-primary text-primary-foreground"
          : "bg-muted/70 text-muted-foreground hover:text-foreground"
      }`}
    >
      {label}
    </button>
  );

  return (
    <div className="space-y-4">
      <AutoServerCard />

      <QualityBar
        profile={useCase}
        onProfileChange={setUseCase}
        onEvaluate={() => void handleScore()}
        onCancel={cancel}
        state={quality}
        error={qualityError}
        chained={status.state === "running" && status.mode === "tun"}
        best={best}
        onUseBest={choose}
        onDetails={setDetailId}
      />
      <div className="space-y-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="pointer-events-none absolute start-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={t("server_search_placeholder")}
              className="ps-8"
            />
          </div>
          <Select value={sort} onValueChange={(v) => setSort(v as SortKey)}>
            <SelectTrigger className="w-40" aria-label={t("sort_label")}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="default">{t("sort_default")}</SelectItem>
              {hasScores && <SelectItem value="quality">{t("sort_quality")}</SelectItem>}
              <SelectItem value="ping">{t("sort_ping")}</SelectItem>
              <SelectItem value="name">{t("sort_name")}</SelectItem>
              <SelectItem value="protocol">{t("sort_protocol")}</SelectItem>
            </SelectContent>
          </Select>
          <Button variant="outline" disabled={testing} onClick={() => void handleTest(false)}>
            {testing ? <Loader2 className="h-4 w-4 animate-spin" /> : <Gauge className="h-4 w-4" />}
            {t("btn_ping")}
          </Button>
          <Button variant="outline" disabled={testing} onClick={() => void handleTest(true)}>
            <Zap className="h-4 w-4" />
            {t("btn_url_test")}
          </Button>
          {subscriptions.length > 0 && (
            <Button
              variant="outline"
              size="icon"
              aria-label={t("btn_refresh_all")}
              title={t("btn_refresh_all")}
              disabled={refreshingSubs}
              onClick={() => void onRefreshSubs()}
            >
              {refreshingSubs ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <RefreshCw className="h-4 w-4" />
              )}
            </Button>
          )}
          <Button
            variant="outline"
            size="icon"
            aria-label={compact ? t("view_grid") : t("view_compact")}
            title={compact ? t("view_grid") : t("view_compact")}
            onClick={() => setCompact((v) => !v)}
          >
            {compact ? <LayoutGrid className="h-4 w-4" /> : <List className="h-4 w-4" />}
          </Button>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {pill(GROUP_ALL, t("profiles_all_groups"))}
          {groupNames.map((g) => pill(g, g))}
          {hasManual && pill(GROUP_MANUAL, t("group_manual"))}
        </div>
      </div>

      {visible.length === 0 ? (
        <Card>
          <CardContent className="py-10 text-center text-sm text-muted-foreground">
            {t("servers_no_match")}
          </CardContent>
        </Card>
      ) : (
        <div className={compact ? "grid gap-1.5" : "grid gap-2.5 grid-cols-1 xl:grid-cols-2"}>
          {visible.map((p) => {
            const isActive = effectiveServerId(status) === p.id;
            const isAutoPick = isActive && isAuto(status);
            const isSelected = !status.active_profile_id && selectedProfileId === p.id;
            const isSwitchingThis = switchingTargetId === p.id;
            const ping = pings[p.id];
            const engineLabel = engineDisplayName(p.engine, t);
            const failed = ping && (ping.error || ping.ms == null);
            const report = qualityOf(p.id);
            const isEntry = chain?.entry === p.id;
            const exitBlocked = !isEntry && !!chain?.entry && chainItems[p.id]?.as_exit === false;
            const uncheckedReason = byId.get(p.id)?.error;

            return (
              <Card
                key={p.id}
                data-testid={`server-card-${p.id}`}
                className={`transition-all cursor-pointer hover:border-primary/50 ${
                  isActive
                    ? "border-vpn bg-vpn/5"
                    : isSelected
                    ? "border-primary/60"
                    : ""
                } ${highlightId === p.id ? "ring-2 ring-primary" : ""}`}
                onClick={() => choose(p.id)}
              >
                <CardContent className={`flex items-center justify-between gap-3 ${compact ? "p-2.5" : "p-4"}`}>
                  {uncheckedReason && (
                    <span
                      role="img"
                      aria-label={formatTemplate(t("ipq_unchecked"), uncheckedReason)}
                      title={formatTemplate(t("ipq_unchecked"), uncheckedReason)}
                      className="flex h-11 w-11 shrink-0 items-center justify-center rounded-lg border text-muted-foreground"
                    >
                      –
                    </span>
                  )}
                  {report && (
                    <button
                      type="button"
                      data-testid={`quality-badge-${p.id}`}
                      aria-label={formatTemplate(t("ipq_details_named"), p.name)}
                      title={t("ipq_why")}
                      className="cursor-pointer rounded-lg focus:outline-none focus:ring-2 focus:ring-ring"
                      onClick={(e) => {
                        e.stopPropagation();
                        setDetailId(p.id);
                      }}
                    >
                      <QualityBadge report={report} />
                    </button>
                  )}
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex items-center gap-2">
                      <span
                        className={`h-2 w-2 rounded-full shrink-0 ${isActive ? "bg-vpn" : "bg-muted-foreground/40"}`}
                      />
                      <Globe
                        className={`h-4 w-4 shrink-0 ${isActive ? "text-vpn" : "text-muted-foreground"}`}
                      />
                      <p className="font-medium truncate">{p.name}</p>
                      {isActive && (
                        <Badge variant="vpn">
                          <CheckCircle2 className="h-3 w-3" />
                          {t("server_active_badge")}
                        </Badge>
                      )}
                      {isAutoPick && (
                        <Badge variant="outline">
                          <Sparkles className="h-3 w-3 text-vpn" />
                          {t("auto_badge")}
                        </Badge>
                      )}
                      {isSwitchingThis && <Loader2 className="h-3.5 w-3.5 animate-spin text-warning" />}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                      <span className="font-mono truncate max-w-[180px]">
                        {p.server}:{p.port}
                      </span>
                      <Badge variant="secondary" className="text-[10px]">
                        {p.protocol.toUpperCase()}
                      </Badge>
                      {engineLabel && (
                        <Badge variant="outline" className="text-[10px]">
                          {engineLabel}
                        </Badge>
                      )}
                      {isEntry && (
                        <Badge variant="outline" className="border-primary/50 text-[10px]">
                          {t("path_current_entry")}
                        </Badge>
                      )}
                      {p.tcp_only && (
                        <Badge variant="warning" className="text-[10px]">
                          {t("tcp_only_badge")}
                        </Badge>
                      )}
                      {ping && (
                        <span
                          className={`tabular-nums font-medium ${
                            failed ? "text-destructive" : latencyClass(ping.ms as number)
                          }`}
                        >
                          {failed ? t("profiles_ping_failed") : `${ping.ms} ms`}
                        </span>
                      )}
                    </div>
                    {exitBlocked && (
                      <p className="text-xs text-warning" data-testid={`exit-reason-${p.id}`}>
                        {t("path_exit_blocked")} <bdi>{chainItems[p.id].exit_reason}</bdi>
                      </p>
                    )}
                  </div>

                  <div className="flex items-center gap-1 shrink-0" onClick={(e) => e.stopPropagation()}>
                    {!p.source && (
                      <>
                        <Button
                          variant="ghost"
                          size="icon"
                          aria-label={formatTemplate(t("server_details_named"), p.name)}
                          onClick={() => setEditId(p.id)}
                        >
                          <Settings2 className="h-4 w-4" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          aria-label={formatTemplate(t("profiles_copy_link_named"), p.name)}
                          onClick={() => void handleCopyLink(p)}
                        >
                          <Copy className="h-4 w-4" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          aria-label={formatTemplate(t("profiles_qr_named"), p.name)}
                          onClick={() => void handleShowQr(p)}
                        >
                          <QrCode className="h-4 w-4" />
                        </Button>
                      </>
                    )}
                    <Button
                      variant="ghost"
                      size="icon"
                      aria-label={formatTemplate(t("profiles_remove_named"), p.name)}
                      onClick={() => setRemoveTarget(p)}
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

      <QualityDrawer
        target={detailProfile ? { id: detailProfile.id, name: detailProfile.name } : null}
        reports={detailId ? byId.get(detailId)?.reports : undefined}
        profile={useCase}
        onProfileChange={setUseCase}
        onClose={() => setDetailId(null)}
      />
      <ServerDetailModal
        profileId={editId}
        onClose={() => setEditId(null)}
        onSaved={async () => {
          await refreshProfiles();
        }}
      />

      <QrCodeModal
        open={qrState.open}
        onOpenChange={(open) => setQrState((s) => ({ ...s, open }))}
        title={qrState.title}
        link={qrState.link}
      />

      <AlertDialog open={removeTarget !== null} onOpenChange={(open) => !open && setRemoveTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("profiles_remove_title")}</AlertDialogTitle>
            <AlertDialogDescription>
              {formatTemplate(t("profiles_remove_confirm"), removeTarget?.name ?? "")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("btn_cancel")}</AlertDialogCancel>
            <AlertDialogAction onClick={() => void handleRemoveConfirm()}>{t("btn_remove")}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
