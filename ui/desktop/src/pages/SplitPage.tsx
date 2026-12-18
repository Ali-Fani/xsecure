// SPDX-License-Identifier: MIT

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  AppWindow,
  Check,
  FolderOpen,
  LayoutGrid,
  Loader2,
  Map as MapIcon,
  Activity,
  PanelRight,
  Plus,
  Search,
  Trash2,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Checkbox } from "@/components/ui/checkbox";
import { ScrollArea } from "@/components/ui/scroll-area";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useApp } from "@/state/app-state";
import { useI18n } from "@/i18n";
import {
  ipc,
  type AppRoute,
  type ConnectionInfo,
  type RouteMatchResult,
  type RouteTarget,
  type RoutingProfile,
  type RunningAppInfo,
  type SplitMode,
} from "@/lib/ipc";
import {
  APP_PRESETS,
  defaultRouteForMode,
  followedTarget,
  withGroup,
  type GroupKey,
  extractBaseName,
  formatDomainMatch,
  isExactPathMatcher,
  matcherKey,
  matcherValue,
  modeForDefaultRoute,
  normalizeAppRoutes,
  parseDomainLine,
  togglePresetRoute,
  withAppRoutes,
} from "@/lib/split-helpers";
import { formatTemplate } from "@/lib/format";
import { computeRates, type ConnTotals, type Rate } from "@/components/split/layout";
import { SplitFlowCanvas } from "@/components/split/SplitFlowCanvas";
import { SplitInspectorDrawer } from "@/components/split/SplitInspectorDrawer";
import type { InspectorSection } from "@/components/split/context";

export function SplitPage() {
  const { t } = useI18n();
  const {
    routing,
    profiles,
    status,
    selectedMode,
    setSelectedMode,
    isUserMode,
    saveRouting,
    activateRouting,
    removeRouting,
    upgradeToService,
  } = useApp();

  const activeProfile = useMemo<RoutingProfile | null>(() => {
    if (routing.active) {
      return routing.routing.find((r) => r.id === routing.active) ?? routing.routing[0] ?? null;
    }
    return routing.routing[0] ?? null;
  }, [routing]);

  const [draft, setDraft] = useState<RoutingProfile>(() =>
    activeProfile ?? {
      id: "default-split",
      name: "Daily Split",
      split: {
        mode: "Exclude",
        apps: [],
        app_routes: [],
        ips: [],
        domains: [],
        geoip: [],
        geosite: [],
      },
    }
  );

  const [domainsText, setDomainsText] = useState("");
  const [ipsText, setIpsText] = useState("");
  const [geoipText, setGeoipText] = useState("");
  const [geositeText, setGeositeText] = useState("");
  const [saving, setSaving] = useState(false);

  // Sync draft when switching routing profile from outside
  const lastProfileIdRef = useRef<string | null>(null);
  useEffect(() => {
    if (!activeProfile) return;
    if (lastProfileIdRef.current !== activeProfile.id) {
      lastProfileIdRef.current = activeProfile.id;
      setDraft({
        ...activeProfile,
        split: withAppRoutes(activeProfile.split, normalizeAppRoutes(activeProfile.split)),
      });
      setDomainsText(activeProfile.split.domains.map(formatDomainMatch).join("\n"));
      setIpsText(activeProfile.split.ips.join("\n"));
      setGeoipText(activeProfile.split.geoip.join("\n"));
      setGeositeText(activeProfile.split.geosite.join("\n"));
    }
  }, [activeProfile]);

  const debounceRef = useRef<number | null>(null);
  const scheduleSave = useCallback(
    (nextProfile: RoutingProfile) => {
      if (debounceRef.current !== null) window.clearTimeout(debounceRef.current);
      setSaving(true);
      debounceRef.current = window.setTimeout(() => {
        debounceRef.current = null;
        void saveRouting(nextProfile)
          .catch((e) => toast.error(String(e)))
          .finally(() => setSaving(false));
      }, 300);
    },
    [saveRouting]
  );

  useEffect(() => {
    return () => {
      if (debounceRef.current !== null) window.clearTimeout(debounceRef.current);
    };
  }, []);

  const appRoutes = useMemo(() => normalizeAppRoutes(draft.split), [draft.split]);
  const systemTarget = defaultRouteForMode(draft.split.mode);
  const effectiveMode = status.state === "running" ? status.mode : selectedMode;
  const showTunHint = effectiveMode !== "tun";

  // Always read the freshest draft so rapid or deferred commits (e.g. Undo) never apply stale state.
  const draftRef = useRef(draft);
  draftRef.current = draft;
  const lastActiveModeRef = useRef<SplitMode>("Exclude");
  if (draft.split.mode !== "Off") lastActiveModeRef.current = draft.split.mode;

  const commitSplit = (fn: (s: RoutingProfile["split"]) => RoutingProfile["split"]) => {
    const nextDraft: RoutingProfile = { ...draftRef.current, split: fn(draftRef.current.split) };
    draftRef.current = nextDraft;
    setDraft(nextDraft);
    scheduleSave(nextDraft);
  };

  const commitRoutes = (nextRoutes: AppRoute[], nextMode?: SplitMode) =>
    commitSplit((s) => withAppRoutes({ ...s, mode: nextMode ?? s.mode }, nextRoutes));

  const handleFlipRoute = (key: string, explicitTarget?: RouteTarget) => {
    const nextRoutes = appRoutes.map((r) =>
      matcherKey(r.matcher) === key
        ? { ...r, target: explicitTarget ?? (r.target === "Proxy" ? "Direct" : "Proxy") }
        : r
    );
    commitRoutes(nextRoutes);
  };

  const handleToggleExactPath = (key: string) => {
    const nextRoutes = appRoutes.map((r) => {
      if (matcherKey(r.matcher) !== key) return r;
      const curVal = matcherValue(r.matcher);
      const nextMatcher = isExactPathMatcher(r.matcher)
        ? { Name: extractBaseName(curVal) }
        : { Path: curVal };
      return { ...r, matcher: nextMatcher };
    });
    commitRoutes(nextRoutes);
  };

  const removeWithUndo = (remaining: AppRoute[], count: number) => {
    const previous = appRoutes;
    commitRoutes(remaining);
    toast(formatTemplate(t("split_removed_toast"), count), {
      action: { label: t("split_undo"), onClick: () => commitRoutes(previous) },
    });
  };
  const handleClearApps = () => removeWithUndo([], appRoutes.length);

  const handleAddApps = (entries: Array<{ name: string; path?: string }>) => {
    const existing = new Set(appRoutes.map((r) => matcherKey(r.matcher)));
    const next = [...appRoutes];
    const defaultNewTarget: RouteTarget = systemTarget === "Proxy" ? "Direct" : "Proxy";
    for (const entry of entries) {
      const base = extractBaseName(entry.name || entry.path || "");
      if (!base) continue;
      const k = base.toLowerCase();
      if (existing.has(k)) continue;
      existing.add(k);
      // Resilient base-name matching by default.
      next.push({
        matcher: entry.name.includes("\\") || entry.name.includes("/")
          ? { Path: entry.name }
          : { Name: base },
        target: defaultNewTarget,
      });
    }
    commitRoutes(next);
  };

  // Manual .exe dialog
  const [manualOpen, setManualOpen] = useState(false);
  const [manualExe, setManualExe] = useState("");
  const handleAddExeButton = async () => {
    const picked = await ipc.browseExeFile().catch(() => null);
    if (picked) {
      handleAddApps([{ name: extractBaseName(picked), path: picked }]);
    } else {
      setManualOpen(true);
    }
  };

  // Running Apps modal
  const [pickerOpen, setPickerOpen] = useState(false);
  const [pickerLoading, setPickerLoading] = useState(false);
  const [pickerSearch, setPickerSearch] = useState("");
  const [pickerApps, setPickerApps] = useState<RunningAppInfo[]>([]);
  const [pickerSelected, setPickerSelected] = useState<Set<string>>(new Set());

  const openRunningApps = async () => {
    setPickerOpen(true);
    setPickerLoading(true);
    setPickerSelected(new Set());
    try {
      const list = await ipc.listRunningApps();
      setPickerApps(list);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setPickerLoading(false);
    }
  };

  // Detect installed/running apps once so presets only appear for software that exists on this PC.
  useEffect(() => {
    let cancelled = false;
    ipc
      .listRunningApps()
      .then((list) => !cancelled && setPickerApps((prev) => (prev.length ? prev : list)))
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  const filteredPickerApps = useMemo(() => {
    const q = pickerSearch.trim().toLowerCase();
    return pickerApps.filter(
      (a) =>
        !q ||
        a.name.toLowerCase().includes(q) ||
        a.path.toLowerCase().includes(q)
    );
  }, [pickerApps, pickerSearch]);

  // Bulk / graph-driven target changes
  const handleSetRouteTarget = (keys: string[], target: RouteTarget) => {
    const set = new Set(keys);
    commitRoutes(appRoutes.map((r) => (set.has(matcherKey(r.matcher)) ? { ...r, target } : r)));
  };
  const handleRemoveApps = (keys: string[]) => {
    const set = new Set(keys);
    removeWithUndo(
      appRoutes.filter((r) => !set.has(matcherKey(r.matcher))),
      keys.length
    );
  };
  const handleSetRouteEnabled = (keys: string[], on: boolean) => {
    const set = new Set(keys);
    commitRoutes(appRoutes.map((r) => (set.has(matcherKey(r.matcher)) ? { ...r, enabled: on } : r)));
  };
  const handleSetGroupEnabled = (key: GroupKey, on: boolean) =>
    commitSplit((s) => withGroup(s, key, { enabled: on }));
  // Pinning to the target the mode already implies just returns the group to "follow My System".
  const handleSetGroupTarget = (key: GroupKey, target: RouteTarget) =>
    commitSplit((s) =>
      withGroup(s, key, { target: target === followedTarget(s.mode) ? null : target })
    );
  const handleSetRulesEnabled = (on: boolean) =>
    commitSplit((s) => ({ ...s, mode: on ? lastActiveModeRef.current : "Off" }));

  // Canvas view state
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [inspectorSection, setInspectorSection] = useState<InspectorSection>("domains");
  const [liveTraffic, setLiveTraffic] = useState(false);
  const [showMiniMap, setShowMiniMap] = useState(false);
  const [layoutNonce, setLayoutNonce] = useState(0);
  const [nodeSearch, setNodeSearch] = useState("");
  const [connections, setConnections] = useState<ConnectionInfo[]>([]);
  const isRunning = status.state === "running";

  const [rates, setRates] = useState<Record<string, Rate>>({});
  const appKeysRef = useRef<string[]>([]);
  appKeysRef.current = appRoutes.map((r) => matcherKey(r.matcher));

  useEffect(() => {
    if (!liveTraffic || !isRunning) {
      setConnections([]);
      setRates({});
      return;
    }
    let cancelled = false;
    let prev: ConnTotals = new Map();
    let last = performance.now();
    const poll = () =>
      ipc
        .listConnections()
        .then((c) => {
          if (cancelled) return;
          const now = performance.now();
          const { rates: r, next } = computeRates(prev, c, (now - last) / 1000, appKeysRef.current);
          prev = next;
          last = now;
          setConnections(c);
          setRates(r);
        })
        .catch(() => {});
    void poll();
    const id = window.setInterval(poll, 1500);
    return () => {
      cancelled = true;
      window.clearInterval(id);
    };
  }, [liveTraffic, isRunning]);

  const openInspector = (s: InspectorSection) => {
    setInspectorSection(s);
    setInspectorOpen(true);
  };

  const serverName = useMemo(
    () => profiles.find((pr) => pr.id === status.active_profile_id)?.name,
    [profiles, status.active_profile_id]
  );

  // Domains & IPs save
  const handleSaveDomainsIps = () => {
    const domains = domainsText
      .split(/\r?\n/)
      .map(parseDomainLine)
      .filter((x): x is NonNullable<typeof x> => x !== null);
    const ips = ipsText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    const next: RoutingProfile = {
      ...draft,
      split: { ...draft.split, domains, ips },
    };
    setDraft(next);
    void saveRouting(next);
  };

  // Geo presets
  const applyGeoPreset = (preset: "bypass_lan" | "iran" | "browsers") => {
    const next = { ...draft, split: { ...draft.split } };
    if (preset === "bypass_lan") {
      next.split.mode = "Exclude";
      next.split.geoip = Array.from(new Set([...next.split.geoip, "private"]));
      next.split.ips = Array.from(
        new Set([...next.split.ips, "192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"])
      );
      setGeoipText(next.split.geoip.join("\n"));
      setIpsText(next.split.ips.join("\n"));
    } else if (preset === "iran") {
      next.split.mode = "Exclude";
      next.split.geoip = Array.from(new Set([...next.split.geoip, "private", "ir"]));
      next.split.geosite = Array.from(new Set([...next.split.geosite, "ir"]));
      next.split.domains = [
        ...next.split.domains,
        ...(!next.split.domains.some((d) => "Suffix" in d && d.Suffix === "ir")
          ? [{ Suffix: "ir" }]
          : []),
      ];
      setGeoipText(next.split.geoip.join("\n"));
      setGeositeText(next.split.geosite.join("\n"));
      setDomainsText(next.split.domains.map(formatDomainMatch).join("\n"));
    } else {
      next.split.mode = "Include";
      const browserRoutes: AppRoute[] = [
        { matcher: { Name: "chrome.exe" }, target: "Proxy" },
        { matcher: { Name: "firefox.exe" }, target: "Proxy" },
        { matcher: { Name: "msedge.exe" }, target: "Proxy" },
      ];
      next.split = withAppRoutes(next.split, browserRoutes);
    }
    setDraft(next);
    void saveRouting(next);
  };

  const handleSaveGeo = () => {
    const geoip = geoipText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    const geosite = geositeText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    const next: RoutingProfile = {
      ...draft,
      split: { ...draft.split, geoip, geosite },
    };
    setDraft(next);
    void saveRouting(next);
  };

  // Rule Tester
  const [testHost, setTestHost] = useState("");
  const [testResult, setTestResult] = useState<RouteMatchResult | null>(null);
  const handleTestRoute = async () => {
    if (!testHost.trim()) return;
    try {
      setTestResult(await ipc.matchHost(testHost.trim()));
    } catch (e) {
      toast.error(String(e));
    }
  };

  return (
    <div className="flex h-full min-h-0 flex-col">
      {/* Toolbar */}
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b px-4 py-2.5">
        <Select
          value={draft.id}
          onValueChange={(id) => {
            const found = routing.routing.find((r) => r.id === id);
            if (found) {
              lastProfileIdRef.current = found.id;
              setDraft({
                ...found,
                split: withAppRoutes(found.split, normalizeAppRoutes(found.split)),
              });
              void activateRouting(found.id);
            }
          }}
        >
          <SelectTrigger className="w-48">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {routing.routing.map((r) => (
              <SelectItem key={r.id} value={r.id}>
                {r.name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Button
          variant="outline"
          size="sm"
          onClick={() => {
            const id = `rt-${Date.now()}`;
            const created: RoutingProfile = {
              id,
              name: t("split_new_name"),
              split: { mode: "Exclude", apps: [], app_routes: [], ips: [], domains: [], geoip: [], geosite: [] },
            };
            lastProfileIdRef.current = id;
            setDraft(created);
            void saveRouting(created).then(() => activateRouting(id));
          }}
        >
          <Plus className="h-4 w-4" />
          {t("btn_new")}
        </Button>
        {routing.routing.length > 1 && (
          <Button
            variant="ghost"
            size="icon"
            aria-label={t("btn_delete")}
            onClick={() => void removeRouting(draft.id)}
          >
            <Trash2 className="h-4 w-4 text-destructive" />
          </Button>
        )}
        {saving && (
          <span className="inline-flex items-center gap-1 text-xs text-primary">
            <Loader2 className="h-3.5 w-3.5 animate-spin" />
            {t("split_saving")}
          </span>
        )}

        <span className="mx-1 h-5 w-px bg-border" />

        <Button size="sm" onClick={() => void handleAddExeButton()}>
          <FolderOpen className="h-4 w-4" />
          {t("split_add_exe")}
        </Button>
        <Button size="sm" variant="outline" onClick={() => void openRunningApps()}>
          <AppWindow className="h-4 w-4" />
          {t("split_running_apps")}
        </Button>
        {APP_PRESETS.map((preset) => {
          const key = preset.exeName.toLowerCase();
          const active = appRoutes.some((r) => matcherKey(r.matcher) === key);
          const found = pickerApps.find((a) => extractBaseName(a.name).toLowerCase() === key);
          // Only offer presets for apps actually found on this device (or already routed).
          if (!active && !found) return null;
          return (
            <Button
              key={preset.id}
              size="sm"
              variant={active ? "secondary" : "outline"}
              data-testid={`preset-${preset.id}`}
              title={found?.path}
              className={active ? "border-primary/40 bg-primary/10 text-primary" : ""}
              onClick={() => commitRoutes(togglePresetRoute(appRoutes, preset))}
            >
              {active ? (
                <Check className="h-3.5 w-3.5" />
              ) : found?.icon_base64 ? (
                <img src={`data:image/png;base64,${found.icon_base64}`} alt="" className="h-4 w-4 object-contain" />
              ) : null}
              {preset.label}
            </Button>
          );
        })}
        {appRoutes.length > 0 && (
          <Button
            size="sm"
            variant="ghost"
            className="text-destructive hover:text-destructive"
            onClick={handleClearApps}
          >
            <Trash2 className="h-4 w-4" />
            {formatTemplate(t("split_clear_apps"), appRoutes.length)}
          </Button>
        )}

        <span className="mx-1 h-5 w-px bg-border" />

        <Input
          value={testHost}
          data-testid="toolbar-test-input"
          onChange={(e) => setTestHost(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && void handleTestRoute()}
          placeholder={t("split_tester_placeholder")}
          className="h-8 w-48 font-mono text-xs"
        />
        <Button size="sm" variant="outline" data-testid="toolbar-test-btn" onClick={() => void handleTestRoute()}>
          {t("split_tester_btn")}
        </Button>
        <Input
          value={nodeSearch}
          onChange={(e) => setNodeSearch(e.target.value)}
          placeholder={t("split_search_nodes")}
          className="h-8 w-36 text-xs"
        />

        <div className="ms-auto flex items-center gap-1">
          <Button
            size="sm"
            variant={liveTraffic ? "secondary" : "ghost"}
            aria-pressed={liveTraffic}
            data-testid="toggle-live-traffic"
            onClick={() => setLiveTraffic((v) => !v)}
          >
            <Activity className="h-4 w-4" />
            {t("split_live_traffic")}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => setLayoutNonce((n) => n + 1)}>
            <LayoutGrid className="h-4 w-4" />
            {t("split_auto_layout")}
          </Button>
          <Button
            size="sm"
            variant={showMiniMap ? "secondary" : "ghost"}
            aria-pressed={showMiniMap}
            onClick={() => setShowMiniMap((v) => !v)}
          >
            <MapIcon className="h-4 w-4" />
            {t("split_minimap")}
          </Button>
          <Button
            size="sm"
            variant={inspectorOpen ? "secondary" : "ghost"}
            aria-pressed={inspectorOpen}
            data-testid="toggle-inspector"
            onClick={() => setInspectorOpen((v) => !v)}
          >
            <PanelRight className="h-4 w-4" />
            {t("split_inspector_title")}
          </Button>
        </div>
      </div>

      {/* TUN-mode Hint Banner */}
      {showTunHint && (
        <div className="flex shrink-0 flex-wrap items-center justify-between gap-3 border-b border-warning/35 bg-warning/10 px-4 py-2 text-sm">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0 text-warning" />
            <span>{t("split_tun_hint")}</span>
          </div>
          <Button
            size="sm"
            variant="outline"
            onClick={() => {
              if (isUserMode) void upgradeToService();
              else setSelectedMode("tun");
            }}
          >
            {isUserMode ? t("hybrid_upgrade_btn") : t("split_switch_tun")}
          </Button>
        </div>
      )}

      {/* Workbench */}
      <div className="flex min-h-0 flex-1 overflow-hidden">
        <div className="relative min-h-0 min-w-0 flex-1">
          <SplitFlowCanvas
            profileId={draft.id}
            split={draft.split}
            appRoutes={appRoutes}
            mode={draft.split.mode}
            systemTarget={systemTarget}
            running={isRunning}
            serverName={serverName}
            engine={status.engine}
            delayMs={status.delay_ms}
            connections={connections}
            rates={rates}
            knownApps={pickerApps}
            liveTraffic={liveTraffic}
            showMiniMap={showMiniMap}
            searchQuery={nodeSearch}
            testResult={testResult}
            layoutNonce={layoutNonce}
            onSetSystemTarget={(target) => {
              if (target === systemTarget || draft.split.mode === "Off") return;
              commitRoutes(appRoutes, modeForDefaultRoute(target));
              toast.info(
                formatTemplate(
                  t("split_system_flip_toast"),
                  target === "Proxy" ? t("split_route_vpn") : t("split_route_direct"),
                  target === "Proxy" ? t("split_route_direct") : t("split_route_vpn")
                )
              );
            }}
            onSetRouteTarget={handleSetRouteTarget}
            onFlipRoute={(key) => handleFlipRoute(key)}
            onSetGroupTarget={handleSetGroupTarget}
            onSetGroupEnabled={handleSetGroupEnabled}
            onSetRouteEnabled={handleSetRouteEnabled}
            onSetRulesEnabled={handleSetRulesEnabled}
            onRemoveApps={handleRemoveApps}
            onToggleExact={handleToggleExactPath}
            onOpenInspector={openInspector}
          />
          {appRoutes.length === 0 && (
            <p className="pointer-events-none absolute inset-x-0 top-3 mx-auto w-fit rounded-lg border border-dashed bg-card/80 px-3 py-1.5 text-xs text-muted-foreground">
              {t("split_empty_apps")}
            </p>
          )}
          {testResult && (
            <div
              data-testid="test-result-pill"
              className="absolute start-1/2 top-3 flex -translate-x-1/2 items-center gap-2 rounded-full border bg-card px-3 py-1 text-xs shadow-lg rtl:translate-x-1/2"
            >
              <Badge variant={testResult.outbound === "proxy" ? "vpn" : "direct"}>
                {testResult.outbound.toUpperCase()}
              </Badge>
              <span className="font-mono">{testResult.rule ?? t("split_tester_no_rule")}</span>
              <button
                type="button"
                aria-label={t("btn_close")}
                onClick={() => setTestResult(null)}
                className="cursor-pointer text-muted-foreground hover:text-foreground"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )}
        </div>
        <SplitInspectorDrawer
          open={inspectorOpen}
          section={inspectorSection}
          onSectionChange={setInspectorSection}
          onClose={() => setInspectorOpen(false)}
          domainsText={domainsText}
          ipsText={ipsText}
          geoipText={geoipText}
          geositeText={geositeText}
          onDomainsText={setDomainsText}
          onIpsText={setIpsText}
          onGeoipText={setGeoipText}
          onGeositeText={setGeositeText}
          onSaveDomainsIps={handleSaveDomainsIps}
          onSaveGeo={handleSaveGeo}
          onPreset={applyGeoPreset}
          testHost={testHost}
          onTestHost={setTestHost}
          onTest={() => void handleTestRoute()}
          testResult={testResult}
        />
      </div>

      {/* Manual .exe Add Dialog */}
      <Dialog open={manualOpen} onOpenChange={setManualOpen}>
        <DialogContent className="max-w-sm">
          <DialogHeader>
            <DialogTitle>{t("split_manual_exe_title")}</DialogTitle>
          </DialogHeader>
          <Input
            value={manualExe}
            onChange={(e) => setManualExe(e.target.value)}
            placeholder={t("split_manual_exe_placeholder")}
            className="font-mono"
            onKeyDown={(e) => {
              if (e.key === "Enter" && manualExe.trim()) {
                handleAddApps([{ name: manualExe.trim() }]);
                setManualExe("");
                setManualOpen(false);
              }
            }}
          />
          <DialogFooter>
            <Button variant="outline" onClick={() => setManualOpen(false)}>
              {t("btn_cancel")}
            </Button>
            <Button
              onClick={() => {
                if (manualExe.trim()) {
                  handleAddApps([{ name: manualExe.trim() }]);
                  setManualExe("");
                  setManualOpen(false);
                }
              }}
            >
              {t("btn_add")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Running Apps Picker Modal */}
      <Dialog open={pickerOpen} onOpenChange={setPickerOpen}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>{t("split_pick_title")}</DialogTitle>
          </DialogHeader>
          <div className="relative">
            <Search className="pointer-events-none absolute start-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
            <Input
              value={pickerSearch}
              onChange={(e) => setPickerSearch(e.target.value)}
              placeholder={t("split_pick_search")}
              className="ps-8"
            />
          </div>
          <ScrollArea className="h-64 rounded-lg border p-1">
            {pickerLoading ? (
              <div className="flex items-center justify-center h-full gap-2 text-sm text-muted-foreground">
                <Loader2 className="h-4 w-4 animate-spin" />
                {t("split_pick_scanning")}
              </div>
            ) : filteredPickerApps.length === 0 ? (
              <p className="p-6 text-center text-sm text-muted-foreground">
                {t("split_pick_empty")}
              </p>
            ) : (
              <div className="space-y-1">
                {filteredPickerApps.map((app) => {
                  const checked = pickerSelected.has(app.name);
                  return (
                    <label
                      key={`${app.source}-${app.path}`}
                      className="flex items-center gap-3 rounded-lg px-2.5 py-2 hover:bg-accent cursor-pointer"
                    >
                      <Checkbox
                        checked={checked}
                        onCheckedChange={(val) => {
                          setPickerSelected((prev) => {
                            const next = new Set(prev);
                            if (val) next.add(app.name);
                            else next.delete(app.name);
                            return next;
                          });
                        }}
                      />
                      {app.icon_base64 ? (
                        <img
                          src={`data:image/png;base64,${app.icon_base64}`}
                          alt=""
                          className="h-6 w-6 rounded object-contain shrink-0"
                        />
                      ) : (
                        <AppWindow className="h-5 w-5 text-muted-foreground shrink-0" />
                      )}
                      <div className="min-w-0 flex-1">
                        <p className="text-sm font-medium truncate">{app.name}</p>
                        <p className="text-[11px] font-mono text-muted-foreground truncate">
                          {app.path}
                        </p>
                      </div>
                      <Badge variant={app.source === "running" ? "vpn" : "secondary"}>
                        {app.source === "running"
                          ? t("split_pick_running_badge")
                          : t("split_pick_installed_badge")}
                      </Badge>
                    </label>
                  );
                })}
              </div>
            )}
          </ScrollArea>
          <DialogFooter>
            <Button variant="outline" onClick={() => setPickerOpen(false)}>
              {t("btn_cancel")}
            </Button>
            <Button
              disabled={pickerSelected.size === 0}
              onClick={() => {
                handleAddApps(Array.from(pickerSelected).map((name) => ({ name })));
                setPickerOpen(false);
              }}
            >
              {t("split_pick_add")} ({pickerSelected.size})
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
