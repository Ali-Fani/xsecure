// SPDX-License-Identifier: MIT

import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  AppWindow,
  Check,
  FolderOpen,
  Globe2,
  Laptop,
  Loader2,
  Plus,
  Route,
  Search,
  Shield,
  Trash2,
  Wifi,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Checkbox } from "@/components/ui/checkbox";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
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
  type RouteMatchResult,
  type RouteTarget,
  type RoutingProfile,
  type RunningAppInfo,
  type SplitMode,
} from "@/lib/ipc";
import {
  APP_PRESETS,
  defaultRouteForMode,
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

interface WireGeometry {
  key: string;
  x1: number;
  y1: number;
  x2: number;
  y2: number;
  target: RouteTarget;
  dashed?: boolean;
}

function bezierPath(x1: number, y1: number, x2: number, y2: number): string {
  const dx = Math.max(48, Math.abs(x2 - x1) * 0.52);
  const dir = x2 >= x1 ? 1 : -1;
  return `M ${x1} ${y1} C ${x1 + dx * dir} ${y1}, ${x2 - dx * dir} ${y2}, ${x2} ${y2}`;
}

export function SplitPage() {
  const { t, isRtl } = useI18n();
  const {
    routing,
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

  const commitRoutes = (nextRoutes: AppRoute[], nextMode?: SplitMode) => {
    const mode = nextMode ?? draft.split.mode;
    const nextDraft: RoutingProfile = {
      ...draft,
      split: withAppRoutes({ ...draft.split, mode }, nextRoutes),
    };
    setDraft(nextDraft);
    scheduleSave(nextDraft);
  };

  const handleToggleSystemDefault = () => {
    const nextTarget: RouteTarget = systemTarget === "Proxy" ? "Direct" : "Proxy";
    commitRoutes(appRoutes, modeForDefaultRoute(nextTarget));
  };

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

  const handleRemoveApp = (key: string) => {
    commitRoutes(appRoutes.filter((r) => matcherKey(r.matcher) !== key));
  };

  const handleClearApps = () => {
    commitRoutes([]);
  };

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

  const filteredPickerApps = useMemo(() => {
    const q = pickerSearch.trim().toLowerCase();
    return pickerApps.filter(
      (a) =>
        !q ||
        a.name.toLowerCase().includes(q) ||
        a.path.toLowerCase().includes(q)
    );
  }, [pickerApps, pickerSearch]);

  // SVG Wire Measurement + Drag-to-Rewire
  const canvasRef = useRef<HTMLDivElement | null>(null);
  const sourcePortRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const vpnPortRef = useRef<HTMLDivElement | null>(null);
  const directPortRef = useRef<HTMLDivElement | null>(null);
  const [wires, setWires] = useState<WireGeometry[]>([]);
  const [dragging, setDragging] = useState<{
    key: string;
    x1: number;
    y1: number;
    x2: number;
    y2: number;
    hoverTarget: RouteTarget | null;
  } | null>(null);

  const measureWires = useCallback(() => {
    const root = canvasRef.current;
    if (!root) return;
    const rootRect = root.getBoundingClientRect();
    const vpnEl = vpnPortRef.current;
    const directEl = directPortRef.current;
    if (!vpnEl || !directEl) return;

    const portCenter = (el: HTMLElement) => {
      const r = el.getBoundingClientRect();
      return { x: r.left + r.width / 2 - rootRect.left, y: r.top + r.height / 2 - rootRect.top };
    };

    const vpnPt = portCenter(vpnEl);
    const directPt = portCenter(directEl);
    const computed: WireGeometry[] = [];

    const sysEl = sourcePortRefs.current["__system__"];
    if (sysEl) {
      const s = portCenter(sysEl);
      const tPt = systemTarget === "Proxy" ? vpnPt : directPt;
      computed.push({
        key: "__system__",
        x1: s.x,
        y1: s.y,
        x2: tPt.x,
        y2: tPt.y,
        target: systemTarget,
        dashed: true,
      });
    }

    for (const r of appRoutes) {
      const k = matcherKey(r.matcher);
      const el = sourcePortRefs.current[k];
      if (!el) continue;
      const s = portCenter(el);
      const tPt = r.target === "Proxy" ? vpnPt : directPt;
      computed.push({
        key: k,
        x1: s.x,
        y1: s.y,
        x2: tPt.x,
        y2: tPt.y,
        target: r.target,
      });
    }

    setWires(computed);
  }, [appRoutes, systemTarget]);

  useLayoutEffect(() => {
    measureWires();
    const ro = new ResizeObserver(() => measureWires());
    if (canvasRef.current) ro.observe(canvasRef.current);
    window.addEventListener("resize", measureWires);
    return () => {
      ro.disconnect();
      window.removeEventListener("resize", measureWires);
    };
  }, [measureWires, isRtl]);

  const startDragWire = (key: string, e: React.PointerEvent<HTMLButtonElement>) => {
    const root = canvasRef.current;
    if (!root) return;
    e.preventDefault();
    const rootRect = root.getBoundingClientRect();
    const r = e.currentTarget.getBoundingClientRect();
    const x1 = r.left + r.width / 2 - rootRect.left;
    const y1 = r.top + r.height / 2 - rootRect.top;
    setDragging({ key, x1, y1, x2: x1, y2: y1, hoverTarget: null });
  };

  useEffect(() => {
    if (!dragging) return;
    const onMove = (e: PointerEvent) => {
      const root = canvasRef.current;
      if (!root) return;
      const rootRect = root.getBoundingClientRect();
      const x2 = e.clientX - rootRect.left;
      const y2 = e.clientY - rootRect.top;
      let hoverTarget: RouteTarget | null = null;
      const vpnCard = document.getElementById("split-target-vpn");
      const directCard = document.getElementById("split-target-direct");
      if (vpnCard) {
        const vr = vpnCard.getBoundingClientRect();
        if (e.clientX >= vr.left && e.clientX <= vr.right && e.clientY >= vr.top && e.clientY <= vr.bottom) {
          hoverTarget = "Proxy";
        }
      }
      if (directCard) {
        const dr = directCard.getBoundingClientRect();
        if (e.clientX >= dr.left && e.clientX <= dr.right && e.clientY >= dr.top && e.clientY <= dr.bottom) {
          hoverTarget = "Direct";
        }
      }
      setDragging((prev) => (prev ? { ...prev, x2, y2, hoverTarget } : null));
    };
    const onUp = () => {
      setDragging((prev) => {
        if (prev?.hoverTarget) {
          if (prev.key === "__system__") {
            commitRoutes(appRoutes, modeForDefaultRoute(prev.hoverTarget));
          } else {
            handleFlipRoute(prev.key, prev.hoverTarget);
          }
        }
        return null;
      });
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
    return () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
    };
  });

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
      const res = await ipc.matchHost(testHost.trim());
      setTestResult(res);
    } catch (e) {
      toast.error(String(e));
    }
  };

  return (
    <div className="space-y-4">
      {/* Header row with profile selector */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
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
            <SelectTrigger className="w-52">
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
                split: {
                  mode: "Exclude",
                  apps: [],
                  app_routes: [],
                  ips: [],
                  domains: [],
                  geoip: [],
                  geosite: [],
                },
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
        </div>

        <div className="flex items-center gap-2 text-xs text-muted-foreground">
          {saving ? (
            <span className="inline-flex items-center gap-1 text-primary">
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
              {t("split_saving")}
            </span>
          ) : (
            <span>{t("split_drag_hint")}</span>
          )}
        </div>
      </div>

      {/* TUN-mode Hint Banner */}
      {showTunHint && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-warning/35 bg-warning/10 px-4 py-2.5 text-sm">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 text-warning shrink-0" />
            <span>{t("split_tun_hint")}</span>
          </div>
          <Button
            size="sm"
            variant="outline"
            onClick={() => {
              if (isUserMode) {
                void upgradeToService();
              } else {
                setSelectedMode("tun");
              }
            }}
          >
            {isUserMode ? t("hybrid_upgrade_btn") : t("split_switch_tun")}
          </Button>
        </div>
      )}

      <Tabs defaultValue="canvas">
        <TabsList>
          <TabsTrigger value="canvas">
            <Route className="h-4 w-4" />
            {t("split_tab_canvas")}
          </TabsTrigger>
          <TabsTrigger value="domains">
            <Globe2 className="h-4 w-4" />
            {t("split_tab_domains")}
          </TabsTrigger>
          <TabsTrigger value="geo">
            <Shield className="h-4 w-4" />
            {t("split_tab_geo")}
          </TabsTrigger>
          <TabsTrigger value="tester">
            <Search className="h-4 w-4" />
            {t("split_tab_tester")}
          </TabsTrigger>
        </TabsList>

        {/* TAB 1: Visual Node-Graph Routing Canvas */}
        <TabsContent value="canvas" className="space-y-4">
          {/* Top Action Toolbar */}
          <Card>
            <CardContent className="p-3 flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <Button size="sm" onClick={() => void handleAddExeButton()}>
                  <FolderOpen className="h-4 w-4" />
                  {t("split_add_exe")}
                </Button>
                <Button size="sm" variant="outline" onClick={() => void openRunningApps()}>
                  <AppWindow className="h-4 w-4" />
                  {t("split_running_apps")}
                </Button>
                <span className="hidden sm:inline text-xs text-muted-foreground ps-2">
                  {t("split_preset_label")}
                </span>
                {APP_PRESETS.map((preset) => {
                  const active = appRoutes.some(
                    (r) => matcherKey(r.matcher) === preset.exeName.toLowerCase()
                  );
                  return (
                    <Button
                      key={preset.id}
                      size="sm"
                      variant={active ? "secondary" : "outline"}
                      data-testid={`preset-${preset.id}`}
                      className={active ? "border-primary/40 bg-primary/10 text-primary" : ""}
                      onClick={() => commitRoutes(togglePresetRoute(appRoutes, preset))}
                    >
                      {active && <Check className="h-3.5 w-3.5" />}
                      {preset.label}
                    </Button>
                  );
                })}
              </div>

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
            </CardContent>
          </Card>

          {/* Interactive Dotted-Grid Canvas */}
          <div
            ref={canvasRef}
            data-testid="split-canvas"
            className="canvas-dotted-grid relative min-h-[380px] overflow-hidden rounded-2xl border bg-card/60 p-6"
          >
            {/* Animated SVG Bezier Wires Overlay */}
            <svg
              aria-hidden="true"
              className="pointer-events-none absolute inset-0 h-full w-full"
            >
              {wires.map((w) => {
                const stroke = w.target === "Proxy" ? "var(--vpn)" : "var(--direct)";
                return (
                  <path
                    key={w.key}
                    d={bezierPath(w.x1, w.y1, w.x2, w.y2)}
                    fill="none"
                    stroke={stroke}
                    strokeWidth={w.key === "__system__" ? 2.5 : 2.2}
                    strokeOpacity={w.key === "__system__" ? 0.7 : 0.9}
                    className="wire-animated"
                  />
                );
              })}
              {dragging && (
                <path
                  d={bezierPath(dragging.x1, dragging.y1, dragging.x2, dragging.y2)}
                  fill="none"
                  stroke={
                    dragging.hoverTarget === "Proxy"
                      ? "var(--vpn)"
                      : dragging.hoverTarget === "Direct"
                      ? "var(--direct)"
                      : "var(--warning)"
                  }
                  strokeWidth={2.5}
                  strokeDasharray="5 5"
                />
              )}
            </svg>

            <div className="relative z-10 grid min-h-[320px] grid-cols-1 gap-8 md:grid-cols-[minmax(250px,1.1fr)_minmax(100px,0.7fr)_minmax(220px,0.9fr)] items-center">
              {/* Source Column: My System + Per-App Nodes */}
              <div className="space-y-3">
                {/* My System Default Node */}
                <div
                  data-testid="node-my-system"
                  className="relative flex items-center justify-between gap-3 rounded-xl border-2 bg-card p-3.5 shadow-sm"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-muted">
                      <Laptop className="h-5 w-5" />
                    </div>
                    <div className="min-w-0">
                      <p className="font-semibold text-sm truncate">{t("split_my_system")}</p>
                      <p className="text-[11px] text-muted-foreground truncate">
                        {t("split_my_system_desc")}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      data-testid="toggle-my-system"
                      onClick={handleToggleSystemDefault}
                      className={`rounded-md px-2.5 py-1 text-[11px] font-bold transition-colors cursor-pointer ${
                        systemTarget === "Proxy"
                          ? "bg-vpn/15 text-vpn hover:bg-vpn/25"
                          : "bg-direct/15 text-direct hover:bg-direct/25"
                      }`}
                    >
                      {systemTarget === "Proxy"
                        ? t("split_route_vpn")
                        : t("split_route_direct")}
                    </button>
                    <button
                      type="button"
                      ref={(el) => {
                        sourcePortRefs.current["__system__"] = el;
                      }}
                      aria-label="Drag default route wire"
                      onPointerDown={(e) => startDragWire("__system__", e)}
                      className={`h-3.5 w-3.5 rounded-full border-2 cursor-grab active:cursor-grabbing ${
                        systemTarget === "Proxy"
                          ? "border-vpn bg-vpn/40"
                          : "border-direct bg-direct/40"
                      }`}
                    />
                  </div>
                </div>

                {/* App Cards */}
                {appRoutes.length === 0 ? (
                  <div className="rounded-xl border border-dashed bg-muted/20 p-4 text-center text-xs text-muted-foreground">
                    {t("split_empty_apps")}
                  </div>
                ) : (
                  appRoutes.map((route) => {
                    const key = matcherKey(route.matcher);
                    const value = matcherValue(route.matcher);
                    const base = extractBaseName(value);
                    const exact = isExactPathMatcher(route.matcher);
                    return (
                      <div
                        key={key}
                        data-testid={`node-app-${key}`}
                        className="relative flex items-center justify-between gap-2 rounded-xl border bg-card p-3 shadow-xs hover:border-primary/40 transition-colors"
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-secondary">
                            <AppWindow className="h-4 w-4" />
                          </div>
                          <div className="min-w-0">
                            <p className="font-medium text-sm truncate">{base}</p>
                            <button
                              type="button"
                              onClick={() => handleToggleExactPath(key)}
                              title={t("split_resilient_hint")}
                              className="text-[10px] text-muted-foreground hover:text-foreground underline-offset-2 hover:underline cursor-pointer"
                            >
                              {exact ? t("split_match_path") : t("split_match_name")}
                            </button>
                          </div>
                        </div>

                        <div className="flex items-center gap-1.5 shrink-0">
                          <button
                            type="button"
                            data-testid={`toggle-app-${key}`}
                            onClick={() => handleFlipRoute(key)}
                            className={`rounded-md px-2 py-0.5 text-[11px] font-bold transition-colors cursor-pointer ${
                              route.target === "Proxy"
                                ? "bg-vpn/15 text-vpn hover:bg-vpn/25"
                                : "bg-direct/15 text-direct hover:bg-direct/25"
                            }`}
                          >
                            {route.target === "Proxy"
                              ? t("split_route_vpn")
                              : t("split_route_direct")}
                          </button>
                          <button
                            type="button"
                            aria-label={t("btn_remove")}
                            onClick={() => handleRemoveApp(key)}
                            className="rounded p-1 text-muted-foreground hover:text-destructive cursor-pointer"
                          >
                            <X className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            ref={(el) => {
                              sourcePortRefs.current[key] = el;
                            }}
                            aria-label={`Drag wire for ${base}`}
                            onPointerDown={(e) => startDragWire(key, e)}
                            className={`h-3.5 w-3.5 rounded-full border-2 cursor-grab active:cursor-grabbing ${
                              route.target === "Proxy"
                                ? "border-vpn bg-vpn/40"
                                : "border-direct bg-direct/40"
                            }`}
                          />
                        </div>
                      </div>
                    );
                  })
                )}
              </div>

              {/* Center Wire Space */}
              <div className="hidden md:block" />

              {/* Target Column: VPN Tunnel + Direct Net */}
              <div className="space-y-6">
                <div
                  id="split-target-vpn"
                  className={`flex items-center gap-3 rounded-2xl border-2 p-4 bg-card shadow-sm transition-all ${
                    dragging?.hoverTarget === "Proxy"
                      ? "border-vpn scale-[1.03] bg-vpn/10"
                      : "border-vpn/40"
                  }`}
                >
                  <div
                    ref={vpnPortRef}
                    className="h-4 w-4 shrink-0 rounded-full border-2 border-vpn bg-vpn/30"
                  />
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-vpn/15 text-vpn">
                    <Shield className="h-5 w-5" />
                  </div>
                  <div className="min-w-0">
                    <p className="font-semibold text-sm text-vpn">{t("split_vpn_tunnel")}</p>
                    <p className="text-xs text-muted-foreground">{t("split_vpn_tunnel_desc")}</p>
                  </div>
                </div>

                <div
                  id="split-target-direct"
                  className={`flex items-center gap-3 rounded-2xl border-2 p-4 bg-card shadow-sm transition-all ${
                    dragging?.hoverTarget === "Direct"
                      ? "border-direct scale-[1.03] bg-direct/10"
                      : "border-direct/40"
                  }`}
                >
                  <div
                    ref={directPortRef}
                    className="h-4 w-4 shrink-0 rounded-full border-2 border-direct bg-direct/30"
                  />
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-direct/15 text-direct">
                    <Wifi className="h-5 w-5" />
                  </div>
                  <div className="min-w-0">
                    <p className="font-semibold text-sm text-direct">{t("split_direct_net")}</p>
                    <p className="text-xs text-muted-foreground">{t("split_direct_net_desc")}</p>
                  </div>
                </div>
              </div>
            </div>
          </div>

          <p className="text-xs text-muted-foreground px-1">{t("split_resilient_hint")}</p>
        </TabsContent>

        {/* TAB 2: Domains & IPs */}
        <TabsContent value="domains">
          <Card>
            <CardContent className="p-5 space-y-4">
              <div className="grid gap-4 md:grid-cols-2">
                <div className="space-y-1.5">
                  <Label>{t("split_domains_label")}</Label>
                  <Textarea
                    rows={8}
                    value={domainsText}
                    onChange={(e) => setDomainsText(e.target.value)}
                    placeholder="suffix:example.com&#10;exact:localhost&#10;keyword:ads"
                    className="font-mono text-xs"
                  />
                  <p className="text-xs text-muted-foreground">{t("split_domains_hint")}</p>
                </div>
                <div className="space-y-1.5">
                  <Label>{t("split_ips_label")}</Label>
                  <Textarea
                    rows={8}
                    value={ipsText}
                    onChange={(e) => setIpsText(e.target.value)}
                    placeholder="192.168.0.0/16&#10;10.0.0.0/8"
                    className="font-mono text-xs"
                  />
                </div>
              </div>
              <div className="flex justify-end">
                <Button onClick={handleSaveDomainsIps}>{t("btn_save_activate")}</Button>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* TAB 3: Geo Presets */}
        <TabsContent value="geo">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">{t("split_tab_geo")}</CardTitle>
              <CardDescription>{t("split_geo_desc")}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex flex-wrap gap-2">
                <Button variant="outline" onClick={() => applyGeoPreset("bypass_lan")}>
                  {t("split_preset_bypass_lan")}
                </Button>
                <Button variant="outline" onClick={() => applyGeoPreset("iran")}>
                  {t("split_preset_iran")}
                </Button>
                <Button variant="outline" onClick={() => applyGeoPreset("browsers")}>
                  {t("split_preset_browsers")}
                </Button>
              </div>
              <div className="grid gap-4 md:grid-cols-2">
                <div className="space-y-1.5">
                  <Label>{t("split_geoip_label")}</Label>
                  <Textarea
                    rows={5}
                    value={geoipText}
                    onChange={(e) => setGeoipText(e.target.value)}
                    placeholder="private&#10;ir"
                    className="font-mono text-xs"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label>{t("split_geosite_label")}</Label>
                  <Textarea
                    rows={5}
                    value={geositeText}
                    onChange={(e) => setGeositeText(e.target.value)}
                    placeholder="ir&#10;category-ads-all"
                    className="font-mono text-xs"
                  />
                </div>
              </div>
              <div className="flex justify-end">
                <Button onClick={handleSaveGeo}>{t("btn_save_activate")}</Button>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* TAB 4: Rule Tester */}
        <TabsContent value="tester">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">{t("split_tester_title")}</CardTitle>
              <CardDescription>{t("split_tester_desc")}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex gap-2">
                <Input
                  value={testHost}
                  onChange={(e) => setTestHost(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && void handleTestRoute()}
                  placeholder={t("split_tester_placeholder")}
                  className="font-mono"
                />
                <Button onClick={() => void handleTestRoute()}>{t("split_tester_btn")}</Button>
              </div>
              {testResult && (
                <div className="rounded-xl border bg-muted/30 p-4 flex flex-wrap items-center justify-between gap-3">
                  <div className="space-y-0.5">
                    <p className="text-xs text-muted-foreground">{t("split_tester_outbound")}</p>
                    <Badge variant={testResult.outbound === "proxy" ? "vpn" : "direct"}>
                      {testResult.outbound.toUpperCase()}
                    </Badge>
                  </div>
                  <div className="space-y-0.5 text-end">
                    <p className="text-xs text-muted-foreground">{t("split_tester_matched_rule")}</p>
                    <p className="font-mono text-xs">
                      {testResult.rule ?? t("split_tester_no_rule")}
                    </p>
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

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
