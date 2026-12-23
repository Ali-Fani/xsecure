// SPDX-License-Identifier: MIT

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  AppWindow,
  ChevronDown,
  Eye,
  FolderOpen,
  Keyboard,
  LayoutGrid,
  Loader2,
  Map as MapIcon,
  Activity,
  FolderPlus,
  ListPlus,
  PanelRight,
  MoreVertical,
  Plus,
  Route,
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
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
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
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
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
  type DomainMatch,
  type RouteMatchResult,
  type RouteTarget,
  type RoutingProfile,
  type RunningAppInfo,
  type SplitMode,
} from "@/lib/ipc";
import {
  APP_PRESETS,
  appendLines,
  defaultRouteForMode,
  followedTarget,
  insertLines,
  parseDomainLine,
  removeLines,
  withGroup,
  type GroupKey,
  extractBaseName,
  formatDomainMatch,
  isExactPathMatcher,
  matcherKey,
  matcherValue,
  modeForDefaultRoute,
  normalizeAppRoutes,
  parseDomainsText,
  parseListText,
  togglePresetRoute,
  withAppRoutes,
} from "@/lib/split-helpers";
import { formatTemplate } from "@/lib/format";
import { computeRates, type ConnTotals, type Rate } from "@/components/split/layout";
import { SplitFlowCanvas } from "@/components/split/SplitFlowCanvas";
import { SplitInspectorDrawer, type RuleSection } from "@/components/split/SplitInspectorDrawer";
import { RuleAddField } from "@/components/split/RuleEditor";
import { domainKey, ipKey } from "@/lib/rule-parser";
import type { AddSection, InspectorSection } from "@/components/split/context";
import { NewGroupDialog } from "@/components/split/NewGroupDialog";
import { useNamedGroups } from "@/components/split/useNamedGroups";
import { groupsOf, MAX_GROUPS } from "@/lib/groups";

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

  const lastProfileIdRef = useRef<string | null>(null);
  /** Undo toasts of removed rules; they belong to the profile on screen. */
  const ruleToastsRef = useRef<Array<string | number>>([]);
  const loadProfile = useCallback((profile: RoutingProfile) => {
    ruleToastsRef.current.splice(0).forEach((id) => toast.dismiss(id));
    lastProfileIdRef.current = profile.id;
    setDraft({
      ...profile,
      split: withAppRoutes(profile.split, normalizeAppRoutes(profile.split)),
    });
    setDomainsText(profile.split.domains.map(formatDomainMatch).join("\n"));
    setIpsText(profile.split.ips.join("\n"));
    setGeoipText(profile.split.geoip.join("\n"));
    setGeositeText(profile.split.geosite.join("\n"));
  }, []);

  // Sync draft when switching routing profile from outside
  useEffect(() => {
    if (activeProfile && lastProfileIdRef.current !== activeProfile.id) loadProfile(activeProfile);
  }, [activeProfile, loadProfile]);

  const debounceRef = useRef<number | null>(null);
  const pendingIdRef = useRef<string | null>(null);
  /** Drops the delayed save of a profile that is about to be saved now or deleted. */
  const cancelPendingSave = (id: string) => {
    if (debounceRef.current === null || pendingIdRef.current !== id) return;
    window.clearTimeout(debounceRef.current);
    debounceRef.current = null;
    setSaving(false);
  };
  const scheduleSave = useCallback(
    (nextProfile: RoutingProfile) => {
      if (debounceRef.current !== null) window.clearTimeout(debounceRef.current);
      pendingIdRef.current = nextProfile.id;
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

  /** Full path of the program a name rule means: a running or installed one, else the user picks it. */
  const findExePath = async (key: string): Promise<string | null> => {
    const matches = (p: string) => extractBaseName(p).toLowerCase() === key && /^[a-z]:[\\/]/i.test(p);
    const known = pickerApps.find((a) => matches(a.path));
    if (known) return known.path;
    const picked = await ipc.browseExeFile();
    if (!picked) return null;
    if (matches(picked)) return picked;
    toast.error(formatTemplate(t("split_exact_wrong_file"), key));
    return null;
  };

  const handleToggleExactPath = async (key: string) => {
    const rule = appRoutes.find((r) => matcherKey(r.matcher) === key);
    if (!rule) return;
    let matcher: AppRoute["matcher"];
    if (isExactPathMatcher(rule.matcher)) {
      matcher = { Name: extractBaseName(matcherValue(rule.matcher)) };
    } else {
      try {
        const path = await findExePath(key);
        if (!path) return;
        matcher = { Path: path };
      } catch (e) {
        toast.error(String(e));
        return;
      }
    }
    // Read the draft again: it may have changed while the file dialog was open.
    commitRoutes(
      normalizeAppRoutes(draftRef.current.split).map((r) => (matcherKey(r.matcher) === key ? { ...r, matcher } : r))
    );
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
    try {
      const picked = await ipc.browseExeFile();
      if (!picked) return; // Cancelled.
      handleAddApps([{ name: extractBaseName(picked), path: picked }]);
      setManualExe("");
      setManualOpen(false);
    } catch (e) {
      toast.error(String(e));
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

  // Explicit saves write the latest rules plus one editor; other editors keep their unsaved text.
  const saveNow = (fn: (s: RoutingProfile["split"]) => RoutingProfile["split"]) => {
    cancelPendingSave(draftRef.current.id);
    const next: RoutingProfile = { ...draftRef.current, split: fn(draftRef.current.split) };
    draftRef.current = next;
    setDraft(next);
    void saveRouting(next).catch((e) => toast.error(String(e)));
  };
  const handleSaveDomains = () =>
    saveNow((s) => ({ ...s, domains: parseDomainsText(domainsText) }));
  const handleSaveIps = () => saveNow((s) => ({ ...s, ips: parseListText(ipsText) }));
  const handleSaveGeo = () =>
    saveNow((s) => ({ ...s, geoip: parseListText(geoipText), geosite: parseListText(geositeText) }));

  // Rows save at once. The text editors get the same change without losing anything typed.
  const lineKey = (line: string) => {
    const d = parseDomainLine(line);
    return d ? domainKey(d) : "";
  };
  const named = useNamedGroups({
    draftRef,
    saveNow,
    domainsText,
    ipsText,
    setDomainsText,
    setIpsText,
    toastsRef: ruleToastsRef,
  });

  function removeEntry<T>(
    section: RuleSection,
    index: number,
    key: (item: T) => string,
    keyOfLine: (line: string) => string,
    label: (item: T) => string,
    setText: (fn: (v: string) => string) => void
  ) {
    const list = draftRef.current.split[section] as T[];
    const item = list[index];
    if (item === undefined) return;
    const id = draftRef.current.id;
    const wanted = key(item);
    const rest = list.filter((_, i) => i !== index);
    const nextKey = rest[index] === undefined ? null : key(rest[index]);
    const all = !rest.some((other) => key(other) === wanted);
    saveNow((s) => ({ ...s, [section]: rest }));
    // Computed outside the updater so Undo can restore the lines exactly as typed.
    const text = section === "ips" ? ipsText : domainsText;
    const { removed } = removeLines(text, (l) => keyOfLine(l) === wanted, all);
    setText((v) => removeLines(v, (l) => keyOfLine(l) === wanted, all).text);
    const toastId = toast(formatTemplate(t("split_rule_removed"), label(item)), {
      action: {
        label: t("split_undo"),
        onClick: () => {
          if (draftRef.current.id !== id) return;
          const current = draftRef.current.split[section] as T[];
          if (current.some((other) => key(other) === wanted) && all) return;
          const restored = [...current];
          restored.splice(Math.min(index, restored.length), 0, item);
          saveNow((s) => ({ ...s, [section]: restored }));
          setText((v) => insertLines(v, removed, (l) => keyOfLine(l) === nextKey));
        },
      },
    });
    ruleToastsRef.current.push(toastId);
  }
  const removeRule = (section: RuleSection, index: number) => {
    if (section === "ips") {
      removeEntry<string>("ips", index, ipKey, ipKey, (ip) => ip, setIpsText);
    } else {
      removeEntry<DomainMatch>(
        "domains",
        index,
        domainKey,
        lineKey,
        (d) => Object.values(d)[0] as string,
        setDomainsText
      );
    }
  };

  const [addOpen, setAddOpen] = useState(false);
  /** Destination chosen in the Add dialog; "" is the standard lists. */
  const [addTo, setAddTo] = useState("");
  const addDest = groupsOf(draft.split).find((g) => g.id === addTo);
  const [newGroupOpen, setNewGroupOpen] = useState(false);
  const addRuleRef = useRef<HTMLButtonElement>(null);
  const [focusAdd, setFocusAdd] = useState<AddSection | null>(null);
  const clearFocusAdd = useCallback(() => setFocusAdd(null), []);

  // Geo presets add to the saved rules, and to the editors without replacing what was typed.
  const applyGeoPreset = (preset: "bypass_lan" | "iran" | "browsers") => {
    const add = (list: string[], extra: string[]) => Array.from(new Set([...list, ...extra]));
    if (preset === "bypass_lan") {
      const lan = ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"];
      saveNow((s) => ({
        ...s,
        mode: "Exclude",
        geoip: add(s.geoip, ["private"]),
        ips: add(s.ips, lan),
      }));
      setGeoipText((v) => appendLines(v, ["private"]));
      setIpsText((v) => appendLines(v, lan));
    } else if (preset === "iran") {
      saveNow((s) => ({
        ...s,
        mode: "Exclude",
        geoip: add(s.geoip, ["private", "ir"]),
        geosite: add(s.geosite, ["ir"]),
        domains: s.domains.some((d) => "Suffix" in d && d.Suffix === "ir")
          ? s.domains
          : [...s.domains, { Suffix: "ir" }],
      }));
      setGeoipText((v) => appendLines(v, ["private", "ir"]));
      setGeositeText((v) => appendLines(v, ["ir"]));
      setDomainsText((v) => appendLines(v, ["suffix:ir"]));
    } else {
      const browserRoutes: AppRoute[] = [
        { matcher: { Name: "chrome.exe" }, target: "Proxy" },
        { matcher: { Name: "firefox.exe" }, target: "Proxy" },
        { matcher: { Name: "msedge.exe" }, target: "Proxy" },
      ];
      saveNow((s) => withAppRoutes({ ...s, mode: "Include" }, browserRoutes));
    }
  };

  const differs = (a: unknown, b: unknown) => JSON.stringify(a) !== JSON.stringify(b);
  const unsaved = {
    domains: differs(
      parseDomainsText(domainsText).map(formatDomainMatch),
      draft.split.domains.map(formatDomainMatch)
    ),
    ips: differs(parseListText(ipsText), draft.split.ips),
    geo:
      differs(parseListText(geoipText), draft.split.geoip) ||
      differs(parseListText(geositeText), draft.split.geosite),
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

  // Profile management
  const [confirm, setConfirm] = useState<"delete-profile" | "remove-all" | null>(null);
  const profileMenuRef = useRef<HTMLButtonElement>(null);
  const handleSelectProfile = (id: string) => {
    const found = routing.routing.find((r) => r.id === id);
    if (!found) return;
    loadProfile(found);
    void activateRouting(found.id);
  };
  const handleNewProfile = () => {
    const id = `rt-${Date.now()}`;
    const created: RoutingProfile = {
      id,
      name: t("split_new_name"),
      split: { mode: "Exclude", apps: [], app_routes: [], ips: [], domains: [], geoip: [], geosite: [] },
    };
    loadProfile(created);
    void saveRouting(created).then(() => activateRouting(id));
  };
  const handleConfirm = () => {
    if (confirm === "delete-profile") {
      cancelPendingSave(draft.id);
      void removeRouting(draft.id).catch((e) => toast.error(String(e)));
    } else if (confirm === "remove-all") {
      handleClearApps();
    }
  };

  // The app filter only earns toolbar space once the canvas gets crowded.
  const showSearch = appRoutes.length > 6;
  const presets = APP_PRESETS.flatMap((preset) => {
    const key = preset.exeName.toLowerCase();
    const active = appRoutes.some((r) => matcherKey(r.matcher) === key);
    const found = pickerApps.find((a) => extractBaseName(a.name).toLowerCase() === key);
    // Only offer presets for apps actually found on this device (or already routed).
    return active || found ? [{ preset, active, found }] : [];
  });

  return (
    <div className="flex h-full min-h-0 flex-col">
      {/* Toolbar: labels collapse to icons (with tooltips) before anything wraps. */}
      <div className="@container shrink-0 border-b">
        <div className="flex flex-wrap items-center gap-2 px-3 py-2.5">
          <div className="flex items-center gap-2">
            <div className="flex items-center gap-0.5">
              <Select value={draft.id} onValueChange={handleSelectProfile}>
                <SelectTrigger
                  aria-label={t("split_profiles")}
                  data-testid="profile-select"
                  className="h-8 w-32 @[46rem]:w-40"
                >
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
              <DropdownMenu modal={false}>
                <Tooltip>
                  <TooltipTrigger asChild>
                    <DropdownMenuTrigger asChild>
                      <Button
                        ref={profileMenuRef}
                        variant="ghost"
                        size="sm"
                        className="w-8 px-0"
                        data-testid="profile-menu"
                        aria-label={t("split_profile_menu")}
                      >
                        <MoreVertical />
                      </Button>
                    </DropdownMenuTrigger>
                  </TooltipTrigger>
                  <TooltipContent>{t("split_profile_menu")}</TooltipContent>
                </Tooltip>
                <DropdownMenuContent>
                  <DropdownMenuItem data-testid="menu-new-profile" onSelect={handleNewProfile}>
                    <Plus />
                    {t("split_profile_new")}
                  </DropdownMenuItem>
                  {routing.routing.length > 1 && (
                    <DropdownMenuItem
                      data-testid="menu-delete-profile"
                      className="text-destructive focus:text-destructive"
                      onSelect={() => setConfirm("delete-profile")}
                    >
                      <Trash2 />
                      {t("split_profile_delete")}
                    </DropdownMenuItem>
                  )}
                  {appRoutes.length > 0 && (
                    <>
                      <DropdownMenuSeparator />
                      <DropdownMenuItem
                        data-testid="menu-remove-all"
                        className="text-destructive focus:text-destructive"
                        onSelect={() => setConfirm("remove-all")}
                      >
                        <X />
                        {t("split_remove_all")}
                      </DropdownMenuItem>
                    </>
                  )}
                </DropdownMenuContent>
              </DropdownMenu>
            </div>

            <DropdownMenu modal={false}>
              <DropdownMenuTrigger asChild>
                <Button size="sm" data-testid="add-app">
                  <Plus />
                  {t("split_add_app")}
                  <ChevronDown className="hidden opacity-70 @[52rem]:block" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent>
                <DropdownMenuItem data-testid="menu-running-apps" onSelect={() => void openRunningApps()}>
                  <AppWindow />
                  {t("split_add_running")}
                </DropdownMenuItem>
                <DropdownMenuItem data-testid="menu-browse-exe" onSelect={() => void handleAddExeButton()}>
                  <FolderOpen />
                  {t("split_add_browse")}
                </DropdownMenuItem>
                <DropdownMenuItem data-testid="menu-type-exe" onSelect={() => setManualOpen(true)}>
                  <Keyboard />
                  {t("split_add_type")}
                </DropdownMenuItem>
                {presets.length > 0 && (
                  <>
                    <DropdownMenuSeparator />
                    <DropdownMenuLabel>{t("split_suggested")}</DropdownMenuLabel>
                    {presets.map(({ preset, active, found }) => (
                      <DropdownMenuCheckboxItem
                        key={preset.id}
                        checked={active}
                        data-testid={`preset-${preset.id}`}
                        title={found?.path}
                        onCheckedChange={() => commitRoutes(togglePresetRoute(appRoutes, preset))}
                      >
                        {found?.icon_base64 ? (
                          <img
                            src={`data:image/png;base64,${found.icon_base64}`}
                            alt=""
                            className="h-4 w-4 object-contain"
                          />
                        ) : (
                          <AppWindow />
                        )}
                        {preset.label}
                      </DropdownMenuCheckboxItem>
                    ))}
                  </>
                )}
              </DropdownMenuContent>
            </DropdownMenu>

            <DropdownMenu modal={false}>
              <DropdownMenuTrigger asChild>
                <Button ref={addRuleRef} size="sm" variant="outline" data-testid="add-rule">
                  <ListPlus />
                  {t("split_add_rule")}
                  <ChevronDown className="hidden opacity-70 @[52rem]:block" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent>
                <DropdownMenuItem
                  data-testid="menu-add-rules"
                  onSelect={() => {
                    setAddTo("");
                    setAddOpen(true);
                  }}
                >
                  <ListPlus />
                  {t("split_add_rules_item")}
                </DropdownMenuItem>
                <DropdownMenuItem
                  data-testid="menu-new-group"
                  disabled={groupsOf(draft.split).length >= MAX_GROUPS}
                  onSelect={() => setNewGroupOpen(true)}
                >
                  <FolderPlus />
                  {t(groupsOf(draft.split).length >= MAX_GROUPS ? "split_group_limit" : "split_group_new")}
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>

            <Button
              size="sm"
              variant="outline"
              data-testid="toolbar-test-btn"
              onClick={() => openInspector("tester")}
            >
              <Route />
              {t("split_test_route")}
            </Button>
            {/* Fixed slot, so the saving indicator never moves its neighbours. */}
            <span role="status" className="flex w-4 shrink-0 justify-center">
              {saving && (
                <span title={t("split_saving")}>
                  <Loader2 aria-hidden className="h-4 w-4 animate-spin text-primary" />
                  <span className="sr-only">{t("split_saving")}</span>
                </span>
              )}
            </span>
          </div>

          <div className="ms-auto flex items-center gap-1">
            {showSearch && (
              <Input
                value={nodeSearch}
                data-testid="find-app"
                aria-label={t("split_search_nodes")}
                onChange={(e) => setNodeSearch(e.target.value)}
                placeholder={t("split_search_nodes")}
                className="h-8 w-28 text-xs @[60rem]:w-40"
              />
            )}
            <Tooltip>
              <TooltipTrigger asChild>
                <Button
                  size="sm"
                  variant={liveTraffic ? "secondary" : "ghost"}
                  aria-pressed={liveTraffic}
                  aria-label={t("split_live_traffic")}
                  data-testid="toggle-live-traffic"
                  className="px-2"
                  onClick={() => setLiveTraffic((v) => !v)}
                >
                  <Activity />
                  <span className="hidden @[60rem]:inline">{t("split_live_traffic")}</span>
                </Button>
              </TooltipTrigger>
              <TooltipContent>{t("split_live_traffic")}</TooltipContent>
            </Tooltip>
            <DropdownMenu modal={false}>
              <Tooltip>
                <TooltipTrigger asChild>
                  <DropdownMenuTrigger asChild>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="px-2"
                      data-testid="view-menu"
                      aria-label={t("split_view")}
                    >
                      <Eye />
                      <span className="hidden @[60rem]:inline">{t("split_view")}</span>
                    </Button>
                  </DropdownMenuTrigger>
                </TooltipTrigger>
                <TooltipContent>{t("split_view")}</TooltipContent>
              </Tooltip>
              <DropdownMenuContent align="end">
                <DropdownMenuItem data-testid="menu-tidy" onSelect={() => setLayoutNonce((n) => n + 1)}>
                  <LayoutGrid />
                  {t("split_tidy_layout")}
                </DropdownMenuItem>
                <DropdownMenuCheckboxItem
                  data-testid="menu-minimap"
                  checked={showMiniMap}
                  onCheckedChange={setShowMiniMap}
                >
                  <MapIcon />
                  {t("split_show_minimap")}
                </DropdownMenuCheckboxItem>
              </DropdownMenuContent>
            </DropdownMenu>
            <Button
              size="sm"
              variant={inspectorOpen ? "secondary" : "ghost"}
              aria-pressed={inspectorOpen}
              data-testid="toggle-inspector"
              className="px-2"
              onClick={() => setInspectorOpen((v) => !v)}
            >
              <PanelRight className="rtl:-scale-x-100" />
              {t("split_inspector_title")}
            </Button>
          </div>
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
            searchQuery={showSearch ? nodeSearch : ""}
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
            onUpdateNamedGroup={named.update}
            onAddRule={(section) => {
              openInspector(section);
              setFocusAdd(section);
            }}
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
              {testResult.group && (
                <bdi className="max-w-40 truncate font-semibold" title={testResult.group}>
                  {testResult.group}
                </bdi>
              )}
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
          onSaveDomains={handleSaveDomains}
          onSaveIps={handleSaveIps}
          unsaved={unsaved}
          onSaveGeo={handleSaveGeo}
          onPreset={applyGeoPreset}
          testHost={testHost}
          onTestHost={setTestHost}
          onTest={() => void handleTestRoute()}
          testResult={testResult}
          split={draft.split}
          onAddRules={(rules, moves, from) => named.addRules(null, rules, moves, from)}
          profileId={draft.id}
          onNewGroup={() => setNewGroupOpen(true)}
          groupActions={{
            onUpdate: named.update,
            onDelete: (id) => {
              named.remove(id);
              setInspectorSection("domains");
            },
            onAdd: named.addRules,
            onRemoveRule: named.removeFromGroup,
            onMoveRule: named.moveRule,
          }}
          onRemoveRule={removeRule}
          focusAdd={focusAdd}
          onAddFocused={clearFocusAdd}
        />
      </div>

      <Dialog open={addOpen} onOpenChange={setAddOpen}>
        <DialogContent
          className="max-w-lg"
          data-testid="add-rule-dialog"
          onCloseAutoFocus={(e) => {
            e.preventDefault();
            addRuleRef.current?.focus();
          }}
        >
          <DialogHeader>
            <DialogTitle>{t("split_add_rule_title")}</DialogTitle>
            <DialogDescription>{t("split_add_rule_desc")}</DialogDescription>
          </DialogHeader>
          {groupsOf(draft.split).length > 0 && (
            <div className="flex items-center gap-2">
              <span className="shrink-0 text-sm font-medium">{t("split_add_to")}</span>
              <Select value={addDest?.id ?? "standard"} onValueChange={(v) => setAddTo(v === "standard" ? "" : v)}>
                <SelectTrigger data-testid="add-to" aria-label={t("split_add_to")} className="h-8 min-w-0 flex-1">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="max-w-96">
                  <SelectItem value="standard">{t("split_standard_lists")}</SelectItem>
                  {groupsOf(draft.split).map((g) => (
                    <SelectItem key={g.id} value={g.id}>
                      <span dir="auto" title={g.name} className="block truncate">
                    {g.name}
                  </span>
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          )}
          <RuleAddField
            split={draft.split}
            dest={addDest}
            onAdd={(rules, moves) => named.addRules(addDest?.id ?? null, rules, moves)}
            onDone={() => setAddOpen(false)}
            label={t("split_add_rule_title")}
            testId="add-dialog"
            rows={4}
            placeholder={"example.com\n10.0.0.0/8"}
            footer={
              <p className="text-xs text-muted-foreground">
                {t("split_add_keys")} {t("split_overlap_hint")}
              </p>
            }
          />
        </DialogContent>
      </Dialog>

      <NewGroupDialog
        open={newGroupOpen}
        onOpenChange={setNewGroupOpen}
        split={draft.split}
        onCreate={(group, moves) => {
          named.create(group, moves);
          openInspector(`group:${group.id}`);
        }}
        onCloseAutoFocus={(e) => {
          e.preventDefault();
          (document.querySelector<HTMLElement>('[data-testid="group-name"]') ?? addRuleRef.current)?.focus();
        }}
      />

      <AlertDialog open={confirm !== null} onOpenChange={(open) => !open && setConfirm(null)}>
        <AlertDialogContent
          onCloseAutoFocus={(e) => {
            e.preventDefault();
            profileMenuRef.current?.focus();
          }}
        >
          <AlertDialogHeader>
            <AlertDialogTitle>
              {confirm === "remove-all" ? t("split_remove_all_title") : t("split_delete_title")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {confirm === "remove-all"
                ? formatTemplate(t("split_remove_all_confirm"), appRoutes.length)
                : formatTemplate(t("split_delete_confirm"), draft.name)}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel data-testid="confirm-cancel">{t("btn_cancel")}</AlertDialogCancel>
            <AlertDialogAction data-testid="confirm-ok" onClick={handleConfirm}>
              {confirm === "remove-all" ? t("split_remove_all_action") : t("split_profile_delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Manual .exe Add Dialog */}
      <Dialog open={manualOpen} onOpenChange={setManualOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>{t("split_manual_exe_title")}</DialogTitle>
          </DialogHeader>
          <div className="flex gap-2">
            <Input
              value={manualExe}
              onChange={(e) => setManualExe(e.target.value)}
              placeholder={t("split_manual_exe_placeholder")}
              aria-label={t("split_manual_exe_title")}
              className="min-w-0 font-mono"
              onKeyDown={(e) => {
                if (e.key === "Enter" && manualExe.trim()) {
                  handleAddApps([{ name: manualExe.trim() }]);
                  setManualExe("");
                  setManualOpen(false);
                }
              }}
            />
            <Button variant="outline" data-testid="manual-browse" onClick={() => void handleAddExeButton()}>
              <FolderOpen className="h-4 w-4" />
              {t("split_browse")}
            </Button>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setManualOpen(false)}>
              {t("btn_cancel")}
            </Button>
            <Button
              disabled={!manualExe.trim()}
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
