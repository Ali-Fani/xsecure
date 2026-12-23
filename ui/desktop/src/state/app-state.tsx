// SPDX-License-Identifier: MIT

import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import {
  ipc,
  type ConnectionInfo,
  type HelloResult,
  type LogEntry,
  type Mode,
  type PingEntry,
  type ProfileSummary,
  type RoutingProfile,
  type RoutingSet,
  type ServiceInstallState,
  type Settings,
  type Status,
  type SubscriptionSummary,
  type Traffic,
  type UiSettings,
  type UpdateChannel,
  type UpdateInfo,
  type UsageResetScope,
  type UsageStats,
} from "@/lib/ipc";
import { DEFAULT_UI_SETTINGS } from "@/lib/ipc-mock";
import { useI18n } from "@/i18n";
import { useTheme } from "@/lib/theme";
import { formatTemplate } from "@/lib/format";
import { AUTO_PROFILE_ID } from "@/lib/ipc-types";
import { useChain, type ChainState } from "@/state/useChain";

export type ServersTab = "servers" | "subscriptions" | "add";

export type PageId =
  | "home"
  | "servers"
  | "split"
  | "stats"
  | "logs"
  | "settings";

interface AppContextValue extends ChainState {
  page: PageId;
  setPage: (p: PageId) => void;
  serversTab: ServersTab;
  setServersTab: (tab: ServersTab) => void;
  hello: HelloResult | null;
  status: Status;
  traffic: Traffic;
  profiles: ProfileSummary[];
  routing: RoutingSet;
  settings: Settings;
  uiSettings: UiSettings;
  serviceState: ServiceInstallState;
  usage: UsageStats | null;
  /** The usage request failed and there is nothing to show. */
  usageFailed: boolean;
  pings: Record<string, PingEntry>;
  setPings: (p: Record<string, PingEntry>) => void;
  /** Subscription that Auto is limited to when connecting; null = all servers. */
  autoGroup: string | null;
  setAutoGroup: (group: string | null) => void;
  /** Pick a server (or Auto) from the UI, switching live when connected. */
  selectServer: (profileId: string, group?: string | null) => Promise<void>;
  subscriptions: SubscriptionSummary[];
  logs: LogEntry[];
  connections: ConnectionInfo[];
  switchingTargetId: string | null;
  lastError: string | null;
  clearError: () => void;
  updateInfo: UpdateInfo | null;
  updateDialogOpen: boolean;
  setUpdateDialogOpen: (open: boolean) => void;
  bugDialogOpen: boolean;
  setBugDialogOpen: (open: boolean) => void;
  selectedProfileId: string | null;
  setSelectedProfileId: (id: string | null) => void;
  selectedMode: Mode;
  setSelectedMode: (mode: Mode) => void;
  isUserMode: boolean;
  uptimeSeconds: number;
  refreshAll: () => Promise<void>;
  refreshProfiles: () => Promise<void>;
  refreshRouting: () => Promise<void>;
  refreshSubscriptions: () => Promise<void>;
  refreshUsage: () => Promise<void>;
  connect: (profileId?: string, mode?: Mode, group?: string | null) => Promise<void>;
  disconnect: () => Promise<void>;
  switchServer: (profileId: string) => Promise<boolean>;
  saveRouting: (profile: RoutingProfile) => Promise<void>;
  activateRouting: (id: string | null) => Promise<void>;
  removeRouting: (id: string) => Promise<void>;
  /** Writes only the given fields over the latest settings. */
  saveSettings: (patch: Partial<Settings>) => Promise<void>;
  updateUiSettings: (patch: Partial<UiSettings>) => Promise<void>;
  resetUsage: (scope: UsageResetScope) => Promise<void>;
  upgradeToService: () => Promise<void>;
  checkForUpdates: (channel?: UpdateChannel, silent?: boolean) => Promise<UpdateInfo | null>;
}

const DEFAULT_STATUS: Status = {
  state: "stopped",
  detail: "",
  active_profile_id: null,
  mode: "tun",
};

const DEFAULT_TRAFFIC: Traffic = {
  up_bps: 0,
  down_bps: 0,
  up_total: 0,
  down_total: 0,
};

const DEFAULT_SETTINGS: Settings = {
  kill_switch: false,
  allow_lan: true,
  auto_connect: false,
  remote_dns: "https://1.1.1.1/dns-query",
  tun_stack: "mixed",
  tun_ipv6: false,
};

/** Background update checks: shortly after start, then once a day (failures retry sooner). */
const UPDATE_FIRST_CHECK_MS = 10_000;
const UPDATE_RETRY_MS = 30 * 60_000;
const UPDATE_INTERVAL_MS = 24 * 60 * 60_000;

const AppContext = createContext<AppContextValue | null>(null);

export function AppProvider({ children }: { children: React.ReactNode }) {
  const { t, setLanguage } = useI18n();
  const { setTheme } = useTheme();

  const [page, setPage] = useState<PageId>("home");
  const [serversTab, setServersTabState] = useState<ServersTab>("servers");
  const setServersTab = useCallback((tab: ServersTab) => {
    setServersTabState(tab);
    setPage("servers");
  }, []);
  const [hello, setHello] = useState<HelloResult | null>(null);
  const [status, setStatus] = useState<Status>(DEFAULT_STATUS);
  const [traffic, setTraffic] = useState<Traffic>(DEFAULT_TRAFFIC);
  const [profiles, setProfiles] = useState<ProfileSummary[]>([]);
  const [routing, setRouting] = useState<RoutingSet>({ active: null, routing: [] });
  const [settings, setSettings] = useState<Settings>(DEFAULT_SETTINGS);
  const [uiSettings, setUiSettings] = useState<UiSettings>(DEFAULT_UI_SETTINGS);
  const [uiSettingsLoaded, setUiSettingsLoaded] = useState(false);
  const [serviceState, setServiceState] = useState<ServiceInstallState>("unknown");
  const [usage, setUsage] = useState<UsageStats | null>(null);
  const [usageFailed, setUsageFailed] = useState(false);
  const [pings, setPings] = useState<Record<string, PingEntry>>({});
  const [autoGroup, setAutoGroup] = useState<string | null>(null);
  const [subscriptions, setSubscriptions] = useState<SubscriptionSummary[]>([]);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [connections, setConnections] = useState<ConnectionInfo[]>([]);
  const [switchingTargetId, setSwitchingTargetId] = useState<string | null>(null);
  const [lastError, setLastError] = useState<string | null>(null);
  const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null);
  const [updateDialogOpen, setUpdateDialogOpen] = useState(false);
  const [bugDialogOpen, setBugDialogOpen] = useState(false);
  const [selectedProfileId, setSelectedProfileId] = useState<string | null>(null);
  const [selectedMode, setSelectedMode] = useState<Mode>("tun");
  const [uptimeSeconds, setUptimeSeconds] = useState(0);

  const mountedRef = useRef(true);
  const profilesRef = useRef<ProfileSummary[]>([]);
  profilesRef.current = profiles;
  const tRef = useRef(t);
  tRef.current = t;
  /** Last real server Auto was seen on, to explain automatic switches. */
  const resolvedRef = useRef<string | null>(null);
  useEffect(() => {
    if (status.resolved_profile_id) resolvedRef.current = status.resolved_profile_id;
    else if (status.state === "stopped") resolvedRef.current = null;
    if (status.state === "running" && status.active_profile_id === AUTO_PROFILE_ID) {
      setAutoGroup(status.auto_group ?? null);
    }
  }, [status]);

  const isUserMode = hello?.runtime_mode === "user_mode";

  const refreshProfiles = useCallback(async () => {
    try {
      const list = await ipc.listProfiles();
      if (!mountedRef.current) return;
      setProfiles(list);
      setSelectedProfileId((prev) => {
        if (prev === AUTO_PROFILE_ID && list.length > 0) return prev;
        if (prev && list.some((p) => p.id === prev)) return prev;
        return list[0]?.id ?? null;
      });
      setAutoGroup((prev) => (prev && list.some((p) => p.group === prev) ? prev : null));
    } catch (e) {
      if (mountedRef.current) setLastError(String(e));
    }
  }, []);

  const refreshRouting = useCallback(async () => {
    try {
      const set = await ipc.listRouting();
      if (mountedRef.current) setRouting(set);
    } catch (e) {
      if (mountedRef.current) setLastError(String(e));
    }
  }, []);

  const refreshSubscriptions = useCallback(async () => {
    try {
      const list = await ipc.listSubscriptions();
      if (mountedRef.current) setSubscriptions(list);
    } catch (e) {
      if (mountedRef.current) setLastError(String(e));
    }
  }, []);

  const refreshUsage = useCallback(async () => {
    try {
      const u = await ipc.getUsage();
      if (mountedRef.current) {
        setUsage(u);
        setUsageFailed(false);
      }
    } catch {
      // Usage RPC may be unavailable on older daemons.
      if (mountedRef.current) setUsageFailed(true);
    }
  }, []);

  const checkForUpdates = useCallback(
    async (channel?: UpdateChannel, silent = false): Promise<UpdateInfo | null> => {
      const targetChannel = channel ?? uiSettings.update_channel;
      try {
        const info = await ipc.checkUpdates(targetChannel);
        if (!mountedRef.current) return null;
        if (info.error) {
          if (!silent) toast.error(formatTemplate(t("updates_error"), info.error));
          return info;
        }
        setUpdateInfo(info);
        if (!silent) {
          if (info.available && info.latest_version) {
            toast.info(formatTemplate(t("updates_available_title"), info.latest_version));
          } else {
            toast.success(formatTemplate(t("updates_up_to_date"), info.current_version));
          }
        }
        return info;
      } catch (e) {
        if (!silent) toast.error(formatTemplate(t("updates_error"), String(e)));
        return null;
      }
    },
    [t, uiSettings.update_channel]
  );
  const checkForUpdatesRef = useRef(checkForUpdates);
  checkForUpdatesRef.current = checkForUpdates;

  // Quiet background check. Reconnecting restarts the timer, because GitHub may only be
  // reachable through the tunnel; a check that already succeeded is not repeated within a day.
  const autoCheck = uiSettingsLoaded && uiSettings.auto_check_updates;
  const updateChannel = uiSettings.update_channel;
  const tunnelUp = status.state === "running";
  const lastUpdateCheck = useRef<{ channel: UpdateChannel; at: number } | null>(null);
  const announcedUpdate = useRef<string | null>(null);
  useEffect(() => {
    if (!autoCheck) return;
    let cancelled = false;
    const run = async () => {
      const last = lastUpdateCheck.current;
      if (last?.channel === updateChannel && Date.now() - last.at < UPDATE_INTERVAL_MS) return;
      const info = await checkForUpdatesRef.current(updateChannel, true);
      if (cancelled || !info || info.error) return;
      lastUpdateCheck.current = { channel: updateChannel, at: Date.now() };
      const version = info.latest_version;
      if (!info.available || !version || announcedUpdate.current === version) return;
      announcedUpdate.current = version;
      toast.info(formatTemplate(tRef.current("updates_available_title"), version), {
        id: "update-available",
        duration: 10_000,
        action: {
          label: tRef.current("updates_view_notes"),
          onClick: () => setUpdateDialogOpen(true),
        },
      });
    };
    const first = window.setTimeout(() => void run(), UPDATE_FIRST_CHECK_MS);
    const repeat = window.setInterval(() => void run(), UPDATE_RETRY_MS);
    return () => {
      cancelled = true;
      window.clearTimeout(first);
      window.clearInterval(repeat);
    };
  }, [autoCheck, updateChannel, tunnelUp]);

  const refreshAll = useCallback(async () => {
    try {
      const [h, st, profs, rt, cfg, uiCfg, svc, usg, subs, lg, conns] =
        await Promise.all([
          ipc.hello().catch(() => null),
          ipc.status().catch(() => DEFAULT_STATUS),
          ipc.listProfiles().catch(() => []),
          ipc.listRouting().catch(() => ({ active: null, routing: [] })),
          ipc.getSettings().catch(() => DEFAULT_SETTINGS),
          ipc.getUiSettings().catch(() => null),
          ipc.serviceStatus().catch(() => "unknown" as ServiceInstallState),
          ipc.getUsage().catch(() => null),
          ipc.listSubscriptions().catch(() => []),
          ipc.tailLogs(300).catch(() => []),
          ipc.listConnections().catch(() => []),
        ]);
      if (!mountedRef.current) return;
      setHello(h);
      setStatus(st);
      setProfiles(profs);
      setRouting(rt);
      setSettings(cfg);
      setUiSettings(uiCfg ?? DEFAULT_UI_SETTINGS);
      setUiSettingsLoaded(uiCfg !== null);
      setServiceState(svc);
      setUsage(usg);
      setUsageFailed(usg === null);
      setSubscriptions(subs);
      setLogs(lg);
      setConnections(conns);
      if (cfg.last_mode) {
        setSelectedMode(
          h?.runtime_mode === "user_mode" ? "system_proxy" : cfg.last_mode
        );
      } else if (h?.runtime_mode === "user_mode") {
        setSelectedMode("system_proxy");
      }
      setSelectedProfileId(
        st.active_profile_id ?? cfg.last_profile_id ?? profs[0]?.id ?? null
      );
      setAutoGroup(st.auto_group ?? cfg.last_group ?? null);
      setLanguage((uiCfg ?? DEFAULT_UI_SETTINGS).language);
      setTheme((uiCfg ?? DEFAULT_UI_SETTINGS).theme);
    } catch (e) {
      if (mountedRef.current) setLastError(String(e));
    }
  }, [setLanguage, setTheme]);

  useEffect(() => {
    mountedRef.current = true;
    void refreshAll();
    const unsubs: Array<() => void> = [];
    void ipc.onStatusEvent((s) => {
      if (!mountedRef.current) return;
      const previous = resolvedRef.current;
      const next = s.resolved_profile_id ?? null;
      if (
        (s.detail === "auto_failover" || s.detail === "auto_better") &&
        next &&
        previous &&
        next !== previous
      ) {
        const name = (id: string) => profilesRef.current.find((p) => p.id === id)?.name ?? id;
        toast.info(
          formatTemplate(
            tRef.current(s.detail === "auto_failover" ? "auto_toast_failover" : "auto_toast_better"),
            name(previous),
            name(next)
          ),
          { id: "auto-switch", duration: 6000 }
        );
      }
      if (next) resolvedRef.current = next;
      setStatus(s);
      if (s.state === "running" && s.mode) setSelectedMode(s.mode);
      if (s.state === "failed" && s.detail) setLastError(s.detail);
      if (s.state === "stopped") {
        setConnections([]);
        setUptimeSeconds(0);
      }
    }).then((u) => unsubs.push(u));

    void ipc.onTrafficEvent((tr) => {
      if (!mountedRef.current) return;
      setTraffic(tr);
    }).then((u) => unsubs.push(u));

    void ipc.onLogEvent((entry) => {
      if (!mountedRef.current) return;
      setLogs((prev) => {
        const next = [...prev, entry];
        return next.length > 500 ? next.slice(next.length - 500) : next;
      });
    }).then((u) => unsubs.push(u));

    return () => {
      mountedRef.current = false;
      unsubs.forEach((u) => u());
    };
  }, [refreshAll]);

  // Poll active connections & uptime while running.
  useEffect(() => {
    if (status.state !== "running" && status.state !== "switching") {
      setUptimeSeconds(0);
      return;
    }
    const tick = window.setInterval(() => {
      setUptimeSeconds((u) => u + 2);
      if (page === "home") {
        void ipc.listConnections().then((c) => {
          if (mountedRef.current) setConnections(c);
        }).catch(() => {});
      }
      if (page === "stats") {
        void refreshUsage();
      }
    }, 2000);
    return () => window.clearInterval(tick);
  }, [page, refreshUsage, status.state]);

  useEffect(() => {
    if (page === "stats") void refreshUsage();
  }, [page, refreshUsage]);

  const connect = useCallback(
    async (profileId?: string, mode?: Mode, group?: string | null) => {
      const targetId = profileId ?? status.active_profile_id ?? selectedProfileId ?? profiles[0]?.id;
      if (!targetId) {
        toast.error(t("home_add_server_first"));
        return;
      }
      const targetMode: Mode = isUserMode ? "system_proxy" : (mode ?? selectedMode);
      const targetGroup =
        targetId === AUTO_PROFILE_ID ? (group !== undefined ? group : autoGroup) : null;
      setLastError(null);
      try {
        await ipc.connect(targetId, targetMode, targetGroup);
        const st = await ipc.status();
        if (mountedRef.current) {
          setStatus(st);
          setSelectedProfileId(st.active_profile_id ?? targetId);
        }
        const conns = await ipc.listConnections().catch(() => []);
        if (mountedRef.current) setConnections(conns);
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        setLastError(msg);
        toast.error(msg);
      }
    },
    [autoGroup, isUserMode, profiles, selectedMode, selectedProfileId, status.active_profile_id, t]
  );

  const disconnect = useCallback(async () => {
    setLastError(null);
    try {
      await ipc.disconnect();
      const st = await ipc.status();
      if (mountedRef.current) {
        setStatus(st);
        setConnections([]);
      }
      void refreshUsage();
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      setLastError(msg);
      toast.error(msg);
    }
  }, [refreshUsage]);

  const switchServer = useCallback(
    async (profileId: string): Promise<boolean> => {
      const targetProfile = profilesRef.current.find((p) => p.id === profileId);
      const targetName =
        profileId === AUTO_PROFILE_ID ? t("auto_name") : targetProfile?.name ?? profileId;
      if (status.state !== "running") {
        setSelectedProfileId(profileId);
        return true;
      }
      if (status.active_profile_id === profileId) {
        return true;
      }
      setSwitchingTargetId(profileId);
      setLastError(null);
      try {
        const nextStatus = await ipc.switchServer(profileId);
        if (mountedRef.current) {
          setStatus(nextStatus);
          if (nextStatus.active_profile_id) {
            setSelectedProfileId(nextStatus.active_profile_id);
          }
        }
        toast.success(formatTemplate(t("server_switched"), targetName));
        void refreshUsage();
        return true;
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        // Re-sync truth from service so hero card always matches active_profile_id.
        const truth = await ipc.status().catch(() => null);
        if (truth && mountedRef.current) {
          setStatus(truth);
          setSelectedProfileId(truth.active_profile_id ?? null);
        }
        setLastError(formatTemplate(t("server_switch_failed"), targetName, msg));
        toast.error(formatTemplate(t("server_switch_failed"), targetName, msg));
        return false;
      } finally {
        if (mountedRef.current) setSwitchingTargetId(null);
      }
    },
    [refreshUsage, status.active_profile_id, status.state, t]
  );

  const selectServer = useCallback(
    async (profileId: string, group: string | null = null) => {
      const auto = profileId === AUTO_PROFILE_ID;
      if (auto) setAutoGroup(group);
      if (status.state !== "running") {
        setSelectedProfileId(profileId);
        return;
      }
      if (!auto) {
        await switchServer(profileId);
        return;
      }
      const onAuto = status.active_profile_id === AUTO_PROFILE_ID;
      if (onAuto && (status.auto_group ?? null) === group) return;
      if (!onAuto && !group) {
        await switchServer(AUTO_PROFILE_ID);
        return;
      }
      // server.switch carries no group, so a scoped Auto reconnects.
      setSwitchingTargetId(AUTO_PROFILE_ID);
      try {
        await connect(AUTO_PROFILE_ID, status.mode ?? undefined, group);
      } finally {
        if (mountedRef.current) setSwitchingTargetId(null);
      }
    },
    [connect, status.active_profile_id, status.auto_group, status.mode, status.state, switchServer]
  );

  // Saves carry the whole profile and the shell runs calls in parallel, so send them strictly in
  // order: an older copy arriving last would undo the newer edit.
  const routingSaveRef = useRef<Promise<unknown>>(Promise.resolve());
  const saveRouting = useCallback(
    async (profile: RoutingProfile) => {
      const save = routingSaveRef.current.catch(() => {}).then(() => ipc.upsertRouting(profile));
      routingSaveRef.current = save;
      const res = await save;
      await refreshRouting();
      if (res.applied === "live") {
        toast.success(t("split_live_applied"));
      } else {
        toast.success(
          formatTemplate(
            res.applied === "restarting" ? t("wire_applying_auto") : t("wire_apply_next_connect"),
            t("split_saved")
          )
        );
      }
    },
    [refreshRouting, t]
  );

  const activateRouting = useCallback(
    async (id: string | null) => {
      const res = await ipc.activateRouting(id);
      await refreshRouting();
      if (res.applied === "live") {
        toast.success(formatTemplate(t("wire_applied_live"), t("split_saved_activated")));
      }
    },
    [refreshRouting, t]
  );

  const removeRouting = useCallback(
    async (id: string) => {
      // After pending saves, or a late one would bring the profile back.
      const removal = routingSaveRef.current.catch(() => {}).then(() => ipc.removeRouting(id));
      routingSaveRef.current = removal;
      await removal;
      await refreshRouting();
    },
    [refreshRouting]
  );

  // Saves run one at a time, each on top of the one before: the service takes the whole
  // object, so a save built from an older copy would undo another tab's change.
  const settingsRef = useRef(settings);
  settingsRef.current = settings;
  const settingsSaveRef = useRef<Promise<unknown>>(Promise.resolve());
  const saveSettings = useCallback(
    (patch: Partial<Settings>) => {
      const save = settingsSaveRef.current
        .catch(() => {})
        .then(async () => {
          const next = { ...settingsRef.current, ...patch };
          const res = await ipc.setSettings(next);
          settingsRef.current = next;
          setSettings(next);
          toast.success(
            res.applied === "live"
              ? formatTemplate(t("wire_applied_live"), t("settings_saved"))
              : formatTemplate(t("wire_apply_next_connect"), t("settings_saved"))
          );
        });
      settingsSaveRef.current = save;
      return save;
    },
    [t]
  );

  const updateUiSettings = useCallback(
    async (patch: Partial<UiSettings>) => {
      const next = { ...uiSettings, ...patch };
      setUiSettings(next);
      if (patch.language) setLanguage(patch.language);
      if (patch.theme) setTheme(patch.theme);
      await ipc.setUiSettings(next).catch(() => {});
    },
    [setLanguage, setTheme, uiSettings]
  );

  const resetUsage = useCallback(
    async (scope: UsageResetScope) => {
      const next = await ipc.resetUsage(scope);
      setUsage(next);
      toast.success(t("stats_reset_done"));
    },
    [t]
  );

  const chainState = useChain(status, profiles, selectedProfileId, async (error) => {
    if (error !== null) {
      setLastError(error);
      toast.error(error);
    }
    // A changed entry reconnects in place: show what the service says now.
    const truth = await ipc.status().catch(() => null);
    if (truth && mountedRef.current) setStatus(truth);
  });

  const upgradeToService = useCallback(async () => {
    toast.loading(t("hybrid_upgrading"), { id: "hybrid-upgrade" });
    try {
      await ipc.serviceInstallAndStart();
      await refreshAll();
      toast.success(t("hybrid_upgraded"), { id: "hybrid-upgrade" });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      toast.error(formatTemplate(t("hybrid_upgrade_failed"), msg), { id: "hybrid-upgrade" });
    }
  }, [refreshAll, t]);

  return (
    <AppContext.Provider
      value={{
        ...chainState,
        page,
        setPage,
        serversTab,
        setServersTab,
        hello,
        status,
        traffic,
        profiles,
        routing,
        settings,
        uiSettings,
        serviceState,
        usage,
        usageFailed,
        pings,
        setPings,
        autoGroup,
        setAutoGroup,
        selectServer,
        subscriptions,
        logs,
        connections,
        switchingTargetId,
        lastError,
        clearError: () => setLastError(null),
        updateInfo,
        updateDialogOpen,
        setUpdateDialogOpen,
        bugDialogOpen,
        setBugDialogOpen,
        selectedProfileId,
        setSelectedProfileId,
        selectedMode,
        setSelectedMode,
        isUserMode,
        uptimeSeconds,
        refreshAll,
        refreshProfiles,
        refreshRouting,
        refreshSubscriptions,
        refreshUsage,
        connect,
        disconnect,
        switchServer,
        saveRouting,
        activateRouting,
        removeRouting,
        saveSettings,
        updateUiSettings,
        resetUsage,
        upgradeToService,
        checkForUpdates,
      }}
    >
      {children}
    </AppContext.Provider>
  );
}

export function useApp(): AppContextValue {
  const ctx = useContext(AppContext);
  if (!ctx) throw new Error("useApp must be used within AppProvider");
  return ctx;
}
