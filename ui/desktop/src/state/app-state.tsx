// SPDX-License-Identifier: MIT

import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import {
  ipc,
  type ConnectionInfo,
  type HelloResult,
  type LogEntry,
  type Mode,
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

export type ServersTab = "servers" | "subscriptions" | "add";

export type PageId =
  | "home"
  | "servers"
  | "split"
  | "stats"
  | "logs"
  | "settings";

interface AppContextValue {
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
  connect: (profileId?: string, mode?: Mode) => Promise<void>;
  disconnect: () => Promise<void>;
  switchServer: (profileId: string) => Promise<boolean>;
  saveRouting: (profile: RoutingProfile) => Promise<void>;
  activateRouting: (id: string | null) => Promise<void>;
  removeRouting: (id: string) => Promise<void>;
  saveSettings: (next: Settings) => Promise<void>;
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
  const [serviceState, setServiceState] = useState<ServiceInstallState>("unknown");
  const [usage, setUsage] = useState<UsageStats | null>(null);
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

  const isUserMode = hello?.runtime_mode === "user_mode";

  const refreshProfiles = useCallback(async () => {
    try {
      const list = await ipc.listProfiles();
      if (!mountedRef.current) return;
      setProfiles(list);
      setSelectedProfileId((prev) => {
        if (prev && list.some((p) => p.id === prev)) return prev;
        return list[0]?.id ?? null;
      });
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
      if (mountedRef.current) setUsage(u);
    } catch {
      // Usage RPC may be unavailable on older daemons.
    }
  }, []);

  const checkForUpdates = useCallback(
    async (channel?: UpdateChannel, silent = false): Promise<UpdateInfo | null> => {
      const targetChannel = channel ?? uiSettings.update_channel;
      try {
        const info = await ipc.checkUpdates(targetChannel);
        if (!mountedRef.current) return null;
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

  const refreshAll = useCallback(async () => {
    try {
      const [h, st, profs, rt, cfg, uiCfg, svc, usg, subs, lg, conns] =
        await Promise.all([
          ipc.hello().catch(() => null),
          ipc.status().catch(() => DEFAULT_STATUS),
          ipc.listProfiles().catch(() => []),
          ipc.listRouting().catch(() => ({ active: null, routing: [] })),
          ipc.getSettings().catch(() => DEFAULT_SETTINGS),
          ipc.getUiSettings().catch(() => DEFAULT_UI_SETTINGS),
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
      setUiSettings(uiCfg);
      setServiceState(svc);
      setUsage(usg);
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
      setLanguage(uiCfg.language);
      setTheme(uiCfg.theme);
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
      setUptimeSeconds((u) => u + 1);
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

  const connect = useCallback(
    async (profileId?: string, mode?: Mode) => {
      const targetId = profileId ?? status.active_profile_id ?? selectedProfileId ?? profiles[0]?.id;
      if (!targetId) {
        toast.error(t("home_add_server_first"));
        return;
      }
      const targetMode: Mode = isUserMode ? "system_proxy" : (mode ?? selectedMode);
      setLastError(null);
      try {
        await ipc.connect(targetId, targetMode);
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
    [isUserMode, profiles, selectedMode, selectedProfileId, status.active_profile_id, t]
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
      const targetName = targetProfile?.name ?? profileId;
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

  const saveRouting = useCallback(
    async (profile: RoutingProfile) => {
      const res = await ipc.upsertRouting(profile);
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
      await ipc.removeRouting(id);
      await refreshRouting();
    },
    [refreshRouting]
  );

  const saveSettings = useCallback(
    async (next: Settings) => {
      const res = await ipc.setSettings(next);
      setSettings(next);
      toast.success(
        res.applied === "live"
          ? formatTemplate(t("wire_applied_live"), t("settings_saved"))
          : formatTemplate(t("wire_apply_next_connect"), t("settings_saved"))
      );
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
