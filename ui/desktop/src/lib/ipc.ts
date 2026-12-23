// SPDX-License-Identifier: MIT

import type {
  ChainInfo,
  ChainPath,
  ApplyResult,
  BugReportResult,
  ConnectionInfo,
  CustomEngineProfileParams,
  HelloResult,
  ImportResult,
  LogEntry,
  Mode,
  PingEntry,
  ProfileData,
  ProfileDetail,
  ProfileSummary,
  ProviderStatus,
  RefreshItem,
  RouteMatchResult,
  RoutingProfile,
  RoutingSet,
  RunningAppInfo,
  ServiceInstallState,
  Settings,
  Status,
  SubscriptionSummary,
  Traffic,
  UiSettings,
  UpdateChannel,
  UpdateInfo,
  UpdateProgressEvent,
  UsageResetScope,
  UsageStats,
  VpnGateAction,
  VpnGateStatus,
  WarpAction,
  WarpState,
} from "./ipc-types";
import { mockBackend } from "./ipc-mock";
import { releaseKind } from "./release";
import { sampleQualityState, type QualityState } from "./quality-sample";

export function isTauriRuntime(): boolean {
  return (
    typeof window !== "undefined" &&
    ("__TAURI_INTERNALS__" in window || "__TAURI__" in window)
  );
}

async function tauriInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const { invoke } = await import("@tauri-apps/api/core");
  return invoke<T>(cmd, args);
}

async function tauriListen<T>(
  event: string,
  handler: (payload: T) => void
): Promise<() => void> {
  const { listen } = await import("@tauri-apps/api/event");
  return listen<T>(event, (ev) => handler(ev.payload));
}

let previewQuality: QualityState = { running: false, done: 0, total: 0, results: [] };

export const ipc = {
  async vpnGateStatus(): Promise<VpnGateStatus> {
    if (isTauriRuntime()) return tauriInvoke("ipc_providers_get", { provider: "vpngate" });
    return mockBackend.vpnGateStatus();
  },

  async vpnGateRun(action: VpnGateAction): Promise<void> {
    if (isTauriRuntime()) return tauriInvoke("ipc_providers_run", { action: { provider: "vpngate", action } });
    mockBackend.vpnGateRun(action);
  },

  async vpnGateCancel(): Promise<void> {
    if (isTauriRuntime()) return tauriInvoke("ipc_providers_cancel", { provider: "vpngate" });
  },

  /**
   * Reads clipboard text. Prefers the native Win32 command inside Tauri (WebView2's
   * navigator.clipboard is unreliable); falls back to the web API. Never log the result.
   */
  async readClipboardText(): Promise<string> {
    if (isTauriRuntime()) {
      try {
        return await tauriInvoke<string>("read_clipboard_text");
      } catch {
        // fall through to the web clipboard API
      }
    }
    return navigator.clipboard.readText();
  },

  async hello(): Promise<HelloResult> {
    if (isTauriRuntime()) return tauriInvoke<HelloResult>("ipc_hello");
    return { ...mockBackend.hello };
  },

  async status(): Promise<Status> {
    if (isTauriRuntime()) return tauriInvoke<Status>("ipc_status");
    return { ...mockBackend.status };
  },

  /** `group` only applies to `__auto__`: limit the automatic choice to one subscription. */
  async connect(profile_id: string, mode: Mode, group?: string | null): Promise<void> {
    if (isTauriRuntime()) {
      await tauriInvoke("ipc_connect", { profile_id, mode, ...(group ? { group } : {}) });
      return;
    }
    return mockBackend.connect(profile_id, mode, group);
  },

  async warpStatus(): Promise<ProviderStatus<WarpState>> {
    if (isTauriRuntime()) return tauriInvoke<ProviderStatus<WarpState>>("ipc_providers_get", { provider: "warp" });
    return mockBackend.warp.get();
  },

  /** Returns once the action has started; `warpStatus` has the outcome. */
  async warpRun(action: WarpAction): Promise<void> {
    if (isTauriRuntime()) {
      await tauriInvoke("ipc_providers_run", { action: { provider: "warp", action } });
      return;
    }
    mockBackend.warp.run(action);
  },

  async warpCancel(): Promise<void> {
    if (isTauriRuntime()) await tauriInvoke("ipc_providers_cancel", { provider: "warp" });
  },

  async disconnect(): Promise<void> {
    if (isTauriRuntime()) {
      await tauriInvoke("ipc_disconnect");
      return;
    }
    return mockBackend.disconnect();
  },

  async switchServer(profile_id: string): Promise<Status> {
    if (isTauriRuntime()) {
      return tauriInvoke<Status>("ipc_server_switch", { profile_id });
    }
    return mockBackend.switchServer(profile_id);
  },

  async listProfiles(): Promise<ProfileSummary[]> {
    if (isTauriRuntime()) return tauriInvoke<ProfileSummary[]>("ipc_profiles_list");
    return [...mockBackend.profiles];
  },

  async importProfiles(text: string): Promise<ImportResult> {
    if (isTauriRuntime()) return tauriInvoke<ImportResult>("ipc_profiles_import", { text });
    return mockBackend.importProfiles(text);
  },

  async addCustomProfile(params: CustomEngineProfileParams): Promise<string> {
    if (isTauriRuntime()) return tauriInvoke<string>("ipc_profiles_add_custom", { params });
    return mockBackend.addCustomProfile(params);
  },

  async removeProfile(id: string): Promise<void> {
    if (isTauriRuntime()) {
      await tauriInvoke("ipc_profiles_remove", { id });
      return;
    }
    return mockBackend.removeProfile(id);
  },

  async exportProfile(id: string): Promise<string> {
    if (isTauriRuntime()) {
      const res = await tauriInvoke<{ link: string }>("ipc_profiles_export", { id });
      return res.link;
    }
    return mockBackend.exportProfile(id);
  },

  async getProfile(id: string): Promise<ProfileDetail> {
    if (isTauriRuntime()) return tauriInvoke<ProfileDetail>("ipc_profiles_get", { id });
    return mockBackend.getProfile(id);
  },

  /** Saves edited settings (`asCopy` keeps the original). Returns the saved profile's id. */
  async updateProfile(id: string, profile: ProfileData, asCopy: boolean): Promise<string> {
    if (isTauriRuntime()) {
      const res = await tauriInvoke<{ id: string }>("ipc_profiles_update", { id, profile, asCopy });
      return res.id;
    }
    return mockBackend.updateProfile(id, profile, asCopy);
  },

  /** Entry/exit eligibility of every server; `exit` is the selected server, if any. */
  async getChain(exit: string | null): Promise<ChainInfo> {
    if (isTauriRuntime()) return tauriInvoke<ChainInfo>("ipc_chain_get", { exit });
    return mockBackend.getChain(exit);
  },

  /** Sets (or with null, clears) the global entry server, reconnecting in place. */
  async setChainEntry(id: string | null): Promise<{ entry: string | null }> {
    if (isTauriRuntime()) return tauriInvoke<{ entry: string | null }>("ipc_chain_set_entry", { id });
    return mockBackend.setChainEntry(id);
  },

  async getChainPath(): Promise<ChainPath> {
    if (isTauriRuntime()) return tauriInvoke<ChainPath>("ipc_chain_path");
    return mockBackend.getChainPath();
  },

  async pingProfiles(ids: string[]): Promise<PingEntry[]> {
    if (isTauriRuntime()) return tauriInvoke<PingEntry[]>("ipc_profiles_ping", { ids });
    return mockBackend.pingProfiles(ids);
  },

  /** Starts a background check; read progress and results with `qualityStatus`. */
  async qualityStart(ids: string[]): Promise<void> {
    if (isTauriRuntime()) await tauriInvoke("ipc_quality_start", { ids });
    else previewQuality = sampleQualityState(ids);
  },

  async qualityStatus(): Promise<QualityState> {
    if (isTauriRuntime()) return tauriInvoke<QualityState>("ipc_quality_status");
    return previewQuality;
  },

  async qualityCancel(): Promise<void> {
    if (isTauriRuntime()) await tauriInvoke("ipc_quality_cancel");
  },

  async urlTestProfiles(ids: string[]): Promise<PingEntry[]> {
    if (isTauriRuntime()) return tauriInvoke<PingEntry[]>("ipc_profiles_urltest", { ids });
    return mockBackend.pingProfiles(ids);
  },

  async listConnections(): Promise<ConnectionInfo[]> {
    if (isTauriRuntime()) return tauriInvoke<ConnectionInfo[]>("ipc_connections_list");
    if (mockBackend.status.state !== "running") return [];
    // Mock only: simulate traffic so the live flow meter has something to show.
    mockBackend.connections = mockBackend.connections.map((c) => ({
      ...c,
      upload: c.upload + Math.floor(Math.random() * 40_000),
      download: c.download + Math.floor(Math.random() * 900_000),
    }));
    return [...mockBackend.connections];
  },

  async listRouting(): Promise<RoutingSet> {
    if (isTauriRuntime()) return tauriInvoke<RoutingSet>("ipc_routing_list");
    return {
      active: mockBackend.routing.active,
      routing: mockBackend.routing.routing.map((r) => ({ ...r, split: { ...r.split } })),
    };
  },

  async upsertRouting(profile: RoutingProfile): Promise<ApplyResult> {
    if (isTauriRuntime()) return tauriInvoke<ApplyResult>("ipc_routing_upsert", { profile });
    return mockBackend.upsertRouting(profile);
  },

  async activateRouting(id: string | null): Promise<ApplyResult> {
    if (isTauriRuntime()) return tauriInvoke<ApplyResult>("ipc_routing_activate", { id });
    return mockBackend.activateRouting(id);
  },

  async removeRouting(id: string): Promise<ApplyResult> {
    if (isTauriRuntime()) return tauriInvoke<ApplyResult>("ipc_routing_remove", { id });
    return mockBackend.removeRouting(id);
  },

  async matchHost(host: string): Promise<RouteMatchResult> {
    if (isTauriRuntime()) return tauriInvoke<RouteMatchResult>("ipc_routing_match", { host });
    return mockBackend.matchHost(host);
  },

  async getSettings(): Promise<Settings> {
    if (isTauriRuntime()) return tauriInvoke<Settings>("ipc_settings_get");
    return { ...mockBackend.settings };
  },

  async setSettings(settings: Settings): Promise<ApplyResult> {
    if (isTauriRuntime()) return tauriInvoke<ApplyResult>("ipc_settings_set", { settings });
    mockBackend.settings = { ...settings };
    return { applied: mockBackend.status.state === "running" ? "live" : "next_connect" };
  },

  async getUsage(): Promise<UsageStats> {
    if (isTauriRuntime()) return tauriInvoke<UsageStats>("ipc_usage_get");
    return structuredClone(mockBackend.usage);
  },

  async resetUsage(scope: UsageResetScope): Promise<UsageStats> {
    if (isTauriRuntime()) return tauriInvoke<UsageStats>("ipc_usage_reset", { scope });
    return mockBackend.resetUsage(scope);
  },

  async listSubscriptions(): Promise<SubscriptionSummary[]> {
    if (isTauriRuntime()) return tauriInvoke<SubscriptionSummary[]>("ipc_subscriptions_list");
    return [...mockBackend.subscriptions];
  },

  async addSubscription(name: string, url: string, user_agent?: string): Promise<string> {
    if (isTauriRuntime()) {
      const res = await tauriInvoke<{ id: string }>("ipc_subscriptions_add", {
        name,
        url,
        user_agent: user_agent || null,
      });
      return res.id;
    }
    return mockBackend.addSubscription(name, url, user_agent);
  },

  async refreshSubscriptions(id?: string | null): Promise<RefreshItem[]> {
    if (isTauriRuntime()) {
      return tauriInvoke<RefreshItem[]>("ipc_subscriptions_refresh", { id: id ?? null });
    }
    return mockBackend.refreshSubscriptions(id);
  },

  async removeSubscription(id: string): Promise<void> {
    if (isTauriRuntime()) {
      await tauriInvoke("ipc_subscriptions_remove", { id });
      return;
    }
    return mockBackend.removeSubscription(id);
  },

  async tailLogs(limit = 300): Promise<LogEntry[]> {
    if (isTauriRuntime()) return tauriInvoke<LogEntry[]>("ipc_logs_tail", { limit });
    return [...mockBackend.logs].slice(-limit);
  },

  async openLogFolder(): Promise<void> {
    if (isTauriRuntime()) {
      await tauriInvoke("open_log_folder");
    }
  },

  async getUiSettings(): Promise<UiSettings> {
    if (isTauriRuntime()) return tauriInvoke<UiSettings>("ui_settings_get");
    const stored = { ...mockBackend.uiSettings };
    // Mirrors `resolve_update_channel` in src-tauri/src/ui_settings.rs.
    if (!stored.update_channel_chosen && releaseKind(mockBackend.appVersion) !== "stable") {
      stored.update_channel = "beta";
    }
    return stored;
  },

  async getAppVersion(): Promise<string> {
    if (isTauriRuntime()) {
      const { getVersion } = await import("@tauri-apps/api/app");
      return getVersion();
    }
    return mockBackend.appVersion;
  },

  async setUiSettings(settings: UiSettings): Promise<void> {
    if (isTauriRuntime()) {
      await tauriInvoke("ui_settings_set", { settings });
      return;
    }
    mockBackend.uiSettings = { ...settings };
  },

  async serviceStatus(): Promise<ServiceInstallState> {
    if (isTauriRuntime()) return tauriInvoke<ServiceInstallState>("service_status");
    return mockBackend.serviceState;
  },

  async serviceInstallAndStart(): Promise<void> {
    if (isTauriRuntime()) {
      await tauriInvoke("service_install_and_start");
      return;
    }
    mockBackend.serviceState = "running";
    mockBackend.hello.runtime_mode = "privileged_daemon";
    mockBackend.hello.capabilities = {
      tun: true,
      kill_switch: true,
      system_proxy: true,
      kernel_tunnels: true,
      auto_connect: true,
      live_server_switch: true,
    };
  },

  async serviceStart(): Promise<void> {
    if (isTauriRuntime()) {
      await tauriInvoke("service_start");
      return;
    }
    mockBackend.serviceState = "running";
  },

  async serviceStop(): Promise<void> {
    if (isTauriRuntime()) {
      await tauriInvoke("service_stop");
      return;
    }
    mockBackend.serviceState = "stopped";
  },

  async serviceUninstall(): Promise<void> {
    if (isTauriRuntime()) {
      await tauriInvoke("service_uninstall");
      return;
    }
    mockBackend.serviceState = "not_installed";
    mockBackend.hello.runtime_mode = "user_mode";
    mockBackend.hello.capabilities = {
      tun: false,
      kill_switch: false,
      system_proxy: true,
      kernel_tunnels: false,
      auto_connect: false,
    };
  },

  async listRunningApps(): Promise<RunningAppInfo[]> {
    if (isTauriRuntime()) return tauriInvoke<RunningAppInfo[]>("list_running_apps");
    return [...mockBackend.runningApps];
  },

  async browseExeFile(): Promise<string | null> {
    if (isTauriRuntime()) return tauriInvoke<string | null>("browse_exe_file");
    // Browser preview: the page may only learn the file's name, not its path.
    return new Promise((resolve) => {
      const input = document.createElement("input");
      input.type = "file";
      input.accept = ".exe";
      input.addEventListener("change", () => resolve(input.files?.[0]?.name ?? null));
      input.addEventListener("cancel", () => resolve(null));
      input.click();
    });
  },

  async checkUpdates(channel: UpdateChannel): Promise<UpdateInfo> {
    if (isTauriRuntime()) return tauriInvoke<UpdateInfo>("updater_check", { channel });
    return mockBackend.checkUpdates(channel);
  },

  async downloadAndInstallUpdate(channel: UpdateChannel): Promise<void> {
    if (isTauriRuntime()) {
      await tauriInvoke("updater_download_install", { channel });
    }
  },

  async isSentryConfigured(): Promise<boolean> {
    if (isTauriRuntime()) return tauriInvoke<boolean>("sentry_is_configured");
    return mockBackend.sentryConfigured;
  },

  async getScrubbedDiagnostics(): Promise<string> {
    if (isTauriRuntime()) return tauriInvoke<string>("get_scrubbed_diagnostics");
    return [
      `xsecure UI v${mockBackend.appVersion} (mock)`,
      `Runtime: ${mockBackend.hello.runtime_mode}`,
      `State: ${mockBackend.status.state}`,
      `Logs: ${mockBackend.logs.length} entries (scrubbed)`,
    ].join("\n");
  },

  async sendBugReport(
    summary: string,
    description: string,
    email: string,
    attachLogs: boolean
  ): Promise<BugReportResult> {
    if (isTauriRuntime()) {
      return tauriInvoke<BugReportResult>("send_bug_report", {
        summary,
        description,
        email,
        attach_logs: attachLogs,
      });
    }
    return mockBackend.sendBugReport(summary, description, email, attachLogs);
  },

  async onStatusEvent(cb: (s: Status) => void): Promise<() => void> {
    if (isTauriRuntime()) return tauriListen<Status>("xsecure://state", cb);
    return mockBackend.subscribeStatus(cb);
  },

  async onTrafficEvent(cb: (t: Traffic) => void): Promise<() => void> {
    if (isTauriRuntime()) return tauriListen<Traffic>("xsecure://traffic", cb);
    return mockBackend.subscribeTraffic(cb);
  },

  async onLogEvent(cb: (l: LogEntry) => void): Promise<() => void> {
    if (isTauriRuntime()) return tauriListen<LogEntry>("xsecure://log", cb);
    return mockBackend.subscribeLog(cb);
  },

  async onUpdateProgress(cb: (p: UpdateProgressEvent) => void): Promise<() => void> {
    if (isTauriRuntime()) return tauriListen<UpdateProgressEvent>("xsecure://update-progress", cb);
    return () => {};
  },
};

export * from "./ipc-types";
