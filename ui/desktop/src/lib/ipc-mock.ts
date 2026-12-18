// SPDX-License-Identifier: MIT

import type {
  ApplyResult,
  BugReportResult,
  ConnectionInfo,
  CustomEngineProfileParams,
  DailyUsage,
  HelloResult,
  ImportResult,
  LogEntry,
  Mode,
  PingEntry,
  ProfileSummary,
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
  UsageResetScope,
  UsageStats,
} from "./ipc-types";

export const DEFAULT_UI_SETTINGS: UiSettings = {
  language: "en",
  theme: "dark",
  minimize_to_tray: true,
  autostart: false,
  notifications: true,
  auto_system_proxy: true,
  proxy_bypass: "localhost;127.*;10.*;172.16.*;192.168.*;<local>",
  sentry_enabled: false,
  auto_check_updates: true,
  update_channel: "stable",
};

function generateMockDaily(): DailyUsage[] {
  const days: DailyUsage[] = [];
  const now = new Date();
  for (let i = 29; i >= 0; i--) {
    const d = new Date(now);
    d.setDate(now.getDate() - i);
    const iso = d.toISOString().slice(0, 10);
    const wave = 0.55 + Math.sin(i * 0.7) * 0.35 + ((i * 17) % 10) * 0.04;
    days.push({
      date: iso,
      up_bytes: Math.round(wave * 180 * 1024 * 1024),
      down_bytes: Math.round(wave * 920 * 1024 * 1024),
      duration_secs: Math.round(wave * 14400),
    });
  }
  return days;
}

export class MockIpcBackend {
  hello: HelloResult = {
    protocol_version: 1,
    service_version: "0.2.0-dev",
    runtime_mode: "privileged_daemon",
    capabilities: {
      tun: true,
      kill_switch: true,
      system_proxy: true,
      kernel_tunnels: true,
      auto_connect: true,
      live_server_switch: true,
    },
    platform: "windows",
  };

  status: Status = {
    state: "stopped",
    detail: "Ready",
    active_profile_id: null,
    mode: "tun",
    engine: "sing-box",
    proxy_port: null,
    delay_ms: null,
    tcp_only: false,
    kill_switch_blocking: false,
    warning: null,
  };

  traffic: Traffic = {
    up_bps: 0,
    down_bps: 0,
    up_total: 0,
    down_total: 0,
    session_up: 0,
    session_down: 0,
    all_time_up: 4_820_000_000,
    all_time_down: 26_340_000_000,
    session_started_unix: null,
  };

  profiles: ProfileSummary[] = [
    {
      id: "de-fra-01",
      name: "Frankfurt #1 (VLESS Reality)",
      server: "de1.example.net",
      port: 443,
      protocol: "vless",
      group: "Europe",
      engine: "sing-box",
    },
    {
      id: "nl-ams-02",
      name: "Amsterdam #2 (Hysteria2)",
      server: "nl2.example.net",
      port: 8443,
      protocol: "hysteria2",
      group: "Europe",
      engine: "sing-box",
    },
    {
      id: "us-nyc-01",
      name: "New York #1 (Xray)",
      server: "ny1.example.net",
      port: 443,
      protocol: "vless",
      group: "Americas",
      engine: "xray",
    },
    {
      id: "tor-obfs4",
      name: "Tor (obfs4)",
      server: "127.0.0.1",
      port: 9050,
      protocol: "socks",
      group: "Privacy",
      engine: "tor",
      tcp_only: true,
    },
  ];

  routing: RoutingSet = {
    active: "default-exclude",
    routing: [
      {
        id: "default-exclude",
        name: "Daily Split",
        split: {
          mode: "Exclude",
          apps: [{ Name: "steam.exe" }],
          app_routes: [
            { matcher: { Name: "Discord.exe" }, target: "Proxy" },
            { matcher: { Name: "steam.exe" }, target: "Direct" },
          ],
          ips: ["192.168.0.0/16", "10.0.0.0/8"],
          domains: [{ Suffix: "ir" }, { Exact: "localhost" }],
          geoip: ["private", "ir"],
          geosite: ["ir"],
        },
      },
      {
        id: "all-vpn",
        name: "Full Tunnel",
        split: {
          mode: "Off",
          apps: [],
          app_routes: [],
          ips: [],
          domains: [],
          geoip: [],
          geosite: [],
        },
      },
    ],
  };

  subscriptions: SubscriptionSummary[] = [
    {
      id: "sub-eu",
      name: "Primary Nodes",
      host: "sub.example.net",
      profile_count: 2,
      user_agent: "xsecure/0.2",
      last_updated_unix: Math.floor(Date.now() / 1000) - 3600,
      last_error: null,
    },
  ];

  settings: Settings = {
    kill_switch: false,
    allow_lan: true,
    auto_connect: false,
    geoip_url: "",
    geosite_url: "",
    last_mode: "tun",
    last_profile_id: "de-fra-01",
    local_dns: "",
    proxy_port: null,
    remote_dns: "https://1.1.1.1/dns-query",
    tun_ipv6: false,
    tun_stack: "mixed",
  };

  uiSettings: UiSettings = { ...DEFAULT_UI_SETTINGS };
  serviceState: ServiceInstallState = "running";
  sentryConfigured = false;
  failNextSwitchFor: string | null = null;

  usage: UsageStats = {
    session_up_bytes: 0,
    session_down_bytes: 0,
    session_started_unix: null,
    session_duration_secs: 0,
    all_time_up_bytes: 4_820_000_000,
    all_time_down_bytes: 26_340_000_000,
    all_time_duration_secs: 184_320,
    total_sessions: 42,
    daily: generateMockDaily(),
    by_profile: [
      {
        profile_id: "de-fra-01",
        name: "Frankfurt #1 (VLESS Reality)",
        up_bytes: 2_900_000_000,
        down_bytes: 16_200_000_000,
        duration_secs: 112_000,
      },
      {
        profile_id: "nl-ams-02",
        name: "Amsterdam #2 (Hysteria2)",
        up_bytes: 1_510_000_000,
        down_bytes: 8_400_000_000,
        duration_secs: 54_200,
      },
      {
        profile_id: "us-nyc-01",
        name: "New York #1 (Xray)",
        up_bytes: 410_000_000,
        down_bytes: 1_740_000_000,
        duration_secs: 18_120,
      },
    ],
  };

  logs: LogEntry[] = [
    {
      ts: new Date().toISOString(),
      level: "INFO",
      source: "service",
      message: "xsecure-service started (mock preview mode)",
    },
    {
      ts: new Date().toISOString(),
      level: "INFO",
      source: "engine",
      message: "sing-box 1.14.4 verified via SHA-256",
    },
    {
      ts: new Date().toISOString(),
      level: "WARN",
      source: "ui",
      message: "Running outside Tauri WebView — using in-memory IPC mock",
    },
  ];

  connections: ConnectionInfo[] = [
    {
      id: "conn-1",
      host: "github.com",
      dst_ip: "140.82.121.4",
      dst_port: "443",
      network: "tcp",
      process: "chrome.exe",
      rule: "default",
      chains: ["proxy"],
      upload: 48_200,
      download: 812_400,
    },
    {
      id: "conn-2",
      host: "gateway.discord.gg",
      dst_ip: "162.159.135.234",
      dst_port: "443",
      network: "tcp",
      process: "Discord.exe",
      rule: "app_route:Discord.exe",
      chains: ["proxy"],
      upload: 21_500,
      download: 194_000,
    },
  ];

  runningApps: RunningAppInfo[] = [
    { name: "Discord.exe", path: "C:\\Users\\User\\AppData\\Local\\Discord\\app-1.0\\Discord.exe", pid: 4120, source: "running" },
    { name: "Telegram.exe", path: "C:\\Users\\User\\AppData\\Roaming\\Telegram Desktop\\Telegram.exe", pid: 6388, source: "running" },
    { name: "chrome.exe", path: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", pid: 8912, source: "running" },
    { name: "steam.exe", path: "C:\\Program Files (x86)\\Steam\\steam.exe", pid: 10244, source: "running" },
    { name: "Code.exe", path: "C:\\Users\\User\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe", pid: 12056, source: "running" },
    { name: "Spotify.exe", path: "C:\\Users\\User\\AppData\\Roaming\\Spotify\\Spotify.exe", pid: 13844, source: "running" },
    { name: "firefox.exe", path: "C:\\Program Files\\Mozilla Firefox\\firefox.exe", source: "installed" },
    { name: "obs64.exe", path: "C:\\Program Files\\obs-studio\\bin\\64bit\\obs64.exe", source: "installed" },
  ];

  private statusListeners = new Set<(s: Status) => void>();
  private trafficListeners = new Set<(t: Traffic) => void>();
  private logListeners = new Set<(l: LogEntry) => void>();
  private timer: number | null = null;

  subscribeStatus(cb: (s: Status) => void): () => void {
    this.statusListeners.add(cb);
    return () => this.statusListeners.delete(cb);
  }

  subscribeTraffic(cb: (t: Traffic) => void): () => void {
    this.trafficListeners.add(cb);
    return () => this.trafficListeners.delete(cb);
  }

  subscribeLog(cb: (l: LogEntry) => void): () => void {
    this.logListeners.add(cb);
    return () => this.logListeners.delete(cb);
  }

  private emitStatus() {
    const snap = { ...this.status };
    this.statusListeners.forEach((cb) => cb(snap));
  }

  private emitTraffic() {
    const snap = { ...this.traffic };
    this.trafficListeners.forEach((cb) => cb(snap));
  }

  private pushLog(level: string, source: string, message: string) {
    const entry: LogEntry = { ts: new Date().toISOString(), level, source, message };
    this.logs.push(entry);
    if (this.logs.length > 500) this.logs.shift();
    this.logListeners.forEach((cb) => cb(entry));
  }

  private startTick() {
    if (this.timer !== null || typeof window === "undefined") return;
    this.timer = window.setInterval(() => {
      if (this.status.state !== "running") return;
      const up = 24_000 + Math.floor(Math.random() * 68_000);
      const down = 140_000 + Math.floor(Math.random() * 480_000);
      this.traffic.up_bps = up;
      this.traffic.down_bps = down;
      this.traffic.up_total += up;
      this.traffic.down_total += down;
      this.traffic.session_up = (this.traffic.session_up ?? 0) + up;
      this.traffic.session_down = (this.traffic.session_down ?? 0) + down;
      this.traffic.all_time_up = (this.traffic.all_time_up ?? 0) + up;
      this.traffic.all_time_down = (this.traffic.all_time_down ?? 0) + down;
      this.usage.session_up_bytes += up;
      this.usage.session_down_bytes += down;
      this.usage.session_duration_secs += 1;
      this.usage.all_time_up_bytes += up;
      this.usage.all_time_down_bytes += down;
      this.usage.all_time_duration_secs += 1;
      this.emitTraffic();
    }, 1000);
  }

  private stopTick() {
    if (this.timer !== null && typeof window !== "undefined") {
      window.clearInterval(this.timer);
      this.timer = null;
    }
    this.traffic.up_bps = 0;
    this.traffic.down_bps = 0;
    this.emitTraffic();
  }

  async connect(profileId: string, mode: Mode): Promise<void> {
    const profile = this.profiles.find((p) => p.id === profileId);
    if (!profile) throw new Error(`Profile not found: ${profileId}`);
    if (mode === "tun" && this.hello.runtime_mode === "user_mode") {
      throw new Error("TUN mode requires background service");
    }
    this.status = {
      ...this.status,
      state: "starting",
      detail: `Connecting to ${profile.name}…`,
      mode,
    };
    this.emitStatus();
    const nowUnix = Math.floor(Date.now() / 1000);
    this.status = {
      state: "running",
      detail: `Connected to ${profile.name}`,
      active_profile_id: profile.id,
      mode,
      engine: profile.engine ?? "sing-box",
      proxy_port: mode === "system_proxy" ? this.settings.proxy_port ?? 10808 : null,
      delay_ms: 48 + Math.floor(Math.random() * 40),
      tcp_only: Boolean(profile.tcp_only),
      kill_switch_blocking: false,
      warning: null,
    };
    this.settings.last_profile_id = profile.id;
    this.settings.last_mode = mode;
    this.traffic.session_started_unix = nowUnix;
    this.usage.session_started_unix = nowUnix;
    this.usage.session_up_bytes = 0;
    this.usage.session_down_bytes = 0;
    this.usage.session_duration_secs = 0;
    this.usage.total_sessions += 1;
    this.pushLog("INFO", "service", `Connected to ${profile.name} (${mode})`);
    this.emitStatus();
    this.startTick();
  }

  async disconnect(): Promise<void> {
    this.stopTick();
    this.status = {
      state: "stopped",
      detail: "Disconnected",
      active_profile_id: null,
      mode: this.status.mode ?? this.settings.last_mode ?? "tun",
      engine: null,
      proxy_port: null,
      delay_ms: null,
      tcp_only: false,
      kill_switch_blocking: false,
      warning: null,
    };
    this.traffic.session_started_unix = null;
    this.usage.session_started_unix = null;
    this.pushLog("INFO", "service", "Disconnected");
    this.emitStatus();
  }

  async switchServer(profileId: string): Promise<Status> {
    const profile = this.profiles.find((p) => p.id === profileId);
    if (!profile) throw new Error(`Profile not found: ${profileId}`);
    const previous = { ...this.status };
    if (this.status.state !== "running") {
      await this.connect(profileId, this.status.mode ?? this.settings.last_mode ?? "tun");
      return { ...this.status };
    }
    this.status = {
      ...previous,
      state: "switching",
      detail: `Switching to ${profile.name}…`,
    };
    this.emitStatus();
    if (this.failNextSwitchFor === profileId) {
      this.failNextSwitchFor = null;
      this.status = { ...previous, state: "running" };
      this.emitStatus();
      this.pushLog("ERROR", "service", `Failed switching to ${profile.name}; rolled back`);
      throw new Error("Health check timed out");
    }
    this.status = {
      ...previous,
      state: "running",
      active_profile_id: profile.id,
      engine: profile.engine ?? "sing-box",
      tcp_only: Boolean(profile.tcp_only),
      delay_ms: 42 + Math.floor(Math.random() * 55),
      detail: `Connected to ${profile.name}`,
    };
    this.settings.last_profile_id = profile.id;
    this.pushLog("INFO", "service", `Switched live to ${profile.name}`);
    this.emitStatus();
    return { ...this.status };
  }

  async importProfiles(text: string): Promise<ImportResult> {
    const lines = text
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    const added: string[] = [];
    const errors: string[] = [];
    for (const line of lines) {
      if (
        /^(vless|vmess|trojan|ss|hysteria2|hy2|awg|wg):\/\//i.test(line) ||
        line.includes("[Interface]")
      ) {
        const id = `imp-${Date.now()}-${Math.floor(Math.random() * 1000)}`;
        const proto = line.includes("[Interface]") ? "awg" : line.split("://")[0].toLowerCase();
        this.profiles.push({
          id,
          name: `Imported ${proto.toUpperCase()} (${this.profiles.length + 1})`,
          server: "imported.example.net",
          port: 443,
          protocol: proto,
          group: "Imported",
          engine: proto === "awg" ? "xsecure-awg" : "sing-box",
        });
        added.push(id);
      } else {
        errors.push(`Unrecognized line: ${line.slice(0, 32)}`);
      }
    }
    return { added, duplicates: 0, errors };
  }

  async addCustomProfile(params: CustomEngineProfileParams): Promise<string> {
    const id = `${params.kind}-${Date.now()}`;
    if (params.kind === "tor") {
      this.profiles.push({
        id,
        name: params.name?.trim() || (params.use_bridges ? "Tor (obfs4)" : "Tor (Direct)"),
        server: "127.0.0.1",
        port: 9050,
        protocol: "socks",
        group: "Privacy",
        engine: "tor",
        tcp_only: true,
      });
    } else if (params.kind === "psiphon") {
      this.profiles.push({
        id,
        name: params.name?.trim() || `Psiphon (${params.region || "Auto"})`,
        server: "127.0.0.1",
        port: 1081,
        protocol: "socks",
        group: "Privacy",
        engine: "psiphon",
        tcp_only: true,
      });
    } else {
      this.profiles.push({
        id,
        name: params.name?.trim() || params.host,
        server: params.host,
        port: params.port,
        protocol: params.protocol,
        group: "Enterprise",
        engine: "openconnect",
      });
    }
    return id;
  }

  async removeProfile(id: string): Promise<void> {
    this.profiles = this.profiles.filter((p) => p.id !== id);
  }

  async exportProfile(id: string): Promise<string> {
    const p = this.profiles.find((x) => x.id === id);
    if (!p) throw new Error("Profile not found");
    return `${p.protocol}://placeholder@${p.server}:${p.port}#${encodeURIComponent(p.name)}`;
  }

  async pingProfiles(ids: string[]): Promise<PingEntry[]> {
    return ids.map((id) => ({ id, ms: 35 + Math.floor(Math.random() * 140), error: null }));
  }

  async upsertRouting(profile: RoutingProfile): Promise<ApplyResult> {
    const idx = this.routing.routing.findIndex((r) => r.id === profile.id);
    if (idx >= 0) {
      this.routing.routing[idx] = profile;
    } else {
      this.routing.routing.push(profile);
    }
    return { applied: this.status.state === "running" ? "live" : "next_connect" };
  }

  async activateRouting(id: string | null): Promise<ApplyResult> {
    this.routing.active = id;
    return { applied: this.status.state === "running" ? "live" : "next_connect" };
  }

  async removeRouting(id: string): Promise<ApplyResult> {
    this.routing.routing = this.routing.routing.filter((r) => r.id !== id);
    if (this.routing.active === id) this.routing.active = null;
    return { applied: this.status.state === "running" ? "live" : "next_connect" };
  }

  async matchHost(host: string): Promise<RouteMatchResult> {
    const trimmed = host.trim().toLowerCase();
    const active = this.routing.routing.find((r) => r.id === this.routing.active);
    if (!active || active.split.mode === "Off") {
      if (trimmed.startsWith("192.168.") || trimmed.startsWith("10.") || trimmed === "localhost") {
        return { outbound: "direct", rule: "private" };
      }
      return { outbound: "proxy", rule: null };
    }
    const matchedOut = active.split.mode === "Exclude" ? "direct" : "proxy";
    const defaultOut = active.split.mode === "Exclude" ? "proxy" : "direct";
    const rg = active.split.rule_groups;
    const domOut = rg?.domains?.target ? (rg.domains.target === "Proxy" ? "proxy" : "direct") : matchedOut;
    const domainsOn = rg?.domains?.enabled !== false;
    for (const d of domainsOn ? active.split.domains : []) {
      if ("Exact" in d && trimmed === d.Exact.toLowerCase()) {
        return { outbound: domOut, rule: `exact:${d.Exact}` };
      }
      if ("Suffix" in d && (trimmed === d.Suffix.toLowerCase() || trimmed.endsWith(`.${d.Suffix.toLowerCase()}`))) {
        return { outbound: domOut, rule: `suffix:${d.Suffix}` };
      }
      if ("Keyword" in d && trimmed.includes(d.Keyword.toLowerCase())) {
        return { outbound: domOut, rule: `keyword:${d.Keyword}` };
      }
    }
    if (trimmed.endsWith(".ir")) {
      return { outbound: matchedOut, rule: "geosite:ir" };
    }
    if (trimmed.startsWith("192.168.") || trimmed.startsWith("10.") || trimmed === "localhost") {
      return { outbound: "direct", rule: "private" };
    }
    return { outbound: defaultOut, rule: null };
  }

  async resetUsage(scope: UsageResetScope): Promise<UsageStats> {
    if (scope === "session") {
      this.usage.session_up_bytes = 0;
      this.usage.session_down_bytes = 0;
      this.usage.session_duration_secs = 0;
      this.traffic.session_up = 0;
      this.traffic.session_down = 0;
    } else {
      this.usage.session_up_bytes = 0;
      this.usage.session_down_bytes = 0;
      this.usage.session_duration_secs = 0;
      this.usage.all_time_up_bytes = 0;
      this.usage.all_time_down_bytes = 0;
      this.usage.all_time_duration_secs = 0;
      this.usage.total_sessions = 0;
      this.usage.daily = [];
      this.usage.by_profile = [];
      this.traffic.session_up = 0;
      this.traffic.session_down = 0;
      this.traffic.all_time_up = 0;
      this.traffic.all_time_down = 0;
    }
    return { ...this.usage, daily: [...this.usage.daily], by_profile: [...this.usage.by_profile] };
  }

  async addSubscription(name: string, url: string, userAgent?: string): Promise<string> {
    const id = `sub-${Date.now()}`;
    const host = (() => {
      try {
        return new URL(url).host;
      } catch {
        return url;
      }
    })();
    this.subscriptions.push({
      id,
      name,
      host,
      profile_count: 0,
      user_agent: userAgent || null,
      last_updated_unix: null,
      last_error: null,
    });
    return id;
  }

  async refreshSubscriptions(id?: string | null): Promise<RefreshItem[]> {
    const targets = id
      ? this.subscriptions.filter((s) => s.id === id)
      : this.subscriptions;
    const now = Math.floor(Date.now() / 1000);
    return targets.map((s) => {
      s.last_updated_unix = now;
      s.last_error = null;
      return { id: s.id, profiles: s.profile_count, error: null };
    });
  }

  async removeSubscription(id: string): Promise<void> {
    this.subscriptions = this.subscriptions.filter((s) => s.id !== id);
  }

  async checkUpdates(channel: UpdateChannel): Promise<UpdateInfo> {
    if (channel === "beta") {
      return {
        available: true,
        current_version: "0.2.0-alpha.1",
        latest_version: "0.2.0-beta.1",
        channel: "beta",
        pub_date: new Date().toISOString(),
        notes: "- Visual node-graph split tunneling canvas\n- Smooth live server.switch\n- Persistent usage statistics",
        is_portable: false,
      };
    }
    return {
      available: false,
      current_version: "0.2.0-alpha.1",
      latest_version: "0.2.0-alpha.1",
      channel: "stable",
      is_portable: false,
    };
  }

  async sendBugReport(_summary: string, _desc: string, _email: string, _attachLogs: boolean): Promise<BugReportResult> {
    return { sent: false, error: null };
  }
}

export const mockBackend = new MockIpcBackend();
