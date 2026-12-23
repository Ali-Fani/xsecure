// SPDX-License-Identifier: MIT

import { AUTO_PROFILE_ID } from "./ipc-types";
import type {
  AppUsage,
  ChainHop,
  ChainInfo,
  ChainPath,
  ApplyResult,
  BugReportResult,
  ConnectionInfo,
  CustomEngineProfileParams,
  DailyUsage,
  HelloResult,
  ImportResult,
  LogEntry,
  Mode,
  PathBytes,
  PingEntry,
  ProfileData,
  ProfileDetail,
  ProfileSummary,
  RefreshItem,
  RouteMatchResult,
  RoutingProfile,
  RoutingSet,
  RunningAppInfo,
  ServerQuality,
  ServiceInstallState,
  Settings,
  Status,
  VpnGateAction,
  VpnGateStatus,
  SubscriptionSummary,
  Traffic,
  UiSettings,
  UpdateChannel,
  UpdateInfo,
  UsageResetScope,
  UsageStats,
} from "./ipc-types";
import { bestRule } from "./mock-match";
import { MockWarp } from "@/providers/warp/mock";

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
  update_channel_chosen: false,
};

const MB = 1024 * 1024;

const noPaths = (): PathBytes => ({ tunnel_up: 0, tunnel_down: 0, direct_up: 0, direct_down: 0 });

function paths(tunnelMb: number, directMb: number): PathBytes {
  return {
    tunnel_up: Math.round(tunnelMb * MB * 0.14),
    tunnel_down: Math.round(tunnelMb * MB * 0.86),
    direct_up: Math.round(directMb * MB * 0.11),
    direct_down: Math.round(directMb * MB * 0.89),
  };
}

function addPaths(into: PathBytes, add: PathBytes) {
  into.tunnel_up += add.tunnel_up;
  into.tunnel_down += add.tunnel_down;
  into.direct_up += add.direct_up;
  into.direct_down += add.direct_down;
}

/** Sparse like the real service: some days are missing, and older ones have no `paths`. */
function generateMockDaily(): DailyUsage[] {
  const days: DailyUsage[] = [];
  const now = Date.now();
  for (let i = 29; i >= 0; i--) {
    if (i === 3 || i === 11 || i === 12 || i === 22) continue;
    const date = new Date(now - i * 86_400_000).toISOString().slice(0, 10);
    const wave = 0.55 + Math.sin(i * 0.7) * 0.35 + ((i * 17) % 10) * 0.04;
    const up = Math.round(wave * 180 * MB);
    const down = Math.round(wave * 920 * MB);
    const share = 0.58 + ((i * 7) % 5) * 0.05;
    days.push({
      date,
      up_bytes: up,
      down_bytes: down,
      duration_secs: Math.round(wave * 14400),
      paths:
        i > 17
          ? undefined
          : {
              tunnel_up: Math.round(up * share),
              tunnel_down: Math.round(down * share),
              direct_up: Math.round(up * (0.96 - share)),
              direct_down: Math.round(down * (0.96 - share)),
            },
    });
  }
  return days;
}

/** [exe, session tunnel/direct MB, all-time tunnel/direct MB] */
const MOCK_APPS: [string, number, number, number, number][] = [
  ["chrome.exe", 212, 38, 9200, 2100],
  ["telegram.exe", 41, 0, 3100, 40],
  ["steam.exe", 0, 164, 120, 5600],
  ["discord.exe", 36, 2, 1900, 90],
  ["code.exe", 18, 9, 820, 430],
  ["spotify.exe", 27, 0, 1250, 15],
  ["msedge.exe", 6, 22, 310, 960],
  ["firefox.exe", 12, 3, 640, 120],
  ["onedrive.exe", 0, 14, 8, 740],
  ["svchost.exe", 1, 8, 60, 390],
  ["whatsapp.exe", 5, 1, 260, 45],
  ["my-sync_tool.exe", 3, 2, 95, 70],
  ["", 4, 3, 180, 150],
  ["*other*", 2, 1, 140, 110],
];

function generateMockApps(): AppUsage[] {
  return MOCK_APPS.map(([app, st, sd, at, ad]) => ({
    app,
    session: noPaths(),
    last_7d: paths(st + at * 0.16, sd + ad * 0.16),
    last_30d: paths(st + at * 0.55, sd + ad * 0.55),
    all_time: paths(at, ad),
  }));
}

/** A connected preview starts with some traffic already, so the session view isn't bare. */
function seedSession(usage: UsageStats) {
  const total = noPaths();
  usage.by_app?.forEach((a) => {
    const mock = MOCK_APPS.find(([app]) => app === a.app);
    a.session = mock ? paths(mock[1], mock[2]) : noPaths();
    addPaths(total, a.session);
  });
  if (usage.session_paths) usage.session_paths = total;
  usage.session_up_bytes = Math.round((total.tunnel_up + total.direct_up) * 1.04);
  usage.session_down_bytes = Math.round((total.tunnel_down + total.direct_down) * 1.04);
  usage.session_duration_secs = 1260;
}

function sumPaths(apps: AppUsage[], range: "session" | "all_time"): PathBytes {
  const sum = noPaths();
  apps.forEach((a) => addPaths(sum, a[range]));
  return sum;
}

/** A small share of bytes is left unidentified, as with very short real connections. */
function generateMockUsage(): UsageStats {
  const by_app = generateMockApps();
  const all = sumPaths(by_app, "all_time");
  return {
    session_up_bytes: 0,
    session_down_bytes: 0,
    session_started_unix: null,
    session_duration_secs: 0,
    all_time_up_bytes: Math.round((all.tunnel_up + all.direct_up) * 1.04),
    all_time_down_bytes: Math.round((all.tunnel_down + all.direct_down) * 1.04),
    all_time_duration_secs: 184_320,
    total_sessions: 42,
    daily: generateMockDaily(),
    by_profile: [
      {
        profile_id: "de-fra-01",
        name: "Frankfurt #1 (VLESS Reality)",
        up_bytes: 2_100_000_000,
        down_bytes: 11_200_000_000,
        duration_secs: 112_000,
      },
      {
        profile_id: "nl-ams-02",
        name: "Amsterdam #2 (Hysteria2)",
        up_bytes: 1_010_000_000,
        down_bytes: 5_400_000_000,
        duration_secs: 54_200,
      },
      {
        profile_id: "us-nyc-01",
        name: "New York #1 (Xray)",
        up_bytes: 210_000_000,
        down_bytes: 940_000_000,
        duration_secs: 18_120,
      },
    ],
    session_paths: noPaths(),
    all_time_paths: all,
    by_app,
  };
}

/** Pretend probe results used by Auto. Lower delay wins. */
const MOCK_QUALITY: Record<string, ServerQuality> = {
  "de-fra-01": { delay_ms: 82, jitter_ms: 9, loss_pct: 0 },
  "nl-ams-02": { delay_ms: 96, jitter_ms: 14, loss_pct: 0 },
  "us-nyc-01": { delay_ms: 188, jitter_ms: 42, loss_pct: 10 },
  "tor-obfs4": { delay_ms: 640, jitter_ms: 120, loss_pct: 30 },
};

/** Stand-in for the service's eligibility rules: only sing-box's own outbounds can be chained. */
function chainable(p: ProfileSummary): boolean {
  return (
    (!p.engine || p.engine === "sing-box") &&
    !["ikev2", "tor", "psiphon", "amneziawg", "awg", "shadowtls"].includes(p.protocol)
  );
}

export class MockIpcBackend {
  chainEntry: string | null = null;
  warp = new MockWarp();
  hello: HelloResult = {
    protocol_version: 1,
    service_version: "0.2.2",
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
      protocol: "tor",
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
  appVersion: string = __APP_VERSION__;
  serviceState: ServiceInstallState = "running";
  sentryConfigured = false;
  failNextSwitchFor: string | null = null;

  usage: UsageStats = generateMockUsage();
  /** How long "Finding the best server…" lasts in the browser preview. */
  autoProbeMs = import.meta.env.MODE === "test" ? 0 : 1500;
  private autoAttempt = 0;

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
      this.recordApps(up, down);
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

  /** Spread a second of traffic over two apps: one tunneled, one direct. */
  private recordApps(up: number, down: number) {
    const today = new Date().toISOString().slice(0, 10);
    const tunnel = { tunnel_up: Math.round(up * 0.7), tunnel_down: Math.round(down * 0.7), direct_up: 0, direct_down: 0 };
    const direct = { tunnel_up: 0, tunnel_down: 0, direct_up: Math.round(up * 0.28), direct_down: Math.round(down * 0.28) };
    const targets: [string, PathBytes][] = [
      ["chrome.exe", tunnel],
      ["steam.exe", direct],
    ];
    for (const [name, add] of targets) {
      const app = this.usage.by_app?.find((a) => a.app === name);
      if (app) {
        for (const range of [app.session, app.last_7d, app.last_30d, app.all_time]) addPaths(range, add);
      }
      if (this.usage.session_paths) addPaths(this.usage.session_paths, add);
      if (this.usage.all_time_paths) addPaths(this.usage.all_time_paths, add);
    }
    let day = this.usage.daily.find((d) => d.date === today);
    if (!day) {
      day = { date: today, up_bytes: 0, down_bytes: 0, duration_secs: 0, paths: noPaths() };
      this.usage.daily.push(day);
    }
    day.up_bytes += up;
    day.down_bytes += down;
    day.paths ??= noPaths();
    addPaths(day.paths, tunnel);
    addPaths(day.paths, direct);
  }

  private autoCandidates(group: string | null): ProfileSummary[] {
    const score = (id: string) => MOCK_QUALITY[id]?.delay_ms ?? 300;
    return this.profiles
      .filter((p) => p.source !== "vpngate" && (!group || p.group === group))
      .sort((a, b) => score(a.id) - score(b.id));
  }

  private autoStatus(profile: ProfileSummary, count: number, group: string | null): Partial<Status> {
    const quality = MOCK_QUALITY[profile.id] ?? { delay_ms: 120, jitter_ms: 18, loss_pct: 0 };
    return {
      active_profile_id: AUTO_PROFILE_ID,
      resolved_profile_id: profile.id,
      quality: { ...quality },
      auto_candidates: count,
      auto_group: group,
      engine: profile.engine ?? "sing-box",
      tcp_only: Boolean(profile.tcp_only),
      delay_ms: quality.delay_ms,
    };
  }

  /** Preview helper: what the service does when it moves to another server by itself. */
  simulateAutoSwitch(reason: "auto_failover" | "auto_better" = "auto_failover"): void {
    if (this.status.state !== "running" || this.status.active_profile_id !== AUTO_PROFILE_ID) return;
    const group = this.status.auto_group ?? null;
    const candidates = this.autoCandidates(group);
    const next = candidates.find((p) => p.id !== this.status.resolved_profile_id);
    if (!next) return;
    this.status = { ...this.status, ...this.autoStatus(next, candidates.length, group), detail: reason };
    this.emitStatus();
  }

  /** Preview helper: any unusual status, e.g. `{ engine: "kernel-tunnel" }`. */
  simulateStatus(patch: Partial<Status>): void {
    this.status = { ...this.status, ...patch };
    this.emitStatus();
  }

  /** Preview helper: usage as an older service reports it (no paths, no apps). */
  simulateOlderService(): void {
    delete this.usage.session_paths;
    delete this.usage.all_time_paths;
    delete this.usage.by_app;
    this.usage.daily.forEach((d) => delete d.paths);
  }

  resetMockUsage(): void {
    this.usage = generateMockUsage();
  }

  async connect(profileId: string, mode: Mode, group?: string | null): Promise<void> {
    const attempt = ++this.autoAttempt;
    const auto = profileId === AUTO_PROFILE_ID;
    const candidates = auto ? this.autoCandidates(group ?? null) : [];
    const profile = auto ? candidates[0] : this.profiles.find((p) => p.id === profileId);
    if (!profile) throw new Error(`Profile not found: ${profileId}`);
    if (mode === "tun" && this.hello.runtime_mode === "user_mode") {
      throw new Error("TUN mode requires background service");
    }
    this.status = {
      ...this.status,
      state: "starting",
      detail: `Connecting to ${profile.name}…`,
      active_profile_id: auto ? AUTO_PROFILE_ID : this.status.active_profile_id,
      resolved_profile_id: null,
      quality: null,
      auto_group: auto ? group ?? null : null,
      mode,
    };
    this.emitStatus();
    if (auto && this.autoProbeMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, this.autoProbeMs));
      // Cancelled or superseded while probing.
      if (attempt !== this.autoAttempt) return;
    }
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
      ...(auto ? this.autoStatus(profile, candidates.length, group ?? null) : {}),
    };
    this.settings.last_profile_id = profileId;
    this.settings.last_group = auto ? group ?? null : this.settings.last_group;
    this.settings.last_mode = mode;
    this.traffic.session_started_unix = nowUnix;
    this.usage.session_started_unix = nowUnix;
    this.usage.total_sessions += 1;
    seedSession(this.usage);
    this.pushLog("INFO", "service", `Connected to ${profile.name} (${mode})`);
    this.emitStatus();
    this.startTick();
  }

  async disconnect(): Promise<void> {
    this.autoAttempt++;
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
    const auto = profileId === AUTO_PROFILE_ID;
    const candidates = auto ? this.autoCandidates(null) : [];
    const profile = auto ? candidates[0] : this.profiles.find((p) => p.id === profileId);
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
      resolved_profile_id: null,
      quality: null,
      auto_candidates: null,
      auto_group: null,
      ...(auto ? this.autoStatus(profile, candidates.length, null) : {}),
    };
    this.settings.last_profile_id = profileId;
    this.pushLog("INFO", "service", `Switched live to ${profile.name}`);
    this.emitStatus();
    return { ...this.status };
  }

  async getProfile(id: string): Promise<ProfileDetail> {
    const p = this.profiles.find((x) => x.id === id);
    if (!p) throw new Error("unknown profile");
    if (p.source) throw new Error("this server is managed by its provider");
    return {
      managed: Boolean(p.group),
      profile: {
        name: p.name,
        server: p.server,
        port: p.port,
        protocol: { Trojan: { password: "mock-password", security: "None", transport: "Tcp", mux: false } },
      },
    };
  }

  async updateProfile(id: string, data: ProfileData, asCopy: boolean): Promise<string> {
    const p = this.profiles.find((x) => x.id === id);
    if (!p) throw new Error("unknown profile");
    if (p.source) throw new Error("this server is managed by its provider");
    const saved = { ...p, name: data.name, server: data.server, port: data.port };
    if (asCopy) {
      const copy = { ...saved, id: `${id}-copy`, group: null };
      this.profiles.push(copy);
      return copy.id;
    }
    Object.assign(p, saved);
    return id;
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
        /^(vless|vmess|trojan|ss|hysteria2|hy2|awg|wg|ikev2|openvpn|openconnect):\/\//i.test(line) ||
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
          engine: proto === "awg" ? "xsecure-awg" : proto === "ikev2" ? "kernel-tunnel" : "sing-box",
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
        protocol: "tor",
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
        protocol: "psiphon",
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
        protocol: "openconnect",
        group: "Enterprise",
        engine: "sing-box",
      });
    }
    return id;
  }

  async removeProfile(id: string): Promise<void> {
    this.profiles = this.profiles.filter((p) => p.id !== id);
    if (this.chainEntry === id) this.chainEntry = null;
  }

  async getChain(exit: string | null): Promise<ChainInfo> {
    const entry = this.chainEntry;
    return {
      entry,
      items: this.profiles.map((p) => {
        const entry_reason = !chainable(p)
          ? "This kind of server cannot be an entry server."
          : p.id === exit
            ? "This server is the selected exit."
            : null;
        const exit_reason = !entry
          ? null
          : p.id === entry
            ? "This server is the entry server."
            : !chainable(p)
              ? "This kind of server cannot be used behind an entry server."
              : null;
        return { id: p.id, as_entry: !entry_reason, as_exit: !exit_reason, entry_reason, exit_reason };
      }),
    };
  }

  async setChainEntry(id: string | null): Promise<{ entry: string | null }> {
    if (id !== null) {
      const hop = this.profiles.find((p) => p.id === id);
      if (!hop) throw new Error("unknown profile");
      if (!chainable(hop)) throw new Error("This kind of server cannot be an entry server.");
    }
    this.chainEntry = id;
    if (this.status.state === "running") this.emitStatus();
    return { entry: id };
  }

  async getChainPath(): Promise<ChainPath> {
    const hop = (id: string | null | undefined): ChainHop | null => {
      const p = this.profiles.find((x) => x.id === id);
      return p ? { id: p.id, name: p.name, protocol: p.protocol, server: p.server } : null;
    };
    const running = this.status.state === "running";
    const active =
      this.status.active_profile_id === AUTO_PROFILE_ID
        ? this.status.resolved_profile_id
        : this.status.active_profile_id;
    return {
      entry: hop(this.chainEntry),
      exit: running ? hop(active) : null,
      in_ip: running ? "203.0.113.24" : null,
      out_ip: running ? "198.51.100.7" : null,
      out_country: running ? "DE" : null,
    };
  }

  async exportProfile(id: string): Promise<string> {
    const p = this.profiles.find((x) => x.id === id);
    if (p?.source) throw new Error("this server is managed by its provider");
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
    const best = bestRule(active.split, trimmed, matchedOut);
    if (best) return best;
    if (trimmed.endsWith(".ir")) {
      return { outbound: matchedOut, rule: "geosite:ir" };
    }
    if (trimmed.startsWith("192.168.") || trimmed.startsWith("10.") || trimmed === "localhost") {
      return { outbound: "direct", rule: "private" };
    }
    return { outbound: defaultOut, rule: null };
  }

  async resetUsage(scope: UsageResetScope): Promise<UsageStats> {
    if (this.usage.session_paths) this.usage.session_paths = noPaths();
    this.usage.by_app?.forEach((a) => (a.session = noPaths()));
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
      if (this.usage.all_time_paths) this.usage.all_time_paths = noPaths();
      if (this.usage.by_app) this.usage.by_app = [];
      this.traffic.session_up = 0;
      this.traffic.session_down = 0;
      this.traffic.all_time_up = 0;
      this.traffic.all_time_down = 0;
    }
    return structuredClone(this.usage);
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
        current_version: this.appVersion,
        latest_version: "0.2.0-beta.1",
        channel: "beta",
        pub_date: new Date().toISOString(),
        notes: "- Visual node-graph split tunneling canvas\n- Smooth live server.switch\n- Persistent usage statistics",
        is_portable: false,
      };
    }
    return {
      available: false,
      current_version: this.appVersion,
      latest_version: this.appVersion,
      channel: "stable",
      is_portable: false,
    };
  }

  private vpnGate: VpnGateStatus = { provider: "vpngate", busy: false, state: { consented: false, relays: [] } };

  vpnGateStatus(): VpnGateStatus {
    const status = structuredClone(this.vpnGate);
    for (const relay of status.state.relays) {
      relay.saved = this.profiles.some((profile) => profile.id === `vpngate-${relay.key}`);
    }
    return status;
  }

  vpnGateRun(action: VpnGateAction): void {
    const state = this.vpnGate.state;
    if (action.type === "accept_consent") {
      state.consented = true;
      return;
    }
    if (!state.consented) throw new Error("accept VPN Gate's logging notice first");
    if (action.type === "refresh") {
      if (state.relays.length === 0) {
        state.relays.push({
          key: "192.0.2.1-443-tcp", name: "VPN Gate d73554f47924", country: "JP", port: 443, tcp: true, score: 100,
          ping: 38, speed: 10_000_000, sessions: 12, uptime: 3_600_000, saved: false,
        });
      }
    } else if (action.type === "add_relay") {
      const relay = state.relays.find((item) => item.key === action.key);
      if (!relay) throw new Error("this VPN Gate relay is no longer listed");
      const id = `vpngate-${relay.key}`;
      if (this.profiles.some((profile) => profile.id === id)) return;
      this.profiles.push({
        id, name: relay.name ?? "VPN Gate", server: relay.key.split("-")[0], port: relay.port,
        protocol: "OpenVpn", engine: "sing-box", source: "vpngate",
      });
    }
  }

  async sendBugReport(_summary: string, _desc: string, _email: string, _attachLogs: boolean): Promise<BugReportResult> {
    return { sent: false, error: null };
  }
}

export const mockBackend = new MockIpcBackend();

// Lets the browser preview drive unusual states from the console.
if (import.meta.env.DEV && typeof window !== "undefined") {
  (window as unknown as { xsecureMock: MockIpcBackend }).xsecureMock = mockBackend;
}
