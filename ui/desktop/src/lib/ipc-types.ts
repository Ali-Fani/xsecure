// SPDX-License-Identifier: MIT

/**
 * Shared IPC DTO types matching `docs/ipc-schema.json` and the v0.2 contract
 * defined in `docs/plans/v0.2-tauri-and-architecture-plan.md`.
 */

export type Mode = "tun" | "system_proxy";

export type State =
  | "stopped"
  | "starting"
  | "running"
  | "switching"
  | "reconnecting"
  | "failed";

export type RuntimeMode = "privileged_daemon" | "user_mode" | "offline";

export interface Capabilities {
  tun: boolean;
  kill_switch: boolean;
  system_proxy: boolean;
  kernel_tunnels: boolean;
  auto_connect: boolean;
  live_server_switch?: boolean;
}

export interface HelloResult {
  protocol_version: number;
  service_version: string;
  runtime_mode?: RuntimeMode;
  capabilities?: Capabilities;
  platform?: string;
}

export interface Status {
  state: State;
  detail: string;
  active_profile_id?: string | null;
  mode?: Mode | null;
  engine?: string | null;
  proxy_port?: number | null;
  delay_ms?: number | null;
  tcp_only?: boolean;
  kill_switch_blocking?: boolean;
  warning?: string | null;
}

export interface Traffic {
  up_bps: number;
  down_bps: number;
  up_total: number;
  down_total: number;
  session_up?: number;
  session_down?: number;
  all_time_up?: number;
  all_time_down?: number;
  session_started_unix?: number | null;
}

export interface LogEntry {
  ts: string;
  level: string;
  source: string;
  message: string;
}

export interface ProfileSummary {
  id: string;
  name: string;
  server: string;
  port: number;
  protocol: string;
  group?: string | null;
  engine?: string | null;
  tcp_only?: boolean;
}

export interface PingEntry {
  id: string;
  ms?: number | null;
  error?: string | null;
}

export interface ImportResult {
  added: string[];
  duplicates?: number;
  errors: string[];
}

export interface ConnectionInfo {
  id: string;
  host: string;
  dst_ip: string;
  dst_port: string;
  network: string;
  process: string;
  rule: string;
  chains: string[];
  upload: number;
  download: number;
}

export interface SubscriptionSummary {
  id: string;
  name: string;
  host: string;
  profile_count: number;
  user_agent?: string | null;
  last_updated_unix?: number | null;
  last_error?: string | null;
}

export interface RefreshItem {
  id: string;
  profiles: number;
  error?: string | null;
}

export type SplitMode = "Off" | "Include" | "Exclude";
export type RouteTarget = "Proxy" | "Direct";

export type AppMatch = { Path: string } | { Name: string };

export type DomainMatch =
  | { Exact: string }
  | { Suffix: string }
  | { Keyword: string }
  | { Regex: string };

export interface AppRoute {
  matcher: AppMatch;
  target: RouteTarget;
  /** Omitted/true = active. false keeps the entry but emits no rule. */
  enabled?: boolean;
}

export interface RuleGroup {
  enabled?: boolean;
  /** Omitted = follow the mode (opposite of My System). */
  target?: RouteTarget | null;
}

export interface RuleGroups {
  domains?: RuleGroup;
  ips?: RuleGroup;
  geo?: RuleGroup;
}

export interface SplitTunnel {
  mode: SplitMode;
  apps: AppMatch[];
  app_routes?: AppRoute[];
  ips: string[];
  domains: DomainMatch[];
  geoip: string[];
  geosite: string[];
  rule_groups?: RuleGroups;
}

export interface RoutingProfile {
  id: string;
  name: string;
  split: SplitTunnel;
}

export interface RoutingSet {
  active?: string | null;
  routing: RoutingProfile[];
}

export type AppliedKind = "live" | "restarting" | "next_connect";

export interface ApplyResult {
  applied: AppliedKind;
}

export interface RouteMatchResult {
  outbound: string;
  rule?: string | null;
}

export interface Settings {
  kill_switch: boolean;
  allow_lan?: boolean;
  auto_connect?: boolean;
  geoip_url?: string | null;
  geosite_url?: string | null;
  last_mode?: Mode | null;
  last_profile_id?: string | null;
  local_dns?: string | null;
  proxy_port?: number | null;
  remote_dns?: string;
  tun_ipv6?: boolean;
  tun_stack?: string;
}

export interface DailyUsage {
  date: string;
  up_bytes: number;
  down_bytes: number;
  duration_secs: number;
}

export interface ProfileUsage {
  profile_id: string;
  name: string;
  up_bytes: number;
  down_bytes: number;
  duration_secs: number;
}

export interface UsageStats {
  session_up_bytes: number;
  session_down_bytes: number;
  session_started_unix?: number | null;
  session_duration_secs: number;
  all_time_up_bytes: number;
  all_time_down_bytes: number;
  all_time_duration_secs: number;
  total_sessions: number;
  daily: DailyUsage[];
  by_profile: ProfileUsage[];
}

export type UsageResetScope = "session" | "all_time";

export type ServiceInstallState =
  | "not_installed"
  | "stopped"
  | "start_pending"
  | "stop_pending"
  | "running"
  | "unknown";

export interface RunningAppInfo {
  name: string;
  path: string;
  pid?: number;
  source: "running" | "installed";
  icon_base64?: string | null;
}

export type UpdateChannel = "stable" | "beta";

export interface UpdateInfo {
  available: boolean;
  current_version: string;
  latest_version?: string | null;
  channel: UpdateChannel;
  notes?: string | null;
  pub_date?: string | null;
  is_portable?: boolean;
  download_url?: string | null;
}

export interface UpdateProgressEvent {
  downloaded: number;
  total?: number | null;
  done?: boolean;
}

export interface UiSettings {
  language: "en" | "fa";
  theme: "system" | "dark" | "light";
  minimize_to_tray: boolean;
  autostart: boolean;
  notifications: boolean;
  auto_system_proxy: boolean;
  proxy_bypass: string;
  sentry_enabled: boolean;
  auto_check_updates: boolean;
  update_channel: UpdateChannel;
}

export interface BugReportResult {
  sent: boolean;
  event_id?: string | null;
  error?: string | null;
}

export interface AddTorParams {
  kind: "tor";
  name?: string;
  use_bridges: boolean;
  bridges: string[];
}

export interface AddPsiphonParams {
  kind: "psiphon";
  name?: string;
  region?: string;
}

export interface AddOpenConnectParams {
  kind: "openconnect";
  name?: string;
  host: string;
  port: number;
  protocol: string;
  username?: string;
  password?: string;
  authgroup?: string;
  servercert?: string;
}

export type CustomEngineProfileParams =
  | AddTorParams
  | AddPsiphonParams
  | AddOpenConnectParams;
