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
  /** Real server in use while active_profile_id is `__auto__`. */
  resolved_profile_id?: string | null;
  quality?: ServerQuality | null;
  auto_candidates?: number | null;
  auto_group?: string | null;
}

/** Reserved profile id for automatic best-server selection. */
export const AUTO_PROFILE_ID = "__auto__";

export interface ServerQuality {
  delay_ms: number;
  jitter_ms: number;
  /** 0..100 */
  loss_pct: number;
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

export type VpnGateAction = { type: "accept_consent" | "refresh" } | { type: "add_relay"; key: string };

export interface VpnGateRelay {
  key: string;
  name?: string;
  country: string;
  score: number;
  ping: number | null;
  speed: number;
  sessions: number;
  uptime: number;
  port: number;
  tcp: boolean;
  saved: boolean;
}

export interface VpnGateStatus {
  provider: "vpngate";
  busy: boolean;
  error?: string;
  state: { consented: boolean; truncated?: boolean; relays: VpnGateRelay[] };
}

export interface ProfileSummary {
  id: string;
  name: string;
  server: string;
  port: number;
  protocol: string;
  group?: string | null;
  source?: string;
  engine?: string | null;
  tcp_only?: boolean;
}

/** Whether one server can be the entry, or the exit behind the current entry. The service decides. */
export interface ChainItem {
  id: string;
  as_entry: boolean;
  as_exit: boolean;
  entry_reason: string | null;
  exit_reason: string | null;
}

export interface ChainInfo {
  /** The global entry server: this PC → entry → exit → internet. */
  entry: string | null;
  items: ChainItem[];
}

export interface ChainHop {
  id: string;
  name: string;
  protocol: string;
  server: string;
}

export interface ChainPath {
  entry: ChainHop | null;
  exit: ChainHop | null;
  /** The address the ISP sees. */
  in_ip: string | null;
  /** The address websites see; can arrive after the connection. */
  out_ip: string | null;
  out_country: string | null;
}

/** A server's full settings as the service stores them; `protocol` is `{ "<Kind>": {…} }`. */
export interface ProfileData {
  name: string;
  server: string;
  port: number;
  protocol: Record<string, Record<string, unknown>>;
}

export interface ProfileDetail {
  profile: ProfileData;
  /** Owned by a subscription: only a copy can be changed. */
  managed: boolean;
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

/** A user-named box of websites and addresses with one fixed route. */
export interface NamedGroup {
  id: string;
  name: string;
  /** Omitted = on. */
  enabled?: boolean;
  target: RouteTarget;
  domains: DomainMatch[];
  ips: string[];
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
  /** Omitted when there are none. */
  groups?: NamedGroup[];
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
  /** Name of the named group that decided. */
  group?: string | null;
}

export interface Settings {
  kill_switch: boolean;
  allow_lan?: boolean;
  auto_connect?: boolean;
  geoip_url?: string | null;
  geosite_url?: string | null;
  last_mode?: Mode | null;
  last_group?: string | null;
  last_profile_id?: string | null;
  local_dns?: string | null;
  proxy_port?: number | null;
  remote_dns?: string;
  tun_ipv6?: boolean;
  tun_stack?: string;
}

/** Bytes by path. Bytes whose path was not observed are in neither. */
export interface PathBytes {
  tunnel_up: number;
  tunnel_down: number;
  direct_up: number;
  direct_down: number;
}

export interface AppUsage {
  /** Lowercase exe name; "" = unknown process, "*other*" = apps over the cap. */
  app: string;
  session: PathBytes;
  last_7d: PathBytes;
  last_30d: PathBytes;
  all_time: PathBytes;
}

export interface DailyUsage {
  date: string;
  up_bytes: number;
  down_bytes: number;
  duration_secs: number;
  /** Absent on older services. */
  paths?: PathBytes;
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
  /** The fields below are absent on older services. */
  session_paths?: PathBytes;
  all_time_paths?: PathBytes;
  by_app?: AppUsage[];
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
  /** Set when the check itself failed; `available` is then meaningless. */
  error?: string | null;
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
  /** True once the user picked a channel with the toggle. */
  update_channel_chosen: boolean;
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

/** `providers.get`; `state` is the provider's own shape and never carries secrets. */
export interface ProviderStatus<State> {
  busy: boolean;
  error?: string | null;
  provider: string;
  state: State;
}

export interface WarpOptions {
  endpoint: string | null;
  outer_endpoint: string | null;
  endpoint_family: "auto" | "ipv4" | "ipv6";
  tunnel_family: "both" | "ipv4" | "ipv6";
  mtu: number | null;
  keepalive: number | null;
  reserved: [number, number, number] | null;
}

export interface WarpIdentity {
  origin: "registered" | "imported";
  server_id: string | null;
  endpoint: string;
  account_type: string | null;
  warp_plus: boolean | null;
  premium_data: number | null;
  has_license: boolean;
}

export interface WarpState {
  main: WarpIdentity | null;
  outer: WarpIdentity | null;
  options: WarpOptions;
  scan: { tested: number; working: number; endpoint: string | null; delay_ms: number | null } | null;
}

export type WarpAction =
  | { type: "register"; accept_terms: boolean; outer: boolean }
  | { type: "import"; text: string; outer: boolean }
  | { type: "set_license"; key: string }
  | { type: "refresh" }
  | { type: "set_options"; options: WarpOptions }
  | { type: "scan" }
  | { type: "remove"; outer: boolean };
