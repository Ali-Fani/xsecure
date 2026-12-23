# Provider layer: independent analysis and plan (Opus)

Date: 2026-12-23. Code read at `a137e94`. Analysis only; no source was changed. `v0.2-provider-layer-plan.md` was deliberately not read.

**How sure each claim is.** Statements with a file and line come from reading the code. **[tested]** means I ran something. **[unverified]** means nobody has checked it. No builds, test suites or real servers were run, and none of the bugs in section 1.9 were reproduced.

Paths: `core/` = `crates/xsecure-core/src/`, `svc/` = `crates/xsecure-service/src/`, `ui/` = `ui/desktop/src/`.

## Summary

1. **"Provider" mixes three things.** A *protocol* turns a stored server into config. An *engine* is the process that runs it. A *source* is where servers or identities come from. One trait for all three would be mostly empty methods.
2. **WARP and VPN Gate do not need the protocol port.** They are sources that produce existing `WireGuard` and `OpenVpn` profiles. Only Aether and DNSTT add a protocol and an engine. The port is worth doing, but it should not block the first two providers.
3. **Keep `enum Protocol` as the stored format and as the registry.** One exhaustive `match` maps each variant to its driver, so the compiler catches a missing one. No plug-ins, no runtime registration, no new crate.
4. **Port by adding, then flipping.** New drivers are written in new files beside the old code. A test compares old and new output for every protocol. One final package deletes the old code. This is what lets several agents work without sharing files.
5. **Fix the state loader first.** Today one unknown protocol in `state.bin` makes the whole file unreadable. A downgrade after saving an Aether or DNSTT server could lose every server and setting.

---

## 1. How it works today

### 1.1 Protocols

There are 20 `Protocol` variants (`protocol_name()` at `core/profile.rs:413` lists them all). Adding one means editing these places:

| Concern | Where | Compiler catches a missing case? |
|---|---|---|
| Engine choice | `engine()` (`core/profile.rs:358`) | **No**: `_ => SingBox` |
| UDP support | `supports_udp()` (`:386`) | **No**: defaults to true |
| Logs in on start | `logs_in_on_start()` (`:396`) | **No**: defaults to false |
| Display name | `protocol_name()` | Yes |
| sing-box config | `core/singbox/outbound.rs:119-286` | Yes |
| Link parsing | `core/links/mod.rs:116-151` | No (scheme strings) |
| Link export | `core/links/export.rs:175-481` | Yes |
| Edit validation | `core/links/mod.rs:155-180` | No; must survive `parse_link(to_link(p)) == p` |
| Chain eligibility | `core/singbox/mod.rs:857-901` | Partly |
| Hosts that bypass the tunnel | `native_hosts` `:920`, `sidecar_direct_hosts` `:1037` | No |
| Editable fields in the UI | `ui/components/servers/profile-fields.ts` | No |

The three silent defaults are the best argument for a driver layer: a new protocol that forgets them is treated as a UDP-capable native server that is safe to mount in groups.

Engine choice depends on the data, not only the variant. VLESS goes to Xray for xhttp, `fragment` or non-`none` encryption; VMess and Trojan for xhttp or `fragment`. A `variant -> engine` table would be wrong.

### 1.2 Engines

- sing-box always owns TUN, DNS and routing. Xray, Tor, Psiphon and AmneziaWG run as SOCKS sidecars. IKEv2 is dialled by Windows and sing-box sends through its adapter (`svc/supervisor.rs:1002-1015`).
- `svc/sidecar.rs:52` already has a `Sidecar` trait with four implementations, chosen at `:448-453`. It is the right idea, but binary paths are listed twice (`:109` and in each `build_config`), and readiness is an enum with one case per engine (`:31`).
- **Xray is special.** One Xray process can serve many servers, one port each (`start_xray_hub`, `:461`). It drops configs Xray refuses (`:495-504`) and is restarted alone (`svc/supervisor.rs:1329-1350`). No other engine does any of this.
- `Supervisor.sidecar` is `Option<Arc<RunningSidecar>>` (`svc/supervisor.rs:237`): **one sidecar process per connection**. An Aether entry with an Xray exit cannot run today.
- Pins come from `engines/versions.toml`. Packaging picks up anything in `engines/bin` (`scripts/package.ps1:233-238`), but `scripts/build-local-engines.ps1` and `.github/workflows/release.yml:381-408` name engines by hand.

### 1.3 Server sources

Two exist, both written directly into the service: pasted text (`profiles.import`) and subscriptions (`svc/ipc_server.rs:1103-1179`). Useful behaviour to reuse:

- Downloads happen without holding the store lock. A failure keeps the old servers.
- An unchanged server keeps its id across refreshes (`svc/store.rs:165`, `:511`). Routing, usage and the entry setting refer to ids.
- The fetcher is GET only, with no custom headers or body (`svc/subscriptions.rs:330`). WARP registration needs more than that.

### 1.4 Stored state

- `State { profiles, routing, active_routing, subscriptions, settings }` is DPAPI-encrypted JSON (`svc/store.rs:127`). `Protocol` is an externally tagged serde enum, so **variant and field names are the file format**.
- `decode` parses everything at once (`:177`). On failure it tries `.bak`, then quarantines the file and starts **empty** (`:266-289`).
- Adding an optional field with `#[serde(default)]` is safe. Renaming a field or variant is not. No type uses `deny_unknown_fields`, so older versions ignore new fields and drop them at their next save.
- `endpoint_key` (`:160`) removes duplicates using the `Debug` text of `Protocol`. It is computed in memory, so changing it does not break files, but both sides must change together.
- `settings.set` replaces the whole `ipc::Settings`. A provider field added there would be reset by any older client. **Provider settings need their own methods.**

### 1.5 Selector, Auto and live switching

Behaviour the port must keep (`svc/ipc_server.rs:2015-2192`):

| Situation | What is mounted |
|---|---|
| Manual, native server, no entry | Up to 64 native servers, for instant switching |
| Manual, Xray server, no entry | That server alone |
| Manual, OpenVPN or OpenConnect | That server alone: they log in as soon as the engine starts |
| Any server with an entry set | A selector, Xray exits included |
| Auto | Native and Xray servers; if there are none, one AmneziaWG server picked by TCP ping, not live |
| Tor, Psiphon, IKEv2, Naive | Never in Auto or groups |

- sing-box restores its last selector choice from `cache.db`, so the wanted member is re-applied after every start (`svc/supervisor.rs:261`, `:1140-1147`).
- During a switch, `status` keeps reporting the old server until the new one works.
- Lock order is `connect_op`, `inner`, `auto`, `book`. `inner` is never held while an engine starts. `connect_gen` plus a cancel flag lets a newer request win.

### 1.6 Chaining

- One global entry. `validate_chain_hop` refuses IKEv2, Tor, Psiphon, AmneziaWG and ShadowTLS in both positions (`core/singbox/mod.rs:857-880`).
- Native exits get `detour`. Xray exits dial through an authenticated "entry bridge" inbound (`svc/supervisor.rs:337`).
- The knowledge "this is an IP-tunnel endpoint" lives in three places: `core/singbox/mod.rs:958`, `:1340` and `svc/supervisor.rs:344`. A new endpoint type that misses one gets a DNS failure or leak.
- The UI holds no eligibility rules; it shows what `chain.get` returns. Keep that.

### 1.7 Kill switch and loop prevention

- Sidecar programs must appear in two lists: the kill switch allow list (`target_meta`, `svc/ipc_server.rs:523`) and sing-box's `process_path` direct rule (`core/singbox/mod.rs:538-544`). For groups, `target_meta` only collects Xray's.
- `FwpmGetAppIdFromFileName0` (`svc/killswitch.rs:309`) fails for a missing file, so listing one absent program stops the kill switch from enabling.
- The DNS hijack rule comes **before** the sidecar direct rule (`core/singbox/mod.rs:537-543`). A sidecar that sends plain DNS on port 53, such as DNSTT in UDP mode, would be captured by our own tunnel.

### 1.8 UI

- `ui/pages/SettingsPage.tsx` is one 566-line component. It re-sends all settings on every change.
- `AddVpnTab.tsx` hard-codes the server kinds and one shared form (`:28`, `:67-75`, `:299-457`).
- Each service method needs four edits: a Tauri command, the handler list (`ui/desktop/src-tauri/src/main.rs:868-925`), `ui/lib/ipc.ts` and the mock (`ui/lib/ipc-mock.ts`, 996 lines).
- `ui/i18n/{en,fa}.json` are 866 lines each. A test requires identical keys (`ui/test/app.test.tsx:18`).
- Link schemes are also listed in the crash-report scrubber (`ui/desktop/src-tauri/src/sentry.rs:24`). **A new scheme missing there could send credentials to Sentry.**

### 1.9 Bugs and weak spots found

| # | Finding | Evidence | Effect |
|---|---|---|---|
| 1 | One unknown protocol makes the whole state unreadable | `svc/store.rs:177`, `:266-289` | A downgrade can lose all servers and settings |
| 2 | When a refresh or deletion removes the entry server, the entry is cleared and the connection restarts without it | `svc/store.rs:219`, `:524`; `svc/ipc_server.rs:1167`, `:2292-2299` | A background refresh can silently expose the user's address to the exit |
| 3 | Files from a sidecar switch are cleaned only on failure | `svc/ipc_server.rs:2659`, `:2759-2763` | `xray.json`, `awg.json` or `torrc` stay in plain text in `run/sidecar-switch`; startup cleanup does not look there (`svc/supervisor.rs:540-545`) |
| 4 | A second sidecar switch deletes and reuses the folder the running sidecar works in | `svc/ipc_server.rs:2660`; `svc/sidecar.rs:395` | Live sidecar loses its files; Tor to Tor probably fails on the locked data folder |
| 5 | With an entry set, Auto and URL test include OpenVPN and OpenConnect | `svc/ipc_server.rs:2056-2061`, used at `:1264`, `:2137` | All of those servers log in at once |
| 6 | On a switch, the new sidecar starts before the kill switch permits it | `svc/ipc_server.rs:2662`, then `:2680-2691` | In system-proxy mode with the kill switch on, Tor and Psiphon cannot start |
| 7 | A single sidecar that exits is never restarted | `svc/supervisor.rs:1351-1372` | The connection fails; without the kill switch, traffic goes direct |
| 8 | The sidecar folder, including `data`, is wiped on every start | `svc/sidecar.rs:394-396` | Tor loses its guard relays each time; a saved Aether identity cannot live there |
| 9 | Tor and Psiphon SOCKS ports have no password | `svc/sidecar.rs:211`, `:246` | Any local program can use the tunnel |
| 10 | Sidecar output goes verbatim into logs that clients can read | `svc/sidecar.rs:348-362` | Risky for engines that print identities, as Aether does at debug level |
| 11 | Temporary test folders are not removed after a crash | `svc/supervisor.rs:555-567` only looks at files | Credentials can remain in `urltest-*`, `quality-*`, `sidecar-check` |
| 12 | IKEv2 dialling ignores cancel | `svc/kernel_tunnel.rs:145-151` | Cancel waits for Windows |
| 13 | Tor with `transport=` but no bridges connects directly | `core/sidecar/tor.rs` (bridges only) | The user believes a transport is in use |
| 14 | UI expects engine names the service never sends | `ui/lib/format.ts:59-63`, `ui/pages/StatisticsPage.tsx:34`; service: `Profile::engine_name` | IKEv2 shows as raw `kernel-tunnel`; the OpenVPN statistics note never appears |
| 15 | The browser mock invents its own engine names and chain rules | `ui/lib/ipc-mock.ts:206-211`, `:741`, `:783` | UI tests can pass on data the service never produces |
| 16 | Docs drift: `crates/AGENTS.md` still lists `Target::Group`; root `AGENTS.md` still describes WinUI as the app | | New agents start from a wrong map |

**Checked and fine [tested].** `torrc` writes the bridge helper path without quotes. I expected this to break under `C:\Program Files`. I ran the pinned Tor from a folder with a space, with a bridge on loopback, and the helper started normally.

**[unverified]** Whether IKEv2 can dial with the kill switch on: no filter for Windows' own IKE traffic was found.

---

## 2. Target design

### 2.1 Three concepts

| | Protocol driver | Sidecar engine | Source |
|---|---|---|---|
| Question it answers | How does this stored server become config? | Which program runs it, and when is it ready? | Where do servers or identities come from? |
| Lives in | `core/protocols/` (pure) | `svc/engines/` | `svc/sources/` |
| WARP | existing `WireGuard` | none | **new** |
| VPN Gate | existing `OpenVpn` | none | **new** |
| DNSTT | **new** | **new** | none |
| Aether | **new** | **new** | **new** (identity) |
| Proton | existing `WireGuard` import | none | none |
| Lantern (later) | new | new | probably none |

### 2.2 Protocol drivers (`core/protocols/mod.rs`)

```rust
/// Facts the rest of the app needs. No defaults: every driver must state all of them.
pub struct Traits {
    /// Apps can send UDP through it.
    pub udp: bool,
    /// Its server is reached over UDP, so an entry must carry UDP.
    pub needs_udp: bool,
    /// Relayed UDP needs a UDP path to the server (SOCKS5, Shadowsocks without mux).
    pub udp_needs_udp_path: bool,
    /// A sing-box endpoint that resolves names itself (WireGuard, OpenVPN, OpenConnect).
    pub ip_tunnel: bool,
    /// Logs in as soon as the engine starts, so it must never be mounted in a group.
    pub logs_in_on_start: bool,
}

pub enum ChainRole { Entry, Exit }

pub trait Driver: Sync {
    fn name(&self) -> &'static str;
    fn schemes(&self) -> &'static [&'static str];
    fn parse(&self, scheme: &str, link: &str) -> Result<Profile, LinkError>;
    fn export(&self, p: &Profile) -> String;
    fn traits(&self, p: &Profile) -> Traits;
    /// `Err` is a short reason shown to the user; never includes server data.
    fn chain(&self, p: &Profile, role: ChainRole) -> Result<(), &'static str>;

    fn engine(&self, p: &Profile) -> EngineKind;

    fn native(&self, _p: &Profile, _tag: &str) -> Result<Proxy, BuildError> { Err(BuildError::NotSingBox) }
    fn upstream_hosts(&self, p: &Profile) -> Vec<String> { vec![p.server.clone()] }
    /// Per-protocol change when used as an exit behind an entry (OpenConnect sets `no_udp`).
    fn behind_entry(&self, _cfg: &mut serde_json::Value) {}
    /// Default: must survive a trip through its own link. OpenVPN overrides this.
    fn check_edit(&self, p: &Profile) -> Result<Profile, LinkError> {
        if parse_link(&self.export(p))? == *p { Ok(p.clone()) } else { Err(LinkError::BadValue("server settings")) }
    }
}

/// The registry. Exhaustive on purpose: a new variant does not compile without a driver.
pub fn driver(p: &Protocol) -> &'static dyn Driver {
    match p {
        Protocol::Vless { .. } => &v2ray::Vless,
        Protocol::Vmess { .. } => &v2ray::Vmess,
        // one line per variant
        Protocol::Aether(_) => &aether::Aether,
        Protocol::Dnstt(_) => &dnstt::Dnstt,
    }
}

/// Used only to look up a link scheme. A test checks schemes are unique.
pub static ALL: &[&dyn Driver] = &[/* same drivers */];
```

`Profile::{engine, kind, supports_udp, logs_in_on_start, protocol_name}`, `parse_link`, `to_link` and `validate_edit` keep their signatures and call the driver, so their callers do not change.

New variants use a struct, for example `Protocol::Dnstt(DnsttConfig)`. The JSON has the same shape as a struct variant, and the fields live in that protocol's own file. Existing variants stay as they are: converting them would touch every pattern match for no user benefit.

`parse_many` stays one function. Its order (whole WireGuard file, whole `.ovpn`, base64 body, merged Tor bridge lines) is a single decision, and spreading it over drivers would make conflicts between sniffers invisible.

### 2.3 Sidecar engines (`svc/engines/mod.rs`)

This grows the existing `Sidecar` trait. `svc/sidecar.rs` keeps the generic part: verify hashes, write files, start in the job object, wait, stop.

```rust
pub struct Binary { pub pin_table: &'static str, pub pin_key: &'static str, pub file: &'static str }

pub enum Readiness {
    /// The port answers. Only for engines that open it after the tunnel works.
    Port,
    /// A log line matches, then the port answers (Tor, Psiphon, DNSTT).
    LogThenPort(fn(&str) -> bool),
}

pub struct EngineCx<'a> {
    pub engine_dir: &'a Path,
    pub dir: &'a Path,
    /// Loopback SOCKS that leads to the entry server, when this engine is a chained exit.
    pub upstream: Option<&'a SidecarEndpoint>,
    /// Files saved from an earlier run (Aether identity, Tor guards).
    pub kept: &'a BTreeMap<String, Vec<u8>>,
}

pub struct Launch {
    pub args: Vec<OsString>,          // service-owned paths and fixed flags only
    pub files: SidecarFiles,
    pub endpoint: SidecarEndpoint,
    pub ready: Readiness,
    pub timeout: Duration,
}

pub trait SidecarEngine: Sync {
    fn label(&self) -> &'static str;
    /// The first one is the process. The only list: used for hashes, kill switch and loop rules.
    fn binaries(&self, p: &Profile) -> Vec<Binary>;
    fn prepare(&self, p: &Profile, cx: &EngineCx) -> Result<Launch, String>;
    fn kept_files(&self) -> &'static [&'static str] { &[] }
    /// Clean a log line, or drop it with `None`.
    fn log_line(&self, line: &str) -> Option<String> { Some(line.to_string()) }
    /// Sends plain DNS itself, so its direct rule must come before the DNS hijack.
    fn raw_dns(&self) -> bool { false }
}

pub fn engine(kind: SidecarKind) -> &'static dyn SidecarEngine { /* exhaustive match */ }
```

- **The Xray hub stays its own function.** Only Xray serves many servers per process. A `supports_hub()` method with one implementer would be a fake abstraction.
- **Cleanup needs no per-engine list.** Give every sidecar start its own `run/sidecar-<random>` folder, deleted when that sidecar is dropped, with a sweep of leftovers at service startup. This replaces the hard-coded names and fixes bugs 3 and 4.
  - Do not sweep inside `remove_run_secrets`. It also runs at the start of a switch (`svc/supervisor.rs:889`), when the new sidecar is already running in its folder.
  - One existing test expects `sidecar/data` to survive cleanup (`remove_run_secrets_deletes_secrets_and_keeps_state`). Package 0C must change that check on purpose.
- **Kept files** are stored in the encrypted state, written to the run folder at start and read back once the engine is ready and again at stop.

### 2.4 Sources (`svc/sources/mod.rs`)

```rust
pub trait Source: Sync {
    /// IPC prefix and key in the stored state: "warp", "vpngate", "aether".
    fn id(&self) -> &'static str;
    /// Handles `<id>.<action>`. Runs on the request's own thread, so it may block.
    fn call(&self, cx: &SourceCx, action: &str, params: Value) -> Result<Value, String>;
    /// Called by the existing refresh thread.
    fn tick(&self, _cx: &SourceCx) {}
}

pub static SOURCES: &[&dyn Source] = &[&warp::Warp, &vpngate::VpnGate, &aether::Aether];

/// All a source may touch. It never sees `Shared`, so it cannot break the lock order.
impl SourceCx<'_> {
    pub fn load<T: DeserializeOwned + Default>(&self) -> Result<T, String>;
    pub fn update<T, R>(&self, f: impl FnOnce(&mut T) -> R) -> Result<R, String>;
    /// Add, or replace in place, the server this source calls `key`. Keeps its id and
    /// reconnects if it is in use, like `profiles.update`.
    pub fn put_profile(&self, key: &str, p: Profile) -> Result<String, String>;
    pub fn remove_profile(&self, key: &str) -> Result<(), String>;
    /// HTTPS, no redirects, size cap; goes through the current connection when there is one.
    pub fn http(&self, req: HttpRequest) -> Result<Vec<u8>, String>;
    pub fn cancelled(&self) -> bool;
}
```

`dispatch` gets one new line in its final `_` arm. Each source defines its own typed request and response structs in `xsecure-ipc/src/providers/<id>.rs`, so the schema file still describes everything. Responses never contain keys, tokens or licence codes. The browser extension stays blocked, because its bridge uses an allow list (`crates/xsecure-native-host/src/lib.rs:32`).

### 2.5 Stored data

Three additions, all optional on read:

```rust
pub struct State {
    // existing fields unchanged
    /// One JSON block per source. A block from a newer version is kept untouched.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub providers: BTreeMap<String, Value>,
}

pub struct StoredProfile {
    // id, profile, group unchanged
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceRef>,   // { id: "warp", key: "main" }
}
```

The third is **tolerant loading**: read `profiles` one by one. An entry this version cannot read is kept as raw JSON, left out of the server list, and written back on save. If the unreadable server is the entry, `settings.entry` must stay set. Connecting then refuses with "The configured entry server is unavailable" (`svc/ipc_server.rs:2128`) instead of silently skipping the first hop.

This only protects downgrades **to a version that already has it**. It should therefore ship in a release before the first one that can save an Aether or DNSTT server.

### 2.6 UI

```ts
// ui/providers/index.ts
export interface ProviderUi {
  id: string;
  settingsTab?: { group: "app" | "protocols"; labelKey: string; icon: LucideIcon; Component: FC };
  addServer?: { labelKey: string; descKey: string; icon: LucideIcon; Form: FC<AddServerProps> };
  profileFields?: Record<string, Field[]>;
  strings: { en: Record<string, string>; fa: Record<string, string> };
  mock?: (action: string, params: unknown) => unknown;
}
export const PROVIDERS: ProviderUi[] = [warp, vpngate, aether, dnstt, tor, psiphon];
```

- One Tauri command, `ipc_provider_call(method, params)`, accepts only the known source prefixes. New provider methods then need no Rust edit in the UI.
- Settings: a side list, one component per tab, the open tab remembered locally, arrow-key navigation, logical CSS sides for right-to-left.
- The key-parity test covers merged strings and fails if two providers define the same key.

### 2.7 How each new provider fits

**WARP.** The source registers a device after the user accepts Cloudflare's terms, or imports the user's own identity. It keeps the account in `providers.warp` and calls `put_profile("main", WireGuard {...})`. `reserved` already works; a persistent keepalive field must be added to `WireGuard`. Registration needs a Curve25519 key pair, and `Cargo.lock` has no crate for it (decision 5). WARP profiles sharing one identity must not be mounted together. Limit that rule to `source.id == "warp"`, because ordinary providers often reuse one key across many servers.

**VPN Gate.** The source fetches the list, validates fields, and builds each config from our own template. **The list stays in a cache; it does not become 100 stored servers.** Choosing a relay stores one server through `put_profile`. That keeps daily churn out of the server list, and it fits the rule that OpenVPN is never group-mounted. Relays need `route_no_pull` and a server-certificate check in `core/links/openvpn.rs`.

**DNSTT.** `dnstt-client` is only a TCP forwarder with an unprotected port that opens before the tunnel works. The wrapper the owner approved should do slightly more: read a JSON file, connect to the user's SOCKS5 or SSH service *through* the tunnel, and offer us **one SOCKS5 port with a password**. It prints a ready line after a real handshake and exits if the tunnel dies. sing-box then sees an ordinary sidecar, so the config builder needs no SSH or SOCKS special cases. `helpers/xsecure-awg/socks5.go` is a starting point. The remaining core change is the rule order for `raw_dns`.

**Aether.** A protocol for its options, an engine, and a source for registration and identity status. Options are a fixed list of typed values; there is no free-text argument field. Its SOCKS port has no password, which is the same exposure as Tor today (decision 7). Its Tor and Psiphon modes start extra programs, and every one must be in `binaries()`.

### 2.8 What should not be abstracted

| Leave alone | Why |
|---|---|
| Split tunnelling, routes, DNS building | One implementation, and the most delicate code in the project |
| Kill switch | It needs only a list of programs, which `binaries()` provides |
| Auto selection | Policy about mixing engines belongs in one readable place |
| Subscriptions as a `Source` | They work, have their own IPC and ids, and moving them risks user data for nothing |
| IKEv2 as a "sidecar" | It has no process, port or files; keep `Target::Single` with a link |
| sing-box as a replaceable engine | Everything depends on it |
| The Xray hub | Only one engine works this way |
| Generic settings forms built from a schema | Each provider has odd rules; a small component is shorter and clearer |
| `ipc::Settings` for provider options | Old clients would reset them |

**Where even this may be too much.** If only WARP and VPN Gate were planned, I would build section 2.4 and skip 2.2 completely. The driver port pays off because Aether and DNSTT are coming and because of the three silent defaults in 1.1. If time gets short, cut the port, not the state loader or the bug fixes.

---

## 3. Phases and work packages

Shared rule: **only the lead edits** `versions.toml`, `Cargo.toml` versions, `Cargo.lock`, `CHANGELOG.md`, `README.md`, `docs/features.md` and `AGENTS.md`. `docs/ipc-schema.json` is generated: regenerate it after each merge and never hand-merge it.

```mermaid
flowchart LR
  0A[0A baseline] --> 1A[1A driver layer]
  0B[0B state] --> 1B[1B engines and sources]
  0C[0C fixes] --> 1B
  0D[0D settings tabs] --> 1C[1C UI registry]
  1A --> 1B
  1A --> 2[2A 2B 2C port] --> 2D[2D flip]
  1B --> W[3W WARP] & V[3V VPN Gate]
  1C --> W & V
  1B --> D[3D DNSTT] & E[3E Aether]
  1C --> D & E
  2D --> S[3S several sidecars] --> 4[4 chaining]
  E --> 4
```

### Phase 0: safety (all four in parallel)

| Package | Owns | Done when |
|---|---|---|
| **0A Baseline** (S) | new `crates/xsecure-core/tests/provider_baseline.rs`, new `tests/golden/provider_baseline.json` | Golden file covers all 20 protocols and every engine branch (section 3.1) |
| **0B State** (M) | `svc/store.rs`, `crates/xsecure-service/tests/store.rs` | Unknown protocol survives load, save, reload. Unreadable entry server blocks connecting. State from the current version round-trips |
| **0C Fixes** (M) | `svc/sidecar.rs`, `svc/supervisor.rs`, `svc/ipc_server.rs` | Bugs 3, 4, 5, 6 and 11 each have a failing test first, then a fix. Bug 2 follows decision 2 |
| **0D Settings tabs** (M) | `ui/pages/SettingsPage.tsx`, new `ui/pages/settings/*`, new test | Same controls and test ids; tab remembered; keyboard and RTL tested. New strings go in its own file |

If decision 2 needs a change in `store.rs`, 0B makes it.

### Phase 1: contracts (1A first, then 1B; 1C in parallel)

| Package | Owns | Notes |
|---|---|---|
| **1A Driver layer** (M) | new `core/protocols/mod.rs`; `core/{lib,protocol,profile}.rs`; `core/singbox/outbound.rs`, `core/links/{mod,export}.rs` (visibility only) | Lands first: trait, `Traits`, and **reserved slots** for `Aether` and `Dnstt` (variants, `SidecarKind`s, stub files). No behaviour change |
| **1B Engines and sources** (L) | `svc/sidecar.rs`, new `svc/engines/*`, new `svc/sources/*`, `svc/ipc_server.rs`, `svc/supervisor.rs`, `svc/subscriptions.rs` (POST and headers), `crates/xsecure-ipc/src/{lib,providers/*}.rs`, `ui/desktop/src-tauri/src/{main,sentry}.rs` | Moves the four engines into their own files. Stubs for each provider in every registry |
| **1C UI registry** (M) | new `ui/providers/**`, `ui/i18n/index.tsx`, `ui/components/servers/{AddVpnTab.tsx,profile-fields.ts}`, `ui/lib/{ipc,ipc-mock,ipc-types,format,clipboard-import}.ts` | Moves Tor, Psiphon, OpenConnect and IKEv2 forms. Fixes bugs 14 and 15 |

Reserving slots is what makes phase 3 parallel. After phase 1, a provider fills in files that already exist and are already registered. The gate is a throwaway dummy provider that needs no edit outside its own files.

### Phase 2: port the existing protocols

2A, 2B and 2C run in parallel and only add new files. The old code stays live.

| Package | New files in `core/protocols/` | Protocols |
|---|---|---|
| **2A** (M) | `v2ray.rs`, `shadowsocks.rs`, `tls_proxies.rs` | VLESS, VMess, Trojan, Shadowsocks, ShadowTLS, AnyTLS |
| **2B** (M) | `wireguard.rs`, `openvpn.rs`, `openconnect.rs`, `ikev2.rs` | WireGuard, AmneziaWG, OpenVPN, OpenConnect, IKEv2 |
| **2C** (M) | `quic.rs`, `simple.rs`, `tor.rs`, `psiphon.rs` | Hysteria, Hysteria2, TUIC, SSH, Naive, SOCKS, HTTP, Tor, Psiphon |
| **2D Flip** (M, one agent, after all three) | none; owns `core/profile.rs`, `core/links/*`, `core/singbox/*`, and the endpoint check at `svc/supervisor.rs:344` | Switch callers to `driver()`, delete the old matches, replace the three endpoint checks with `traits().ip_tunnel` |

Three porters, not ten: the moved code is roughly 1,000 lines, and more agents would spend longer coordinating than writing.

### Phase 3: providers

W and V need only 1B and 1C, so they can run **at the same time as phase 2**. D and E also need the slots from 1A.

| Package | Owns |
|---|---|
| **3W WARP** (L) | `svc/sources/warp.rs`, `xsecure-ipc/src/providers/warp.rs`, `ui/providers/warp/*`, new `tests/provider_warp.rs`. Keepalive field: a small change handed to the 2B or 2D owner |
| **3V VPN Gate** (L) | new `core/vpngate.rs`, `svc/sources/vpngate.rs`, `xsecure-ipc/src/providers/vpngate.rs`, `ui/providers/vpngate/*`, new test and fixture. OpenVPN options: same hand-off |
| **3D DNSTT** (L) | new `helpers/xsecure-dnstt/`, `core/protocols/dnstt.rs`, new `core/sidecar/dnstt.rs`, `svc/engines/dnstt.rs`, `ui/providers/dnstt/*`, `scripts/build-local-engines.ps1`, its table in `engines/versions.toml`, its notices |
| **3E Aether** (XL) | `core/protocols/aether.rs`, new `core/sidecar/aether.rs`, `svc/engines/aether.rs`, `svc/sources/aether.rs`, `xsecure-ipc/src/providers/aether.rs`, `ui/providers/aether/*`, its table in `engines/versions.toml`, AGPL notice and source offer |
| **3S Several sidecars** (L, after 2D) | `svc/supervisor.rs`, `svc/ipc_server.rs` (`target_meta`, switch), `core/singbox/mod.rs` (`raw_dns` order) |

- 3S turns the single sidecar into a list, collects all programs for the kill switch, and allows a non-Xray sidecar as entry. DNSTT's UDP mode waits for it; DoH and DoT modes do not.
- Split 3E: standalone MASQUE and WireGuard first, then nested modes, then its Tor and Psiphon modes after checking whose Psiphon network they use.

### Phase 4: chaining and later work

1. Tor and Aether as entry, one at a time, using the `add-chain-protocol` skill. Each needs a loopback test that sees traffic at both hops.
2. Aether as exit through its `--upstream` option. Refuse it unless registration and DNS are also shown to go through the entry.
3. Proton: test a real file and add help text. Lantern: a time-limited build trial, after asking them.

### 3.1 Proving behaviour is unchanged

1. **Baseline (0A).** For about 60 synthetic links covering every protocol and engine branch, record: engine, names, UDP and login flags, sing-box config or error, sidecar files with fixed ports, exported link, `validate_edit` result, full entry/exit matrix with reasons, and selector, URL-test and probe configs.
2. **Side-by-side test (2A to 2C).** For every baseline server, the new driver must return exactly what the old function returns. Both exist in the tree at this point, so this is a direct comparison.
3. **After the flip (2D).** The golden file must match byte for byte. **Changing it in a port package is a failure**, even when the new output looks better.
4. **Known oddities are kept.** For example, only chained entries bypass every OpenVPN remote (`native_hosts` compared with `:1020` and `:1075`). Fix those later, separately.
5. **State.** Save a fixture from the current version and load it in every later package.
6. **Full suite** on every merge: `cargo clippy ... -D warnings`, the workspace tests with `XSECURE_SINGBOX`, `XSECURE_E2E=1` and `XSECURE_REQUIRE_E2E=1`, then the UI typecheck, tests and build. Without those variables, engine tests skip and still count as passed.
7. **By hand, elevated:** TUN and kill switch, server switching between sidecars, and IKEv2. CI cannot cover real servers.

`auto_picks_a_working_server_and_fails_over` is known to fail while the machine's own VPN is connected.

### 3.2 Merge order

1. 0B, 0C, 0A, 0D. **Release here**, so users have the tolerant loader.
2. 1A, 1B, 1C.
3. 2A, 2B, 2C in any order, then 2D. WARP and VPN Gate merge whenever ready, but not between the start and end of 2D if they need its files.
4. 3S, DNSTT and Aether as each is ready. DNSTT's UDP mode stays off until 3S is in.
5. Phase 4, one combination per merge.

---

## 4. Risks

| Risk | Likelihood | How the plan handles it |
|---|---|---|
| Users lose data on downgrade | Medium | 0B ships a release before any new protocol |
| The port changes a config subtly | Medium | Side-by-side test plus unchanged golden file |
| `supervisor.rs` and `ipc_server.rs` stay a bottleneck | High | One owner per phase: 0C, 1B, then 3S. They are not split further |
| Cloudflare limits or blocks registration | Medium | Own identity always works; never retry in a loop; keep the last working identity |
| VPN Gate relays do not work with sing-box | Unknown | One real test, with owner consent, **before** 3V builds the UI |
| Aether's open port is used by other programs | Certain on shared PCs | Decision 7 |
| Identities leak through logs or crash reports | Medium | `log_line` per engine; new schemes added to `sentry.rs` in 1B |
| AGPL duties missed | Low | Separate unmodified program, exact source offered, notices checked by the lead |
| Too many agents for the work | Medium | At most four at once; phases 1 and 2D stay narrow |

Not covered by any research: live WARP registration, any real VPN Gate relay, whether `dnstt` builds on Windows, and Aether's Psiphon mode. Each package starts by checking its own.

## 5. Decisions for the owner

| # | Question | Recommendation |
|---|---|---|
| 1 | Ship a release with the tolerant loader before any new protocol? | **Yes.** It is the only protection for downgrades |
| 2 | If the entry server disappears in a refresh, stop or continue without it? | **Stop and tell the user.** Today it continues without it, by design |
| 3 | Port all 20 protocols, or only build the layer for new ones? | **Port all**, but let WARP and VPN Gate go ahead in parallel |
| 4 | Do VPN Gate relays become normal servers? | **Only the ones the user picks** |
| 5 | How to create WARP keys: Windows' own crypto, `x25519-dalek` (BSD-3, changes `Cargo.lock`), or bundle `wgcf`? | **Try Windows crypto first** (no new dependency, [unverified]); otherwise the crate |
| 6 | May the DNSTT wrapper handle SOCKS5 and SSH itself, instead of only reading a config file? | **Yes.** It gives a protected port and an honest ready signal, and simplifies our side |
| 7 | Accept Aether's local port without a password? | **Accept for the first version and say so in the UI**; Tor already works this way. Try a firewall rule later |
| 8 | Restart a single sidecar that crashes, instead of failing the connection? | **Yes**, with the same limits as Xray, but as a separate change after the port |
| 9 | Keep Tor's guard relays between connections? | **Yes**, it is better for anonymity and startup. Also a separate change |
| 10 | Must the old WinUI app get the new providers? | **No.** Only the desktop app in `ui/desktop` |
| 11 | May one real VPN Gate relay be tested? VPN Gate logs the tester's address | Needs your consent |
