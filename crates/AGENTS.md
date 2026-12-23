# Rust Workspace Guide (`crates/`)

Read [../AGENTS.md](../AGENTS.md) first for license and security boundaries. Files here are `GPL-2.0-or-later` (`xsecure-ipc` and `xsecure-client`: `MIT OR GPL-2.0-or-later`) (`edition = "2024"`, `rust-version = "1.85"`). Keep `Cargo.lock` untouched and pass `--locked`.

## Crate & Module Map

### `crates/xsecure-core` (pure model, zero OS calls)
- `src/lib.rs`: Public re-exports.
- `src/profile.rs`: `Profile`, `Protocol` (`Vless`, `Vmess`, `Trojan`, `Shadowsocks`, `Hysteria2`, `Hysteria`, `Tuic`, `WireGuard`, `Ssh`, `AnyTls`, `ShadowTls`, `Naive`, `Socks`, `Http`, `XhttpVless`, `Tor`, `Psiphon`, `AmneziaWg`, `OpenConnect`, `OpenVpn`, `IkeV2`), `Security`, `Transport` (`Tcp`, `Ws`, `Grpc`, `Http2`, `HttpUpgrade`, `Quic`), `mux: bool`.
- `src/protocols/`: one `Driver` per `Protocol` variant (link parse/export, edit checks, facts, sing-box outbound, upstream hosts, chain entry/exit). `Profile`, `links` and `singbox` dispatch through it. To add one, follow `.claude/skills/add-provider`. `expected.json` records pre-port behaviour; never rewrite it.
- `src/protocol.rs`: The `SidecarKind` / `EngineKind` / `ProtocolKind` (`SingBox` / `Sidecar` / `KernelTunnel`) enums. Which one a profile uses is in its driver's facts.
- `src/links/{mod,vmess,wireguard,tor,amnezia,export}.rs`: Share-link parsers (`parse_link`, `parse_many`), WG/AWG `.conf` parser (`parse_wireguard_conf`), canonical exporter (`to_link`).
- `src/sidecar/{mod,xray,tor,psiphon,awg}.rs`: Pure sidecar config builders (`SidecarFiles`).
- `src/split_tunnel.rs`: `SplitMode` (`Off`, `Include`, `Exclude`), `SplitTunnel`, `AppMatch`, `DomainMatch`, `RouteMatch`, `match_host`.
- `src/singbox/mod.rs`, `outbound.rs`: sing-box 1.14 config builders (`build_config`, `build_group_config`, `build_urltest_config`, `build_user_rule_sets`), validators (`validate_dns_url`, `validate_split`, `validate_rule_set_template`).
- `tests/{links,sidecar,singbox}.rs`, `tests/golden/*.json`: Link/conf/sidecar tests, 5,500+ fuzz inputs, golden JSON diffs, and `sing-box check` verification.

### `crates/xsecure-ipc` (wire protocol v1)
- `src/lib.rs`: `PROTOCOL_VERSION = 1`, `Request`, `Response`, `Event`, DTO structs/enums (`Settings`, `Status`, `ProfileSummary`, `RoutingSet`, `ConnectionInfo`, `LogEntry`, etc.), and `schema()` (gated by `feature = "schema"`).
- `tests/schema.rs`: Fails if `docs/ipc-schema.json` drifts. Regenerate with `$env:UPDATE_SCHEMA="1"; cargo test -p xsecure-ipc --locked`.

### `crates/xsecure-service` (privileged Windows service)
- `src/main.rs` & `src/service_ctl.rs`: SCM service entrypoint (`run_service`, `early_stop`), `--console` / `--cleanup-killswitch` / `--killswitch-status`, and `--install` / `--start` / `--stop` / `--uninstall` / `--status`.
- `src/engines/`: one `SidecarEngine` per sidecar program (hash check, kill-switch permit, loop prevention, readiness). `src/sources/`: provider sources (server and identity origins) behind the `providers.*` IPC; provider-owned servers are never readable over IPC.
- `src/sidecar.rs`: `Sidecar` trait & `RunningSidecar` supervision (`XraySidecar`, `TorSidecar`, `PsiphonSidecar`, `AmneziaWgSidecar`) with SHA-256 `FILE_SHARE_READ` locks & Job-Object capture.
- `src/engine_text.rs`: engine output is never shown raw: errors carry a fixed reason, log lines are masked. Every engine or sidecar start owns a `RunFolder` (`supervisor.rs`), removed when it stops.
- `src/log.rs`: 500-entry ring buffer, file logger (`service-YYYYMMDD.log`), stderr mirror in `--console`, live listener hook (drop ring lock before invoking callback).
- `src/store.rs`: Atomic encrypted `%ProgramData%\xsecure\state.bin` (`protect`/`unprotect`), `dpapi::secure_dir` (logs Windows Event Log warning if wiping an untrusted-owner dir), `import_links` deduplication, `add_from_links` (used by `tests/store.rs`), routing/subscription/settings storage.
- `src/bypass.rs`: server tests that go around our TUN (pinned TCP connect, `default_interface` for temporary engines). Never time an ordinary socket while the TUN is up.
- `src/killswitch.rs`, `src/winsec.rs`, `src/netif.rs`: WFP persistent/session filters, pipe DACL/SDDL, adapter LUID lookup & conflicting VPN detection.
- `src/subscriptions.rs`: WinHTTP fetcher with named-proxy support (`FetchOptions.proxy`) + pre-connect bounded DNS SSRF guard (`verify_resolved_host`).
- `src/supervisor.rs`: `Target` (`Single(Box<Profile>)` | `Group(Vec<Profile>)`), `StartOptions`, cancellation (`AtomicBool`), `open_verified_exe` (`FILE_SHARE_READ` anti-TOCTOU handle lock), suspended spawn + kill-on-close Job Object, IPv4-only TUN retry, clash API client, restart backoff watcher. Keep `Supervisor::start` intact for existing tests.
- `src/ipc_server.rs`: Named-pipe accept loop + dispatcher.
- `tests/`: `ipc_e2e.rs`, `killswitch.rs`, `store.rs`, `subscriptions.rs`, `supervisor_e2e.rs`, `tun_e2e.rs`, `phase1_e2e.rs`, `state_upgrade.rs`.

### `crates/xsecure-ipquality` (server IP quality scoring; not yet wired into the service or IPC)
- `src/{types,profiles,scorer,cache,evaluator}.rs`: serde report types, four presets, pure scoring, TTL caches, `Evaluator`.
- `src/net/`: SOCKS5h/HTTP CONNECT + SChannel + HTTP/1.1 (reqwest and rustls are excluded by ADR 0008). Probe names are never resolved locally.
- `src/probes/`, `src/offline_db.rs`: probe traits and live probes; optional `.mmdb` and CIDR datasets (DB-IP Lite needs CC-BY attribution in any UI).
- `src/probes/games.rs`: `GAME_TARGETS` (AWS UDP beacons, publisher web/account endpoints, Minecraft status). Only targets that send a reply; ICMP-only hosts (Valve relays, Epic ping) cannot be probed through SOCKS.
- Used by the service: `xsecure-service/src/quality.rs` runs checks in the background (`quality.start` / `quality.status` / `quality.cancel`) through temporary authenticated loopback inbounds from `build_probe_config`, or through a temporary Xray sidecar for Xray profiles; datasets live in `<state>/ipdb`.
- Opt-in re-export: `xsecure-core` feature `ip-quality`. Live check: `tests/live.rs` (ignored by default).
- Wiring caveat: probes follow the engine's routing rules, so the service must give them an inbound that always uses the server under test.

### `crates/xsecure-client`
- `src/{lib,transport,trust}.rs`: pipe client and server identity check, used by the UI, CLI and native host.

### `crates/xsecure-native-host`
- `src/lib.rs`, `src/main.rs`: Chrome/Edge/Firefox native-messaging host bridging stdio (4-byte LE framing, 64 KiB inbound / 1 MiB outbound caps) to `\\.\pipe\xsecure` via `PeekNamedPipe` with strict caller origin + method allowlist and `connections.list` / event scrubbing.
- `tests/allowlist.rs`: Framing, allowlist, caller validation, scrubbing, and throttling tests.

### `crates/xsecure-cli`
- `src/main.rs`: Synchronous CLI opening `\\.\pipe\xsecure` with `access_mode(0x1 | 0x2)` (`FILE_READ_DATA | FILE_WRITE_DATA`, never `GENERIC_WRITE`).

## Key Invariants & Gotchas

- **Xray in groups:** Auto and `profiles.urltest` run one shared `xray.exe` (`RunningSidecar::start_xray_hub`, one SOCKS port per profile) behind `socks` members of the sing-box group. Profiles Xray refuses (`run -test`) are left out, so the engine's `selector_ids()` can be fewer than requested. Only the shared process is restarted on exit; a single-profile sidecar still fails the connection.
- **Locking during `connect`:** `ipc_server::connect` clones state, sets `connect_gen` + `cancel`, **drops `sh.inner`**, then acquires `sh.connect_op` and calls `Supervisor::start_with`. Never hold `sh.inner` across engine startup, or `status`, `disconnect`, and other RPCs freeze.
- **Lock order:** `probes`, `connect_op`, `inner`, `auto`, `book`. Anything that tests, changes or removes a provider's server takes `probes` first; a test reads the servers only after that.
- **Downloads by the service:** ask `wait_for_route` for each one, never `inner.mixed_port`: it is `None` during a rebuild, not only when disconnected.
- **`sing-box 1.14.10` specifics:**
  - `WireGuard` uses the top-level `"endpoints"` array (not `"outbounds"`).
  - `Protocol::Naive` parses/exports in `xsecure-core` but returns `BuildError::Unsupported("naive outbound requires libcronet.dll, which xsecure does not bundle")`.
  - `Quic` transport, `AnyTls`, and `ShadowTls` without TLS return `BuildError::Unsupported`.
  - PowerShell `Set-Content -Encoding UTF8` writes a BOM that `sing-box check` rejects; always write UTF-8 without BOM when invoking `sing-box`.
  - Use `free_port()` for ephemeral ports and avoid collisions when binding fixed `proxy_port` + `clash_port`.
- **`set_settings` semantics:** Validate `remote_dns`, `local_dns`, rule-set URLs, and `proxy_port` (`None` or `1024..=65535`). Only `.or(prev.*)` on `last_profile_id`/`last_mode`; clearing `proxy_port` or `local_dns` to `None` must clear the stored value.
- **Event backpressure:** High-rate `"log"` and `"traffic"` pushes on `Shared::push` must never drop a client subscription when its bounded `sync_channel` is full (only `"state"` is critical).
- **Diagnostics:** `ping` / SSRF checks must use bounded DNS resolution (`resolve_with_timeout`), never bare unbounded `to_socket_addrs`. Run `cargo clippy --workspace --all-targets --locked -- -D warnings`.
