# Architecture

Why it is built this way is in the [decision records](adr/). This page describes what is there.

## Processes

```
┌──────────────────────────── user session ─────────────────────────────┐
│  xsecure-ui (Tauri v2 + React)     xsecure (CLI)     browser extension │
│        │                               │                  │            │
│        │                               │     xsecure-native-host       │
│        │                               │          (method allowlist)   │
│        └───── xsecure-client: newline JSON over \\.\pipe\xsecure ──────┤
└────────────────────────────────────┬──────────────────────────────────┘
                                     ▼
┌──────────────────────────── LocalSystem ──────────────────────────────┐
│  xsecure-service                                                       │
│   ├─ xsecure-core      models, link parsers, protocol drivers, configs │
│   ├─ state store       %ProgramData%\xsecure\state.bin (DPAPI)         │
│   ├─ subscriptions     and provider sources                            │
│   ├─ WFP kill switch                                                   │
│   └─ supervisor                                                        │
│       ├─ sing-box.exe  TUN, routing, DNS; most protocols               │
│       │    └─ sidecar engines on loopback SOCKS: xray, tor,            │
│       │       psiphon-tunnel-core, xsecure-awg                         │
│       └─ IKEv2         Windows RAS connection, with sing-box over it   │
└────────────────────────────────────────────────────────────────────────┘
```

Without an installed service the UI can start `xsecure-service --user-mode`, which offers system
proxy mode only ([ADR 0011](adr/0011-tauri-desktop-ui-and-hybrid-service.md)). The older WinUI 3
app in `ui/windows/` is kept until it is retired (same ADR).

## Repository layout

```
crates/
  xsecure-core/         no OS calls: models, links, protocols/, sidecar configs, sing-box configs
  xsecure-ipc/          wire types (protocol v1), providers/ messages, JSON schema
  xsecure-client/       pipe transport and server identity check, shared by all clients
  xsecure-service/      service: ipc_server, supervisor, engines/, sources/, store, kill switch
  xsecure-cli/          command-line client
  xsecure-native-host/  browser native-messaging bridge
  xsecure-ipquality/    server quality probes and scoring
ui/desktop/             React UI (src/, src/providers/) and its own Cargo workspace (src-tauri/)
ui/windows/             WinUI 3 app (legacy)
extensions/browser/     MV3 extension
helpers/xsecure-awg/    Go AmneziaWG sidecar, a separate program
engines/                versions.toml pins (SHA-256) and bin/
installer/ scripts/     WiX installer, engine fetch/build, packaging
```

## The provider layer

A server has three independent questions, each with its own place
([ADR 0012](adr/0012-provider-layer.md)):

| | Protocol | Engine | Source |
|---|---|---|---|
| Question | How does a stored server become a config? | Which program runs it, and when is it ready? | Where do servers or identities come from? |
| Code | `xsecure-core/src/protocols/` | `xsecure-service/src/engines/` | `xsecure-service/src/sources/` |
| Contract | `Driver` | `SidecarEngine` | `Source` |

### Protocols

`Protocol` in `profile.rs` is the stored format. `Registry::driver` maps every variant to one
`Driver` with an exhaustive `match`, so a variant without a driver does not compile. A driver owns:

- link parsing and export (`schemes`, `parse`, `export`, `check_edit`)
- capability facts (`facts`): engine, UDP, whether it logs in on start, whether it is an IP tunnel,
  and whether it can be a chain entry or exit. Facts have no defaults.
- the sing-box outbound or endpoint (`native`), the hosts it dials (`upstream_hosts`) and its
  adjustments behind an entry (`behind_entry`)

`Profile`, `links` and `singbox` ask the driver. File importers (`.ovpn`, `.conf`, bridge lines,
`vpn://`) and sidecar config builders stay in `links/` and `sidecar/`.

Aether and DNSTT are reserved names only (`Reserved`). They are not stored variants yet.

### Engines

An engine only describes itself: the pinned `binaries` a server needs and how to `prepare` a
launch (arguments, config files, loopback endpoint, readiness, timeout). `sidecar.rs` does the
rest for every engine: hash check, kill-switch permit, a private run folder, job object, readiness
and restart. `binaries` is the single list behind the hash check, the firewall and loop prevention.

sing-box itself and IKEv2 are not engines in this sense; the supervisor and `kernel_tunnel.rs`
handle them.

### Sources

A source (WARP and VPN Gate; Aether is reserved and reports unavailable) runs one action
at a time on its own thread. It reaches the service only through `SourceCx`: load and save its own
data, add or remove its servers, and fetch over HTTPS from a fixed host. It never sees the store
or a lock. Its data is capped at 256 KiB inside the encrypted state.

VPN Gate records consent before any fetch. A manual refresh uses the fixed HTTPS API and
atomically replaces a bounded cache of validated relay metadata and generated OpenVPN settings.
Selecting a cached relay adds a provider-owned profile. Connecting uses the existing OpenVPN policy.

A provider's server is changed or removed only after a URL test, quality check or endpoint scan that
uses it has ended, and a waiting test reads the servers again when its turn comes. Downloads by
sources and subscriptions wait while a connection is being made or rebuilt; they never go direct then.

Servers a source owns can be used but never viewed, exported or edited over IPC.

Clients use four fixed methods: `providers.list`, `providers.get`, `providers.run`,
`providers.cancel`. Each provider has typed messages in `xsecure-ipc/src/providers/`; `State` never
carries a secret. The browser native host does not allow these methods.

### UI

`ui/desktop/src/providers/<id>/` holds what one provider adds to the UI: an Add VPN form, profile
fields, a settings tab, and strings (`strings.ts`, English and Persian). Eligibility rules stay in
the service; the UI shows what it returns.

## Connect flow

1. A client sends `connect` with a server, a routing profile and `tun` or `proxy` mode.
2. The service loads them and asks the driver which engine runs the server.
3. If an entry server is set, `validate_chain` checks the pair. A bad pair fails the connection.
4. The kill switch filters go up first, permitting only the programs this connection needs.
5. A sidecar engine, if any, is verified, started and waited for.
6. `xsecure-core` builds the sing-box config; the supervisor starts sing-box and waits for its API.
   For IKEv2 the service dials the Windows connection first and runs sing-box over it.
7. The service pushes `state: connected`. If an engine exits, it pushes an error and retries with
   backoff while the kill switch stays on.

## Two-hop chaining

```
this PC ─▶ entry ─▶ exit (selected server) ─▶ internet
```

The entry is one global setting; servers are not copied. A native exit gets a `detour` to the
entry; an Xray exit dials through an authenticated loopback bridge. If the entry fails or is
removed, the connection stops and never goes direct. `chain.get` says which servers qualify and
why not. To extend it, see `.claude/skills/add-chain-protocol`.

## Rules that hold everywhere

- The named pipe is the only local control channel.
- Secrets never appear in lists, status, logs or error strings. Engine output is masked.
- Text from a server or a user never reaches an engine command line or a file path.
- Every engine binary is checked against `engines/versions.toml` before it runs.
- Profiles this version cannot read stay saved.

## Testing

See [testing.md](testing.md). For this layer:

- `xsecure-core/tests/baseline.rs` and `tests/golden/`: what every protocol produces.
- `protocols/expected.json`: results recorded before the drivers existed; never rewritten.
- `xsecure-ipc` schema test: `docs/ipc-schema.json` must match the types.
- `xsecure-service/tests/`: pipe end to end, two-hop traffic, old state files.
- `ui/desktop`: Vitest, including the provider registry.
