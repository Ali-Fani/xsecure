# Architecture

```
┌──────────────────────── user session ────────────────────────┐
│  xsecure UI (WinUI 3, C#)          tray icon                  │
│      │                                                        │
│      │   browser extension ─native messaging─▶ native host    │
│      │   (Chrome/Edge/Firefox)    (stdio)      (allowlist)    │
│      │                                              │         │
│      │  JSON over named pipe \\.\pipe\xsecure ◀──────┘         │
└──────┼───────────────────────────────────────────────────────┘
       ▼
┌──────────────────────── LocalSystem ─────────────────────────┐
│  xsecure-service (Rust)                                       │
│   ├─ xsecure-core  (models, parsers, config generator)        │
│   ├─ state store   %ProgramData%\xsecure\  (DPAPI secrets)    │
│   ├─ subscription + rule-set fetcher                          │
│   ├─ WFP kill switch                                          │
│   └─ engine supervisor                                        │
│       ├─ kinds A+B ─▶ sing-box.exe (TUN, routing, DNS)        │
│       │               └─ SOCKS sidecars: xray, tor, psiphon,  │
│       │                  xsecure-awg, openconnect+tunsocks    │
│       └─ kind C ────▶ openvpn.exe / Windows RAS (no sing-box) │
│                       routes + WFP filters ─▶ Windscribe drv  │
│                                  (fallback: Mullvad driver)   │
└──────────────────────────────────────────────────────────────┘
```

## Repository layout (planned)

```
xsecure/
  Cargo.toml                 # Rust workspace
  crates/
    xsecure-core/            # no OS calls; parsers, models, config gen; golden tests
    xsecure-ipc/             # IPC message types + JSON schema export
    xsecure-service/         # Windows service host, engine supervisor, IPC server,
                             #   OpenVPN/RAS control, routes, WFP, split-tunnel agents
    xsecure-native-host/     # browser native-messaging host: stdio <-> pipe, method allowlist
  extensions/
    browser/                 # MV3 TypeScript extension, Chrome/Edge + Firefox builds (MIT)
  helpers/
    xsecure-awg/             # Go, AmneziaWG to SOCKS5 (GPL-3.0-or-later, separate program; M3a)
  ui/
    windows/                 # WinUI 3 solution (C#)
  engines/
    versions.toml            # pinned engines (sing-box, xray, tor+lyrebird; psiphon/xsecure-awg/openconnect build & pin notes) & SHA-256
  licenses/                  # third-party license texts + source links (M4)
  installer/                 # WiX v5 MSI + custom themed setup bootstrapper (M4, ADR 0010)
  scripts/                   # engine fetcher/tests, native-host reg, dev service, package.ps1 (M4)
  docs/
    adr/                     # decision records
    architecture.md
    features.md
```

## Connect flow

1. The UI sends `connect { profile_id, routing_id, mode: tun|proxy }`.
2. The service loads the profile and the routing profile. `core::engine_for(profile)` returns kind A (sing-box), kind B (sing-box + a sidecar) or kind C (OpenVPN / IKEv2). `core` validates the routing profile against that kind.
3. The kill switch's WFP filters go up first.
4. **Kinds A and B:**
   - `core` builds the sing-box config and, when needed, the sidecar config, written to `%ProgramData%\xsecure\run\`.
   - The supervisor checks each binary's SHA-256 and starts the sidecar, then sing-box.
   - It waits for clash_api to become healthy.
5. **Kind C:**
   - The service starts openvpn.exe (management interface) or dials RAS.
   - It applies the route plan from `core` (route surgery plus GeoIP and hostname routes).
   - It picks the split-tunnel driver backend (Windscribe, then Mullvad, then none) and applies the app rules.
6. The service pushes `state: connected` (including the driver backend for kind C) to the UI.
7. If an engine or the tunnel exits unexpectedly, the service sends `state: error` with the last log lines. The kill switch stays on, and it reconnects with backoff.

## Testing

- **`xsecure-core`:**
  - unit tests for every share-link format, including malformed ones
  - golden-file tests for generated configs
  - `sing-box check` run on generated configs in CI
- **`xsecure-ipc`:** schema snapshot test, so the C# client breaks loudly when the shapes change.
- **`xsecure-core`, kind C:** golden tests for the route and app-rule plans in every mode.
- **`xsecure-service`:** an integration test that starts sing-box against a local test server (CI on Windows).
- **Browser extension ([ADR 0009](adr/0009-browser-extension.md)):** native-host allowlist tests (every denied method refused, size caps), `routing.match` and `routing.add_domains` / `remove_domains` unit tests in `xsecure-core`/`xsecure-service`, the live rule-set reload spike on the pinned sing-box, and a manual pass in Chrome, Edge and Firefox (install, badge, server switch, route-this-site, browser-only mode, WebRTC check).
- **Driver backends:** a Windows VM test run (never on a dev machine with another VPN client) covering Windscribe/Mullvad driver loading, the fallback, and include/exclude with OpenVPN-DCO and IKEv2, with memory integrity (HVCI) on.
- **Known test gaps (to do before v1, updated 2026-11-20):**
  - ✅ Deterministic fuzz/property tests for `links::parse_link`, `parse_many`, and `parse_wireguard_conf` (5,500+ inputs) and malformed-IPC fuzz tests (`ipc_fuzz_malformed_requests`) added.
  - ✅ Offline PowerShell tests for `scripts/fetch-engines.ps1` (download + verify + install, skip when pinned SHA-256 matches, SHA-256 mismatch refusal + cleanup, `.tar.gz` + `extra_exes` extraction, `-Engine` filtering) added in `scripts/test-fetch-engines.ps1`.
  - The `KernelTunnel` error in `singbox::build_config` is tested only by its message. Test it through `build_config` once OpenVPN/IKEv2 profiles exist.
  - End-to-end: run each generated config in sing-box and push traffic through it.
  - Gaps the generator can't catch yet: invalid `domain_regex` values and unreachable rule-set URLs only fail at sing-box start, so the service surfaces them as errors.
  - ✅ Subscription input is size-capped (`MAX_INPUT = 4 MiB`), and `cargo-deny` (ADR 0008 license check) and the IPC JSON schema snapshot check (`docs/ipc-schema.json`) are wired into CI.
  - Service:
    - ✅ The `store::secure_dir` lockdown was verified elevated on 2026-11-20: the read-back SDDL was `O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`, and the planted-folder wipe test passed. These tests only run fully from an Administrator shell (`cargo test -p xsecure-service --test store -- --nocapture`). Otherwise they print `SKIPPED-NOT-ELEVATED`, so CI needs an elevated runner.
    - **Destructive step:** `secure_dir` deletes the folder's contents if its previous owner wasn't SYSTEM or Administrators (anti-planting). It is tested and now logs both to the service log and a Windows Event Log warning.
    - ✅ Verified elevated on 2026-11-20 via `scripts/elevated-checks.ps1`: the kill switch (block, loopback, app permit, cleanup), the kill switch wired into connect and disconnect including TUN mode, TUN end to end (adapter up, traffic, adapter removed), and the real SCM service smoke test (create, start, CLI status, stop, delete).
    - **Known issue:** on the dev machine sing-box can't set the TUN **IPv6** address (`set ipv6 address: Element not found`), even with the ExpressVPN and Windscribe services stopped. The cause is unknown. The service falls back to an IPv4-only TUN, with IPv6 blocked and DNS set to `ipv4_only`, and shows a warning. Reproduce on a clean VM to tell an environment problem from a sing-box/Wintun bug.
    - **Slow TUN start:** about 13 s to healthy, counting the failed IPv6 attempt. Measure on a clean VM.
    - **Never exercised:** Ctrl+C in `--console` mode, and the SCM shutdown path.
  - Service shortcuts to revisit:
    - Each connection thread polls `PeekNamedPipe` every 20 ms instead of using overlapped I/O.
    - ✅ Engine binary SHA-256 verification now holds an open `FILE_SHARE_READ` handle across `spawn_engine` and runtime to prevent TOCTOU swaps.
    - ✅ A `Stop` / `Shutdown` arriving during SCM startup is recorded via `early_stop` and stops the server before entering the accept loop.
- **Manual release checklist:**
  - DNS leak test
  - every split mode × matcher type
  - IPv6 leak test
  - sleep/resume
  - network change
