# Architecture

```
┌──────────────────────── user session ────────────────────────┐
│  xsecure UI (WinUI 3, C#)          tray icon                  │
│      │  JSON over named pipe \\.\pipe\xsecure                  │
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
  helpers/
    xsecure-awg/             # Go, AmneziaWG to SOCKS (GPL-3.0-or-later, separate program)
  ui/
    windows/                 # WinUI 3 solution (C#)
  engines/
    versions.toml            # pinned engines and third-party drivers + SHA-256
  licenses/                  # third-party license texts + source links
  installer/                 # MSIX or MSI project (TBD)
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
- **Driver backends:** a Windows VM test run (never on a dev machine with another VPN client) covering Windscribe/Mullvad driver loading, the fallback, and include/exclude with OpenVPN-DCO and IKEv2, with memory integrity (HVCI) on.
- **Manual release checklist:**
  - DNS leak test
  - every split mode × matcher type
  - IPv6 leak test
  - sleep/resume
  - network change
