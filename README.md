# xsecure

A desktop-first proxy/VPN client with proper split tunneling: apps, IPs, domains and geo rules, in both include and exclude modes. It uses a Rust core and service, and a native UI on each platform (WinUI 3 first).

Status: M1 and M1b complete across Rust core, service, native host, CLI, WinUI 3 app, and browser extension: all M1 sing-box protocols/transports (with `Naive` link import/export ready and connection deferred until `libcronet.dll` is bundled), WireGuard `.conf` import, share-link and QR export, TCP ping and real proxy URL latency test (`profiles.urltest`), non-blocking connect with cancel, auto-fastest `urltest`, System Proxy mode (with configurable loopback port), service-wide live split-rule apply & automatic in-place restarts ([ADR 0005](docs/adr/0005-split-tunneling-model.md)), custom DNS/rule-set templates, custom icon + tray server/routing switcher + balloon notifications, live log viewer, app picker + presets, Chrome/Edge/Firefox MV3 extension over `xsecure-native-host` ([ADR 0009](docs/adr/0009-browser-extension.md)), and English / Persian (RTL) localisation. See [known issues](docs/known-issues.md) for remaining operational notes; next: M2 sidecars, M3 kernel tunnels, `licenses/`, and the installer.

License:
- **Rust core, service, and native host:** [GPL-2.0](LICENSE). Our code is GPL-2.0-or-later, and files ported from Windscribe Desktop-App are GPL-2.0-only.
- **WinUI app (`ui/windows`) & browser extension (`extensions/browser`):** [MIT](ui/windows/LICENSE). Separate programs over IPC / native messaging ([ADR 0008](docs/adr/0008-license-gpl-2.md), [ADR 0009](docs/adr/0009-browser-extension.md)).

## Docs

- [Architecture](docs/architecture.md)
- [Known issues, logging and diagnosis](docs/known-issues.md)
- [Features and engine scope](docs/features.md)
- Decisions:
  - [0001 sing-box is the primary engine](docs/adr/0001-sing-box-primary-engine.md)
  - [0002 SOCKS sidecar engines (Xray, Tor, Psiphon, AmneziaWG, OpenConnect)](docs/adr/0002-socks-sidecar-engines.md)
  - [0003 Rust core plus a privileged service](docs/adr/0003-rust-core-privileged-service.md)
  - [0004 Native UI per platform, WinUI 3 for v1](docs/adr/0004-native-ui-per-platform.md)
  - [0005 Split-tunneling model](docs/adr/0005-split-tunneling-model.md)
  - [0006 Full-VPN protocols: hybrid design](docs/adr/0006-interface-tunnels.md)
  - [0007 No driver of our own; reuse signed drivers](docs/adr/0007-wfp-driver-deferred.md)
  - [0008 License is GPL-2.0](docs/adr/0008-license-gpl-2.md)
  - [0009 Browser extension over native messaging](docs/adr/0009-browser-extension.md)
- Spike: [sing-box bind_interface (rejected)](spikes/0006-bind-interface/README.md)
- Research: [Windscribe Desktop-App notes](docs/research/windscribe-desktop.md)
