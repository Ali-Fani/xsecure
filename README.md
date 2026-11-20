# xsecure

A desktop-first proxy/VPN client with proper split tunneling: apps, IPs, domains and geo rules, in both include and exclude modes. It uses a Rust core and service, and a native UI on each platform (WinUI 3 first).

Status: M1 backend done (Rust core, service, CLI); WinUI app started.

License:
- **Rust core and service:** [GPL-2.0](LICENSE). Our code is GPL-2.0-or-later, and files ported from Windscribe Desktop-App are GPL-2.0-only.
- **WinUI app (`ui/windows`):** [MIT](ui/windows/LICENSE). It's a separate program over IPC, and it's MIT because of the Windows App SDK runtime terms ([ADR 0008](docs/adr/0008-license-gpl-2.md)).

## Docs

- [Architecture](docs/architecture.md)
- [Features and engine scope](docs/features.md)
- Decisions:
  - [0001 sing-box is the primary engine](docs/adr/0001-sing-box-primary-engine.md)
  - [0002 SOCKS sidecar engines (Xray, Tor, Psiphon, AmneziaWG, OpenConnect)](docs/adr/0002-socks-sidecar-engines.md)
  - [0003 Rust core plus a privileged service](docs/adr/0003-rust-core-privileged-service.md)
  - [0004 Native UI per platform, WinUI 3 for v1](docs/adr/0004-native-ui-per-platform.md)
  - [0005 Split-tunneling model](docs/adr/0005-split-tunneling-model.md)
  - [0006 Full-VPN protocols: hybrid design](docs/adr/0006-interface-tunnels.md)
  - [0007 No driver of our own; reuse signed drivers](docs/adr/0007-wfp-driver-deferred.md)
- Spike: [sing-box bind_interface (rejected)](spikes/0006-bind-interface/README.md)
  - [0008 License is GPL-2.0](docs/adr/0008-license-gpl-2.md)
- Research: [Windscribe Desktop-App notes](docs/research/windscribe-desktop.md)
