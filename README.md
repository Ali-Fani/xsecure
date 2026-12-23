# xsecure

A desktop-first proxy/VPN client with proper split tunneling: apps, IPs, domains and geo rules, in both include and exclude modes. It uses a Rust core and a privileged service, with a Tauri + React desktop app.

Status: M1, M1b, M2 SOCKS sidecars, M3a AmneziaWG, OpenVPN/OpenConnect via sing-box, two-hop chaining, the provider layer, M4 licensing (`licenses/`, `NOTICE`), WiX v5 installer (`installer/`), packaging (`scripts/package.ps1`), release workflow (`.github/workflows/release.yml`), and opt-in Sentry crash/bug reporting are implemented across Rust core, service, native host, CLI, desktop app, and browser extension. See [known issues](docs/known-issues.md) for operational notes and [ADR 0010](docs/adr/0010-installer-and-release-packaging.md) for installer and release details.

License:
- **Rust core, service, and native host:** [GPL-2.0](LICENSE). Our code is GPL-2.0-or-later, and files ported from Windscribe Desktop-App are GPL-2.0-only.
- **Desktop apps (`ui/desktop`, `ui/windows`), browser extension (`extensions/browser`), & WiX installer (`installer/`):** [MIT](ui/windows/LICENSE). Separate programs over IPC / native messaging ([ADR 0008](docs/adr/0008-license-gpl-2.md), [ADR 0009](docs/adr/0009-browser-extension.md)).

## Docs

- [Architecture](docs/architecture.md)
- [Known issues, logging and diagnosis](docs/known-issues.md)
- [Features and engine scope](docs/features.md)
- [Testing](docs/testing.md)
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
  - [0010 Installer and release packaging](docs/adr/0010-installer-and-release-packaging.md)
  - [0011 Tauri desktop UI and hybrid service](docs/adr/0011-tauri-desktop-ui-and-hybrid-service.md)
  - [0012 Protocol drivers, engines and provider sources](docs/adr/0012-provider-layer.md)
- Spike: [sing-box bind_interface (rejected)](spikes/0006-bind-interface/README.md)
- Research: [Windscribe Desktop-App notes](docs/research/windscribe-desktop.md)
