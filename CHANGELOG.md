# Changelog

All notable changes to **xsecure** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and release tags follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.6-alpha.1] - 2026-12-18

Component versions: `service 0.1.6`, `ui 0.1.6`, `extension 0.1.6`.

### Fixed
- WinUI 3 app pipe-server trust check now verifies installed `LocalSystem` `xsecure` Windows services via non-elevated SCM queries (`QueryServiceStatusEx` + `QueryServiceConfigW`) before falling back to `OpenProcess`, fixing `pipe server is not a trusted xsecure-service.exe` when connecting to the installed service.
- Omitted WiX `.wixpdb` debug symbol files (`-pdbtype none`) from packaged release artifacts and `SHA256SUMS.txt`.

### Changed
- Aligned release tag (`v0.1.6-alpha.1`) with all component versions (`0.1.6`).

## [0.1.0-alpha.1] - 2026-12-18

Component versions: `service 0.1.5`, `ui 0.1.4`, `extension 0.1.6`.

### Added
- **Privileged Windows Service & CLI (`xsecure-service`, `xsecure`):**
  - Split-privilege LocalSystem service communicating over `\\.\pipe\xsecure` with DPAPI-encrypted profile/subscription storage and SHA-256 engine pin verification (`engines/versions.toml`).
  - Core `sing-box` TUN & system-proxy orchestration plus sidecar support for Xray (`xhttp`/`fragment`), Tor (+ `lyrebird`), Psiphon, AmneziaWG (`xsecure-awg`), and OpenConnect, plus experimental OpenVPN/IKEv2 kernel tunnels.
  - Per-app, IP/CIDR, domain, and GeoIP/GeoSite split tunneling in `Off`, `Include`, and `Exclude` modes.
  - Windows Filtering Platform (WFP) kill switch with CLI/startup stale-filter cleanup.
- **WinUI 3 Desktop App (`Xsecure.App`):**
  - Connection dashboard, profile/group/URL-test manager, subscriptions, split-tunnel editor, live logs, EN/FA localization, tray integration, and one-click SCM service lifecycle.
  - Opt-in scrubbed Sentry error/crash reporting and a manual **Report a bug** dialog with clipboard/GitHub Issues fallback.
- **Browser Extension (`extensions/browser`):**
  - Zero-dependency MV3 extension for Chrome, Edge, and Firefox bridging via `xsecure-native-host` with per-site route actions and WebRTC/proxy controls.
- **Packaging & Release Automation:**
  - WiX v5 MSI (`xsecure-<ver>-win-x64.msi`) and Burn bundle (`xsecure-<ver>-win-x64-setup.exe`), portable `.zip`, extension `.zip`s, license notices (`NOTICE`, `licenses/`), `SHA256SUMS.txt`, and GitHub Actions release pipeline (`.github/workflows/release.yml`).
