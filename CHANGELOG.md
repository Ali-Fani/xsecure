# Changelog

All notable changes to **xsecure** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and release tags follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.9-alpha.1] - 2026-12-18

Component versions: `service 0.1.9`, `ui 0.1.9`, `extension 0.1.9`.

### Added
- Opt-in **Enable IPv6 in TUN mode** (`tun_ipv6`) toggle in Settings (EN/FA) and `xsecure tun-ipv6 [on|off]` CLI command, restarting TUN live when toggled while connected.

### Fixed
- Defaulted TUN mode to IPv4-only (`dns.strategy = "ipv4_only"`, IPv6 blocked via `strict_route`) so dual-stack / Cloudflare sites (such as `myip.com` and `whatismyipaddress.com`) no longer fail TLS handshakes on IPv4-only proxy servers.

## [0.1.8-alpha.1] - 2026-12-18

Component versions: `service 0.1.8`, `ui 0.1.8`, `extension 0.1.8`.

### Added
- Saved v0.2 architecture & UI rethink plan (`docs/plans/v0.2-tauri-and-architecture-plan.md`) covering Tauri v2 + `shadcn/ui`, Hybrid service/user-mode, Visual Node-Graph Split Tunneling, and Ed25519 auto-updates with opt-in Beta channel.

### Fixed
- Fixed TUN + sidecar (`xray`, AmneziaWG, OpenConnect, Tor, Psiphon) DNS deadlock causing `0 B` download and `5 s` status timeouts by routing sidecar upstream hosts (including XHTTP `extra.downloadSettings.address`) and `sidecar_binaries` to `local` DNS and `direct` outbound.
- Moved `sidecar_binaries -> direct` ahead of the `udp/443` QUIC reject rule in `Include`/`Exclude` split modes so UDP/443 sidecar traffic is never dropped.

## [0.1.7-alpha.1] - 2026-12-18

Component versions: `service 0.1.7`, `ui 0.1.7`, `extension 0.1.7`.

### Added
- VLESS native `encryption` and XHTTP `extra` JSON parameter parsing, export round-trip, and `xray.json` generation.
- Automatic Xray / AmneziaWG sidecar fallback for `Auto / Fastest` (`__auto__`) when a group has no native `sing-box` nodes.

### Fixed
- Filtered out fake subscription quota/info banners (`port == 1`, numeric-only hosts, `0.0.0.0`/`::`) from `__auto__` selection and URL tests.
- Stripped Xray startup boilerplate from sidecar failure messages so the actual root cause is not truncated in the UI.
- Clamped the sidebar footer status label to one line with full detail in the hover tooltip.
- Added `asInvoker` execution level to `app.manifest` and launched `Xsecure.App.exe` via `explorer.exe` after `setup.exe` finishes so the app does not inherit installer elevation.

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
