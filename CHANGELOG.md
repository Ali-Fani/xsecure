# Changelog

All notable changes to **xsecure** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and release tags follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0-beta.3] - 2026-12-30

Component versions: `service 0.2.13`, `ui 0.2.12`, `extension 0.2.0`.

### Changed
- **Home server selectors:** Entry and Exit pickers now show each server's subscription, provider (such as WARP or VPN Gate), or Manual badge on the path triggers and in the connected status card, and open a unified searchable dialog grouped by origin with quick filter pills.

## [0.2.0-beta.2] - 2026-12-29

Component versions: `service 0.2.13`, `ui 0.2.11`, `extension 0.2.0`.

### Added
- Import Xray JSON subscriptions with VLESS over TLS or Shadowsocks, preserving certificate pins and verification names.
- Browse VPN Gate relays under Settings → Protocols after accepting the logging notice. Add relays individually as managed OpenVPN servers.
- Choose one entry server for manual connections, Auto, and URL tests. Supported sing-box and Xray servers can be used at either hop, and the connection path shows both servers and the tunnel’s public IP.
- View and edit any server's settings from its card. Secrets stay hidden until you reveal them; subscription servers are saved as a copy.
- IKEv2 form in Add VPN, and `.ovpn` import from both file pickers and the drop zone.
- A sign-in prompt when an imported `.ovpn` file needs a username and password.
- Cloudflare WARP over WireGuard: register or import an identity, WARP+ licence keys, WARP-in-WARP, connection options and an endpoint scan, in its own settings tab. Everyone who uses the PC shares the identity.

### Changed
- OpenVPN and OpenConnect run inside sing-box. No `openvpn.exe`, `openconnect.exe` or tunsocks is needed.
- Psiphon is hidden in the UI until there is a network file to ship.

### Fixed
- Exporting or editing a VMess or HTTP server that uses Reality now keeps its Reality settings.
- Connections stop if the entry server disappears. Choose another entry or None to reconnect. Servers this version cannot read stay saved without hiding your other servers or settings.
- OpenVPN exports and service upgrades preserve VPN settings and credentials, and OpenVPN honors `route-nopull`. Desktop shows the IKEv2 engine label and per-app statistics notices for OpenVPN and IKEv2.
- IKEv2 keeps the VPN's DNS server inside the tunnel even when a LAN bypass list covers it, and IPv6 no longer goes around a VPN that has none.
- IKEv2 with split tunneling in Exclude mode now sends traffic through the VPN; before, it all went direct.
- Tor: WebTunnel and `meek_lite` bridges work, and Conjure uses the bundled `conjure-client.exe`.
- IKEv2: the connection entry now requests EAP-MSCHAPv2 the way Windows writes it. Custom ports and unsupported sign-in methods are rejected with a message instead of being ignored.
- `.ovpn` files with a web address in a comment now import.
- `.ovpn` files with `verify-x509-name` (Windscribe and others) now import, and the server name is still checked.
- IKEv2 now runs sing-box over the Windows connection, so split tunneling by app, website and address works, rule changes apply while connected, and IPv6 cannot go around the VPN.
- A connected IKEv2 server shows in the Windows taskbar as **XSecure IKEv2**.
- The kill switch can now find the IKEv2 tunnel adapter.
- Split tunneling: **Only this exact location** on an app added by name now fills in the program's path, or asks for the file, instead of failing with an error.
- Psiphon: removed placeholder IDs; settings are read from `psiphon-network.json` in the engine folder.
- With an entry server set, Auto and the URL test no longer log in to every OpenVPN and OpenConnect server, and a VPN entry is dialed once per test.
- Switching between Xray, Tor, Psiphon or AmneziaWG servers no longer leaves plain-text configs on disk or deletes the files of the one still running.
- Kill switch: a new server's helper program is permitted before it starts and only while needed. If the firewall cannot be updated, the switch is refused, the previous server stays connected and the reason is shown.
- Logs, status and error messages no longer repeat passwords, keys or pasted text that an engine or the importer rejected; they show a fixed reason instead.
- WireGuard URL tests no longer send keepalive handshakes before an entry tunnel is ready, preventing timeouts on WARP-in-WARP.

## [0.2.0-beta.1] - 2026-12-23

Component versions: `service 0.2.5`, `ui 0.2.4`, `extension 0.2.0`.

The first beta of 0.2.0. Xray servers now work with ping, Auto and quality checks, and ping is accurate while you are connected.

Not yet tried before this release: TUN mode and the kill switch with Xray servers in Auto, and server tests with the kill switch on.

### Added
- **Statistics** page animations: bars and chart columns grow in, ease to new values, and rows slide when their order changes. They are off when Windows animations are turned off.

### Changed
- **Auto** can now pick Xray servers (XHTTP, TLS fragment and VLESS encryption), and they are pinged like other servers. An Auto connection that includes them runs `xray.exe` alongside sing-box.

### Fixed
- **Check quality** now rates Xray servers (XHTTP, TLS fragment and VLESS encryption profiles). It previously reported them as an unsupported protocol.
- In TUN mode, **Ping** showed about 0-3 ms for every server while connected. Ping, URL test, quality checks and Auto's choice among helper-based servers now go straight out of your network adapter, around the tunnel ([#15](https://github.com/Ali-Fani/xsecure/issues/15)).

## [0.2.0-alpha.5] - 2026-12-23

Component versions: `service 0.2.4`, `ui 0.2.3`, `extension 0.2.0`.

An engine update. There are no new xsecure features in this release.

### Changed
- Updated the bundled **sing-box** engine from 1.14.4 to 1.14.10. The fixes below are the upstream ones most relevant to how xsecure uses it ([all changes](https://github.com/SagerNet/sing-box/compare/v1.14.4...v1.14.10)).
- The error shown for NaiveProxy servers now says that xsecure does not bundle the library they need. They still cannot connect.

### Fixed (from sing-box)
- **TUN mode:** TCP connection leaks, recovery after running out of NAT ports, and unnecessary network resets when an unrelated interface changed.
- **Split tunneling:** app rules in rule sets updated while connected are now tracked, and several faults in matching domains from DNS and sniffed traffic are fixed.
- **DNS:** TCP and TLS DNS queries no longer stall on dead reused connections.
- **WireGuard:** better recovery after a failed resume or rebind.
- **REALITY and TLS:** changes to the REALITY client handshake and browser fingerprints, and a fix for TLS fragmentation after a retry request.
- **Other protocols:** fixes for Hysteria and Hysteria2, Shadowsocks UDP, VMess/VLESS, SOCKS, ShadowTLS, WebSocket and HTTPUpgrade transports, and missing handshake timeouts in SSH.

## [0.2.0-alpha.4] - 2026-12-22

Component versions: `service 0.2.3`, `ui 0.2.3`, `extension 0.2.0`.

### Added
- **Server quality check:** on the Servers page, **Check quality** tests each server for blocked or CAPTCHA'd sites, connection speed and stability, and the reputation of its exit IP, then ranks servers for Everyday, Accounts & AI, Streaming or Gaming & calls. No third-party reputation service or API key is used; a check uses a few MB of data per server.
- **Game server checks:** UDP ping to AWS regions in Frankfurt, Virginia and Singapore, and reply times from Battle.net, Riot, Steam, Epic Games and Minecraft services. Valve match relays and Epic ping servers cannot be checked through a proxy.
- IP type and country come from datasets downloaded through one of your servers and refreshed monthly. IP geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0).

### Fixed
- The update dialog now shows what changed in the new version instead of only its number.

Tor, Psiphon, NaiveProxy and kernel-tunnel servers are not checked yet. In TUN mode, checks go through the current server first; disconnect for accurate results.

## [0.2.0-alpha.3] - 2026-12-22

Component versions: `service 0.2.2`, `ui 0.2.2`, `extension 0.2.0`.

### Added
- **Auto server picker:** **Auto (best server)** on Home and Servers, for all servers or one subscription. The service scores servers by delay, stability and failures, moves you when the current server stops responding or another stays clearly better, and shows which server is in use and its quality.
- **Per-app usage:** the Statistics page shows which apps used data and whether it went through the tunnel or direct, for this session, 7 days, 30 days and all time, plus a daily Tunnel/Direct chart. Only app file names are stored, on this device.
- **Split tunneling groups:** put websites and IPs in named boxes such as "Work" or "Streaming", each set to Direct or VPN. Switch a group on or off, move rules between groups, and undo changes. If rules overlap, the more specific one wins.
- **Add rule for websites and IPs:** paste a site, link, IP, range or a whole list, and the app works out what each one is and shows where it will go before you add it. Rules are now rows with remove and Undo; the text list is under **Edit as text**.

### Changed
- **Split tunneling toolbar:** one tidy row with **Add app**, **Test a route**, **View** and **Rules**. Deleting a profile or removing all apps now asks first. The box for typing a program name has a **Browse** button, and cancelling the file picker no longer opens it.
- Per-server usage now counts tunnel traffic only; it used to include direct traffic. Figures already recorded are kept as they are.

### Fixed
- Connecting to a server could silently use the previously selected one, because sing-box restored its cached choice from `cache.db`.
- With Xray, Tor, Psiphon and similar engines in TUN mode, usage totals counted tunnel traffic twice.
- Settings always shows the current app version under Updates, and labels the background service's separate number clearly.
- **Split tunneling:** clicking the IP box opened the domain list too, and both boxes said they followed My System when they go the opposite way. Each box now has its own editor and shows Direct or VPN. Switching profiles no longer leaves the old profile's text in the editors, and an auto-save can no longer overwrite rules you just saved.
- A disconnect during a server switch could be undone when the switch finished.
- The Home uptime clock ran at half speed, and numbers with units were scrambled in Persian.
- **Automatically check for updates** did nothing. The app now checks shortly after it starts and then daily, and only tells you when there is an update. **Check now** also reports a failed check instead of saying you are up to date.
- Settings showed a **Stable** badge and an outdated version number on alpha builds. The badge and version now describe the installed build, and pre-release builds follow the pre-release update channel unless you turn it off.

## [0.2.0-alpha.2] - 2026-12-19

Component versions: `service 0.2.1`, `ui 0.2.1`, `extension 0.2.0`.

### Added
- **Interactive React Flow Split Tunneling Canvas (`@xyflow/react`):** Full-bleed routing workbench with custom nodes (`My System`, App Rules, and Domains / IPs / GeoIP-GeoSite rule-group nodes with independent per-group `Proxy`/`Direct` targets in `xsecure-ipc`/`xsecure-core`), animated `TrafficEdge` wires with drag-to-connect/reconnect, multi-select bulk actions, collapsible Inspector drawer, live Rule Tester path highlighting, per-profile layout persistence, and RTL (`fa`) coordinate mirroring.
- **Unified Servers, Subscriptions & Add VPN Hub:** Consolidated sidebar navigation with top pill-shaped tabs (**Servers**, **Subscriptions**, **Add VPN / Custom**), responsive 2-column server card grid, one-click subscription group filtering, and inline custom VPN builders (WireGuard/AmneziaWG `.conf`, Tor, Psiphon, OpenConnect, bulk share links).
- **Smart Import from Clipboard (`Ctrl+V` / button):** Native Win32 `read_clipboard_text` command (zero new crates, clipboard contents never logged) with automatic detection of share links / base64 / `.conf` payloads vs `https://` subscription URLs.

### Fixed
- Allowed `Apache-2.0 WITH LLVM-exception` in `ui/desktop/src-tauri/deny.toml` (fixing Linux `target-lexicon` CI `cargo-deny` check) and removed unmatched license/exception warnings.
- Prevented duplicate `CI` workflow runs when pushing `Release v*` commits alongside `v*` tags (`.github/workflows/ci.yml`), and capitalized remaining `XSecure` tray tooltips.
- Bracketed bare IPv6 OpenConnect hosts and rejected control characters in Tor bridge lines during custom profile link creation.

## [0.2.0-alpha.1] - 2026-12-19

Component versions: `service 0.2.0`, `ui 0.2.0`, `extension 0.2.0`.

### Added
- **New Tauri v2 + `shadcn/ui` Desktop App (`xsecure-ui.exe`):** Cross-platform React 19 + TypeScript + Tailwind CSS v4 + Radix UI frontend replacing the 208 MB .NET 8 / WinUI 3 runtime (~50% smaller installed and installer footprint) with full EN/FA RTL support (`<DirectionProvider>`), system tray, single-instance guard, and `--quit`/`--minimized` flags.
- **Hybrid Service Architecture & Shared Client (`xsecure-client`):** Privileged daemon (`LocalSystem` SCM) plus optional no-service `--user-mode` fallback (current-user pipe DACL, user-scope DPAPI, capability gating, parent-PID/stdin watchdog, Job Object) for zero-UAC portable/System-Proxy use; OS abstraction traits under `crates/xsecure-service/src/platform/`; decoupled dual-licensed `xsecure-ipc` and `xsecure-client` (`MIT OR GPL-2.0-or-later`).
- **Visual Node-Graph Split Tunneling Canvas:** Clean-room interactive dotted-grid routing graph (`My System` + app cards, animated SVG dashed Bezier wires to `VPN Tunnel` / `Direct Net`, click-to-flip & drag-to-rewire, `+ Add .exe`, `+ Running Apps` scanner, 1-click presets, resilient base-name matching, and mixed per-app `app_routes` rules in `sing-box`).
- **Smooth Live Server Switching (`server.switch`):** Clash API `PUT /proxies/proxy` hot-swap (`< 50 ms`, zero TUN drop) for native `sing-box` nodes and atomic make-before-break sidecar switching with rollback and WFP Kill Switch continuity; UI hero card strictly bound to `status.active_profile_id`.
- **Persistent Usage Statistics (`usage.json`):** Continuous service-side byte and duration accounting (works with UI closed/minimized and across live switches), atomic secret-free storage, `usage.get`/`usage.reset` RPCs, and a dedicated **Statistics** page (Session, All-Time, 7d/30d daily chart, per-server breakdown).
- **Signed Ed25519 Auto-Updater:** In-app updates via `tauri-plugin-updater` supporting Stable (`latest.json`) and opt-in Beta (`beta-channel/latest-beta.json`) channels, proxy-aware downloads, portable `.zip` detection, and Ed25519 signature verification.

### Changed
- Updated WiX v5 installer (`Product.wxs`/`Bundle.wxs`) for single `xsecure-ui.exe` with preserved UpgradeCodes (`v0.1.9` → `v0.2.0`), legacy `Xsecure.App.exe` close guard, and Evergreen WebView2 runtime check.
- Refreshed branding across the UI, tray, installer, shortcuts, browser extension, and release titles to **XSecure**, paired with a new geometric shield app icon (while keeping internal service/pipe/path identifiers compatible for upgrades).
- Updated CI and release workflows with dual-workspace `cargo-deny`, desktop UI test/build jobs, and Ed25519 MSI signing/manifest generation. (`ui/windows/` remains in place until `v0.2.0-alpha.1` passes manual Windows QA.)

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
