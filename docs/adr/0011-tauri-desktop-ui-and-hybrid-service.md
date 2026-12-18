# ADR 0011: Tauri v2 desktop UI, hybrid service mode, and visual split tunneling

- Status: Accepted
- Date: 2026-12-18
- Supersedes: [ADR 0004](0004-native-ui-per-platform.md) (once `v0.2.0-alpha.1` passes Windows manual QA)

## Context

`v0.1.x` shipped a self-contained unpackaged WinUI 3 desktop app (`ui/windows/Xsecure.App/`), which carried heavy costs:

- **Footprint:** The WinUI 3 UI and bundled .NET 8 / Windows App SDK runtime measured `208.49 MB` (`501` files) inside `%ProgramFiles%\xsecure\`, making the WiX `setup.exe` `121.3 MB` and `portable.zip` `150.5 MB`.
- **Licensing friction:** Bundling the Windows App SDK runtime required shipping Microsoft's Windows App SDK license terms alongside open-source notices ([ADR 0008](0008-license-gpl-2.md)).
- **Protocol drift:** The C# frontend maintained hand-mirrored DTOs (`Wire.cs`) and its own pipe-client trust check (`ServiceControl.cs`), separate from `xsecure-cli` and `xsecure-native-host`.
- **Portable / non-admin UX:** Launching `portable.zip` without installing the privileged Windows service hit a dead-end "Service not running" state.
- **Cross-platform path:** Maintaining three separate native UI codebases (WinUI 3, SwiftUI, GTK4) multiplied UI work for every new feature (Visual Split Tunneling, Usage Statistics, live server switching, Auto-Updater).

## Decision

### 1. Desktop UI stack: Tauri v2 + `shadcn/ui` (Radix UI)

- Replace WinUI 3 with **Tauri v2** (`ui/desktop/src-tauri/`, binary name `xsecure-ui.exe`) using the OS WebView (WebView2 on Windows, WKWebView on macOS, WebKitGTK on Linux).
- Build the frontend (`ui/desktop/src/`) with **Vite + React + TypeScript + Tailwind CSS v4 + `shadcn/ui` (Radix UI primitives)**, Lucide icons, and Sonner toasts.
- Synchronize `<html dir="rtl" lang="fa">` with Radix `<DirectionProvider>` and logical Tailwind classes (`ps-`/`pe-`/`ms-`/`me-`/`start-`/`end-`) for native Persian/RTL support.
- Expected footprint reduction: desktop UI drops from `208.49 MB` (`501` files) to `~10–14 MB` (`1` binary), cutting installed size from `381 MB` (`536` files) to `~183–187 MB` (`~35` files) while keeping all bundled engines offline-ready.
- **Transition safety:** `ui/windows/` remains intact until `v0.2.0-alpha.1` (Tauri) passes Windows manual QA, then is retired.

### 2. Hybrid service architecture & shared `xsecure-client`

- Keep a single `xsecure-service` codebase supporting two runtime modes:
  - **Privileged Daemon (`privileged_daemon`):** Installed via SCM (`LocalSystem`) on Windows (later `systemd` / `launchd`). Owns machine-scope DPAPI state, WFP Kill Switch, TUN adapter, kernel tunnels, and boot-time auto-connect.
  - **Optional User Mode (`user_mode`):** When no privileged service is installed/running, `xsecure-ui` spawns `xsecure-service.exe --user-mode --pipe \\.\pipe\xsecure-user-<pid>` inside a kill-on-close Job Object with a current-user-only pipe DACL and user-scope DPAPI state (`%LOCALAPPDATA%\xsecure\user-state\`). Supports **System Proxy** mode immediately with zero UAC prompts; TUN, Kill Switch, and kernel tunnels remain gated behind `requires_privileged_service` with a one-click UAC install/upgrade flow.
- Extract the transport, hello handshake, and pipe-server identity verification (SCM `QueryServiceStatusEx` + `QueryServiceConfigW` for privileged daemon; child-PID verification for user mode) into a shared Rust crate **`crates/xsecure-client`**, used by `xsecure-ui`, `xsecure-cli`, and `xsecure-native-host`.
- `HelloResult` reports `runtime_mode`, `capabilities`, and `platform` (with `#[serde(default)]` for wire compatibility).

### 3. Isolated Cargo workspaces & dual-licensed IPC layer

Tauri v2 and its ecosystem can pull `Apache-2.0`-only transitive crates, which are forbidden in the GPL-2.0 root workspace ([ADR 0008](0008-license-gpl-2.md), `deny.toml`). To preserve strict license compliance:

- **Decouple `crates/xsecure-ipc` from `xsecure-core`:** Move pure split-tunnel DTOs (`SplitTunnel`, `SplitMode`, `AppMatch`, `DomainMatch`, `AppRoute`, `RouteTarget`) into `crates/xsecure-ipc/src/split.rs` and re-export them from `xsecure-core`. Move `ProfileSummary::with_group(&Profile)` out of `xsecure-ipc` into `xsecure-service`.
- **Dual-license `xsecure-ipc` and `xsecure-client` as `MIT OR GPL-2.0-or-later`** (100% original code, zero Windscribe code).
- **Root Cargo workspace (`Cargo.toml`, GPL-2.0):** Retains existing strict `deny.toml` (`MIT`, `BSD-2/3`, `ISC`, `Zlib`, `Unicode-3.0`, `MPL-2.0` only).
- **Standalone Tauri Cargo workspace (`ui/desktop/src-tauri/Cargo.toml`, MIT):** Excluded from root workspace members, with its own `deny.toml` allowing permissive licenses (`MIT`, `Apache-2.0`, `BSD-2/3`, `ISC`, `Zlib`, `Unicode-3.0`, `MPL-2.0`, `BSL-1.0`, `CDLA-Permissive-2.0`) and banning `GPL-3.0`, `AGPL-3.0`, and proprietary licenses. It depends only on dual-licensed `xsecure-ipc` and `xsecure-client` (taking `MIT`) and communicates with `xsecure-service` strictly over local IPC (separate process even in `--user-mode` — clean aggregation).

### 4. Key v0.2 product capabilities

- **Visual Node-Graph Split Tunneling:** Clean-room dotted-grid interactive routing canvas backed by backward-compatible `SplitTunnel.app_routes: Vec<AppRoute>` (`matcher: AppMatch`, `target: RouteTarget`), defaulting to resilient base-name matching (`AppMatch::Name`) with optional exact-path toggle.
- **Smooth Live Server Switching (`server.switch`):** Native `sing-box` nodes switch via Clash API `PUT /proxies/proxy` (`< 50 ms`, zero TUN teardown); sidecar/cross-engine switches transition through `State::Switching` with atomic make-before-break health check and rollback while holding the WFP Kill Switch closed. The UI hero card binds strictly to `status.active_profile_id`.
- **Persistent Usage Statistics (`usage.get` / `usage.reset`):** Continuous service-side byte/duration accounting persisted atomically to secret-free `<state_dir>/usage.json` (session, all-time, 90-day daily history, per-profile breakdown), with enriched `Traffic` event fields (`session_up`, `session_down`, `all_time_up`, `all_time_down`).
- **Signed Auto-Updater:** `tauri-plugin-updater` with embedded Ed25519 public key, **Stable** (`latest.json`) and opt-in **Beta** (`beta-channel/latest-beta.json`) channels, proxy-aware downloads, and portable `.zip` detection (never invokes per-machine MSI on portable installs).

## Consequences

- **One IPC contract in Rust** eliminates C# `Wire.cs` drift and protects UI, CLI, and native-host with identical pipe identity verification.
- **No Microsoft Windows App SDK license terms** in the installer or portable archive.
- **Smaller downloads & faster CI/upgrades:** `~50%` smaller installer/portable archives and no `.NET 8` / WinUI build requirement once `ui/windows/` is retired.
- **WebView2 prerequisite:** Windows 10 machines without Evergreen WebView2 require the WebView2 bootstrapper check (already handled by WiX / Windows 11 inbox).
- **Trade-off:** Maintaining two Cargo workspaces (`Cargo.toml` and `ui/desktop/src-tauri/Cargo.toml`) requires running `cargo-deny`, `clippy`, and tests on both in CI.
