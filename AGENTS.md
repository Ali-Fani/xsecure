# xsecure — Agent Guide

Read this file and the scoped guide for your area ([crates/AGENTS.md](crates/AGENTS.md) or [ui/windows/AGENTS.md](ui/windows/AGENTS.md)) before scanning the repo. How the parts fit together: [docs/architecture.md](docs/architecture.md).

## Overview & Status

- **Product:** Windows-first proxy/VPN client with per-app, IP/CIDR, domain, and GeoIP/GeoSite split tunneling in `Off` / `Include` / `Exclude` modes.
- **Architecture:** Split privilege model ([ADR 0003](docs/adr/0003-rust-core-privileged-service.md)) — unprivileged desktop app (Tauri v2 + React, [ADR 0011](docs/adr/0011-tauri-desktop-ui-and-hybrid-service.md); the WinUI 3 app is legacy) + CLI talk newline-delimited JSON over `\\.\pipe\xsecure` to a LocalSystem Rust service (`xsecure-service`) that supervises `sing-box.exe` ([ADR 0001](docs/adr/0001-sing-box-primary-engine.md)).
- **Current milestone:** M1, M1b, one-click SCM service lifecycle, **M2** SOCKS sidecars, **M3a** (AmneziaWG `xsecure-awg` helper + `.conf`/`awg://`), two-hop chaining, the provider layer ([ADR 0012](docs/adr/0012-provider-layer.md)) and Cloudflare WARP complete. Next providers: VPN Gate, Aether, DNSTT. OpenVPN and OpenConnect run as native sing-box endpoints (no extra executables). Still open: **M3b/M3c** (route surgery + signed split-tunnel drivers) -> **M4** (`licenses/` + custom themed installer / WiX MSI + release packaging workflow per [ADR 0010](docs/adr/0010-installer-and-release-packaging.md)).

## Repository Map

| Path | Purpose | License |
|---|---|---|
| `crates/xsecure-core/` | Pure Rust models, share-link/WireGuard parsers, exporter, sing-box config builder, host matcher | `GPL-2.0-or-later` |
| `crates/xsecure-ipc/` | Shared IPC wire types (protocol v1), `providers/` messages and JSON schema generator | `MIT OR GPL-2.0-or-later` |
| `crates/xsecure-client/` | Pipe transport and server identity check shared by UI, CLI and native host | `MIT OR GPL-2.0-or-later` |
| `crates/xsecure-ipquality/` | Server quality probes and scoring | `GPL-2.0-or-later` |
| `ui/desktop/` | Tauri v2 + React desktop app; `src/providers/` per-provider UI; `src-tauri/` is its own Cargo workspace | `MIT` |
| `crates/xsecure-native-host/` | Browser native-messaging stdio <-> pipe bridge with method allowlist | `GPL-2.0-or-later` |
| `crates/xsecure-service/` | Privileged Windows service host, DPAPI store, WFP kill switch, supervisor, WinHTTP subs, pipe server | `GPL-2.0-or-later` |
| `crates/xsecure-cli/` | `xsecure` command-line client talking to `\\.\pipe\xsecure` | `GPL-2.0-or-later` |
| `extensions/browser/` | Zero-dep MV3 browser extension for Chrome, Edge, and Firefox (`dist/chrome`, `dist/firefox`) | `MIT` |
| `ui/windows/Xsecure.App/` | Legacy WinUI 3 desktop app (C#, .NET 8, `win-x64`) | `MIT` |
| `helpers/xsecure-awg/` | Standalone Go AmneziaWG -> loopback SOCKS5 sidecar helper (`amneziawg-go` + gVisor) | `GPL-3.0-or-later` |
| `engines/` | `versions.toml` engine pins (`sing-box` `1.14.10`, `xray` `26.11.9`, `tor` `16.0.1` + `lyrebird`, `psiphon`/`xsecure-awg` notes) + `engines/bin/` | Separate processes |
| `scripts/` | `fetch-engines.ps1`, `test-fetch-engines.ps1`, `register-native-host.ps1`, `dev-service.ps1`, `elevated-checks.ps1` | `GPL-2.0-or-later` |
| `docs/` | `architecture.md`, `features.md`, `testing.md`, `known-issues.md`, `ipc-schema.json`, `adr/0001..0012` | — |
| `.claude/skills/` | `add-provider` (protocol, engine or source), `add-chain-protocol` | — |

See also:
- Rust workspace details & gotchas: [crates/AGENTS.md](crates/AGENTS.md)
- WinUI 3 app details & gotchas: [ui/windows/AGENTS.md](ui/windows/AGENTS.md)

## Non-Negotiable Rules

1. **Licensing ([ADR 0008](docs/adr/0008-license-gpl-2.md), [deny.toml](deny.toml)):**
   - All Rust files under `crates/` carry `// SPDX-License-Identifier: GPL-2.0-or-later` (or `GPL-2.0-only` if ported from Windscribe Desktop-App, which also requires attribution and `NOTICE`).
   - All TypeScript and Rust files under `ui/desktop/` carry `// SPDX-License-Identifier: MIT`; no GPL code there.
   - All C# files under `ui/windows/` carry `// SPDX-License-Identifier: MIT`. **Never** copy GPL or Windscribe code into `ui/`.
   - Allowed Rust crate licenses: `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `Unicode-3.0`, `MPL-2.0` (and dual `MIT OR Apache-2.0`). **Apache-2.0-only and GPL-3.0-only crates are forbidden.**
   - **Never** copy code from ZedSecure (`AGPL-3.0`).
   - Do **not** modify `Cargo.lock` or add new crates / NuGet packages without explicit user/plan approval; run Cargo commands with `--locked`.
2. **Security & IPC ([ADR 0003](docs/adr/0003-rust-core-privileged-service.md)):**
   - Named pipe `\\.\pipe\xsecure` is the only local IPC channel — never add TCP IPC listeners.
   - Never expose secrets (passwords, UUIDs, private keys, subscription URLs, clash API secret) over `profiles.list`, `subscriptions.list`, `status`, logs, or error strings.
   - User/profile strings never reach engine command lines or file paths.
3. **Versioning ([versions.toml](versions.toml), [scripts/bump-version.ps1](scripts/bump-version.ps1)):**
   - `release` tracks the product/installer/GitHub tag version (MSI-bounded SemVer `X.Y.Z` or `X.Y.Z-prerelease`); `service`, `ui`, and `extension` carry independent `X.Y.Z` versions for the Rust crates, desktop apps, and browser extension.
   - Whenever shipping user-facing or runtime changes to `crates/`, `ui/desktop/`, `ui/windows/`, or `extensions/browser/`, bump the changed component's patch version with `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -Component <service|ui|extension> -Bump patch` and verify `scripts\bump-version.ps1 -Check` passes. When cutting a release, bump `release`, update `CHANGELOG.md`, and run `scripts\bump-version.ps1 -Check -Tag v<release>`. Do not run a separate `publish_release=false` CI dry-run before tagging unless explicitly asked — pushing the `v<release>` tag already gates `publish` behind `deny`, `verify`, and `package`.

## Build, Test & Verification Commands (Windows PowerShell)

```powershell
# Rust lint (0 warnings required)
cargo clippy --workspace --all-targets --locked -- -D warnings

# Update docs/ipc-schema.json when IPC structs/methods change
$env:UPDATE_SCHEMA="1"; cargo test -p xsecure-ipc --locked; Remove-Item Env:UPDATE_SCHEMA

# Rust tests (with sing-box config checks + pipe E2E enabled)
$env:XSECURE_SINGBOX="$PWD\engines\bin\sing-box.exe"
$env:XSECURE_E2E="1"
cargo test --workspace --locked

# Desktop app (in ui\desktop for npm)
npm run typecheck; npm test; npm run build
cargo test --manifest-path ui\desktop\src-tauri\Cargo.toml --locked
cargo build --manifest-path ui\desktop\src-tauri\Cargo.toml --release --locked --features tauri/custom-protocol

# WinUI 3 Debug & Release builds (single-threaded per repo: never run two dotnet builds concurrently)
dotnet build ui\windows\Xsecure.App\Xsecure.App.csproj -c Debug
dotnet build ui\windows\Xsecure.App\Xsecure.App.csproj -p:Platform=x64 -c Release

# Offline WinUI page-navigation smoke check (Debug build only)
ui\windows\Xsecure.App\bin\Debug\net8.0-windows10.0.19041.0\win-x64\Xsecure.App.exe --smoke-pages

# Download pinned engines with SHA-256 verification
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\fetch-engines.ps1
```

Notes:
- Elevated Administrator tests (`killswitch`, `tun_e2e`, `store::secure_dir_*`, `killswitch_wiring`) and `normal_user_cannot_add_pipe_instances` print skip notices when run in the opposite privilege mode; `subscriptions` live network tests require `XSECURE_NET=1`.
- Never commit changes to git unless asked.
