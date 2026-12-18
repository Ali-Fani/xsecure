# ADR 0010: Custom Windows installer (MSI + themed bootstrapper) and release packaging

- Status: Accepted
- Date: 2026-11-21

## Context

End users should never need Rust/Node/.NET toolchains, manual scripts (`scripts/fetch-engines.ps1`, `scripts/register-native-host.ps1`), or terminal commands to install and run `xsecure`. At the same time, [ADR 0003](0003-rust-core-privileged-service.md), [ADR 0006](0006-interface-tunnels.md), [ADR 0008](0008-license-gpl-2.md), and [ADR 0009](0009-browser-extension.md) place firm requirements on installation and packaging:

- The privileged `xsecure` Windows service runs as `LocalSystem` and must live in a root-owned directory (`%ProgramFiles%\xsecure\`) so unprivileged users cannot swap binaries before SHA-256 verification.
- M3 kernel tunnels and split-tunneling require registering kernel drivers (`ovpn-dco-win` and the Windscribe / Mullvad split-tunnel driver services), which rules out Store/MSIX app containers cleanly without awkward external installers.
- Bundled third-party engines (`sing-box`, `xray`, `tor` + `lyrebird`, optional `psiphon-tunnel-core`, M3 helpers/drivers) remain **separate unmodified executables** alongside their license texts and source offers (`licenses/`). For `v0.1.x` WinUI 3 builds, the installer presents Microsoft's Windows App SDK license terms; `v0.2+` Tauri v2 builds ([ADR 0011](0011-tauri-desktop-ui-and-hybrid-service.md)) remove the Windows App SDK runtime and its license terms completely.
- Uninstall must never leave the user's machine offline if a crash left persistent WFP kill-switch filters active.

## Decision

### 1. Installer technology: WiX MSI + custom themed bootstrapper

We reject MSIX and choose a **WiX v5 MSI (`xsecure-x64.msi`)** paired with a **custom themed setup bootstrapper (`xsecure-setup.exe`)** (and a portable `.zip` for power users):

- **`xsecure-x64.msi` (core system installation unit):**
  - Supports silent enterprise/scripted installs (`msiexec /i xsecure-x64.msi /quiet`), Windows Installer transactional rollback, Add/Remove Programs metadata, and clean major upgrades.
  - Installs all binaries, pinned engines (`engines\` with SHA-256 sidecars), and `licenses\` into `%ProgramFiles%\xsecure\`:
    ```text
    %ProgramFiles%\xsecure\
      xsecure-ui.exe           # Tauri v2 desktop UI (v0.2+, ADR 0011; replaces Xsecure.App.exe)
      xsecure-service.exe      # LocalSystem Windows service (owns engines, WFP, DPAPI state)
      xsecure.exe              # CLI client
      xsecure-native-host.exe  # browser native-messaging stdio <-> pipe bridge
      engines\                 # pinned sidecar/tunnel binaries + .sha256 files
      licenses\                # GPL-2.0, MIT, bundled engine licenses + NOTICE (WinAppSDK terms removed in v0.2+)
    ```
  - Registers `xsecure` service (`LocalSystem`, `delayed-auto`, SCM crash-recovery actions: restart after 5 s / 15 s / 30 s, started automatically at the end of install).
  - Registers `com.xsecure.native` native-messaging manifests for Chrome, Edge, and Firefox and creates Start Menu / Desktop shortcuts.
- **`xsecure-setup.exe` (custom installer UI):**
  - Gives non-technical users a smooth, modern Windows experience (one **Install** click, single UAC prompt, system light/dark theme matching `Xsecure.App`) instead of raw 1990s MSI wizard dialogs.
  - Pre-checks prerequisites cleanly, offers simple optional toggles (Start with Windows minimized to tray, Register browser native-messaging host, Add `xsecure.exe` CLI to system `PATH`), displays required **Windows App SDK + open-source license terms** ([ADR 0008](0008-license-gpl-2.md)), drives the embedded `xsecure-x64.msi` silently with progress feedback, and finishes with a one-click **Launch xsecure** button.
  - Supports unattended CLI flags (`xsecure-setup.exe /quiet /norestart`).
  - Kept license-clean (MIT/WiX bootstrapper application; never embeds GPL-2.0 service code).

### 2. Upgrade & uninstall safety

- **Smooth in-place upgrades:** Stop running `Xsecure.App.exe` gracefully (tray quit signal or WM_CLOSE fallback), stop `xsecure` service, replace `%ProgramFiles%\xsecure\`, restart `xsecure` service, and **preserve `%ProgramData%\xsecure\`** (DPAPI-encrypted profiles, subscriptions, routing profiles, and settings).
- **Safe uninstall:**
  1. Stop `Xsecure.App.exe` and the `xsecure` Windows service.
  2. Run `xsecure-service.exe --cleanup-killswitch` as SYSTEM/Admin so any persistent WFP filters are removed and the user is never left without internet access.
  3. Unregister `xsecure` service, M3 kernel-driver services, shortcuts, and `com.xsecure.native` browser registry entries, and restore any lingering HKCU proxy backup if needed.
  4. Prompt optionally during interactive uninstall whether to keep or remove `%ProgramData%\xsecure\` and `%LOCALAPPDATA%\xsecure\` (default: remove binaries cleanly; ask before wiping saved VPN profiles/logs).

### 3. Local packaging script & automated release workflow

- **`scripts/package.ps1`:** One-command local & CI staging script:
  1. Runs `scripts/fetch-engines.ps1` (verifying every pinned SHA-256; optionally picks up prebuilt `psiphon-tunnel-core.exe` / M3 artifacts when supplied and verifies against `engines/versions.toml`).
  2. Builds `cargo build --workspace --release --locked`.
  3. Builds `dotnet build ui\windows\Xsecure.App\Xsecure.App.csproj -p:Platform=x64 -c Release`.
  4. Builds `node extensions/browser/build.mjs` (staging Chrome/Edge and Firefox extension archives).
  5. Collects `licenses\` + `NOTICE` and generates `SHA256SUMS.txt` into `dist\staging\`.
  6. Builds `xsecure-x64.msi` + `xsecure-setup.exe` (when WiX v5 is installed, or skips installer step with `-PortableOnly`) and `xsecure-<version>-win-x64-portable.zip`.
- **`.github/workflows/release.yml`:**
  - Triggered on version tags (`v*`) or manual `workflow_dispatch`.
  - Runs full `cargo-deny` + clippy + tests + UI build, invokes `scripts/package.ps1`, optionally Authenticode-signs binaries & installers when signing secrets are configured (failing cleanly in unsigned dev mode unless `-RequireSigning`), bundles third-party corresponding-source archives/tag links per [ADR 0008](0008-license-gpl-2.md), and attaches to a GitHub Release:
    - `xsecure-<version>-win-x64-setup.exe` (custom one-click installer)
    - `xsecure-<version>-win-x64.msi` (enterprise/silent MSI)
    - `xsecure-<version>-win-x64-portable.zip`
    - `xsecure-extension-chrome-<version>.zip` & `xsecure-extension-firefox-<version>.zip`
    - `SHA256SUMS.txt`

## Consequences

- Zero manual setup steps for users: one installer click lays down binaries, verified engines, Windows service, native-messaging host, and license notices.
- `scripts/package.ps1` can be added incrementally right away for local bundle testing, while `installer/` + `.github/workflows/release.yml` land in **M4** after M3 kernel drivers (`ovpn-dco-win`, split-tunnel drivers) and `licenses/` are in place.
- The existing in-app one-click UAC **Install & start service** flow (`xsecure-service.exe --install`) remains valuable for both dev builds, portable `.zip` user-mode upgrades, and the legacy `ServiceControl.cs`.
- **v0.2+ packaging updates ([ADR 0011](0011-tauri-desktop-ui-and-hybrid-service.md)):** MSI/Bundle `UpgradeCode`s are preserved for seamless `v0.1.9` → `v0.2.0` upgrades; the MSI binary switches to `xsecure-ui.exe` (dropping the 501-file WinUI runtime group), adds an Evergreen WebView2 check, and `.github/workflows/release.yml` Ed25519-signs `xsecure-<version>-win-x64.msi` via `TAURI_SIGNING_PRIVATE_KEY` to publish `latest.json` and rolling `beta-channel/latest-beta.json`.
