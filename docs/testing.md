# Testing

Windows PowerShell commands, run from the repo root. Pass `--locked` to every cargo command. Do not run two `dotnet build` commands at once.

## Quick checks

```powershell
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Without the environment variables below, tests that need an engine or the service pipe print a skip notice and pass. A green run without them covers less than CI does.

## Environment variables

| Variable | Effect |
| --- | --- |
| `XSECURE_SINGBOX` | Path to `sing-box.exe` (`engines\bin\sing-box.exe`). Enables the generated-config checks in `xsecure-core/tests/singbox.rs`. |
| `XSECURE_E2E=1` | Enables the end-to-end tests that start the service or engines: `ipc_e2e`, `supervisor_e2e`, `tun_e2e`, `killswitch`. |
| `XSECURE_ENGINE_DIR` | Engine directory the e2e tests start from. |
| `UPDATE_GOLDEN=1` | Rewrites `xsecure-core/tests/golden/`. Only for an intended behaviour change; read the diff. |
| `XSECURE_NET=1` | Enables live-network subscription tests (`xsecure-service/tests/subscriptions.rs`). |
| `XSECURE_LOG=debug` | Service log level (not a test switch). See [known-issues.md](known-issues.md). |

Fetch the pinned engines first with `scripts\fetch-engines.ps1`.

```powershell
$env:XSECURE_SINGBOX="$PWD\engines\bin\sing-box.exe"
$env:XSECURE_E2E="1"
cargo test --workspace --locked
```

## Skipped tests

A skipped test prints a line starting with `SKIP:` (grep for it: `cargo test ... 2>&1 | Select-String "^SKIP:"`). It still counts as passed, so use the rules below to make CI fail when a prerequisite is missing.

- A missing `XSECURE_E2E=1` skips the test. Under `XSECURE_REQUIRE_E2E=1` it panics with `required prerequisite missing in CI: ...` instead.
- A missing `XSECURE_NET=1` skips the live-network subscription tests and never panics, even under `XSECURE_REQUIRE_E2E=1`. Network is flaky.
- A missing `XSECURE_SINGBOX` skips the sing-box checks in `xsecure-core/tests/singbox.rs`. It panics when `XSECURE_REQUIRE_E2E=1`, or when `CI=true` and `XSECURE_E2E=1`.
- Elevation skips (`SKIP: not elevated ...`) never panic. They depend on the runner's privileges.

CI sets `CI=true` on GitHub runners. The `coverage` job runs without `XSECURE_E2E`, so it skips and does not fail. The `rust` job should set `XSECURE_REQUIRE_E2E: "1"` in its env so that a missing prerequisite fails the build.

## Elevation

Some tests need Administrator and skip in a normal terminal: `killswitch`, `tun_e2e`, `store::secure_dir_*`, `killswitch_wiring`. `normal_user_cannot_add_pipe_instances` is the opposite and skips when elevated. To cover both, run the suite once elevated and once not, or use `scripts\elevated-checks.ps1`. Elevated runs create real WFP filters. If a run is interrupted, clear them with `target\debug\xsecure-service.exe --cleanup-killswitch`.

## IPC schema

When IPC structs or methods change, regenerate `docs/ipc-schema.json`:

```powershell
$env:UPDATE_SCHEMA="1"; cargo test -p xsecure-ipc --locked; Remove-Item Env:UPDATE_SCHEMA
```

## Other components

```powershell
# Desktop app
cargo test --manifest-path ui\desktop\src-tauri\Cargo.toml --locked
cd ui\desktop; npm run typecheck; npm test; npm run build; cd ..\..

# WinUI app
dotnet build ui\windows\Xsecure.App\Xsecure.App.csproj -c Debug
dotnet build ui\windows\Xsecure.App\Xsecure.App.csproj -p:Platform=x64 -c Release
ui\windows\Xsecure.App\bin\Debug\net8.0-windows10.0.19041.0\win-x64\Xsecure.App.exe --smoke-pages

# Browser extension
node extensions\browser\tests\shared.test.mjs

# AmneziaWG helper
cd helpers\xsecure-awg; go vet ./...; go test ./...

# Engine download script
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\test-fetch-engines.ps1
```

## What CI runs

`.github/workflows/ci.yml` has these jobs:

- **rust** (Windows): build, clippy with `-D warnings`, fetch pinned engines, `cargo test --workspace` with `XSECURE_SINGBOX` and `XSECURE_E2E=1`, then a kill-switch cleanup.
- **deny**: cargo-deny licenses, bans and sources. Advisories run but do not fail the build.
- **winui**: Release build of the WinUI app.
- **extension** (Linux, Node 20): `node extensions/browser/build.mjs`, then every `extensions/browser/tests/*.test.mjs` run with `node`. No npm install.
- **go-helper** (Windows, Go version from `helpers/xsecure-awg/go.mod`): `go vet ./...` and `go test ./...`.
- **fetch-engines-script** (Windows): `scripts\test-fetch-engines.ps1`, which is offline (loopback listener and local fixtures).
- **coverage** (Windows, informational, `continue-on-error`): `cargo llvm-cov --workspace --locked --summary-only` without `XSECURE_E2E`. Nothing is uploaded and no gate applies.

The elevated tests run only if the runner is elevated (GitHub's Windows runners are). Run the same checks locally before shipping changes to them.

## Release packaging & Sentry

- Local staging & packaging: `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\package.ps1` (pass `-PortableOnly` if WiX v5 is not installed locally, `-IncludePsiphon` to build `psiphon-tunnel-core.exe` from its pinned commit, and `-SyncLocalPins` before building `xsecure-service` if local Go helpers changed).
- Automated release workflow: [`.github/workflows/release.yml`](../.github/workflows/release.yml) runs on `v*` tags or `workflow_dispatch`.
- Optional GitHub Actions secrets: `SENTRY_DSN` (embedded at build time into `Xsecure.App.exe`; runtime override `XSECURE_SENTRY_DSN`), `WINDOWS_SIGN_PFX_BASE64`, and `WINDOWS_SIGN_PASSWORD`.

## Before shipping runtime changes

Bump the changed component's patch version (service, ui or extension) and check it:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -Component service -Bump patch
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -Check
```
