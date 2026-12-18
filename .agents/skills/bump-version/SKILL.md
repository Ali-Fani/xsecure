---
name: bump-version
description: >-
  Manages semantic versions across xsecure's release tag and independent
  service, WinUI app, and browser extension components via versions.toml and
  scripts/bump-version.ps1. Use when changing crates/, ui/windows/, or
  extensions/browser/, fixing CI version check failures, or refreshing engine pins.
---

# Bump xsecure Component & Release Versions

`xsecure` tracks four versions in [versions.toml](../../../versions.toml), managed centrally by [scripts/bump-version.ps1](../../../scripts/bump-version.ps1):

| Component | Paths Covered | Target Files Updated |
|---|---|---|
| `service` | `crates/*` (core, ipc, native-host, service, cli) | `versions.toml`, all 5 crate `Cargo.toml` files |
| `ui` | `ui/windows/Xsecure.App/` | `versions.toml`, `Xsecure.App.csproj` (`Version`, `InformationalVersion`, `AssemblyVersion`, `FileVersion`) |
| `extension` | `extensions/browser/` | `versions.toml`, `manifest.chrome.json`, `manifest.firefox.json` |
| `release` | Installer, portable zip, GitHub `v*` tag | `versions.toml` (`[release]` supports `X.Y.Z` or `X.Y.Z-pre`, MSI-bounded) |

## Procedure

### 1. Inspect changed files and current versions

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -Show
git status -s
```

Map modified runtime directories to components (`crates/` -> `service`, `ui/windows/` -> `ui`, `extensions/browser/` -> `extension`). If a feature spans multiple components, use `-Component all` (bumps `service`, `ui`, and `extension` together, without changing `release`).

### 2. Apply the bump

Never edit version strings by hand across manifests; always run `scripts/bump-version.ps1`:

```powershell
# Bump patch/minor/major for one component:
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -Component <release|service|ui|extension|all> -Bump <patch|minor|major>

# Pre-release workflow for product releases (-Component release only):
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -Component release -PreRelease <alpha|beta|rc>            # starts next patch (or increments existing channel counter / switches channel)
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -Component release -Bump minor -PreRelease beta       # starts X.(Y+1).0-beta.1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -Component release -Promote                           # drops -alpha.N/-beta.N/-rc.N -> stable X.Y.Z

# Or set an explicit version:
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -Component <release|service|ui|extension|all> -Version <X.Y.Z>
```

Keep `Cargo.lock` untouched unless Cargo itself needs an explicit `--locked` check (run `cargo metadata --offline --format-version 1` via the script; never run bare `cargo update`).

### 3. Rebuild extension assets if `extension` changed

If `extension` was bumped, rebuild the packaged manifests so `dist/` matches:

```powershell
node extensions\browser\build.mjs
```

### 4. Update `CHANGELOG.md` `[Unreleased]`

For user-facing changes, add concise bullets under `## [Unreleased]` in [CHANGELOG.md](../../../CHANGELOG.md) under `Added`, `Changed`, `Fixed`, or `Security`.

### 5. Refresh local engine pins (only if `helpers/xsecure-awg/` changed)

When modifying `helpers/xsecure-awg/`, rebuild and update `[xsecure-awg].exe_sha256` in [engines/versions.toml](../../../engines/versions.toml) (requires Go):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-local-engines.ps1 -SyncPins
```

### 6. Verify alignment

Always finish with `-Check` (both `.github/workflows/ci.yml` and `.github/workflows/release.yml` enforce it):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -Check
```

Expect `All component versions match versions.toml.` with exit code `0`. When validating against a release tag, add `-Tag v<release>`.
