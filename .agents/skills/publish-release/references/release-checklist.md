# Release Checklist & Recovery

## Release Artifact Set

`.github/workflows/release.yml` produces and checksums these files in `dist/` for release `<ver>` and browser extension version `<extVer>`:

| Artifact | Purpose |
|---|---|
| `xsecure-<ver>-win-x64-setup.exe` | Burn bootstrapper installer (UIs, service, CLI, native host, engines) |
| `xsecure-<ver>-win-x64.msi` | Direct/silent Windows Installer (`msiexec /i ... /quiet`) |
| `xsecure-<ver>-win-x64-portable.zip` | Portable archive with binaries, engines, `NOTICE`, and `licenses/` |
| `xsecure-extension-chrome-<extVer>.zip` | MV3 extension package for Chromium / Edge |
| `xsecure-extension-firefox-<extVer>.zip` | MV3 extension package for Firefox |
| `SHA256SUMS.txt` | Lowercase SHA-256 sums verified against all 5 artifacts in CI |

## Optional GitHub Actions Repository Secrets

Configured under GitHub **Settings -> Secrets and variables -> Actions**:

- `SENTRY_DSN` — Baked into `Xsecure.App.exe` via `-p:SentryDsn=...` for opt-in crash logs and manual Bug Report submissions. Without it, the dialog copies the scrubbed report and offers GitHub Issues.
- `WINDOWS_SIGN_PFX_BASE64` — Base64-encoded Authenticode `.pfx` used by `scripts/package.ps1` to sign binaries, engines, the `.msi`, and `setup.exe`.
- `WINDOWS_SIGN_PASSWORD` — Password for `WINDOWS_SIGN_PFX_BASE64`.

## Dry-Run Packaging Without Publishing (Opt-In Only)

Run a dry-run **only when the user explicitly asks for one** (e.g., to test WiX/installer changes without creating a tag) — never run it automatically before a normal release, since pushing the `v<release>` tag already gates `publish` behind `deny`, `verify`, and `package`.

To test WiX v5 + .NET + Go packaging on GitHub Actions without cutting a public release:

```powershell
gh workflow run release.yml -f version=<release> -f publish_release=false
```

This runs `verify`, `deny`, and `package`, verifies `SHA256SUMS.txt`, and uploads `xsecure-release-<release>` as a workflow artifact while skipping the `publish` job.

## Pre-releases & Hotfixes

- **Pre-release lifecycle:** `scripts/bump-version.ps1 -Component release -Bump minor -PreRelease alpha` (`0.2.0-alpha.1`) -> `-PreRelease alpha` (`0.2.0-alpha.2`) -> `-PreRelease beta` (`0.2.0-beta.1`) -> `-PreRelease rc` (`0.2.0-rc.1`) -> `-Promote` (`0.2.0`).
- **Installer behavior for pre-releases:** `Bundle.wxs` (`setup.exe`) uses the full SemVer string (including `-alpha.N`/`-beta.N`/`-rc.N`) for native WiX v5 SemVer upgrade ordering; `Product.wxs` (`.msi`) uses numeric `X.Y.Z.0` with `AllowSameVersionUpgrades="yes"` so upgrading from `-rc.1` to `-rc.2` or stable `X.Y.Z` replaces in place.
- **GitHub Release flag:** `release.yml` automatically passes `--prerelease` whenever the tag contains `-` or `inputs.prerelease` is `true`.
- **Hotfix:** Bump patch version on changed component(s) and `release`, add `## [<release>] - YYYY-MM-DD` to `CHANGELOG.md`, run `bump-version.ps1 -Check -Tag v<release>`, and push the new `v*` tag.

## Recovery If a Tagged Release Fails

1. Fix the issue on the branch first (do not force-reuse a broken tag once published externally unless the user explicitly asks to replace an unpublished/failed tag).
2. If the workflow failed before `publish` ran and the user chooses to re-tag:
   - Delete local + remote tag (`git tag -d v<release>; git push origin :refs/tags/v<release>`), apply fixes, re-verify, and push the tag again.
3. Prefer cutting the next patch version (`v<X>.<Y>.<Z+1>`) if any release artifacts were already downloaded or announced.
