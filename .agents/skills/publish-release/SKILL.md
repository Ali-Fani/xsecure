---
name: publish-release
description: >-
  Guides the end-to-end process of preparing, verifying, tagging, and publishing
  a new xsecure release through GitHub Actions. Use when the user asks to
  cut, prepare, tag, or publish a release, finalize a version for release,
  write release notes in CHANGELOG.md, or trigger/troubleshoot the Release workflow.
---

# Publish a New xsecure Release

Use this runbook to take `xsecure` from a ready working tree to a verified tagged GitHub Release built by `.github/workflows/release.yml`.

## Reference

Read [Release Checklist & Recovery](./references/release-checklist.md) for artifact names, GitHub Actions secrets, dry-run dispatch parameters, hotfix/pre-release variants, and rollback instructions.

## Procedure

### 1. Pre-flight inspection

1. Inspect current versions and git state:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -Show
   git status -s
   git log -n 20 --oneline
   ```
2. Check existing tags (`git tag --sort=-v:refname | Select-Object -First 5`) and review commits since the last tag.
3. Confirm [engines/versions.toml](../../../engines/versions.toml) pins match any updated upstream engines or local Go helper changes (`helpers/xsecure-awg/`).

### 2. Choose versions

Decide the next `[release]` version in [versions.toml](../../../versions.toml) using SemVer (`X.Y.Z` for stable or `X.Y.Z-alpha.N` / `X.Y.Z-beta.N` / `X.Y.Z-rc.N` for pre-releases):
- **Windows MSI vs Burn:** MSI requires numeric 4-part `X.Y.Z.0` (Major `0..255`, Minor `0..255`, Patch `0..65535`), paired with `<MajorUpgrade AllowSameVersionUpgrades="yes" />` so successive pre-releases upgrade cleanly. WiX v5 Burn (`setup.exe`) preserves full SemVer pre-release ordering (`0.2.0-alpha.1 < 0.2.0-beta.1 < 0.2.0-rc.1 < 0.2.0`), and GitHub Releases automatically receives `--prerelease` for any tag containing `-`.
- Ensure every changed component (`service`, `ui`, `extension`) already had its version bumped in `versions.toml`; bump any unbumped component alongside `release`.

### 3. Bump versions and verify alignment

```powershell
# Stable release bump:
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -Component release -Bump minor

# Or pre-release progression (0.1.0 -> 0.2.0-alpha.1 -> 0.2.0-alpha.2 -> 0.2.0-beta.1 -> 0.2.0-rc.1 -> 0.2.0):
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -Component release -Bump minor -PreRelease alpha
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -Component release -PreRelease alpha
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -Component release -PreRelease beta
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -Component release -PreRelease rc
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -Component release -Promote

# Verify all component manifests + tag alignment:
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -Check -Tag v<release>
```

### 4. Update `CHANGELOG.md`

Move entries under `## [Unreleased]` in [CHANGELOG.md](../../../CHANGELOG.md) into a new dated heading matching the exact tag (without the `v` prefix):

```markdown
## [<release>] - YYYY-MM-DD

Component versions: `service <service>`, `ui <ui>`, `extension <extension>`.
```

The GitHub Actions `publish` job automatically extracts this exact `## [<release>]` section into the GitHub Release notes.

### 5. Run release verification gate

Run every local check available on the machine before tagging:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -Check -Tag v<release>
cargo clippy --workspace --all-targets --locked -- -D warnings
$env:XSECURE_SINGBOX = "$PWD\engines\bin\sing-box.exe"
$env:XSECURE_E2E = "1"
cargo test --workspace --locked
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\test-fetch-engines.ps1
node extensions\browser\build.mjs
node --test (Get-ChildItem extensions\browser\tests\*.test.mjs | ForEach-Object FullName)
```

If `.NET 8`, `Go`, and `WiX v5` are installed locally, also verify:

```powershell
cd helpers\xsecure-awg; go vet ./...; go test -count=1 ./...; cd ..\..
dotnet build ui\windows\Xsecure.App\Xsecure.App.csproj -c Debug
dotnet build ui\windows\Xsecure.App\Xsecure.App.csproj -p:Platform=x64 -c Release
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\package.ps1 -SyncLocalPins -IncludePsiphon
```

- **No unrequested CI dry-runs:** Do **not** run `gh workflow run release.yml -f publish_release=false` before tagging unless the user explicitly asks for a dry-run. Pushing the `v<release>` tag already gates `publish` behind `deny` + `verify` + `package`, so a broken build never publishes and a separate dry-run only doubles the ~25-minute wait.
- **Avoid redundant full local test reruns:** Run `scripts\bump-version.ps1 -Check -Tag v<release>`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and targeted tests for what changed; do not burn extra minutes re-running the entire local workspace test suite right before pushing a tag that runs the full CI `verify` suite, unless diagnosing a local failure or explicitly asked.
- **Reuse a passing dry-run:** If a dry-run already succeeded on the exact commit being released, download its verified `xsecure-release-<release>` artifact and publish it directly to the tag (and update `beta-channel` when `latest-beta.json` is present) instead of triggering another ~25-minute build.

### 6. Confirm with the user, tag, and push

Never commit, create a tag, or push to a remote without explicit user approval. Once the user confirms:

```powershell
git add -A
git commit -m "Release v<release>"
git tag -a "v<release>" -m "xsecure v<release>"
git push origin HEAD
git push origin "v<release>"
```

Pushing a `v*` tag triggers [`.github/workflows/release.yml`](../../../.github/workflows/release.yml), runs `verify` + `deny`, packages the signed/unsigned installers and zips in `package`, verifies `SHA256SUMS.txt`, and publishes the GitHub Release. Using the `Release v<release>` commit prefix ensures `.github/workflows/ci.yml` skips duplicate runner jobs when pushing `main` and the `v<release>` tag together.

### 7. Verify published release

Monitor the workflow run (`gh run list --workflow=release.yml -L 3` / `gh run watch`) and confirm `gh release view v<release>` lists all expected assets and valid checksums.
