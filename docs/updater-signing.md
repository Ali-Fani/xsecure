<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Auto-Updater Ed25519 Signing Setup

`xsecure-ui` uses [`tauri-plugin-updater`](https://v2.tauri.app/plugin/updater/) with Ed25519 (minisign) signatures to verify every update before running the installer.

- **Stable channel (default):** `https://github.com/Ali-Fani/xsecure/releases/latest/download/latest.json`
- **Beta / pre-release channel (opt-in):** `https://github.com/Ali-Fani/xsecure/releases/download/beta-channel/latest-beta.json`

Release tags publish:
- **Stable (`vX.Y.Z`):** uploads `latest.json` to the release **and** refreshes the rolling `beta-channel/latest-beta.json` asset.
- **Pre-release (`vX.Y.Z-alpha.N`, `-beta.N`, `-rc.N`):** refreshes only `beta-channel/latest-beta.json` (never overwrites `latest.json`).

## 1. Generate an Ed25519 Keypair (One-Time)

Install the Tauri v2 CLI (either via Cargo or Node) and generate a new signing keypair outside the repository:

```powershell
# Option A: Cargo CLI
cargo install tauri-cli --version "^2" --locked
cargo tauri signer generate -w "$HOME\.tauri\xsecure-updater.key"

# Option B: Node CLI (without modifying ui/desktop/package.json)
npx @tauri-apps/cli@2 signer generate -w "$HOME\.tauri\xsecure-updater.key"
```

This creates two files:
- `$HOME\.tauri\xsecure-updater.key` — **Private key** (keep secret; store an encrypted backup in a password manager; **never** commit it to git).
- `$HOME\.tauri\xsecure-updater.key.pub` — **Public key** (safe to commit into `tauri.conf.json`).

Choose a strong password when prompted (or pass `--ci` only if you intentionally want a passwordless key).

## 2. Configure GitHub Actions Secrets

In the GitHub repository, open **Settings → Secrets and variables → Actions → New repository secret** and add:

| Secret Name | Value |
|---|---|
| `TAURI_SIGNING_PRIVATE_KEY` | Full contents of `xsecure-updater.key` (base64 minisign secret key text). |
| `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | Password entered when generating `xsecure-updater.key` (omit if none). |

When `TAURI_SIGNING_PRIVATE_KEY` is present, `.github/workflows/release.yml` automatically installs `tauri-cli`, signs `xsecure-<version>-win-x64.msi`, emits `xsecure-<version>-win-x64.msi.sig`, and generates `latest-beta.json` (plus `latest.json` on stable releases).

If `TAURI_SIGNING_PRIVATE_KEY` is **not** set, packaging still succeeds without updater manifests, and `xsecure-ui` gracefully skips automatic updates.

## 3. Embed the Public Key in `tauri.conf.json`

Copy the entire contents of `xsecure-updater.key.pub` (single-line base64 string) into [`ui/desktop/src-tauri/tauri.conf.json`](../ui/desktop/src-tauri/tauri.conf.json):

```json
{
  "plugins": {
    "updater": {
      "pubkey": "<contents of xsecure-updater.key.pub>",
      "endpoints": [
        "https://github.com/Ali-Fani/xsecure/releases/latest/download/latest.json"
      ]
    }
  }
}
```

Until `PLACEHOLDER_TAURI_SIGNING_PUBLIC_KEY` is replaced with the real public key, the desktop UI's updater wrapper (`ui/desktop/src-tauri/src/updater.rs`) refuses to check/install signed updates and reports that the public key is not configured.

## 4. Local Signing Test

To test signing and manifest generation locally before cutting a release:

```powershell
$env:TAURI_SIGNING_PRIVATE_KEY = Get-Content "$HOME\.tauri\xsecure-updater.key" -Raw
$env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = "<your-password>"

powershell -NoProfile -ExecutionPolicy Bypass -File scripts\package.ps1
```

Confirm `dist\` contains:
- `xsecure-<version>-win-x64.msi`
- `xsecure-<version>-win-x64.msi.sig`
- `latest-beta.json` (and `latest.json` when `<version>` has no pre-release suffix)
- `SHA256SUMS.txt` covering all artifacts above

Verify the JSON manifest structure matches what `tauri-plugin-updater` v2 expects:

```json
{
  "version": "0.2.0",
  "notes": "xsecure v0.2.0",
  "pub_date": "2026-12-18T20:30:00Z",
  "platforms": {
    "windows-x86_64": {
      "signature": "<base64 minisign signature>",
      "url": "https://github.com/Ali-Fani/xsecure/releases/download/v0.2.0/xsecure-0.2.0-win-x64.msi"
    }
  }
}
```

## 5. Key Rotation

Because existing installations verify updates strictly against the embedded `pubkey`:
1. Generate a new keypair.
2. Ship a transitional release built with the **new** `pubkey` in `tauri.conf.json`, but signed with the **old** private key.
3. Update `TAURI_SIGNING_PRIVATE_KEY` (and password) in GitHub Actions to the **new** key for all subsequent releases.
4. Keep the old key archived only until users have moved past the transitional release.
