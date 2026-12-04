# Handoff: review fixes and split-tunnel tests (updated 2026-12-04)

State: nothing is committed. All changes are in the working tree on `main`.

Verified this session (run by the main session, not only by agents):
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: clean.
- `cargo test --workspace --locked` with `XSECURE_SINGBOX` and `XSECURE_E2E=1`: all pass (elevated tests skip in a normal terminal; kill switch and TUN were NOT exercised).
- WinUI Debug and Release builds: 0 warnings, 0 errors. `--smoke-pages`: ok for all six pages.
- Extension tests (23) and `go vet` / `go test` for `helpers/xsecure-awg`: pass.
- Versions bumped: service 0.1.4, ui 0.1.3, extension 0.1.5 (`bump-version.ps1 -Check` passes, `cargo check --locked` accepts the lock).

Not verified: the new CI jobs on GitHub runners; anything needing elevation or a real OpenVPN/IKEv2/Tor/Psiphon session; UI behavior by eye (all UI edits by agents are only build- and smoke-tested).

## Done (uncommitted; review `git diff` per file, many files were already modified before this work started, including `Cargo.lock`)

| Area | Change |
| --- | --- |
| Subscriptions SSRF | More blocked ranges, IP literals checked, guard also with a proxy. DNS rebinding NOT fixed (`shortcut:` comment) |
| OpenVPN | Directive allowlist, exe hash check when `[openvpn] exe_sha256` exists (no pin yet), management password file |
| Native host | Firefox ID from `args[2]`; dev bypass debug-only; oversized outbound frame no longer kills the writer; parse-error id is now `9007199254740991` |
| AmneziaWG DNS | `dns` in Go helper and Rust config (`.conf` `DNS =`, `awg://` `dns`) |
| UI service path | Parent-dir walk for the service exe is `#if DEBUG` only |
| Live rule-set write | `write_json_live`: temp + rename, 10 tries 20 ms apart, in-place fallback. Real sing-box 1.14.4 reloads in about 0.17 s |
| `match_host` | geoip `private` not reported; strict CIDR prefix; fewer allocations (8.6 s debug / 434 ms release for 1000 lookups vs 10k domains + 10k CIDRs) |
| Kernel tunnels (T8) | `connect`/restart/disconnect stop all three session kinds; monitor detects dead OpenVPN/IKEv2 child; monitor takes `connect_op` and checks a generation so it cannot re-enable the kill switch after a disconnect |
| Robustness | `state.bin.bak` + quarantine on corrupt load, `MAX_PROFILES = 10_000` (store.rs); `lock_or_recover` for poisoned mutexes (ipc_server.rs, supervisor.rs); secrets in `run\` removed on stop, on errors, at connect and at service start (`remove_run_secrets`) |
| UI | Proxy restored on ProcessExit and WM_ENDSESSION; single-instance mutex; ServiceClient hardening (dispatch try/catch, hello and write timeouts, 5 min for connect/refresh/import, pipe-owner check by exe name); `DialogGuard` on all dialogs; Settings load counter; Home uses last profile and mode; theme persisted; RTL for tray, dialogs and title bar; tray errors shown; PAC/auto-detect cleared while proxy is applied; SplitPage unsaved-edit and failed-save fixes; bare path becomes a Path match; most hardcoded English moved to `Strings` (en + fa, Persian not reviewed by a native speaker) |
| Extension | Firefox proxy value shape, errors surfaced, WebRTC policy by mode |
| Tests and CI | split-tunnel tests (`split_match.rs` 19, `split_rulesets.rs` 12, `split_perf.rs` 4, service-side), `SKIP:` lines and `XSECURE_REQUIRE_E2E=1` in the rust CI job, new CI jobs, `gomod` dependabot |
| Docs | `SECURITY.md`, `docs/testing.md`, `docs/todo-protocols.md`, `docs/todo-decisions.md`, this file |

## Decisions waiting on you

1. **Pipe authorization** (`docs/todo-decisions.md`): console-session user only, first client to greet, or accept the risk. Blocks T1.
2. **LAN/private IPs in `match_host`.** The built config sends private IPs direct before any user rule (`singbox/mod.rs:384`, `ip_is_private`); `match_host`, which feeds `routing.match` and the extension's "which rule matched" indicator, reports `proxy`. Making it mirror the config breaks two non-ignored assertions in `tests/split_match.rs` (`ip_cidr_table_in_exclude_mode`, `invalid_cidr_is_ignored...`). Decide: change those tests, or the config. Also confirm sing-box 1.14.4's exact `ip_is_private` set. Test `lan_ip_is_direct_in_exclude_mode` is `#[ignore]`d.
3. **`Exact(".example.com")`** is emitted verbatim and sing-box never matches it. Normalize the dot in the config builder (and `match_host`), or reject it in validation. Test `exact_with_leading_dot_matches_plain_host` is `#[ignore]`d.
4. **Regex rules** are never compiled or matched; an invalid regex fails inside sing-box. Needs a `regex` crate (changes `Cargo.lock`, needs your approval). Pinned by `known_gap_invalid_regex_is_accepted`.
5. **Extension permissions.** ADR 0009 says `webRequest`, `<all_urls>` (and `proxy` on Chrome) are optional; both manifests require them (uncommitted diff). Either restore them as optional or update the ADR and README. Manifests were left untouched.

## Remaining work

- **T1** Pipe authorization (decision 1). Files: `ipc_server.rs` (`serve_conn`, `dispatch`), `winsec.rs`, `crates/xsecure-service/Cargo.toml`.
- **Review follow-ups not done:**
  - Pipe: idle timeout and bounded writes (DoS); engine stdout and failure `detail` reach every pipe client.
  - Pipe-owner check in the UI is by exe name only; a fake `xsecure-service.exe` passes while the service is stopped. Use the install path.
  - A hard crash of the UI still leaves the proxy set until relaunch; the service could restore it.
  - AmneziaWG: UDP relay checks only the source IP; shutdown can hang on open connections; empty SOCKS credentials allowed; default DNS not wired (core cannot depend on `xsecure-ipc`; the service must pass it in); hostnames in a `DNS =` line are only rejected when the helper starts.
  - `disconnect` and `set_settings` ordering (kill switch removed before save); profile ids change on subscription refresh while connected.
  - Tor lyrebird path is unquoted under `C:\Program Files` (unconfirmed); `fetch-engines.ps1` trusts the `.sha256` sidecar; `cargo-deny` has no `[bans]` or `[sources]`.
  - Monitor now holds `connect_op` per tick (connect/disconnect can wait up to about 5 s); IKEv2 status check runs under `inner`.
  - Small XAML English left: ProfilesPage "Import" heading, sort items and some accessibility names; `SettingsPage` service text starts empty.
  - `OpenVPN` management password untested with a real `openvpn.exe`; no `[openvpn] exe_sha256` pin exists.
  - Late-restart race in the sing-box watcher (old watcher can start sing-box with the new `config.json`); predates this work.
- **Check by eye in the app:** status dots after a theme toggle (built-in brushes may not resolve per theme), RTL caption-button padding, Logs auto-scroll, the subscription rows on language switch, the Persian strings.
- **Run elevated:** the suite once as Administrator (kill switch, TUN, `store::secure_dir_*`), see `docs/testing.md`.
- **Deferred protocol work:** `docs/todo-protocols.md` (DNS tunnels, chaining, JSON import).
- **Missing UX:** connect/edit from a server row, ping after import, subscription auto-update interval, kill-switch warning, `vless://` URI handler, profile backup, update check, diagnostics bundle.
- **Docs still to write:** threat model, IPC protocol, `CONTRIBUTING.md`, ADRs for engine pinning and the kill-switch fail-closed behavior.
- **match_host speed:** still linear; a precompiled matcher is the next step. Live update floor is the fixed 150 ms sleep plus the clash call under the `inner` lock.

## Finish checklist (re-run before committing)

```powershell
cargo clippy --workspace --all-targets --locked -- -D warnings
$env:XSECURE_SINGBOX="$PWD\engines\bin\sing-box.exe"; $env:XSECURE_E2E="1"
cargo test --workspace --locked
dotnet build ui\windows\Xsecure.App\Xsecure.App.csproj -p:Platform=x64 -c Release
node --test (Get-ChildItem extensions\browser\tests\*.test.mjs | ForEach-Object FullName)
```

Bump versions again (`scripts\bump-version.ps1`) only for further runtime changes after these bumps.
