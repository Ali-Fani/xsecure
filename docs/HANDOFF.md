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

## Decisions

Still open:
1. **Pipe authorization** (`docs/todo-decisions.md`): console-session user only, first client to greet, or accept the risk. Owner will decide later. Blocks T1.

Decided and IMPLEMENTED (2026-12-04; clippy clean, workspace tests pass with the real engine, uncommitted). The text below is the original instruction, kept for context; see "Follow-ups from this work" after item 5:
2. **LAN/private IPs: user rules win.** Today the config has a fixed first rule `ip_is_private -> direct` (`crates/xsecure-core/src/singbox/mod.rs:384`) before all user rules, so a listed private CIDR (for example `10.0.0.0/8` in Include mode) is ignored, and `match_host` disagrees with the config. Do: move that rule after the user rules (private IPs not matched by any user rule still go direct; keep the sidecar-binary direct rule and the proxy-server direct rules first), then make `match_host` mirror the new order (a LAN IP matches user rules first, otherwise `direct`). Update the golden files in `crates/xsecure-core/tests/golden/`, the assertions in `tests/split_match.rs` (`ip_cidr_table_in_exclude_mode`, `invalid_cidr_is_ignored...`) and `tests/split_rulesets.rs` rule-order tests, and un-ignore `lan_ip_is_direct_in_exclude_mode`. Check against real sing-box with `XSECURE_SINGBOX` and confirm sing-box 1.14.4's exact `ip_is_private` set. Update ADR 0005 and `docs/features.md` if they describe the old order. Watch the DNS rules (`mod.rs` ~:498-517), which may need the same ordering.
3. **Leading-dot `Exact` entries: reject in validation.** Return a clear `BuildError` for an `Exact` domain starting with `.` in `validate_split` / `collect` (`singbox/mod.rs`), mirror it in the service's `validate_routing`, add a test, and un-ignore or replace `exact_with_leading_dot_matches_plain_host` (it should now assert the rejection).
4. **Regex rules: add the `regex` crate.** Compile regexes at validation (reject invalid ones with a clear error), evaluate them in `match_host` (so the "unknown" result for regex-only matches goes away), and replace `known_gap_invalid_regex_is_accepted` with rejection tests. Needs your Cargo.lock change (approved by this decision): the `regex` crate is MIT OR Apache-2.0, allowed by `deny.toml`; confirm with `cargo deny check licenses`. Check that sing-box's `domain_regex` (Go RE2) accepts what Rust's `regex` accepts; both are RE2-style but verify unsupported syntax such as look-around is rejected consistently.
5. **Extension permissions: keep required, update docs.** Edit ADR 0009's "Permissions" bullet and `extensions/browser/README.md` so `webRequest`, `<all_urls>` (host permission) and, on Chrome, `proxy` are listed as install-time permissions, and note the reason (`<all_urls>` and `webRequest` observe the domains a tab loads for the related-domains feature). Do not change the manifests. Mention the broader install warning in the README.

Follow-ups from this work (open):
- **Private-IP order:** new route order is server-direct rules, user rules, geo rule-sets, then `ip_is_private -> direct`, then the final UDP reject, then `final`. DNS rules were not affected. `match_host` mirrors it, including returning "unknown" for a private IP when geo lists are set (geo rule-sets sit before the private rule). Seven golden files only moved the private rule. sing-box's exact `ip_is_private` set is NOT verified (assumed Go `IsPrivate` + loopback + link-local, 4in6 unmapped; 100.64/10 and 0.0.0.0/8 excluded); re-check on the next sing-box bump (`is_private_ip` in `split_tunnel.rs`). Only `sing-box check` ran, no live TUN traffic.
- **geoip `private` entry:** still dropped at build, so listing `private` in an Include list does NOT proxy LAN traffic. With "user rules win" that is a visible gap. Decide whether `private` should become an inline `ip_is_private` rule in the matched block.
- **Regex:** compiled on every `match_host` call (`shortcut:` comment in `split_tunnel.rs`); fine for a few rules. sing-box (Go RE2) and Rust `regex` differ in edge cases; only look-around was checked. `cargo deny check licenses` was not run (cargo-deny not installed); `aho-corasick` is `Unlicense OR MIT`, confirm in CI.
- **Extension docs now say permissions are required; code still has leftovers:** `popup.js:777` and `:1003` request `webRequest` at runtime (resolves immediately), `background.js:888` gates on `hasPermission("webRequest")` (dead check), ADR still lists `webNavigation` for the v1.x blocked-site hint but no manifest declares it, and `tests/split-tunnel-e2e.test.mjs:15` grants a permission set without `proxy`.
- Docs edited by this work: `docs/adr/0005-split-tunneling-model.md`, `docs/adr/0009-browser-extension.md`, `extensions/browser/README.md`.

## Remaining work

- **T1** Pipe authorization (decision 1). Files: `ipc_server.rs` (`serve_conn`, `dispatch`), `winsec.rs`, `crates/xsecure-service/Cargo.toml`.
- **Fixed in the review-follow-up pass (uncommitted until the next commit; verified: clippy clean, workspace tests pass, Debug build 0 warnings, smoke-pages ok, Go and 23 extension tests pass):** pipe write watchdog (cancels a write blocked over 15 s, no idle read timeout on purpose); `set_settings` saves before touching the kill switch (and rolls the save back if disabling fails, untested); `disconnect` sets a status warning when the kill-switch removal fails; `last_profile_id` validated; per-session stop flag closes the watcher respawn race (`spawn_unless_stopped`); subscription refresh keeps ids of unchanged profiles (match on server, port, full protocol params, name ignored); UI pipe-owner check now requires the trusted install path (`ServiceControl.IsTrustedServicePath`); AmneziaWG UDP relay pins the client ip:port, shutdown closes open connections, empty SOCKS credentials rejected; extension no longer requests or gates on `webRequest`.
- **Still open from the review:**
  - Pipe: engine stdout and failure `detail` reach every pipe client (depends on the pipe-authorization decision). The watchdog is only unit-tested on its timing decision; test it live with a client that never reads. A rare race can make the cancel hit the next write and drop that connection.
  - UI pipe-owner check does not compare against the registered service's SCM `ImagePath` (a service registered from a user-writable folder is not caught; needs a `QueryServiceConfigW` P/Invoke).
  - A hard crash of the UI still leaves the proxy set until relaunch; the service could restore it.
  - AmneziaWG: UDP source pinning is still first-datagram-wins when the client sends `0.0.0.0:0` in ASSOCIATE (a local process can race it); check what the clients that use this SOCKS port send. Passwords over 255 bytes cannot be encoded in RFC 1929 and are not rejected. Default DNS not wired (core cannot depend on `xsecure-ipc`; the service must pass it in); hostnames in a `DNS =` line are only rejected when the helper starts. The tunnel path (netstack) and shutdown of UDP associations are untested.
  - Tor lyrebird path is unquoted under `C:\Program Files` (unconfirmed, deliberately not changed: wrong quoting could break working bridges); `fetch-engines.ps1` trusts the `.sha256` sidecar; `cargo-deny` has no `[bans]` or `[sources]`.
  - Monitor holds `connect_op` per tick (connect/disconnect can wait up to about 5 s); IKEv2 status check runs under `inner`.
  - Small XAML English left: ProfilesPage "Import" heading, sort items and some accessibility names; `SettingsPage` service text starts empty.
  - `OpenVPN` management password untested with a real `openvpn.exe`; no `[openvpn] exe_sha256` pin exists.
  - Extension: if `addListener` throws partway in `attachWebRequestListenerIfPermitted`, listeners already added stay attached and a retry could add them twice; the function name still says "IfPermitted"; ADR 0009 still lists `webNavigation` for the v1.x blocked-site hint although no manifest declares it.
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
