# Open decisions

## Pipe authorization: who may call `profiles.export` and `settings.set`

Status: undecided (2026-12-03). No code changed.

Problem: the pipe `\\.\pipe\xsecure` DACL grants interactive users (`IU`) read/write (`crates/xsecure-service/src/ipc_server.rs:50`). Any local or RDP user can call `profiles.export` (returns credentials, `:966`) and `settings.set` (can turn off the kill switch, `:1109`). The browser native host already denies both methods, so the remaining exposure is other user sessions on the same machine.

Why it is not a quick fix:
- Admin-only gating breaks the product: the unelevated WinUI app (`ProfilesPage.xaml.cs:614,636`, `SettingsPage.xaml.cs:320`), the CLI (`xsecure-cli/src/main.rs`) and the e2e tests call both as a normal user.
- The service is machine-wide LocalSystem with a machine-wide store. Nothing records a session owner.
- `winsec.rs` has only `Sd::from_sddl`; no impersonation or token helpers exist.

Options:
1. Console-session user only: capture the client identity once per connection in `serve_conn` (`ImpersonateNamedPipeClient`, `OpenThreadToken`, `GetTokenInformation`, `RevertToSelf`), pass it into `dispatch`, gate both methods. Rejects RDP users' UI, which fits the threat. About 1 hour plus tests; needs new `windows-sys` features in `crates/xsecure-service/Cargo.toml`.
2. First client to greet: simpler, but whoever connects first wins.
3. Accept the risk and document it.

Blocked behind this: the kernel-tunnel lifecycle and monitor-race fix (plan task T8) edits the same file (`ipc_server.rs`); it can run once this is settled or in a separate pass.
