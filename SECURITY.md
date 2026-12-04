# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Report it privately through GitHub: <https://github.com/Ali-Fani/xsecure/security/advisories/new> (Security tab, "Report a vulnerability"). If that option is not available, open an issue that says only "security report, please contact me" with no details, and the maintainer will arrange a private channel.

Include the version (`versions.toml` has the service, UI and extension versions), steps to reproduce, and what an attacker gains. Logs may hold hostnames, so remove secrets before attaching them.

This is a young project with no fixed response times. Reports are handled as the maintainer's time allows.

## What is in scope

- `xsecure-service`, which runs as LocalSystem and owns the kill switch, the engines and the profile store
- the named pipe `\\.\pipe\xsecure` and anything that can call it (WinUI app, CLI, native host)
- the browser extension and `xsecure-native-host`
- the `xsecure-awg` helper and the engine download and pin scripts
- parsing of share links, `.ovpn` and `.conf` files, and subscription content (all untrusted input)

Out of scope: vulnerabilities in the third-party engines themselves (sing-box, xray, tor, psiphon, openconnect, openvpn). Report those upstream. We do track their pinned versions in `engines/versions.toml`.

## Trust model in short

- The service is the only privileged component. The UI, CLI and extension are unprivileged and talk to it over the pipe only. There is no TCP listener for IPC.
- The pipe is open to interactive users, so any local user can currently call every method, including `profiles.export` and `settings.set`. This is a known open decision: see [docs/todo-decisions.md](docs/todo-decisions.md).
- The browser extension reaches the service only through the native host, which allows a fixed set of methods and checks the caller's extension ID.
- Imported links, config files and subscription bodies are untrusted. Profile strings must never reach engine command lines or file paths.
- Secrets (passwords, UUIDs, private keys, subscription URLs, the clash API secret) must not appear in `profiles.list`, `subscriptions.list`, `status`, logs or error strings.
- Engines only ship pinned by SHA-256 and are never downloaded at runtime by the app.
- The kill switch fails closed: after a crash it stays on until the service runs again or `xsecure-service --cleanup-killswitch` is run elevated.

## Rules that protect users

The non-negotiable rules for contributors are in [AGENTS.md](AGENTS.md) (licensing, IPC security, versioning).
