# ADR 0003: Rust core plus a privileged service, UI talks over local IPC

- Status: Accepted
- Date: 2026-11-20

## Context

Creating a TUN adapter and changing routes needs admin or root. Running the whole UI elevated is bad UX (a UAC prompt on every launch) and bad security. We also want one implementation of the logic, shared across desktop platforms and tools (originally per [ADR 0004](0004-native-ui-per-platform.md); superseded for v0.2+ by the Tauri v2 + hybrid service architecture in [ADR 0011](0011-tauri-desktop-ui-and-hybrid-service.md)).

## Decision

All logic lives in Rust:

| Crate | Role |
|---|---|
| `xsecure-core` | Library with no OS calls: profile model, share-link and subscription parsing, split-tunnel rule model, sing-box and sidecar config generation, route and app-rule plans for OpenVPN/IKEv2, engine selection. Fully unit tested. |
| `xsecure-service` | Privileged daemon. It owns state on disk and starts and stops the engines. It drives OpenVPN, RAS IKEv2, the route table, the WFP kill switch and the split-tunnel drivers ([ADR 0006](0006-interface-tunnels.md)). It downloads subscriptions and rule-sets, and serves IPC. Windows: a Windows service running as LocalSystem. Later: a launchd daemon on macOS and a systemd unit on Linux. |
| `xsecure-ipc` | Pure IPC message types and split-tunnel wire DTOs (serde, dual-licensed `MIT OR GPL-2.0-or-later`, no `xsecure-core` dependency), shared by the service and every Rust client. |
| `xsecure-client` | Shared cross-platform IPC transport, `hello` handshake, and pipe-server identity verification (`MIT OR GPL-2.0-or-later`), used by `xsecure-ui`, `xsecure-cli`, and `xsecure-native-host` ([ADR 0011](0011-tauri-desktop-ui-and-hybrid-service.md)). |

The UIs contain no business logic. They send requests and render state.

### IPC

- **Transport:** a Windows named pipe `\\.\pipe\xsecure` (or `\\.\pipe\xsecure-user-<pid>` in optional `--user-mode` per [ADR 0011](0011-tauri-desktop-ui-and-hybrid-service.md)). Later, a Unix socket on macOS and Linux.
- **Protocol:** newline-delimited JSON. Each request carries `id`, `method` and `params`; responses echo the `id`; the service also pushes events (`state`, `traffic`, `log`).
- **Versioning:** a protocol version is exchanged on connect. The service refuses clients with a different major version.
- Rust clients (Tauri v2 UI, CLI, native-host) use `xsecure-ipc` and `xsecure-client` directly; the legacy WinUI 3 C# client mirrors the exported JSON schema (`docs/ipc-schema.json`), which is checked in CI.

### Security rules (trust boundary = the pipe)

- **Pipe ACL:** SYSTEM, Administrators and interactive users only. No network or anonymous access, and remote pipe clients are rejected (`PIPE_REJECT_REMOTE_CLIENTS`). The first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE` (anti-squatting).
  - Interactive users get mask `0x12018b`: read and write data, read attributes and EA, write attributes, READ_CONTROL, SYNCHRONIZE. They do **not** get `FILE_APPEND_DATA`, which is also `FILE_CREATE_PIPE_INSTANCE`. Otherwise any user could add instances and impersonate the service.
  - Clients, including the C# UI, must therefore open the pipe with exactly `FILE_READ_DATA | FILE_WRITE_DATA`, not `GENERIC_READ | GENERIC_WRITE`.
- **The service never accepts paths, binaries or raw engine config from the client to open, write or execute.** It generates engine config itself from validated profile data.
  - **Exception: app-rule exe paths** (split tunneling) are accepted as **match data only**. They're normalised, must be absolute local paths, and are only ever compared with process image paths. The service never opens, reads or runs them. Icons for the app picker are loaded by the UI, not the service.
  - Raw sing-box/Xray JSON import is parsed into our model, or else stored as a profile but passed through an allowlist. This blocks fields such as `log.output`, `cache_file.path` and `experimental.*`, which would otherwise allow arbitrary file writes as SYSTEM.
- Engine binaries are loaded only from the install directory, and their SHA-256 is checked against the pinned value before every start.
- `clash_api` is bound to loopback with a random secret, and that secret is never sent to the UI.
- **State storage:** `%ProgramData%\xsecure\`, ACL'd to SYSTEM and Administrators. Subscription URLs and credentials are encrypted at rest with DPAPI (machine scope).

## Consequences

- No UAC prompts after install. The installer registers the service once.
- One tested implementation serves every platform. Each new OS only needs a service-host shim, packaging and a UI.
- The IPC surface is a security boundary and must be fuzzed and reviewed. Any feature that "just passes a path through" is rejected by design.
