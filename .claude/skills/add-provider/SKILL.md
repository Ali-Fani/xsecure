---
name: add-provider
description: Add a new provider to xsecure - a protocol, a sidecar engine (helper program), or a source of servers/identities such as WARP, VPN Gate, Aether or DNSTT - or change how an existing one parses, builds, starts or appears in the UI.
---

# Adding a provider

Read `docs/architecture.md` ("The provider layer") first. For two-hop use, also follow the
`add-chain-protocol` skill.

## 1. Pick what you need

| Need | Build |
|---|---|
| A new kind of server that sing-box speaks | a protocol driver (A) |
| A new kind of server that needs a helper program | a driver (A) and an engine (B) |
| Servers or accounts fetched from somewhere, using a protocol we have (WARP, VPN Gate) | a source (C) only |
| Both (Aether) | A, B and C |

Before writing code: read the upstream project's docs and licence, and prove with the real binary
that the engine does what you need (listens on loopback, ready signal, UDP, whether all its traffic
can be bound or proxied). Licence rules are in `AGENTS.md`; never copy AGPL code. New crates,
packages or `Cargo.lock` changes need the owner's approval.

## A. Protocol driver (`crates/xsecure-core`)

1. `src/profile.rs`: add the `Protocol` variant. It is the stored format: additive fields only,
   optional ones with `serde(default)`, and never rename.
2. `src/protocols/<name>.rs`: implement `Driver`. Answer every `Facts` field from evidence; a wrong
   `logs_in_on_start: false` makes Auto log in to every such server.
3. `src/protocols/mod.rs`: add the `Registry` field, `match` arm and `REGISTRY` entry, and the
   driver to `ALL` (without it, its links are not recognised). Remove its `Reserved` name if any.
4. A file format to import goes in `src/links/`; a sidecar config builder in `src/sidecar/`.
5. Check the places that name protocols outside the drivers: `is_info_banner_profile` and
   `is_buildable_singbox` in `ipc_server.rs`, `kernel_tunnel.rs`, and `grep -rn "Protocol::" crates/*/src`.
6. `check_edit` must round-trip through `export` and `parse`, or editing the server fails.

## B. Sidecar engine

1. `xsecure-core/src/protocol.rs`: add the `SidecarKind`; the compiler then asks for its
   `engine_name` arm in `profile.rs`.
2. `xsecure-service/src/engines/<name>.rs`: implement `SidecarEngine` and add the arm in
   `engines::engine`. `binaries` lists every program this server starts and nothing more. Server
   values go into config `files`, never into `args`. Give the loopback port random credentials when
   the program supports them; if it cannot, ask the owner.
3. `Readiness::Port` only when an open port proves a working tunnel. Otherwise match a log line and
   still test with real traffic. Never log raw output.
4. `engines/versions.toml`: pin version and SHA-256. Fetch or build it in
   `scripts/fetch-engines.ps1` or `scripts/build-local-engines.ps1`. `package.ps1` ships every exe
   in `engines/bin`.
5. `licenses/THIRD-PARTY-NOTICES.md`: add it, with a source offer for GPL programs.
6. Add its cases to the tests at the bottom of `engines/mod.rs`.

## C. Source

1. `xsecure-ipc/src/providers/<id>.rs`: fill `Action` and `State`. `Action` never derives `Debug`.
   `State` says a secret exists, never its value. For a new id also extend `ProviderId` (and `ALL`),
   `ProviderAction` and `ProviderState` in `providers/mod.rs`.
2. `xsecure-service/src/sources/<id>.rs`: implement `Source`, set `AVAILABLE = true`. For a new id
   add the arms in `sources/mod.rs` (`list`, `status`, `start`, `run_due`).
3. Work only through `SourceCx`: `update` for data, `put_server`/`remove_server` with a stable key
   (the id is kept), `fetch` for HTTPS to a constant host. `check_cancelled` before anything that
   cannot be undone. Errors are fixed texts (`SourceError::Refused`).
4. `due` returns `None` unless the user turned automatic refresh on. Nothing contacts a provider
   before the user asks.
5. Register nothing in the browser native host: `providers.*` stays off its allowlist.
6. Keep in mind: provider servers cannot be viewed or exported, one provider owns at most 50
   (`MAX_PROVIDER_SERVERS`), and data is capped at 256 KiB.

## D. UI (`ui/desktop/src`)

- `providers/<id>/index.ts(x)`: a `ProviderUi` with `addServer`, `profileFields` and/or
  `settingsTab`; add it to `PROVIDERS` and `ProviderId` in `providers/`.
- Strings in English and Persian, listed in `providerStrings` (`providers/strings.ts`).
- Source screens call the `ipc_providers_*` commands in `src-tauri`; add the typed wrappers in
  `lib/ipc.ts` and a mock in `lib/ipc-mock.ts`.
- MIT SPDX header. No GPL code in `ui/`.

## E. Prove it

1. Tests first: parse/export round trip, the built config, `sing-box check`, and for a sidecar or
   chain an end-to-end test with traffic observed.
2. Put a new protocol's expected links and configs as literals in a test module in its own driver
   file (see `pinned_tests` in `protocols/simple.rs`), and add its row to
   `registry_names_and_schemes` in `protocols/tests.rs`. `protocols/expected.json` and the fixtures
   in `tests/golden/` are the frozen record of the port: a new fixture there has no recorded result
   and fails, and a changed result for an old protocol is a behaviour change, not a file to update.
3. IPC changed: `UPDATE_SCHEMA=1 cargo test -p xsecure-ipc --locked`.
4. ```sh
   XSECURE_SINGBOX=<abs>/engines/bin/sing-box.exe XSECURE_ENGINE_DIR=<abs>/engines/bin XSECURE_E2E=1 \
     cargo nextest run --workspace --locked --no-fail-fast
   cargo clippy --workspace --all-targets --locked -- -D warnings
   cargo test --manifest-path ui/desktop/src-tauri/Cargo.toml --locked
   cd ui/desktop && npm run typecheck && npm test && npm run build
   ```
5. Report what was proven with traffic and what is config only. Ask before contacting a real
   provider with the user's address or account.
6. Update `docs/features.md`, `docs/architecture.md`, `CHANGELOG.md`, and bump versions
   (`AGENTS.md` rule 3).
