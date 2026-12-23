# 1B · Engines, sources and provider IPC (Sonnet)

Base: the commit that adds this file. The compiled contract is in `service/engines/mod.rs`, `service/sources/` and `xsecure-ipc/src/providers/`; its doc comments are part of this brief. Move the four engines behind the engine trait, connect the sources to the service, add the four `providers.*` methods. **Users see no change:** every source is a reserved stub that answers "not available".

`S/` = `crates/xsecure-service/src/`, `I/` = `crates/xsecure-ipc/src/`, `T/` = `ui/desktop/src-tauri/src/`. Line numbers are from this base.

## Owned files

- `S/engines/**`, `S/sources/**`, `S/{sidecar,subscriptions,store,ipc_server}.rs`
- `I/lib.rs`, `I/providers/**`, `docs/ipc-schema.json` (generated)
- `T/{main,daemon,ipc_bridge}.rs`
- `crates/xsecure-service/tests/{store,ipc_e2e}.rs` and `crates/xsecure-native-host/tests/allowlist.rs` (add tests; never weaken one)

Everything else is read-only. In particular `crates/xsecure-core/**` (1A, then 2A–2D), `S/supervisor.rs` (2D, later 3S), `S/quality.rs`, `ui/desktop/src/**` (1C), versions, lockfiles, `CHANGELOG.md`, `README.md`, `AGENTS.md`. No new crates. The core driver registry is `pub(crate)`: do not try to use it; keep calling `Profile::engine()` and friends.

## 1. Engines

Today: trait `Sidecar` with four implementations (`S/sidecar.rs:53–61`, `:136–289`), program paths listed a second time (`:110–126`), readiness as one enum case per engine (`:32–39`, `:390–402`), dispatch at `:425–430`.

1. Add `S/engines/{xray,tor,psiphon,amneziawg}.rs`, each with one unit struct implementing `SidecarEngine`. Add to `engines/mod.rs`:
   ```rust
   pub(crate) fn engine(kind: SidecarKind) -> &'static dyn SidecarEngine // exhaustive match, no `_`
   ```
   Remove its `#![allow(dead_code)]`.
2. Values, copied exactly:

   | Engine | label | binaries (`file`, `pin_table`, `pin_key`) | args | ready | timeout | endpoint |
   |---|---|---|---|---|---|---|
   | Xray | `xray` | `xray.exe`, `xray`, `exe_sha256` | `run -c <dir>\xray.json` | `Port` | 15 s | password, udp |
   | Tor | `tor` | `tor.exe`, `tor`, `exe_sha256`; then if needed `lyrebird.exe`, `tor`, `lyrebird_sha256`; then if needed `conjure-client.exe`, `tor`, `conjure-client_sha256` | `-f <dir>\torrc` | line contains `Bootstrapped 100%` | 60 s | open, no udp |
   | Psiphon | `psiphon` | `psiphon-tunnel-core.exe`, `psiphon-tunnel-core`, `exe_sha256` | `-config <dir>\psiphon.json` | `psiphon_notice_ready` | 60 s | open, no udp |
   | AmneziaWG | `xsecure-awg` | `xsecure-awg.exe`, `xsecure-awg`, `exe_sha256` | `-config <dir>\awg.json` | `Port` | 15 s | password, udp |

   Move `is_conjure_bridge`, `tor_needs_*`, `PSIPHON_NETWORK_FILE`, `psiphon_notice_ready` (with its test) into their engine's file. `random_socks_creds` moves to `engines/mod.rs` as `pub(crate)`; the Xray hub uses it too. Tor's data folder stays `<dir>\data`.
3. In `sidecar.rs`:
   - `RunningSidecar::start` keeps its signature. Order: create the folder, open and verify every binary, `prepare`, launch. That is today's order, so errors stay the same and a failed start leaves no folder.
   - Verify with `open_verified_exe_with(path, pin, file)`. A missing pin is `"<file> is not bundled or pinned yet"` for every engine. All pins exist, so nobody sees this text change.
   - `sidecar_binary_paths` keeps its signature (used at `S/ipc_server.rs:547`, `:562`) and maps `engine(kind).binaries(profile)`.
   - `SidecarSpec` stays as the input of `launch`, becomes `pub(crate)`, and uses `engines::Readiness`. Delete the `Sidecar` trait, its structs and the old `Readiness`.
   - `is_ready` handles two cases: `Port`, and `LogThenPort(f)` = any kept line matches, then the port answers.
   - Leave `start_xray_hub`, `xray_accepts`, `respawn`, the redactor, job objects and `RunFolder` alone apart from the renamed types. The hub is not an engine method: only Xray has one.

## 2. Stored data (`S/store.rs`)

Add to `State` (`:128`), before the flattened `extra`:

```rust
#[serde(default, skip_serializing_if = "serde_json::Map::is_empty")]
providers: serde_json::Map<String, Value>,
```

One record per source: `{"warp": {"data": <the source's own>, "servers": {"main": "<profile id>"}}}`. Keep records as raw JSON and edit them in place, so unknown fields survive. Ownership lives here and **not** on `StoredProfile`: 0.2.9 already keeps unknown top-level fields through `extra`, but would drop a field inside a profile.

```rust
pub fn provider_data(&self, provider: &str) -> Option<&Value>
pub fn set_provider_data(&mut self, provider: &str, data: Value) -> io::Result<()>
/// The mapped profile, or None if the user removed it.
pub fn provider_server(&self, provider: &str, key: &str) -> Option<&StoredProfile>
/// Replaces in place and keeps the id, or adds with a new id and `group: None`.
pub fn put_provider_server(&mut self, provider: &str, key: &str, profile: Profile) -> io::Result<String>
/// Which provider owns this profile. Scans the `servers` of every record, readable `data` or not.
pub fn provider_of(&self, profile_id: &str) -> Option<&str>
```

- `put_provider_server`: `InvalidInput` when `key` is not 1–64 of `[a-z0-9._-]`, when the source already has 50 servers, or at `MAX_PROFILES`. A mapping to a removed profile counts as absent and gets a new id.
- If a record or its `servers` is not an object, writes return `InvalidData` and change nothing. Reads return `None`.
- `remove` (`:473`) also drops mappings to that id. It keeps `data`: removing the WARP server must not lose the identity.
- Everything goes through `mutate`, so a failed save restores the old state.
- `is_managed` stays about subscriptions only. `apply_refresh` and `remove_subscription` need no change.

## 3. HTTP for sources (`S/subscriptions.rs`)

```rust
pub(crate) fn send(request: &HttpRequest, proxy: Option<&str>) -> Result<HttpResponse, FetchError>
```

Split `fetch_once` (`:323`) into `open_request` (up to the status code) and `read_body` (the loop at `:376`), and share both. `fetch` must behave exactly as now, including not reading a body on a redirect or error status.

`send` differs from `fetch`:
- Reject a path that does not start with `/`, or has `#`, `\`, whitespace or control characters; then run `validate_url` on `https://<host><path>`. Without a proxy, also `verify_resolved_host`.
- Reject header values with control characters. Add headers with `WinHttpAddRequestHeaders`.
- Never follow redirects. Return every status with its body, capped at `max_bytes`.
- Also disable cookies and automatic authentication (`WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION`): the service runs as SYSTEM and must not offer machine credentials. Do not add these flags to `fetch`.

## 4. Connecting it (`S/ipc_server.rs`)

`sources/mod.rs` already has the whole runner: one action at a time per source, own thread, cancel, last error. Do not rewrite it. Remove its `#![allow(dead_code)]`; put `#[expect(dead_code)]` with a reason only on items that still have no caller (the context methods and `Verb` cases that only real sources will use).

1. `Shared` gets `sources: Arc<Jobs>`. `ServerHandle::stop` (`:230`) also calls `cancel_all`.
2. Host adapter, `#[derive(Clone)] struct Host(Arc<Shared>)`, implementing `SourceHost`:
   - `fetch`: the proxy is `inner.mixed_port`, exactly as in `refresh` (`:1172`). Release `inner` before sending. Map errors to `SourceError::Fetch`.
   - `put_server`: `links::validate_edit`; return the current id when the stored profile is already equal; else `save_server` below.
   - `remove_server`: `Ok` when not mapped, else `delete_server` below.
   - Storage errors go through `io_err`, then `SourceError::Host`. If `sh.stop` is set, writes return `Host("service is stopping")`.
3. Extract two helpers from the existing arms and use them in both places, keeping the lock order `connect_op`, then `inner`:
   ```rust
   /// `replaces`: the id whose settings change; None when a server is only added.
   fn save_server(sh: &Arc<Shared>, replaces: Option<&str>, profile: Profile,
       save: impl FnOnce(&mut Store, Profile) -> io::Result<String>) -> Result<String, String> // from :1724–1737
   fn delete_server(sh: &Arc<Shared>, id: &str) -> Result<bool, String>                       // from :1684–1694
   ```
   As today, a changed server restarts the connection only if it is the entry, or is mounted behind one.
4. `dispatch` (`:1645`):

   | Method | Params | Result |
   |---|---|---|
   | `providers.list` | `Empty` | `Vec<ProviderSummary>` from `sources::list` |
   | `providers.get` | `ProviderParams` | `ProviderStatus` from `sources::status` |
   | `providers.run` | `ProviderAction` | `null` once started, from `sources::start` |
   | `providers.cancel` | `ProviderParams` | `null`, also when nothing runs |

   `run` does not wait because the desktop bridge gives up after 60 s (`T/ipc_bridge.rs:99`). Clients poll `get` until `busy` is false, as with `quality.status`.
5. `profiles.get`, `profiles.export` and `profiles.update` (copies too) refuse a server with `provider_of(id).is_some()`: `"This server is managed by its provider and cannot be viewed, exported or edited"`. Otherwise a WARP key could be read back through them. Check it right after the id is validated. `profiles.remove`, `connect`, `chain.*` and tests of the server stay allowed.
6. `profile_summary` (`:1985`) takes `source: Option<&str>`. In `I/lib.rs`, `ProfileSummary` gets `source: Option<String>`, default, skipped when `None`. A string, so an older client can still read a list that names a newer provider.
7. `refresher` (`:1142`): in its one-second loop, call `sources::run_due` first after `REFRESH_FIRST`, then every 5 minutes. Subscriptions keep their own timing.

## 5. Schema and desktop bridge

- Add the four methods to `schema()` (`I/lib.rs:718`) after `chain.path`. Regenerate, never edit by hand:
  `$env:UPDATE_SCHEMA="1"; cargo test -p xsecure-ipc --locked; Remove-Item Env:UPDATE_SCHEMA`, then run the test again without it. The diff must show only the four methods and `ProfileSummary.source`. `PROTOCOL_VERSION` stays 1.
- `T/main.rs`: four commands beside `ipc_chain_path`, registered at `:868`: `ipc_providers_list()`, `ipc_providers_get(provider: String)`, `ipc_providers_run(action: Value)`, `ipc_providers_cancel(provider: String)`. `action` is the whole `ProviderAction` and is sent as the params.
- `T/daemon.rs:310`: a server with `source` counts as `managed` and is skipped. In `T/ipc_bridge.rs:394` say "server(s) managed by a subscription or provider stayed in user mode."
- The browser bridge uses an allow list (`crates/xsecure-native-host/src/lib.rs:32`). Do not add `providers.*`.

## Required tests

- **Engines:** for each kind, `binaries` has a pin in `EnginePins::embedded()`; paths equal today's for Xray, Psiphon, AmneziaWG and Tor (direct, obfs4, conjure, both). `prepare` on a temp folder matches the table (args, file names, password or not, udp, timeout), with a dummy network file for Psiphon. Keep every existing test in `sidecar.rs`.
- **Store:** record round trip on disk; empty `providers` is not written; put twice keeps the id; put after the user removed it gives a new id; removal drops the mapping but keeps `data`; unknown fields in a record survive a save; a malformed record blocks writes to that source only, and the other servers still load; key, count and total limits.
- **HTTP:** `open_request`/`read_body` against a loopback `TcpListener`: verb, headers, user agent and body arrive; 302 and 401 are returned and not followed; the size cap holds. `send` refuses bad paths and headers.
- **IPC (`ipc_e2e.rs`, no engine needed):** the list shows three unavailable sources; `get` and an unknown provider fail; `cancel` succeeds. For a state file with a provider-owned server: `profiles.list` shows `source`, and get, export, update and copy are refused with no key in the reply, while remove works.
- **Allow list:** all four `providers.*` are denied.
- **Desktop:** migration counts a server with `source` as managed.

Gate: `cargo build --locked`; `cargo clippy --workspace --all-targets --locked -- -D warnings`; `cargo test --workspace --locked` with `XSECURE_SINGBOX`, `XSECURE_ENGINE_DIR` and `XSECURE_E2E=1`; clippy and test with `--manifest-path ui/desktop/src-tauri/Cargo.toml`. No golden file changes.

## Must not change

Error texts, sidecar start order, the kill-switch program list, redaction, lock order, subscription refresh, existing methods and the stored form of a state without providers.

## Pitfalls

- A program listed in `binaries` but missing on disk stops the kill switch from turning on.
- Never call a `SourceHost` method while holding `inner` or `connect_op`: it takes them itself.
- Source errors reach clients and the log. Only `Host` may hold run-time text, and only text that `dispatch` would already return.
- `match action {}` in the stubs works because `Action` is empty. Leave the stubs alone.
- Source files are CRLF in a Windows checkout; do not turn a small edit into a whole-file diff.

## What the next packages may rely on

- **WARP and VPN Gate** change only `I/providers/<id>.rs`, `S/sources/<id>.rs`, their UI and tests, and set `AVAILABLE`. In `run`, save an identity before the step that depends on it, so a crash never loses a registered device. `due` must save the attempt time before fetching, or a failing server is asked every 5 minutes. VPN Gate keeps its parsed list in its own data (cap 256 KiB) and stores only relays the user picks.
- **DNSTT** is an engine and a protocol, not a source.
- **Aether** is all three. Its source can put the identity in the stored profile, which is encrypted and which clients cannot read back, and the engine writes it to the run folder.
- **Left out because nothing could use it yet:** running a helper from a source (Aether registration), a SOCKS upstream for an engine behind an entry, reading changed files back from an engine, "sends plain DNS itself" (needs the rule order in core), hiding an engine's log lines. Add each with its first user, as a context field or a trait method **without** a default.
- **Not in this package:** the single "may this server be used for X" policy. It needs the 1A facts, which are private until 2D.
