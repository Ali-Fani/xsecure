# 2A / 2B / 2C · Rules shared by the three ports

Read this, then your package's brief. Paths are under `crates/xsecure-core/src` unless qualified. The old code and the line numbers below are frozen until 2D, so they stay valid.

**Task.** Replace each `Legacy` static in your files with a real driver of the same static name. Old code stays where it is and stays the behaviour oracle. Production callers do not change. If the old behaviour looks wrong, copy it anyway and mention it in your hand-off.

## Ownership

| Package | Files, all in `protocols/` |
|---|---|
| 2A | `v2ray.rs`, `shadowsocks.rs`, `tls_proxies.rs` |
| 2B | `wireguard.rs`, `openvpn.rs`, `openconnect.rs`, `ikev2.rs` |
| 2C | `quic.rs`, `simple.rs`, `tor.rs`, `psiphon.rs` |

Edit nothing else. In particular `protocols/{mod,tests,edge_tests}.rs`, `links/`, `singbox/`, `sidecar/`, `profile.rs`, `lib.rs`, goldens, versions, lockfiles and docs are off limits. Everything you need is already visible to your files. If something is not, stop and report it: do not copy it or widen it. No new crates.

## Port or call

- **Port**: copy the body into your file now. 2D deletes the original. This applies to per-protocol match arms and the small per-protocol functions named in your brief.
- **Call**: use the existing function. This applies to every shared helper, and to the parsers in `links/{vmess,amnezia,wireguard,openvpn,tor}.rs`. Never copy these.

**Never call these from a driver, directly or through a wrapper.** 2D makes them forward to the drivers, so a call would recurse forever:
`parse_link`, `parse_many`, `to_link`, `validate_edit`, `outbound::{build, build_tagged}`, `validate_chain*`, `chain_supports_udp`, `sidecar_direct_hosts`, `xray_transport_needs_udp`, `Profile::{engine, kind, engine_name, protocol_name, supports_udp, logs_in_on_start}`, `protocols::{driver, by_scheme}`, and `build_xray_config` and the other sidecar builders. Tests may call them.

## Helpers in `protocols/mod.rs` (`use super::...`)

| Helper | Use |
|---|---|
| `check_round_trip(self, profile)` | The whole `check_edit` body for every protocol except OpenVPN |
| `native_outbound(profile, tag, kind)?` | Starts `native` for an outbound: checks for an empty server, then sets `type`, `tag`, `server`, `server_port` |
| `require_server(profile)?` | First line of `native` for endpoints and for protocols sing-box does not run |
| `server_hosts(profile, native)` | The whole `upstream_hosts` body unless your brief says otherwise |
| `mismatch(self.name())` | The `else` of `let Protocol::X { .. } = &profile.protocol else { ... }`. It never returns |

Shared helpers elsewhere: `links::{Parts, b64_decode, default_name, host_port, list, non_empty, parse_fragment, pct, query_security, query_transport, require, truthy, validate_clean_field}`, `links::export::{build_url, build_hostless_url, enc, fmt_fragment, push_opt, push_security, push_transport, userpass}`, `singbox::outbound::{put, put_mux, some_str, tls, transport}`.

## Shape of a driver

This SOCKS driver was compiled and passed every gate. Copy its form; 2C may use it as is. It is condensed here: run `rustfmt --edition 2024` on your own files to expand it.

```rust
use serde_json::{Value, json};

use super::{
    Dial, Driver, ExitContext, Facts, Hop, LinkInput, Native, check_round_trip, mismatch,
    native_outbound, server_hosts,
};
use crate::links::export::{build_url, userpass};
use crate::links::{Parts, b64_decode, non_empty};
use crate::singbox::outbound::{put, some_str};
use crate::{BuildError, EngineKind, LinkError, Profile, Protocol};

pub(super) struct Socks;
pub(super) static SOCKS: Socks = Socks;

impl Driver for Socks {
    fn name(&self) -> &'static str { "socks" }
    fn schemes(&self) -> &'static [&'static str] { &["socks", "socks5"] }
    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError> {
        let p = Parts::parse(input.full, None)?;
        // ... body of links/mod.rs:541-552 ...
        Ok(p.profile(Protocol::Socks { username, password }))
    }
    fn export(&self, profile: &Profile) -> String {
        let Protocol::Socks { username, password } = &profile.protocol else {
            mismatch(self.name())
        };
        build_url("socks5", userpass(username, password).as_deref(), profile, &[])
    }
    fn check_edit(&self, profile: &Profile) -> Result<Profile, LinkError> {
        check_round_trip(self, profile)
    }
    fn facts(&self, _profile: &Profile) -> Facts {
        Facts {
            engine: EngineKind::SingBox,
            udp: true,
            udp_needs_udp_path: true,
            dial: Dial::InspectNative,
            ip_tunnel: false,
            logs_in_on_start: false,
            entry: Hop::Native,
            exit: Hop::Native,
        }
    }
    fn native(&self, profile: &Profile, tag: &str) -> Result<Native, BuildError> {
        let Protocol::Socks { username, password } = &profile.protocol else {
            mismatch(self.name())
        };
        let mut out = native_outbound(profile, tag, "socks")?;
        out.insert("version".into(), json!("5"));
        put(&mut out, "username", some_str(username));
        put(&mut out, "password", some_str(password));
        Ok(Native::Outbound(Value::Object(out)))
    }
    fn upstream_hosts<'a>(&self, profile: &'a Profile, native: Option<&'a Native>) -> Vec<&'a str> {
        server_hosts(profile, native)
    }
    fn behind_entry(&self, config: &mut Value, context: ExitContext) {
        if !context.effective_udp {
            config["network"] = json!("tcp");
        }
    }
}
```

Rules that go with it:

- One `pub(super) struct` and one `pub(super) static` per protocol. A narrower struct fails clippy (`private_interfaces`).
- Keep `name` and `schemes` exactly as the `Legacy` value has them, in that order.
- `input.scheme` is lowercase, `input.full` is the trimmed whole link, `input.rest` is everything after `://` with its case kept. Do not trim, lowercase or split again.
- Write all eight `Facts` fields. The value is in your brief's table. Copy `Disabled` texts exactly.
- `behind_entry` does nothing (`fn behind_entry(&self, _config: &mut Value, _context: ExitContext) {}`) unless your brief says otherwise. Never set `detour` or `domain_resolver` there.
- Query parameters are pushed in the order of the old export arm. Order is part of the output.
- `some_str` drops an empty string; `.as_ref().map(...)` keeps it. Use whichever the old arm uses.
- No `Debug`, logging or error text containing profile data. No `unwrap`, `expect` or indexing on input. (`as_object_mut().expect("object")` on a literal you just built is existing style and fine.)
- SPDX line first. Remove `use super::Legacy;`. Do not touch `Legacy` itself.

## Tests

Already in place, and run against your driver as soon as you replace the static:

- `tests.rs`: every fixture through every trait method.
- `edge_tests.rs`: accepted and rejected links, blank and out-of-range fields, odd names, hosts and ports.

Add `#[cfg(test)] mod tests` at the bottom of **each file you own**, using the `pub(super)` helpers:

```rust
#[cfg(test)]
mod tests {
    use crate::protocols::driver;
    use crate::protocols::tests::{check_driver, fixtures};

    #[test]
    fn matches_today_for_own_fixtures() {
        let cases = fixtures();
        let mut seen = std::collections::BTreeSet::new();
        for (id, profile) in &cases {
            let name = driver(&profile.protocol).name();
            if ["socks" /* every name in this file */].contains(&name) {
                check_driver(id, profile, &cases);
                seen.insert(name);
            }
        }
        assert_eq!(seen.len(), 1 /* number of names in this file */);
    }
}
```

`check_parse(id, link)` compares one link with today's parser. Also add the pinned tests your brief lists. A pinned test calls the driver static directly and compares with a **literal** value, never with old code: after 2D the old code forwards to the drivers and comparison proves nothing.

## Gate

Run in PowerShell from the repository root, without other heavy work alongside (the service end-to-end tests are timing sensitive):

```powershell
$e = 'G:\projects\xsecure\.claude\worktrees\multiple-vpn-proxies-plan-1e94aa\engines\bin'
$env:XSECURE_SINGBOX = "$e\sing-box.exe"; $env:XSECURE_ENGINE_DIR = $e; $env:XSECURE_E2E = '1'
cargo test -p xsecure-core --lib --locked protocols     # fast loop
cargo build --workspace --locked
cargo test --workspace --locked --no-fail-fast
cargo clippy --workspace --all-targets --locked -- -D warnings
rustfmt --edition 2024 --check <each file you own>
git diff --stat                                          # only files you own
```

Never set `UPDATE_GOLDEN`. Do not run `cargo fmt`: much of the workspace is not formatted. A changed golden, an edited shared test or a file outside your list fails the package.

Hand off: commit SHA, test totals, and any old behaviour you copied that looks wrong.

## For 2D

Once all three are merged: route the old entry points to the drivers, delete the ported originals, `Legacy`, `Proxy` and the old switches. Replace the old-code side of `tests.rs` and `edge_tests.rs` with literal expectations or drop it, since it becomes self-comparison.
