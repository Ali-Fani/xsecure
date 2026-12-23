# 2D · Switch every caller to the drivers, delete the old code (Sonnet)

Read [1a-protocol-driver.md](1a-protocol-driver.md) and [2-port-common.md](2-port-common.md) first. **Users see no change.** Today's behaviour is right by definition, oddities included.

**Base:** the lead's branch with 1B and this brief merged (`beba380` or later). Line numbers are from `9d71775`; 1B changed nothing in `xsecure-core` or `supervisor.rs`, so they hold there too. Delete from the bottom of a file upwards to keep them valid.

`C/` = `crates/xsecure-core/src/`, `S/` = `crates/xsecure-service/`.

The designer tried steps 1a, 1b and commits 2 and 3 in a scratch copy: the values recorded from the old code passed unchanged after the switch, as did the goldens and the service tests (without engines). Not tried: the shortened file format, the tests in 1c (only their values were read from the old code) and the state fixture in 1d. If something here does not work, stop and report it instead of adjusting an expected value.

## Owned files

- `C/protocols/{mod,tests,edge_tests}.rs`, new `C/protocols/expected.json`
- `C/protocols/{shadowsocks,v2ray,tor,psiphon,simple,quic,ikev2,openvpn}.rs`: **add tests only**, driver code is frozen
- `C/{lib,profile}.rs`, `C/links/{mod,export}.rs`, `C/singbox/{mod,outbound}.rs`
- `S/src/supervisor.rs`: lines 413–415 only
- New `S/tests/state_upgrade.rs`, `S/tests/fixtures/state-0.2.8.json`
- `.claude/skills/add-chain-protocol/SKILL.md`: lines 28 and 31 only

Read-only: everything else, in particular `C/sidecar/`, `C/links/{amnezia,openvpn,tor,vmess,wireguard}.rs`, `crates/xsecure-core/tests/**`, all goldens, versions, lockfiles, `AGENTS.md`, `crates/AGENTS.md`, `CHANGELOG.md`. No new crates.

## Overlap with 1B

| File | Who | Rule |
|---|---|---|
| `S/src/{store,ipc_server,sidecar,subscriptions}.rs`, `S/src/{engines,sources}/`, `S/tests/{store,ipc_e2e}.rs`, `crates/xsecure-ipc/`, `docs/ipc-schema.json` | 1B | Do not touch, not even to format |
| `S/src/supervisor.rs` | 2D | 1B's commits do not change it (checked up to `beba380`). If a later 1B fix does, the lead merges that first |

- `ipc_server.rs` still matches on `Protocol::Tor`/`Psiphon` (`is_info_banner_profile`) and `Protocol::Naive` (`is_buildable_singbox`). **Leave both.** They are service policy, still compile, and belong to 1B.
- The service calls core only through names that keep their signatures: `Profile::{engine, kind, engine_name, protocol_name, supports_udp, logs_in_on_start}`, `to_link`, `parse_link`, `links::validate_edit`, `validate_chain`, `singbox::validate_chain_hop`, `chain_supports_udp`. The only new public name is `Profile::is_ip_tunnel`.
- Put the `supervisor.rs` edit in its own last commit, so it can be redone alone.
- For the lead: do **not** merge the branch `t3/engine-source-ipc`. It carries an older copy of the driver seed and conflicts in 13 files under `C/protocols/`. Cherry-pick further 1B fixes, as was done for `beba380`.

## Order of work

Three commits, each passing the gate.

### Commit 1: literal expected values, while the old code still exists

**1a. Record.** Too many cases to type by hand (about 865 profiles, 166 links, 97 bad edits), so record them **from the old code** into `C/protocols/expected.json`. It is not a golden: it has no update switch and is never rewritten after this commit.

Keep the signatures `check_driver(id, profile, cases)` and `check_parse(id, link)`, so `edge_tests.rs` and the driver files need no edits. Both build a value and hand it to one function:

```rust
fn expect(kind: &str, key: &str, got: &Value) // looks up expected.json, asserts equality, names only `key`
```

| kind | key | value |
|---|---|---|
| `links` | the link text | `verdict(parse)` |
| `profiles` | the case id | `observe(codec, profile, cases)` |
| `bad_edits` | fixture id | `verdict(check_edit)` from `edits_pass_common_guards…` |

```rust
fn verdict(r: &Result<Profile, LinkError>, original: Option<&Profile>) -> Value {
    match r {
        Ok(p) if Some(p) == original => json!("same"),
        Ok(p) => json!({ "ok": p }),
        Err(e) => json!(format!("{e:?}")), // Debug keeps the variant and its payload
    }
}
```

`observe` returns: `link` (export); `reparse` (own link parsed, against the profile); `edit`; `empty_edit` (server cleared); `facts` (`{:?}`); `hosts` (`upstream_hosts(p, None)`); `native` (`{"outbound"|"endpoint": …}` or the error's `{:?}`, tag `proxy`); `native_hosts`; `as_entry`, `as_exit` (`validate_chain_hop`, `{:?}`); `udp_via_http` (`chain_supports_udp` with `http-plain`); `pairs` (`validate_chain` with `http-plain`, `vless-tcp`, `ikev2-eap`, `{:?}`).

To record, compute each value twice and assert that they are equal: once with the registered driver, once with the old code. The old side is `observe(&Legacy { name: profile.protocol_name(), schemes: &[] }, …)`, `parse_link(link)` and `validate_edit(&edited)`. Write the **old** value. Temporary code appending one JSON line per call, run with `--test-threads=1` and assembled by a throwaway script, is enough. The script must fail if one key gets two values.

File format: sorted keys, one record per line, LF. A profile id is `<fixture>` or `<fixture> <change>`. For the second kind, store only the top-level keys that differ from the fixture's own record, and let the reader fall back to that record. This gives about 0.5 MB instead of 1 MB.

**1b. Replace the rest of the old-code side** with these literals. Nothing is dropped:

| Today | Becomes |
|---|---|
| `check_hop`, `check_native`, `check_pair`, facts asserts, `expected_dial`, sidecar hosts | in the `observe` record |
| Edit guards (`tests.rs:253–268`) | `BadValue("name")` for name `" "`, `BadValue("server")` for `bad host` |
| Native with an empty server | always `Empty("profile server")` |
| Native with tag `custom-exit` | the recorded `native` with only `tag` replaced |
| `behind_entry` (`:319–333`) | already literal, keep |
| `shared_helpers_match_legacy` | `check_round_trip` equals recorded `edit`/`empty_edit` (not OpenVPN); `server_hosts(p, None)` is `[server]`, or `[]` when empty; `native_outbound` has exactly `type`, `tag`, `server`, `server_port` with the given values, or `Empty("profile server")` |
| `check_pair` in `udp_path_edge_cases` | `check_driver` with id `ovpn-mixed-remotes (TCP first)` |
| `parse_link(..).is_ok()` with a literal verdict | keep; it now tests the public path |

**1c. Close the reviewers' gaps.** Add these to the named driver file. Call the driver static directly and compare whole values with `assert!(a == b, "id")`. All values below were read from the old code. Unless stated, name is `n` (link ends in `#n`) and unlisted fields are `None`, empty or false.

| File | Input | Expected |
|---|---|---|
| `shadowsocks` | `ss://aes-128-gcm:p@w@h.example:8388` | password `p@w`, server `h.example` (last `@`) |
| | `ss://YWVzLTEyOC1nY206cEB3QGguZXhhbXBsZTo4Mzg4` (all base64) | the same profile |
| | `ss://YWVzLTEyOC1nY206cHc%3D@h.example:8388` | method `aes-128-gcm`, password `pw` |
| | `ss://YWVzLTEyOC1nY206cHdAaC5leGFtcGxlOjgzOA%3D%3D` | the same credentials, port 838 |
| | `…?plugin=obfs-local%3B` | plugin `obfs-local`, `plugin_opts: None` |
| | profile with plugin `obfs-local`, `plugin_opts: Some("")` | exports `ss://YWVzLTEyOC1nY206cHc=@h.example:8388?plugin=obfs-local#n`; native has `plugin`, no `plugin_opts`; `check_edit` is `BadValue("server settings")` |
| `v2ray` | VLESS with flow `xtls-rprx-vision`, encryption `mlkem` | exports `vless://u@h.example:443?flow=xtls-rprx-vision&encryption=mlkem&security=none&type=tcp#n` |
| `tor` | the pinned three-bridge profile | exports `tor://bridges?transport=obfs4&bridge=obfs4%20b&bridge=obfs4%20a&bridge=obfs4%20b#Tor%20(obfs4)` |
| `psiphon` | `psiphon://DE?propagation=a%22b` | `BadValue("psiphon propagation")` |
| | `?propagation=%20p%20&propagation_channel_id=q` | `p` |
| | `?sponsor=a&sponsor_id=b` | `a` |
| | `?sponsor=&sponsor_id=b`, and the same for `propagation` | **`None`**: an empty first name still hides the second |
| `simple` (HTTP) | `https://h.example?alpn=h2,http/1.1&allowInsecure=1#n` | insecure, both ALPN values; exports `https://h.example:443?alpn=h2,http%2F1.1&allowInsecure=1#n` |
| | `https://h.example?allowInsecure=0&insecure=1#n` | insecure false |
| `simple` (SOCKS) | `socks://YWxpY2U6cDp3@h.example:1080#n` | `alice` / `p:w`; exports `socks5://alice:p%3Aw@h.example:1080#n` |
| `quic` | `hy2://pw@h.example:443?allowInsecure=1#n` | insecure false |
| | `hysteria://tok@h.example:443?auth=q&sni=a&peer=b&alpn=h3,%20hq#n` | auth `q`, sni `a`; exports `hysteria://h.example:443?auth=q&upmbps=50&downmbps=100&sni=a&alpn=h3,hq#n`; native `tls.alpn` is `["h3","hq"]` |
| | TUIC `allow_insecure=0&insecure=1`, then `allow_insecure=1&insecure=0` | false, then true |
| `ikev2` | `ikev2://h.example?id=c&remoteid=b&remote_id=a&ca=C&ca_cert=B&ca_cert_pem=A#n` | `a`, `A` |
| | without `remote_id` and `ca_cert_pem`; then with only `id` and `ca` | `b`, `B`; then `c`, `C` |
| `openvpn` | `openvpn://h.example:443?proto=tcp6#n` | `OpenVpnProto::Tcp`, config contains `proto tcp\n`, not `tcp6` |

`BadUrl` must not carry the link. In `tests.rs`, for **every** registered scheme except `vmess`, `ss` and `vpn` (they give `BadBase64`), parse `<scheme>://[::secret-value`. The result is exactly `BadUrl("invalid IPv6 address")`.

`UnknownScheme`: `Bogus-Scheme-That-Is-Long://x` gives `UnknownScheme("bogus-scheme-tha")` (lowercased, 16 characters).

**1d. State saved by 0.2.8.** Service 0.2.8 is commit `b6f7986`. Unpack it with `git archive b6f7986` into a temporary folder. There, with a throwaway test, use its `Store` to add one link per scheme, a subscription, an entry server and a routing profile, then save. Decrypt `state.bin` with its `store::unprotect` and commit that JSON as the fixture (synthetic data only). `state_upgrade.rs` encrypts it with `store::protect`, opens it with `Store::open`, and checks that every profile, id, setting, subscription and the entry are there, that `entry_unavailable()` is false, and that a second open after a change gives the same list.

Commit 1 must pass with **no** change outside tests and fixtures. Record the SHA-256 of `expected.json` in the hand-off.

### Commit 2: switch and delete

Everything in one commit: half-switched code either warns about dead code or compares itself.

1. **`protocols/mod.rs`**: delete `Legacy` and its impl (270–389) and the imports it needed (5–9). Add `Native::value(&self)` and `value_mut(&mut self)`, moved from `Proxy`. In the tests, delete the old side.
2. **`profile.rs`**: add private `fn facts(&self) -> Facts { driver(&self.protocol).facts(self) }`, then

   | Function | Body |
   |---|---|
   | `engine` 358–378 | `self.facts().engine` |
   | `supports_udp` 386–392 | `self.facts().udp` |
   | `logs_in_on_start` 396–398 | `self.facts().logs_in_on_start` |
   | `protocol_name` 413–436 | `driver(&self.protocol).name()` |
   | new `pub fn is_ip_tunnel(&self) -> bool` | `self.facts().ip_tunnel` |

   `kind` and `engine_name` stay. Lines 1–355 (the stored types and their serde attributes) must have **no diff**.
3. **`links/mod.rs`**
   - `parse_link` 145–173: lowercase the scheme once, `by_scheme(&scheme)`, then `codec.parse(LinkInput { scheme: &scheme, full: s, rest })`. The unknown-scheme error uses the **lowercased** scheme. Lines 137–144 stay.
   - `validate_edit` 179–201: `driver(&profile.protocol).check_edit(profile)`.
   - Delete `vless` 389, `trojan` 416, `hysteria2` 428, `hysteria` 445, `tuic` 467, `wireguard_link` 477, `ssh` 499, `anytls` 506, `shadowtls` 513, `naive` 530, `socks` 539, `http_proxy` 555, `openvpn_link` 563, `ikev2_link` 587 (to 602), `parse_psiphon_region` 615, `psiphon` 627 (to 665), `shadowsocks` 678–712.
   - Keep `validate_clean_field` 604, `host_port` 667, `parse_many`, `Parts` and all shared helpers.
4. **`links/export.rs`**: `to_link` 176–483 becomes `driver(&profile.protocol).export(profile)`. Keep every helper above it.
5. **`singbox/outbound.rs`**: delete `Proxy` 10–28, `build` 115–117, `build_tagged` 119–286. Keep `put`, `some_str`, `tls`, `transport`, `put_mux`.
6. **`singbox/mod.rs`**: `Proxy` becomes `Native` everywhere (21, 493, 503, 781–782, 838–843, 936–937, 959, 971, 981, 1067–1075, 1109, 1149, 1193, 1249–1250, 1341), `build_tagged(p, tag)` becomes `driver(&p.protocol).native(p, tag)` (840, 1088–1089, 1143, 1341; `build` at 1074 is tag `proxy`). Then

   | Where | Becomes |
   |---|---|
   | `chain_supports_udp` 851–855 | `f.udp && (first.supports_udp() \|\| !f.udp_needs_udp_path)`, `f` = exit's facts |
   | `validate_chain_hop` 858–881 | match `facts.entry` or `facts.exit`: `Disabled(r)` → `Unsupported(r)`; `XrayBridge` → `build_xray_config` as at 870–872; `Native` → `native(profile, "hop")` with the text at 879 |
   | `validate_chain` 887–897 | match `facts.dial`: `Stream` false; `NeedsUdp` true; `InspectNative` → `native(exit, "exit")?`, then the test at 894–895. Lines 885–886 and 898–901 stay |
   | `configure_chain_exit` 947–954 | `behind_entry(config, ExitContext { effective_udp: chain_supports_udp(exit, first) })`, inside the existing `kind() == SingBox` block, after `detour` |
   | `native_hosts` at 960 | `upstream_hosts(exit, Some(exit_proxy))` |
   | `direct_hosts` 971–978 | `upstream_hosts(profile, native)`, `native` = `Some(proxy)` only when `kind() == SingBox`, else `None` |
   | `sidecar_direct_hosts` at 1019, 1076 | `upstream_hosts(p, None)` |

   Delete `xray_transport_needs_udp` 904–919, `native_hosts` 921–931, `sidecar_direct_hosts` 1037–1062.
7. **`lib.rs`**: remove `#[allow(dead_code)]` from `mod protocols`. Only `Reserved` then warns: put `#[allow(dead_code)]` on that enum alone. Any other warning means a caller was missed. `protocols` stays private.
8. **`SKILL.md`** 28 and 31: replace the deleted names with `Facts` (`udp`, `udp_needs_udp_path`, `dial`) and `Driver::upstream_hosts`.

### Commit 3: the service

`S/src/supervisor.rs:413–415`: `entry.profile.is_ip_tunnel().then_some((remote_dns, entry.profile.supports_udp()))`.

## Traps

**Recursion.** After the switch these call the drivers, so no driver, and nothing a driver calls, may call them: `parse_link`, `parse_many`, `to_link`, `validate_edit`, the six `Profile` methods, `validate_chain*`, `chain_supports_udp`. Two consequences:
- `Legacy` forwards to `parse_link` and `to_link`. It must be gone in the same commit.
- `build_xray_config` checks `profile.engine()` (`sidecar/xray.rs:216`), which now calls `facts`. That is safe only because `facts` never builds anything. Keep it so.

Check: `rg -n 'parse_link|to_link|validate_edit|validate_chain|chain_supports_udp|\.engine\(|\.kind\(|supports_udp\(|protocol_name\(|logs_in_on_start\(' crates/xsecure-core/src/protocols` finds only test code. The five `links/` parsers that drivers call are clean today.

**Behaviour that looks wrong but is pinned.**
- Without an entry, an OpenVPN server's extra remotes are **not** among the direct hosts. Lines 1021, 1076 (non-sidecar) and 1145 use `profile.server` only. Leave them. `upstream_hosts(p, Some(..))` there would add hosts and break the goldens. As an entry or exit in a chain, all remotes count. Mention it in the hand-off.
- A sidecar's `Native` in a group is its loopback SOCKS port. Passing it to `upstream_hosts` loses the XHTTP download address, which would then be captured by the TUN. Hence `None` for sidecars.
- `build_config_via` builds both hops **before** validating (1088–1090), so an Xray exit reports its build error. Keep that order.
- `validate_chain_hop` replaces build errors with a fixed text; `validate_chain` uses `?`. Do not merge them.
- `build_group_config` checks `kind()` before building (1139).

**Search and replace.** `Proxy` → `Native` also hits `RouteTarget::Proxy` (344, 410, 450–451) and comments. Replace only the `outbound::Proxy` type.

## Gate

Run from the repository root in PowerShell. `$e` is the folder with the pinned engines, as in the common brief.

```powershell
$env:XSECURE_SINGBOX = "$e\sing-box.exe"; $env:XSECURE_ENGINE_DIR = $e; $env:XSECURE_E2E = '1'
cargo test -p xsecure-core --locked                       # fast loop, includes the goldens
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo nextest run --workspace --locked --no-fail-fast
git diff --exit-code <base> -- crates/xsecure-core/tests Cargo.lock versions.toml docs/ipc-schema.json
git diff --exit-code <commit 1> -- crates/xsecure-core/src/protocols/expected.json
git diff <base> -- crates/xsecure-core/src/profile.rs     # nothing above line 356
git diff --stat <base>                                    # only owned files
```

- Goldens stay byte-identical. **Never set `UPDATE_GOLDEN`.** A golden or `expected.json` difference in commit 2 or 3 is a bug in the switch.
- State: `state_upgrade`, `saved_profiles_still_load`, `saved_openvpn_profiles_still_load` and `old_state_without_new_fields_loads` pass.
- `global_chain_relays_udp_through_two_xray_hops` and `auto_probing_can_be_cancelled_quickly` can time out on a busy machine: both did in one full run on the base and passed on their own in 3 seconds. Rerun a failure alone once and report both results. Do not run beside another agent's end-to-end tests.
- No `cargo fmt`. Use `rustfmt --edition 2024 --check` on the files under `C/protocols/` only.

Hand off: three commit SHAs, test totals, the SHA-256 of `expected.json`, net lines removed (the scratch run removed about 1,060 from core, tests aside), and anything that looked wrong. The lead updates `crates/AGENTS.md` (`protocols/` holds per-protocol code; `links/` and `singbox/` hold shared code) and the version.
