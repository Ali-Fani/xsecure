# 2A · VLESS, VMess, Trojan, Shadowsocks, AnyTLS, ShadowTLS (GPT Sol)

First read [2-port-common.md](2-port-common.md); it holds the rules, helpers, driver shape and gate. Paths are under `crates/xsecure-core/src`.

**Own:** `protocols/v2ray.rs` (`Vless`, `Vmess`, `Trojan`), `protocols/shadowsocks.rs` (`Shadowsocks`), `protocols/tls_proxies.rs` (`AnyTls`, `ShadowTls`). Nothing else.

## Where today's behaviour lives

| Protocol | `parse` | `export`: port `links/export.rs` | `native`: port `singbox/outbound.rs` |
|---|---|---|---|
| VLESS | port `links/mod.rs:390-413`, on `input.full` | 178-190 | 129-142 |
| VMess | call `links::vmess::parse(input.rest)` | 191-283 | 143-154 |
| Trojan | port `links/mod.rs:417-425`, on `input.full` | 284-294 | 155-164 |
| Shadowsocks | port `links/mod.rs:681-711`, on `input.rest` | 295-308 | 165-172 |
| AnyTLS | port `links/mod.rs:507-510`, on `input.full` | 372-375 | 215-220 |
| ShadowTLS | port `links/mod.rs:514-527`, on `input.full` | 376-381 | 221-227 |

All results are `Native::Outbound`. All use `check_round_trip`.

## Facts

| | engine | udp | udp_needs_udp_path | dial | entry and exit |
|---|---|---|---|---|---|
| VLESS, VMess, Trojan on sing-box | `SingBox` | true | false | `InspectNative` | `Native` |
| VLESS, VMess, Trojan on Xray | `Sidecar(Xray)` | true | false | `NeedsUdp` if `needs_udp`, else `Stream` | `XrayBridge` |
| Shadowsocks | `SingBox` | true | `!mux` | `InspectNative` | `Native` |
| AnyTLS | `SingBox` | true | false | `InspectNative` | `Native` |
| ShadowTLS | `SingBox` | **false** | false | `Stream` | `Disabled("ShadowTLS cannot be used in a two-hop connection")` |

`ip_tunnel` and `logs_in_on_start` are false for all.

## Private functions to write in `v2ray.rs`

- `needs_encryption(encryption: &Option<String>) -> bool`: true for a non-empty value other than `none` in any case (`profile.rs:363`). VLESS `facts` and `native` both use it.
- `uses_xray(transport, fragment) -> bool`: `Xhttp` transport or `fragment.is_some()` (`profile.rs:361-368`). VLESS ORs in `needs_encryption`.
- `needs_udp(transport, security) -> bool`: port the `match transport` at `singbox/mod.rs:911-918`.
- `v2ray_facts(xray: bool, transport, security) -> Facts`: the first two table rows.
- `v2ray_hosts(profile, native, transport) -> Vec<&str>`: start from `server_hosts(profile, native)`. When `native` is `None` and the transport is `Xhttp` with `extra`, append a non-empty string `extra["downloadSettings"]["address"]` (port `singbox/mod.rs:1052-1060`). When `native` is `Some`, append nothing.

## Pitfalls

- Two functions are called `transport`. `native` needs `singbox::outbound::transport`. You never need `links::transport`; parsing goes through `query_transport`.
- Error order in `native`: empty server, fragment, encryption (VLESS only), then `transport(...)?`. The error texts are at `outbound.rs:131,134,145,157`.
- `needs_udp` counts only when Xray runs the server. A native QUIC transport stays `InspectNative`.
- `needs_udp` wants ALPN to be exactly `["h3"]`; `["h3","h2"]` is false.
- A stored fragment or encryption is a build error in `native`, not something to ignore, even though `facts` chose Xray.
- Defaults for a missing `security`: VLESS `none`; Trojan, AnyTLS and ShadowTLS `tls`.
- VLESS export pushes `flow`, `encryption`, security, transport, `mux`, `fragment` in that order. VMess `security` is `tls: "none"`, not absent.
- VMess export writes every `Some` value, even an empty one (`if let Some`), where `push_opt` would drop it. Keep `net`, `path` and the gRPC service name mapping as they are.
- VMess `cipher` empty becomes `"auto"` in `native` only, not in `export`.
- Shadowsocks export uses padded standard base64 of `method:password` without percent-encoding. The plugin and its options are joined with `;` only when both are non-empty. An empty plugin drops the options.
- Shadowsocks parsing works on raw text, not a URL: split `#`, then `?`, then trailing `/`, then the **last** `@`.
- Shadowsocks `behind_entry` sets `config["network"] = "tcp"` when `!effective_udp`. Do not look at `mux` there; the caller already did.
- AnyTLS and ShadowTLS need TLS: `tls(security).ok_or(BuildError::Unsupported("anytls requires TLS"))?` and the `shadowtls` equivalent, after the empty-server check.
- ShadowTLS version is 1 to 3, default 3, and versions 2 and 3 need a password.

## Pinned tests

`v2ray.rs`
1. `vless://u@h.example:443?security=tls&sni=s&type=ws&path=/p&mux=1#n` parses to the literal `Profile`, exports to the literal string `vless://u@h.example:443?security=tls&sni=s&type=ws&path=%2Fp&mux=1#n`, and builds the literal outbound JSON.
2. For all three protocols: XHTTP with ALPN `["h3"]` gives `NeedsUdp`; `["h3","h2"]` gives `Stream`; TCP with a fragment gives `XrayBridge` and `Stream`; native QUIC with TLS gives `InspectNative`.
3. A download address appears in `upstream_hosts(profile, None)` after the server. With an empty server, only the download address is returned.
4. VLESS with both a fragment and encryption reports the fragment error; with an empty server it reports `Empty("profile server")`.

`shadowsocks.rs`
1. `ss://aes-128-gcm:p%40w@h.example:8388/?plugin=obfs-local%3Bobfs%3Dhttp` parses to the literal profile (password `p@w`, plugin `obfs-local`, options `obfs=http`).
2. `udp_needs_udp_path` is true without mux and false with it; `behind_entry` adds `network` only when `effective_udp` is false.

`tls_proxies.rs`
1. Both protocols with `Security::None` return their exact "requires TLS" error.
2. ShadowTLS v1 without a password parses; v2 without one gives `Missing("password")`.
