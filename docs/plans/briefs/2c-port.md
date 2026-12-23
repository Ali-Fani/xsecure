# 2C · Hysteria, Hysteria2, TUIC, SSH, Naive, SOCKS, HTTP, Tor, Psiphon (Gemini Neon)

First read [2-port-common.md](2-port-common.md); it holds the rules, helpers, driver shape and gate. Paths are under `crates/xsecure-core/src`.

**Own:** `protocols/quic.rs` (`Hysteria2`, `Hysteria`, `Tuic`), `protocols/simple.rs` (`Ssh`, `Naive`, `Socks`, `Http`), `protocols/tor.rs` (`Tor`), `protocols/psiphon.rs` (`Psiphon`). Nothing else.

Suggested order: SOCKS (given in the common brief), then `simple.rs`, `quic.rs`, `tor.rs`, `psiphon.rs`. Run the fast test loop after each protocol.

## Where today's behaviour lives

| Protocol | `parse`, on `input.full` | `export`: port `links/export.rs` | `native`: port `singbox/outbound.rs` |
|---|---|---|---|
| Hysteria2 | port `links/mod.rs:429-442` | 309-323 | 173-183 |
| Hysteria | port `links/mod.rs:446-464` | 324-337 | 184-199 |
| TUIC | port `links/mod.rs:468-474` | 338-349 | 200-207 |
| SSH | port `links/mod.rs:500-503` | 364-371 | 208-214 |
| Naive | port `links/mod.rs:531-536` | 382-390 | see below |
| SOCKS | port `links/mod.rs:540-552` | 391-394 | 233-238 |
| HTTP | port `links/mod.rs:556-560` | 395-416 | 239-244 |
| Tor | call `links::tor::parse_tor_url(input.full)` | 417-426 | see below |
| Psiphon | port `links/mod.rs:615-625` and `627-665` | 427-432 | see below |

- Naive: `quic` is `input.scheme == "naive+quic"`. HTTP: `https` is `input.scheme == "https"`.
- Naive `native`: `require_server(profile)?`, then the exact error at `outbound.rs:229-231`.
- Tor and Psiphon `native`: `require_server(profile)?; Err(BuildError::NotSingBox)`.
- All other results are `Native::Outbound`. All nine use `check_round_trip`.

## Facts

| | engine | udp | udp_needs_udp_path | dial | entry and exit |
|---|---|---|---|---|---|
| Hysteria2, Hysteria, TUIC | `SingBox` | true | false | `NeedsUdp` | `Native` |
| SSH, HTTP | `SingBox` | **false** | false | `InspectNative` | `Native` |
| Naive | `SingBox` | true | false | `InspectNative` | `Native` |
| SOCKS | `SingBox` | true | **true** | `InspectNative` | `Native` |
| Tor | `Sidecar(Tor)` | false | false | `Stream` | `Disabled("Tor cannot be used in a two-hop connection")` |
| Psiphon | `Sidecar(Psiphon)` | false | false | `Stream` | `Disabled("Psiphon cannot be used in a two-hop connection")` |

`ip_tunnel` and `logs_in_on_start` are false for all.

## Method exceptions

- SOCKS `behind_entry` sets `config["network"] = "tcp"` when `!effective_udp`. The other eight do nothing.
- Tor and Psiphon `upstream_hosts` return `Vec::new()`. Their `server` is a placeholder (`tor.local`, `psiphon.local`), never a real host. The other seven use `server_hosts`.

## Pitfalls

- Naive looks unsupported because `native` always fails, but its facts are still `udp: true`, `Hop::Native` and `InspectNative`. The build error is what stops it. Do not use `Disabled`.
- Hysteria2: `user:pass@` becomes the password `user:pass`. Export splits at the **first** `:` and encodes the two halves separately. `obfs-password` without `obfs` is ignored. TLS always has `alpn: ["h3"]`.
- Hysteria: `auth` falls back to the user part; `obfsParam` is preferred over `obfs`, and `sni` over `peer`. Defaults are 50 up and 100 down; zero is an error. Export always writes `upmbps` and `downmbps`. Its sing-box field is `auth_str`, and `alpn` is written only when not empty.
- `insecure` aliases take the first one **present**, even when it is false: Hysteria and Naive read `insecure` then `allowInsecure`; TUIC reads `allow_insecure` then `insecure`. Hysteria2 reads only `insecure`.
- TUIC exports `allow_insecure`, not `insecure`. Its TLS comes from `outbound::tls(&Security::Tls { fingerprint: None, .. })`.
- TUIC requires both user and password. Pass `p.pass.clone().unwrap_or_default()` to `require`.
- Default ports: SSH 22, Naive 443, HTTP 80, HTTPS 443. The others have none, so a missing port is an error.
- SSH `private_key` holds the key itself. Never emit `private_key_path`.
- SOCKS: base64 user info is tried only when there is no password part, and only counts if it decodes to text containing `:`. Export always uses `socks5`.
- HTTP: export writes `https` parameters by hand and does **not** write `security=tls`; only the Reality case uses `push_security`. Do not merge the two. `security=` in the link overrides the scheme's default.
- Tor bridges keep their order and duplicates. Never collect them into a map. Export writes one `bridge` parameter per non-empty line, and the host is `direct` or `bridges` depending on `bridges.is_empty()`.
- Do not handle raw bridge lines without `://` in the Tor driver. They stay in `links`.
- Psiphon links have no port and may have no host, so `Parts::parse` cannot be used. Keep `Url::parse` and its error text. Port 1080 and server `psiphon.local` are fixed.
- Psiphon: a `region` parameter that is present but empty overrides the host region with "auto". Regions are two **uppercase** letters; `de` is an error. `validate_clean_field` is now visible to you, so call it; port only `parse_psiphon_region`.
- Tor and Psiphon export with `build_hostless_url`, not `build_url`.

## Pinned tests

`quic.rs`
1. `hy2://u:p%3Aq@h.example:443` gives password `u:p:q` and exports `hysteria2://u:p%3Aq@h.example:443#h.example%3A443`.
2. `hysteria://tok@h.example:443?obfsParam=a&obfs=b&peer=s&insecure=0&allowInsecure=1` gives auth `tok`, 50 and 100 Mbps, obfs `a`, sni `s`, insecure false.
3. A minimal TUIC profile (uuid `u`, password `p`, everything else empty) builds the literal outbound JSON, with `tls` equal to `{"enabled": true}`.

`simple.rs`
1. `socks://YWxpY2U6cHc=@h.example:1080` gives user `alice` and password `pw`; `socks://bm9jb2xvbg@h.example:1080` keeps the user `bm9jb2xvbg` with no password.
2. `http://h.example` uses port 80 and no TLS; `https://h.example` uses 443 with TLS and exports `https://h.example:443#h.example%3A443`.
3. Naive: both schemes set `quic` correctly; `native` gives the exact libcronet error, or `Empty("profile server")` when the server is empty.
4. SOCKS `behind_entry` adds `network` only when `effective_udp` is false; HTTP never changes the config.

`tor.rs`
1. `tor://bridges?bridge=Bridge%20obfs4%20b&bridge=obfs4%20a&bridge=obfs4%20b` gives bridges `obfs4 b`, `obfs4 a`, `obfs4 b`, transport `obfs4` and name `Tor (obfs4)`.
2. `tor://direct?bridge=x` gives `BadValue("tor bridges")`; `tor://bridges` gives `Missing("tor bridge")`. `upstream_hosts(profile, None)` is empty.

`psiphon.rs`
1. `psiphon://DE?region=&sponsor_id=%20s%20` gives region `None`, sponsor `s`, name `Psiphon`, server `psiphon.local`, port 1080.
2. Region `None` exports with host `auto`. `psiphon://de` gives `BadValue("psiphon region")`. `upstream_hosts(profile, None)` is empty.
