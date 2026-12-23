# 2B · WireGuard, AmneziaWG, OpenVPN, OpenConnect, IKEv2 (GPT Sol)

First read [2-port-common.md](2-port-common.md); it holds the rules, helpers, driver shape and gate. Paths are under `crates/xsecure-core/src`.

**Own:** `protocols/wireguard.rs` (`WireGuard`, `AmneziaWg`), `protocols/openvpn.rs` (`OpenVpn`), `protocols/openconnect.rs` (`OpenConnect`), `protocols/ikev2.rs` (`IkeV2`). Nothing else. The plan's F7 (OpenVPN export and `route-nopull`) is already fixed in the old code; do no work on it.

## Where today's behaviour lives

| Protocol | `parse` | `export`: port `links/export.rs` | `native` |
|---|---|---|---|
| WireGuard | port `links/mod.rs:478-496`, on `input.full` | 350-363 | port `singbox/outbound.rs:246-260` as `Native::Endpoint` |
| AmneziaWG | `"vpn"` → `links::amnezia::parse_vpn_link(input.rest)`; otherwise `parse_awg_link(input.full)` | 433-462 | `require_server(profile)?; Err(BuildError::NotSingBox)` |
| OpenVPN | see below | 470-473 | `require_server(profile)?`, then `Native::Endpoint(openvpn_endpoint(profile, tag)?)` |
| OpenConnect | call `links::amnezia::parse_openconnect_link(input.full)` | 463-469 | port `singbox/outbound.rs:264-278` as `Native::Endpoint` |
| IKEv2 | port `links/mod.rs:588-601`, on `input.full` | 474-482 | `require_server(profile)?; Err(BuildError::NotSingBox)` |

`openvpn_endpoint` and `parse_openvpn_conf` are imported from `crate::`. `check_edit` is `check_round_trip` for all but OpenVPN.

## Facts

| | engine | udp | dial | ip_tunnel | logs_in_on_start | entry | exit |
|---|---|---|---|---|---|---|---|
| WireGuard | `SingBox` | true | `NeedsUdp` | **true** | false | `Native` | `Native` |
| AmneziaWG | `Sidecar(AmneziaWg)` | true | `Stream` | false | false | `Disabled(A)` | `Disabled(A)` |
| OpenVPN | `SingBox` | true | `InspectNative` | **true** | **true** | `Native` | `Native` |
| OpenConnect | `SingBox` | true | `InspectNative` | **true** | **true** | `Native` | `Native` |
| IKEv2 | `KernelTunnel` | true | `Stream` | false | false | `Disabled(B)` | `Disabled(C)` |

`udp_needs_udp_path` is false for all.

- A: `AmneziaWG cannot be used in a two-hop connection`
- B: `Chaining through a Windows IKEv2 connection is unavailable`
- C: `Windows dials IKEv2 itself; it cannot be a chained exit`

## OpenVPN specifics

- `parse`: if `input.rest` starts with `/`, call `links::openvpn::parse_exported_profile` on what follows it. Otherwise port `links/mod.rs:564-584` on `input.full`. The generated config text must match exactly, including the final newline.
- `check_edit`: `let name = check_edit_fields(profile)?;`, then port `links/mod.rs:188-194`. Do not use `check_round_trip`.
- `upstream_hosts`: for `Some(Native::Endpoint(v) | Native::Outbound(v))`, return every `v["servers"][*]["server"]` string in order (port `singbox/mod.rs:923-928`), without filtering or removing duplicates. For `None`, return `server_hosts(profile, None)`.

## Other method exceptions

- OpenConnect `behind_entry` always sets `config["no_udp"] = json!(true)`, whatever `effective_udp` is.
- `upstream_hosts` is `server_hosts` for the other four.

## Pitfalls

- A `vpn://` link may hold plain WireGuard. Return the profile as parsed; do not convert it or reject it because the AmneziaWG driver decoded it.
- Do not call the `.conf` parser `parse_wireguard_conf` from a driver. File import stays in `parse_many`.
- Endpoints have no `server` and `server_port` at the top level the way outbounds do. Never use `native_outbound` in this package.
- WireGuard `peers[0].address` is the server without brackets, even for IPv6. `mtu` and `reserved` are written when `Some`, including zero values.
- WireGuard keys arrive with `+` decoded as a space: keep the `replace(' ', "+")` on `publickey` and `presharedkey`. The private key comes from the user part and does not need it.
- OpenVPN `check_edit` takes name, server, port and transport from the config text, not from the edited profile. Credentials inside the config win over the profile's. `prefer_dco` becomes `true` even if it was `false`. All of this is today's behaviour; keep it.
- `check_edit` maps every endpoint build failure to `BadValue("openvpn config")`, but errors from `parse_openvpn_conf` pass through unchanged. `native` keeps the exact `BuildError`.
- OpenVPN needs `InspectNative`, not `NeedsUdp`: a server may list both TCP and UDP remotes. Do not build anything inside `facts`.
- OpenVPN export is `openvpn:///` (three slashes) followed by unpadded URL-safe base64 of the whole profile as JSON, produced by `json!(profile).to_string()`. It has no `#name`.
- OpenConnect `native` uses `.as_ref().map(...)`, so `Some("")` is written as an empty string. Do not switch to `some_str`. `Array` is refused after the empty-server check. Only an IPv6 host gets brackets.
- IKEv2 omits `auth` from the link when it is `EapMschapv2`. Aliases are read in this order: `remote_id`, `remoteid`, `id`, and `ca_cert_pem`, `ca_cert`, `ca`.
- These profiles hold private keys and passwords. In your tests use `assert!(a == b, "{id}")` for profiles, not `assert_eq!`.

## Pinned tests

`wireguard.rs`
1. `wg://a%2Bb%3D@h.example:51820?publickey=c+d=&address=10.0.0.2/32&mtu=1280&reserved=1,2,3#n` parses to the literal profile and builds the literal endpoint JSON.
2. A `vpn://` link whose `last_config` has no `Jc`-style line gives `Protocol::WireGuard`; with `Jc = 4` it gives `Protocol::AmneziaWg`.
3. AmneziaWG `native` returns `Empty("profile server")` for an empty server and `NotSingBox` otherwise.

`openvpn.rs`
1. Take fixture `ovpn-udp`, set `prefer_dco: false`, a different `server` and `port`, and name `" n "`. `check_edit` returns name `n`, the config's own server and port, and `prefer_dco: true`.
2. Append an `<auth-user-pass>` block containing `file-user` and `file-pass` to its config and set other credentials on the profile. `check_edit` returns the ones from the file.
3. Export then parse returns the original profile for `ovpn-options`, with the link starting `openvpn:///` and containing no `#`.
4. `upstream_hosts` for `ovpn-mixed-remotes` returns all three hosts: `ovpn-mixed-remotes.example.test`, `198.51.100.51`, `backup.example.test`.

`openconnect.rs`
1. IPv6 server `2001:db8::1`, port 8443, username `Some("")`: `server` is `https://[2001:db8::1]:8443` and `username` is `""`.
2. `behind_entry` sets `no_udp` for both values of `effective_udp`.

`ikev2.rs`
1. Entry and exit give texts B and C. The link has no `auth` for `EapMschapv2` and `auth=psk` for `Psk`.
