---
name: add-chain-protocol
description: Add a protocol or engine to xsecure's two-hop chaining (entry -> exit), or add a new protocol that must support it. Use when a protocol is refused as entry or exit, or when adding WARP, VPN Gate, Aether, DNSTT, Tor/Psiphon/AmneziaWG/IKEv2 chaining or any other transport.
---

# Adding a protocol to chaining

Path: this PC -> **entry** -> **exit** (the selected server) -> internet. The entry is one global setting; servers are never copied or modified for it.

## 1. Decide the shape first

Answer these from the engine's official docs and then prove them with the real binary:

| Question | If no |
|---|---|
| Entry: can it expose a local proxy, or be a sing-box outbound/endpoint other outbounds can `detour` to? | cannot be an entry |
| Exit: can ALL of its upstream traffic (handshake, DNS, bootstrap, UDP) go through a proxy or a bound interface? | cannot be an exit |
| Does it carry UDP as entry? | UDP-based exits behind it must be refused |
| Does it need UDP to reach its server? | needs a UDP-capable entry |

One upstream packet that skips the entry is a leak of the user's address. If you cannot show that everything goes through, refuse the combination.

## 2. Where the code is

| What | Where |
|---|---|
| Eligibility and reasons | `Facts::entry` / `Facts::exit` (`Hop`, with the refusal text) in each driver in `crates/xsecure-core/src/protocols/`; `validate_chain_hop` and `validate_chain` in `singbox/mod.rs` |
| UDP rules | `Facts::udp`, `udp_needs_udp_path` and `dial` in the driver; `chain_supports_udp`, the `needs_udp` check |
| sing-box native exit | `configure_chain_exit` (`detour`, resolver for endpoints); per-protocol quirks in `Driver::behind_entry` |
| Selector/Auto/URL-test members | `group_member`, `build_group_members` |
| Hosts that bypass the tunnel | `direct_hosts`, `Driver::upstream_hosts`: these must be the ENTRY's hosts |
| Sidecar processes and entry bridge | `xray_members`, `add_entry_bridge`, `require_xray_entry` in `crates/xsecure-service/src/supervisor.rs` |
| Sidecar config | `crates/xsecure-core/src/sidecar/` |
| IPC (`chain.get`, `chain.set_entry`, `chain.path`) | `crates/xsecure-service/src/ipc_server.rs` (`entry_reason`, `validate_entry_change`, `chain_path`) |
| Kill switch and firewall exemptions | `target_meta`, `killswitch.rs`, `bypass.rs` |

The UI holds **no** eligibility rules: it shows whatever `chain.get` returns. A protocol normally needs no UI change for chaining.

## 3. Steps

1. Write the failing test first: a row in the eligibility unit tests, and a loopback e2e in `crates/xsecure-service/tests/ipc_e2e.rs`.
2. Change the driver's `Hop::Disabled` to `Native` or `XrayBridge`, only for the direction you are adding.
3. Exit, native: set `detour` in `configure_chain_exit`. Exit, sidecar: point its upstream proxy setting at the loopback entry bridge, with credentials.
4. Entry, sidecar: start it even when it is not the selected server, expose its authenticated loopback SOCKS port, and `detour` to that.
5. Make sure a failed entry fails the connection. Never fall back to connecting directly.
6. Check live server switching, Auto, URL test, proxy mode, TUN mode, and kill switch on.
7. Reasons shown to users are short plain English and contain no server address or secret.

## 4. Proving it

```sh
# engines: copy the main checkout's engines/bin first
XSECURE_SINGBOX=<abs path>/engines/bin/sing-box.exe XSECURE_E2E=1 cargo nextest run --workspace --locked --no-fail-fast
cargo clippy --workspace --all-targets --locked -- -D warnings
```

The e2e must observe traffic at BOTH test hops; `sing-box check` passing proves only that the config parses. Report what was proven with traffic and what was config only. TUN mode and real servers need a manual check.

## Gotchas already hit

- `detour` on ShadowTLS is accepted but its dialer ignores the destination: refused.
- OpenConnect needs `no_udp` behind a proxy.
- WireGuard/OpenVPN/OpenConnect endpoints resolve names themselves: give them a resolver reached through the entry.
- A sidecar that opens its local port before its tunnel is up (dnstt) passes a port check while dead: probe real traffic.
- UDP-mode DNS clients can be captured by our own TUN DNS hijack.
- `auto_picks_a_working_server_and_fails_over` fails while the machine's VPN is connected; do not "fix" it.
