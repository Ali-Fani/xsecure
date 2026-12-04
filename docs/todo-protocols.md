# Deferred: protocol and feature gaps vs ZedSecure

Source: ZedSecure README and `tools/cores.txt` (reviewed 2026-12-03). ZedSecure is AGPL-3.0: use it as a feature reference only and never copy code (see AGENTS.md rule 1).

## Protocols we do not have
- **DNS tunnels**: DNSTT, VayDNS, MasterDNS over UDP/TCP/DoT/DoH, as a SOCKS sidecar (features.md lists DNSTT as "Later"). This is the only protocol ZedSecure ships on desktop that we lack.
- **Engine chaining** in both directions, for example Xray over Tor (features.md: "Later").

## Planned but not working yet
- OpenVPN `.ovpn` and IKEv2 kernel tunnels (M3b).
- Naive: links parse and export, but connecting waits for `libcronet.dll`.

## Already covered
VLESS (Reality, Vision, XHTTP), VMess, Trojan, Shadowsocks, Hysteria2, WireGuard, AmneziaWG, TUIC, AnyTLS, ShadowTLS, SSH, Psiphon, Tor (obfs4, Snowflake, Conjure), OpenConnect.

## Features worth considering (not protocols)
- Raw Xray / sing-box JSON import (features.md: v1.x).
- DNS resolver scanner and MTU finder (resolver scanner is "Later").
- Built-in speed test.
- Encrypted, shareable "vault" config (ZedSecure `.zsx`, optional password and expiry).
- Russian and Chinese UI (we have English and Persian).
- Not applicable: SNI spoofing (needs root Android).
