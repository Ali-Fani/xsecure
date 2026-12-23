# Deferred: protocol and feature gaps vs ZedSecure

Source: ZedSecure README and `tools/cores.txt` (reviewed 2026-12-03). ZedSecure is AGPL-3.0: use it as a feature reference only and never copy code (see AGENTS.md rule 1).

## Protocols we do not have
- **DNS tunnels**: DNSTT, VayDNS, MasterDNS over UDP/TCP/DoT/DoH, as a SOCKS sidecar. DNSTT is planned (`plans/v0.2-provider-layer-plan.md`). This is the only protocol ZedSecure ships on desktop that we lack.
- **Chaining through sidecars** other than Xray, for example Xray over Tor. Two-hop chaining works for sing-box and Xray servers.

## Planned but not working yet
- OpenVPN and OpenConnect: built into sing-box, not yet tested against a real server. VPN-pushed DNS is not applied.
- IKEv2: EAP-MSCHAPv2 only, UDP 500/4500 only, not tested against a real server. `remote_id` and a custom CA are ignored (install the CA in Windows).
- Psiphon: hidden in the UI until there is a `psiphon-network.json` (Psiphon Inc. credentials or our own server).
- Naive: links parse and export, but connecting waits for `libcronet.dll`.

## Already covered
VLESS (Reality, Vision, XHTTP), VMess, Trojan, Shadowsocks, Hysteria2, WireGuard, AmneziaWG, TUIC, AnyTLS, ShadowTLS, SSH, Tor (obfs4, WebTunnel, Snowflake, Conjure).

## Features worth considering (not protocols)
- Raw Xray / sing-box JSON import (features.md: v1.x).
- DNS resolver scanner and MTU finder (resolver scanner is "Later").
- Built-in speed test.
- Encrypted, shareable "vault" config (ZedSecure `.zsx`, optional password and expiry).
- Russian and Chinese UI (we have English and Persian).
- Not applicable: SNI spoofing (needs root Android).
