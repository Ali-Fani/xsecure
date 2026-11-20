# ADR 0002: SOCKS sidecar engines behind sing-box (Xray, Tor, Psiphon, AmneziaWG, OpenConnect)

- Status: Accepted (revised 2026-11-20: generalised from "Xray only")
- Date: 2026-11-20

## Context

Some protocols are only implemented by their own engine, but each of these engines can expose a **local SOCKS5 proxy**:

| Engine | Why we need it | Exposes |
|---|---|---|
| xray-core | VLESS + XHTTP, and Xray-only REALITY/Vision variants and `fragment` | SOCKS inbound |
| tor.exe + lyrebird (obfs4, Snowflake, Conjure via pluggable transports) | Censorship fallback | SocksPort |
| psiphon-tunnel-core (ConsoleClient) | Censorship fallback | Local SOCKS/HTTP proxy |
| `xsecure-awg` (our Go helper on amneziawg-go's userspace netstack) | AmneziaWG ([ADR 0006](0006-interface-tunnels.md)) | SOCKS5 |
| openconnect.exe `--script-tun` + tunsocks | OpenConnect: AnyConnect, GlobalProtect, Fortinet, Pulse ([ADR 0006](0006-interface-tunnels.md)) | SOCKS5 |

We still want **one** place that owns the tunnel and split-tunnel rules.

## Decision

- sing-box always owns TUN, DNS and routing.
- For a profile that needs a sidecar:
  - The service starts that engine with a SOCKS listener on 127.0.0.1, using a random port and random credentials where the engine supports them.
  - The sing-box `proxy` outbound becomes `socks` pointing at the sidecar.
- Each sidecar's own outbound traffic is routed `direct` by a `process_path` rule on its binary, which prevents loops.
- Each sidecar implements one Rust trait in the service:
  ```rust
  trait Sidecar { fn build_config(&self, p: &Profile) -> Result<Files>; fn ready(&self) -> Readiness; }
  ```
  `core::engine_for(profile)` picks the sidecar, and that choice is unit tested.
- All binaries are pinned and checksummed in `engines/versions.toml`.

```
app ─▶ TUN (sing-box) ─▶ rules ─┬─▶ direct
                                └─▶ proxy ─┬▶ sing-box outbound            (VLESS, Hy2, …)
                                           └▶ socks 127.0.0.1 ─▶ sidecar   (xray / tor / psiphon /
                                                                            xsecure-awg / openconnect)
```

## Consequences

- Split tunneling, geo rules and DNS are identical for every sidecar profile.
- Adding a sidecar engine means one binary pin plus one `Sidecar` implementation.
- UDP depends on the sidecar. Xray supports SOCKS UDP, Tor has none, and Psiphon's is limited. The UI must show "TCP only" for Tor, and UDP is blocked rather than leaked for those profiles.
- **Licenses:** psiphon-tunnel-core is GPL-3.0 (to be verified) and is shipped as a separate, unmodified executable with its source offered. Tor is BSD-3. Xray is MPL-2.0. OpenConnect is LGPL-2.1. tunsocks still needs checking.
- `xsecure-awg` is **our own separate program**. It links amneziawg-go (MIT) and gVisor's netstack (Apache-2.0), and Apache-2.0 can't be combined with GPL-2.0. So it is licensed **GPL-3.0-or-later** (or MIT), and it never contains ported Windscribe code ([ADR 0008](0008-license-gpl-2.md)).
