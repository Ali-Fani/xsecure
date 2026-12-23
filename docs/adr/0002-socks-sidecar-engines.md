# ADR 0002: SOCKS sidecar engines behind sing-box (Xray, Tor, Psiphon, AmneziaWG, OpenConnect)

- Status: Accepted (revised 2026-11-20: generalised from "Xray only")
- Date: 2026-11-20

## Update 2026-12-23

The OpenConnect sidecar (`openconnect --script-tun` + tunsocks) was removed: `--script-tun` does not work on Windows. sing-box now speaks OpenConnect itself.

Engines are now described by the `SidecarEngine` trait in `crates/xsecure-service/src/engines/` ([ADR 0012](0012-provider-layer.md)), which replaces the trait sketched below.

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
- All binaries are pinned and checksummed in `engines/versions.toml`:
  - `xray` (`v26.11.9`, `Xray-windows-64.zip` + `xray.exe` SHA-256) — also provides Xray `fragment` and XHTTP/REALITY/Vision variants.
  - `tor` (`16.0.1` Tor Expert Bundle, bundling Tor `0.4.9.16` `tor.exe` + `lyrebird.exe` SHA-256).
  - `psiphon-tunnel-core`: `Psiphon-Labs/psiphon-tunnel-core` (`v2.0.43`, commit `66e249dde58a8f90fed17d3773d987942f100425`) publishes only mobile/client library zips (`Psiphon-*-Library.zip`) and `Psiphon-Labs/psiphon-tunnel-core-binaries` has no releases (only a 32-bit `psiphon-tunnel-core-i686.exe` RC file). Windows x64 `psiphon-tunnel-core.exe` must be built from the pinned commit with Go 1.26.0+ (`GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o psiphon-tunnel-core.exe ./ConsoleClient`); see `engines/versions.toml`.
  - `xsecure-awg`: first-party Go SOCKS5 helper in `helpers/xsecure-awg/` (built on `amneziawg-go` + gVisor userspace netstack; supports UDP over SOCKS5). Service wiring (`AmneziaWgSidecar`) is implemented; `exe_sha256` will be pinned in `engines/versions.toml` before M4 packaging.
  - `openconnect` + `tunsocks`: `openconnect.exe --script-tun --script "<tunsocks.exe> -D 127.0.0.1:<port>"` with `passwd-on-stdin` (passwords piped via stdin and never placed on CLI or disk). Service wiring (`OpenConnectSidecar`) holds `FILE_SHARE_READ` anti-TOCTOU locks on both binaries; `exe_sha256` and `tunsocks_sha256` will be pinned in `engines/versions.toml` before M4 packaging.

```
app ─▶ TUN (sing-box) ─▶ rules ─┬─▶ direct
                                └─▶ proxy ─┬▶ sing-box outbound            (VLESS, Hy2, …)
                                           └▶ socks 127.0.0.1 ─▶ sidecar   (xray / tor / psiphon /
                                                                            xsecure-awg / openconnect)
```

## Consequences

- Split tunneling, geo rules and DNS are identical for every sidecar profile.
- Adding a sidecar engine means one binary pin plus one `Sidecar` implementation.
- UDP depends on the sidecar. Xray and `xsecure-awg` support SOCKS UDP; Tor, Psiphon, and OpenConnect (`tunsocks`) are TCP-only, so the UI/CLI shows a "TCP only" badge and UDP is blocked rather than leaked for those profiles.
- **Licenses:** `psiphon-tunnel-core` is **GPL-3.0-or-later** (verified in `ConsoleClient/main.go`) and is shipped as a separate, unmodified executable (built from pinned upstream source) with its source offered. Tor + lyrebird are BSD-3-Clause. Xray is MPL-2.0. OpenConnect is LGPL-2.1. `tunsocks` (`russdill/tunsocks`) is verified as **BSD-3-Clause** (modified BSD / lwIP license).
- `xsecure-awg` is **our own separate program** in `helpers/xsecure-awg/`. It links amneziawg-go (MIT) and gVisor's netstack (Apache-2.0), and Apache-2.0 can't be combined with GPL-2.0. So it is licensed **GPL-3.0-or-later** (or MIT), and it never contains ported Windscribe code ([ADR 0008](0008-license-gpl-2.md)).
