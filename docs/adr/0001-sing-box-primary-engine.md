# ADR 0001: sing-box is the primary engine

- Status: Accepted
- Date: 2026-11-20

## Context

xsecure needs a TUN-mode proxy engine that can route by **process**, **IP/CIDR**, **domain** and **geo**, on Windows first and on Linux and macOS later. Writing our own packet stack (TUN, TCP/IP, sniffing, DNS hijack, protocol clients) would cost months, and the result would be worse than existing engines.

The candidates were:

| Engine | TUN | Process rules | Domain/IP rules | Geo | Protocol breadth | Language |
|---|---|---|---|---|---|---|
| **sing-box** | Built in, cross-platform (wintun, utun, /dev/net/tun) | `process_name`, `process_path` on Windows, Linux, macOS | Yes | `rule_set` (.srs, remote or local) | Wide | Go |
| Xray-core | Recent, less mature | Limited | Yes | geoip.dat / geosite.dat | Wide, and has XHTTP | Go |
| mihomo (Clash Meta) | Yes | Yes | Yes | Yes | Wide | Go, but YAML and Clash-style config |

## Decision

sing-box is the default engine. Every proxy-protocol and sidecar connection (kinds A and B in [ADR 0006](0006-interface-tunnels.md)) goes through a sing-box TUN inbound, and the split-tunnel rules compile into sing-box `route` rules (see [ADR 0005](0005-split-tunneling-model.md)). OpenVPN and IKEv2 are the exception: they run without sing-box.

- We ship an **upstream** sing-box binary, pinned to one version in the repo (`engines/versions.toml`), with its SHA-256 recorded. Upgrading the pin is a reviewed change.
- The engine runs as a **child process** of the service, not linked in through cgo or libbox. Crash isolation and easy upgrades are worth more than the small IPC cost.
- We talk to it through generated config files plus its local `clash_api` (bound to 127.0.0.1 with a random per-session secret) for traffic stats, connection lists and URL tests.

## Consequences

- We get TUN, routing, sniffing, DNS and fake-IP without writing them ourselves.
- sing-box config changes between versions (geoip/geosite were removed in 1.12, and WireGuard moved to `endpoints`), so the config generator targets **one pinned version**. It has golden-file tests and the pin is bumped on purpose.
- The Xray-only XHTTP transport is not available here. [ADR 0002](0002-socks-sidecar-engines.md) covers it.
- Before relying on any sing-box fact used here (process matching on each OS, Naive support, and so on), verify it against the docs of the pinned version.
