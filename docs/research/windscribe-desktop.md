# Research notes: Windscribe Desktop-App

Source: https://github.com/Windscribe/Desktop-App (master, read 2026-11-20). I read file listings and grepped key sources.

**License: GPL-2.0.** xsecure is GPL-2.0 ([ADR 0008](../adr/0008-license-gpl-2.md)), so we may port this code, keeping its copyright notices and SPDX/`Ported from` headers.

## Windows split tunneling

- **Mechanism.** Own WFP callout kernel driver (`src/splittunneling/windows/`, `CalloutFunctions.c`):
  - **TCP:** `ALE_CONNECT_REDIRECT_V4/V6`
  - **UDP and other traffic:** `ALE_BIND_REDIRECT_V4/V6`
  - The callout **rewrites the socket's local address** to either the physical adapter IP (`localIp`) or the VPN adapter IP (`vpnIp`), so Windows routes the flow out of that interface. Packets are never processed in userspace.
- **Filters.** Installed per app by the user-mode helper (`src/helper/windows/split_tunneling/callout_filter.cpp`, `apps_ids.cpp`).
- **Rule changes.** Existing TCP connections are closed (`close_tcp_connections.cpp`) so new rules take effect.
- **IPs and hostnames.** Not handled by the driver. They are **routing-table entries** (`routes_manager.cpp`, `hostnames_manager/ip_routes.cpp`). Hostnames are resolved by `DnsResolver` and the resulting IPs become routes, in either exclusive or inclusive mode (`setSettings(isExclude, ips, hosts)`).
  - Consequence: there are no wildcard or suffix domains and no SNI matching.
  - A v6 anti-leak block exists for inclusive mode.
- **Signing.** `sign/` contains a DigiCert EV root plus amd64/i386 and `sign.bat`. A kernel driver needs an EV certificate **and** Microsoft attestation signing (Partner Center) on Win10+.

## Protocols on Windows

| Protocol | How |
|---|---|
| WireGuard | Bundled **wireguard-nt** (`helper/windows/wireguard/`). The config writer also has **AmneziaWG** extensions (jitter ranges). |
| OpenVPN | Bundled `openvpn.exe`, driven over its management channel (`ovpn_msg_channel.cpp`), with the **ovpn-dco** driver or Wintun |
| IKEv2 | Built-in Windows RAS (`ikev2route.cpp`, `reinstall_wan_ikev2.cpp` repairs the WAN Miniport) |
| Stealth / WSTunnel | OpenVPN wrapped in stunnel or wstunnel (not checked in detail) |

## Other notes

- **Kill switch and leak protection:** WFP filters in the helper (`firewallfilter.cpp`, `dns_firewall.cpp`, `ipv6_firewall.cpp`, `firewallonboot.cpp`). They block everything except the tunnel and allowed apps, and are also active at boot.
- **Linux split tunneling:** cgroups plus a process monitor that moves PIDs into the cgroup, then fwmark, nftables and `ip rule` (`helper/linux/split_tunneling/cgroups.cpp`, `network_marks.h`).
- **macOS split tunneling:** a Network Extension `NETransparentProxyProvider` (`src/splittunneling/macos/TransparentProxyProvider.mm`, `FlowTCP.mm`, `FlowUDP.mm`) that proxies matched flows itself.
- **Helper:** a Windows service (`win32service.cpp`) with a separate UI client, the same split as our [ADR 0003](../adr/0003-rust-core-privileged-service.md).

## What we take from it

1. App split tunneling that works with **any** adapter-based VPN is done by **re-binding sockets in the kernel**. Our spike showed the userspace version, sing-box `bind_interface`, doesn't work on Windows. So for OpenVPN and IKEv2 we **reuse Windscribe's signed driver** and port its agent, with Mullvad's driver as the fallback ([ADR 0006](../adr/0006-interface-tunnels.md), [ADR 0007](../adr/0007-wfp-driver-deferred.md)).
2. Route-table hostname matching is weak: it can't handle wildcards and goes stale when IPs change. We use it only for OpenVPN and IKEv2, where nothing better exists. Everything else uses sing-box's sniff- and DNS-based domain matching.
3. A WFP kill switch and a boot-time firewall belong in the service, not the engine.
4. On macOS, use NETransparentProxyProvider when we get there.
