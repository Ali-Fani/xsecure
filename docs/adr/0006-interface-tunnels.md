# ADR 0006: Full-VPN protocols, hybrid design (userspace where possible, reused signed drivers for app rules)

- Status: Accepted (revised 2026-11-20 after the [bind-interface spike](../../spikes/0006-bind-interface/README.md))
- Date: 2026-11-20

## Update 2026-12-23

OpenVPN and OpenConnect are now native sing-box endpoints (kind A), so no second adapter or driver is needed for them. The kernel-tunnel design below applies to IKEv2 only.

IKEv2 update (2026-12-23): Windows RAS still dials the connection, but only as a link. Its adapter gets a default route of metric 9999, and sing-box runs in front with `proxy` as a direct outbound bound to that adapter. Split tunneling therefore works as for any sing-box server, with no split driver and no route rules, which replaces the IKEv2 parts of the design below. The entry lives in the all-users phonebook as `XSecure IKEv2`, so Windows lists it; one IKEv2 link can run at a time.

## Context

v1 must support AmneziaWG, WireGuard, OpenVPN, IKEv2 and OpenConnect next to the proxy protocols.

The first design made sing-box the router for these too: a `direct` outbound with `bind_interface` set to the VPN's adapter. **The spike rejected it.** On Windows (sing-box 1.14.4), traffic bound to a second TUN adapter never reached it in 8 configurations. It looped back into the router's own TUN instead, even with a last-resort route on the VPN adapter and the source address forced.

Windscribe and Mullvad solve app split tunneling with a **WFP callout driver** that moves sockets to the physical or the VPN interface ([research](../research/windscribe-desktop.md)). Writing and signing our own driver costs an EV certificate, Partner Center and kernel work, and may not be possible from a sanctioned country ([ADR 0007](0007-wfp-driver-deferred.md)).

Two already-signed split-tunnel drivers exist (both have Microsoft attestation catalogs, verified on a real machine):

| | **Windscribe** `WindscribeSplitTunnel.sys` | **Mullvad** `mullvad-split-tunnel.sys` |
|---|---|---|
| License | GPL-2.0 (same as ours, so we may port its user-mode agent) | MPL-2.0 / GPL-3.0+ |
| Modes | **Include + exclude** (`isExclude`, redirects binds to the physical or the VPN IP) | **Exclude only** |
| Interface | No IOCTLs. User mode adds WFP filters referencing 4 fixed callout GUIDs and passes a `WINDSCRIBE_CALLOUT_DATA` struct | 11 IOCTLs (broke in 1.3.0.0) |
| Child processes | Not automatic (exact exe app-ID) | Automatic (process tree) |
| Coexists with the vendor's app | ❌ Callout GUIDs are compiled in | ✅ Configurable sublayer GUIDs since 1.3. AmneziaVPN already redistributes it |
| Size | About 580 lines of C | Larger, more defensive |

## Decision

Each protocol runs in one of three ways:

| Kind | Protocols | Engine | Split tunneling in v1 |
|---|---|---|---|
| **A. sing-box outbound** | VLESS, VMess, Trojan, SS, Hysteria, TUIC, SSH, AnyTLS, ShadowTLS, Naive, **WireGuard** (userspace `endpoint`) | sing-box | **Full** ([ADR 0005](0005-split-tunneling-model.md)): apps, IPs, domains, geo, include and exclude |
| **B. SOCKS sidecar** ([ADR 0002](0002-socks-sidecar-engines.md)) | Xray, Tor, Psiphon, **AmneziaWG**, **OpenConnect** | Sidecar behind sing-box | **Full**, same as A |
| **C. Kernel-adapter tunnel** | **OpenVPN**, **IKEv2** | openvpn.exe (ovpn-dco / Wintun), Windows RAS. **No sing-box** | See below |

### B: userspace sidecars for AmneziaWG and OpenConnect

- **AmneziaWG:** a small Go helper (`xsecure-awg`) built on amneziawg-go with its userspace netstack (`tun/netstack`), exposing SOCKS5 on 127.0.0.1. There's no adapter and no driver.
- **OpenConnect:** `openconnect --script-tun --script "tunsocks -D 127.0.0.1:<port>"`. OpenConnect feeds packets to tunsocks, which runs a userspace stack and exposes SOCKS5. There's no adapter.
- Both are pinned and checksummed like the other sidecars. UDP support depends on the helper and must be tested.

### C: OpenVPN and IKEv2

The VPN owns routing, like Windscribe's design.

1. **Connecting.**
   - **OpenVPN:** bundled `openvpn.exe` 2.6+, with the **ovpn-dco** driver when available and Wintun otherwise (both already signed by OpenVPN Inc / WireGuard LLC). It is controlled over the management interface.
   - **IKEv2:** a RAS phonebook entry plus `RasDial` (EAP-MSCHAPv2 or certificate).
2. **IP, GeoIP and hostname rules (include and exclude) become routes.** This is ported from Windscribe `routes_manager.cpp` / `hostnames_manager` (GPL-2.0, [ADR 0008](0008-license-gpl-2.md)).
   - **Exclude:** the VPN keeps its default route, and matched prefixes are routed via the physical gateway.
   - **Include:**
     - Delete the VPN's default routes (OpenVPN `0/1 + 128/1`, RAS on-link `/0`).
     - Add a last-resort `/0` on the VPN adapter.
     - Route matched prefixes via the VPN.
   - **GeoIP:** the CIDR list comes from the same `.srs` rule-sets, **aggregated** to keep the route table small. There's a soft cap with a UI warning.
   - **Hostnames:** resolved periodically to `/32` and `/128` routes. **Only exact hostnames work.** Suffix, keyword, regex and GeoSite are not available for kind C.
3. **App rules use a reused signed driver: Windscribe's driver first, Mullvad's as the fallback.**

   **Primary: Windscribe's driver (include + exclude).**
   - We ship Windscribe's **signed, unmodified** `WindscribeSplitTunnel.sys` + `.cat` + `.inf` from their official installer, pinned by SHA-256. It's installed as a non-PnP kernel service named `xsecure-st-wsc`, with its GPL-2.0 license and a source link in `licenses/`.
   - The agent is **ported from Windscribe** (`helper/windows/split_tunneling/`: `callout_filter.cpp`, `split_tunneling.cpp`, `close_tcp_connections.cpp`, `apps_ids.cpp`) into Rust in `xsecure-service`. Ported files are `GPL-2.0-only` and carry `Ported from` headers ([ADR 0008](0008-license-gpl-2.md)).
   - **How it works:**
     - The agent adds user-mode WFP filters at `ALE_CONNECT_REDIRECT` (TCP) and `ALE_BIND_REDIRECT` (UDP and other traffic), v4 and v6, for each matched app ID.
     - The filters reference the driver's callouts, with a provider context of `{localIp, vpnIp, isExclude, address list}`.
     - The driver moves each socket to the physical IP (exclude) or the VPN IP (include).
     - Existing TCP connections are closed when rules change.
   - **Child processes** aren't inherited by the driver. The service watches process starts (ETW `Microsoft-Windows-Kernel-Process`) and adds a child's exe path while its parent is a matched app. Until the next spike proves that's reliable, the UI suggests listing helper exes explicitly.

   **Fallback: Mullvad's driver (exclude only).**
   - It's used when the Windscribe driver **can't register its callouts**, which typically happens because Windscribe itself is installed and its fixed GUIDs are taken. It's also used if the pinned Windscribe binary stops loading (revoked or blocklisted).
   - We ship Mullvad's **signed, unmodified** `mullvad-split-tunnel.sys` **≥ 1.3.0.0** (configurable sublayer GUIDs) under the MPL-2.0 option, as the service `xsecure-st-mvd`.
   - Our **own agent**, written in Rust from the documented IOCTLs (we don't port Mullvad's GPL-3 agent code):
     - `INITIALIZE`, passing our sublayer GUIDs
     - `REGISTER_PROCESSES`
     - `REGISTER_IP_ADDRESSES`, re-sent whenever an adapter changes
     - `SET_CONFIGURATION` / `CLEAR_CONFIGURATION`
     - `DEQUEUE_EVENT` / `GET_STATE`
   - **In fallback mode, include rules for apps are disabled.** The UI explains why ("Windscribe is installed: app rules for OpenVPN/IKEv2 are exclude-only") and how to get them back.

   **Selection** happens at connect time in the service: try Windscribe's driver, then Mullvad's, then none (app rules are disabled with a UI error, and IP and host rules still work). The chosen backend is shown in diagnostics.
4. **Kill switch:** user-mode WFP filters in the service, ported from Windscribe `firewallfilter.cpp`. Excluded apps are allowed out the physical NIC.

### What the UI shows for each protocol kind

| Matcher | A / B | C (OpenVPN, IKEv2) |
|---|---|---|
| Apps | Include + exclude | Include + exclude (Windscribe driver); **exclude only** on the Mullvad fallback |
| IP / CIDR | Include + exclude | Include + exclude (routes) |
| Domains | Exact, suffix, keyword, regex | **Exact hostnames only** (resolved to routes) |
| GeoIP | ✅ | ✅ (aggregated routes) |
| GeoSite | ✅ | ❌ |

`xsecure-core` validates a routing profile against the active protocol kind. Matchers that don't apply are shown greyed out with an explanation, never silently dropped.

## Consequences

- No driver of our own in v1, and no EV certificate.
- Every protocol except OpenVPN and IKEv2 gets full split tunneling through sing-box. OpenVPN and IKEv2 get Windscribe's feature set, including inclusive app rules, except when only the Mullvad fallback is available.
- Two split-tunnel engines (sing-box rules, and routes + driver), plus two driver backends, mean more test matrices.
- **Depending on third-party signed binaries:**
  - The binaries are signed as "Windscribe Limited" and "Mullvad VPN AB". We must never imply we're affiliated, and asking both vendors as a courtesy is recommended.
  - Their interfaces can change (Windscribe's struct and GUIDs, Mullvad's IOCTLs), so binaries are pinned and upgrades are deliberate and tested.
  - If a certificate is revoked or a driver is blocklisted, the service falls back to the other driver. If both fail, only app rules for kind C stop working.
- **Verify in a VM spike before M3** (never on a dev machine running Windscribe):
  - The Windscribe driver under our service name, include and exclude, with OpenVPN-DCO and RAS IKEv2.
  - The GUID clash when Windscribe is installed, with automatic fallback to Mullvad ≥ 1.3, coexisting with Mullvad or Amnezia installed (device-object name clashes?).
  - Tracking child processes through ETW.
  - Memory integrity (HVCI) on.
  - Route surgery for include mode.
  - The `xsecure-awg` and `openconnect + tunsocks` sidecars, including UDP.
