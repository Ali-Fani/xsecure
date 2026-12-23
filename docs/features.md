# Features and engine scope

Legend:
- **v1:** the first Windows release
- **v1.x:** after v1, still Windows
- **Later:** after Linux and macOS ship
- **No:** not planned

## Engines

Each protocol runs in one of three ways ([ADR 0006](adr/0006-interface-tunnels.md)):
- **A. Outbound:** sing-box speaks the protocol itself and owns the TUN, DNS and split tunneling.
- **B. SOCKS sidecar:** a separate engine exposes a local SOCKS port behind sing-box ([ADR 0002](adr/0002-socks-sidecar-engines.md)). Split tunneling works the same as A.
- **C. Kernel tunnel:** IKEv2 owns its adapter and routing, without sing-box. Split tunneling uses routes plus a reused signed driver: Windscribe's, or Mullvad's as the fallback.

| Engine | Kind | Scope | Used for |
|---|---|---|---|
| sing-box (pinned upstream) | Router + outbounds | **v1** | TUN, routing, DNS, most protocols ([ADR 0001](adr/0001-sing-box-primary-engine.md)) |
| xray-core | SOCKS sidecar | **v1** | XHTTP and other Xray-only VLESS variants, TLS `fragment` (pinned in `engines/versions.toml`) |
| tor.exe + lyrebird (obfs4, Snowflake, Conjure) | SOCKS sidecar | **v1** | Censorship fallback, TCP only (pinned in `engines/versions.toml`) |
| psiphon-tunnel-core | SOCKS sidecar | **v1** | Censorship fallback (`GPL-3.0-or-later`, separate unmodified `ConsoleClient` executable built from pinned upstream commit; no prebuilt Win64 release asset). Hidden in the UI: it needs a `psiphon-network.json` we do not have |
| `xsecure-awg` (`helpers/xsecure-awg/`, Go helper on amneziawg-go's userspace netstack) | SOCKS sidecar | **v1** | AmneziaWG (`GPL-3.0-or-later`, separate executable; service wiring complete, binary pin pending M4) |
| sing-box `openconnect` endpoint | Outbound | **v1** | AnyConnect, GlobalProtect, Fortinet, F5, Pulse, Network Connect (no Array) |
| sing-box `openvpn-client` endpoint | Outbound | **v1** | OpenVPN (.ovpn) |
| Windows RAS (built in) | Kernel tunnel | **v1** | IKEv2 |
| Windscribe split-tunnel driver (signed, unmodified) | Driver for kind C | **v1** | App include and exclude for OpenVPN and IKEv2 |
| Mullvad split-tunnel driver ≥ 1.3 (signed, unmodified) | Driver for kind C | **v1** | Fallback: app exclude only |
| DNS tunnels (DNSTT and similar) | SOCKS sidecar | Planned | |

Planned providers, not available yet: Aether, DNSTT ([ADR 0012](adr/0012-provider-layer.md)).

## VPN Gate

**VPN Gate** is built in under Settings → Protocols. Review and accept the logging notice, refresh the list,
then add an individual relay to Servers. VPN Gate logs your IP address when you fetch the list and logs
your IP address and destinations when you connect. Volunteer relay operators log connection addresses and
packet headers. Academic-use-only entries are filtered from discovery. Added relays use OpenVPN.

## Cloudflare WARP

WARP servers are ordinary WireGuard profiles owned by the provider, so their keys, token and
licence cannot be read or exported. **Everyone who uses this PC shares the identity.** Nothing
contacts Cloudflare until you ask.

- **Identity:** register one (you accept Cloudflare's terms first), or import your own `.conf` file
  or `wireguard://` link; its keepalive is used unless you set one. Removing it is local only: a
  registered device stays at Cloudflare. Replacing or removing an identity stops any connection
  that holds the old key, and rebuilds it if it can.
- **WARP+:** enter a licence key and refresh the account. A new registration does not reuse it.
- **WARP-in-WARP:** a second identity to select as the entry server (see chaining).
- **Options:** endpoint and outer endpoint, endpoint IP family, tunnel IP family, MTU, keepalive,
  reserved bytes. With a keepalive set, the tunnel may stay up while another server is in use.
  The IP family choices apply where the identity lists addresses of that family.
- **Scan:** tries up to 12 of the identity's endpoints with real traffic and keeps the fastest.
  Disconnect and turn the entry server off first. A scan and a URL test or quality check of a
  WARP server take turns.

Not offered:

| Option | Why |
|---|---|
| Noise/obfuscation, SNI, Client Hello fragmentation, ECH, TLS verification, MASQUE, NAT64, handshake-via | These belong to Aether's own transport (phase 2), not plain WireGuard |
| Five scan modes | There is one scan, with real traffic |
| Automatic MTU search | Needs a large-packet test that does not exist |
| Getting an identity through another tunnel | Registration uses the current connection, otherwise direct; or import |
| DNS-only and Families modes | Use the DNS settings |
| Upstream proxy | Use an entry server |
| Organisation (Zero Trust) enrollment | Not in scope |

Not yet verified against Cloudflare itself: registration, licence and account calls (Cloudflare may
refuse a client that does not look like its own app), traffic through real endpoints, WARP+, whether
reserved bytes are required, a successful scan, and WARP-in-WARP traffic.

## Protocols

| Protocol | Engine | Scope |
|---|---|---|
| VLESS + TLS / REALITY / Vision | sing-box | v1 |
| VLESS + XHTTP | xray | v1 |
| VMess | sing-box | v1 |
| Trojan | sing-box | v1 |
| Shadowsocks (incl. 2022) | sing-box | v1 |
| Hysteria / Hysteria2 | sing-box | v1 |
| TUIC v5 | sing-box | v1 |
| WireGuard | sing-box (`endpoints`, userspace) | v1 |
| SSH | sing-box | v1 |
| AnyTLS, ShadowTLS | sing-box | v1 |
| Naive | sing-box, if the pinned version supports it (`naive+https://`/`naive+quic://` links parse & export; connecting deferred until `libcronet.dll` is bundled) | v1 |
| SOCKS5 / HTTP upstream proxies | sing-box | v1 |
| Tor (+ bridges) | tor sidecar | v1 |
| Psiphon | psiphon sidecar | v1 |
| AmneziaWG | xsecure-awg sidecar | v1 |
| OpenConnect (AnyConnect, GlobalProtect, Fortinet, Pulse) | sing-box | v1 |
| OpenVPN UDP/TCP | sing-box | v1 |
| IKEv2 (EAP-MSCHAPv2, certificate) | kernel tunnel | v1 |

Transports supported through sing-box: TCP, WS, gRPC, HTTP/2, HTTPUpgrade, QUIC, with TLS options (uTLS fingerprint, ALPN, SNI, allowInsecure) and mux.

## Import and profiles

| Feature | Scope |
|---|---|
| Share links: `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://` / `hy2://`, `tuic://`, `wireguard://`, `ssh://`, `anytls://`, Amnezia `vpn://` | v1 |
| Files: `.ovpn`, WireGuard/AmneziaWG `.conf`, Tor bridge lines | v1 |
| Manual forms: IKEv2, OpenConnect (server, auth type, credentials stored with DPAPI) | v1 |
| Paste from clipboard (one or many links) | v1 |
| Subscriptions: base64 link list, auto refresh, custom User-Agent | v1 |
| Subscriptions in sing-box JSON and Clash YAML formats | v1.x |
| Raw Xray / sing-box JSON import (parsed or allowlisted, see [ADR 0003](adr/0003-rust-core-privileged-service.md)) | v1.x |
| QR codes: scan from screen or image file | v1.x |
| Export a profile as a share link or QR code | v1 |
| Groups, sorting, search, duplicate detection | v1 |

## Connection

| Feature | Scope |
|---|---|
| TUN mode (system-wide), `strict_route` on. Kinds A and B; IKEv2 uses its own adapter | v1 |
| System proxy mode (HTTP + SOCKS on localhost, no TUN). Kinds A and B only | v1 |
| Latency test: TCP ping for every protocol; real URL test through the proxy for kinds A and B | v1 |
| Auto server picker: chooses by median delay, jitter and failures, switches live on failure or when another server stays clearly better, for all servers or one group. Native sing-box servers; Xray/AmneziaWG-only lists are picked by TCP ping at connect only | v1 |
| Usage statistics per app, split by tunnel and direct (session, 7 days, 30 days, all time). Stores executable file names only, never paths or sites | v1 |
| Kill switch (WFP filters in the service, blocking everything except the active tunnel adapter, the engine binaries and excluded apps, while connected or connecting) | v1 |
| Boot-time firewall (block until connected) | v1.x |
| Auto-connect at boot / on untrusted Wi-Fi | v1 / Later |
| Two-hop chaining (one entry server for manual connections, Auto and URL test), sing-box and Xray servers | v1 |
| Chaining with IKEv2, Tor, Psiphon or AmneziaWG; longer chains | Later |
| TLS fragment / anti-censorship tweaks | v1.x, Xray `fragment`, for profiles that need it |

## Split tunneling (headline feature, [ADR 0005](adr/0005-split-tunneling-model.md))

| Feature | Scope |
|---|---|
| Modes: Off / Include / Exclude | v1 |
| Match apps (picked from installed or running apps, or browse to an exe) | v1 |
| Match IP / CIDR (v4 and v6) | v1 |
| Match domains: exact, suffix, keyword, regex | v1 |
| GeoIP and GeoSite (remote rule-sets, cached) | v1 |
| Named split-tunnel groups (websites and IPs, each Direct or VPN, most specific entry wins, applied live) | v1 |
| Several routing profiles, switchable from the tray | v1 |
| Changes apply while connected: matcher edits live, server switch live, other changes by an automatic engine restart ([ADR 0005](adr/0005-split-tunneling-model.md)) | v1 (spike first) |
| Presets (for example "Iran direct", "Bypass LAN", "Only browsers") | v1 |
| Import and export rules as a file | v1.x |
| Block list (ads, trackers) | v1.x |
| Full feature set for kinds A and B (all protocols except IKEv2) | v1 |
| IKEv2: apps (include and exclude through Windscribe's driver; exclude only on the Mullvad fallback), IP/CIDR, GeoIP, exact hostnames. No domain suffix/keyword/regex, no GeoSite ([ADR 0006](adr/0006-interface-tunnels.md)) | v1 |
| A WFP driver of our own | No, unless both reused drivers fail ([ADR 0007](adr/0007-wfp-driver-deferred.md)) |

## DNS

| Feature | Scope |
|---|---|
| Split DNS that follows the routing split (remote DoH for proxied traffic, local DNS for direct traffic). Kinds A and B. IKEv2 uses the VPN's pushed DNS plus WFP DNS-leak filters | v1 |
| Custom DNS servers (UDP, DoT, DoH, DoQ) | v1 |
| FakeIP mode | v1.x |
| DNS resolver scanner | Later |

## App and UX (desktop)

| Feature | Scope |
|---|---|
| Tray icon: connect, switch server, switch routing profile, quit | v1 |
| Light, dark, high contrast and accent colour following the system; Mica backdrop | v1 |
| Live traffic speed (all kinds) and per-connection list (from `clash_api`, kinds A and B) | v1 |
| Log viewer (service + engine) with level filter | v1 |
| Start with Windows (UI minimized to the tray) | v1 |
| Toast notifications on connect, disconnect and errors | v1 |
| One-click UAC service start/install fallback when running portable/uninstalled | v1 |
| App update check (signed; engine pins only change through app updates) | v1.x |
| Localisation: English, Persian (RTL) | v1 |
| Encrypted profile backup/export (password-protected file) | Later |

## Installer and release packaging ([ADR 0010](adr/0010-installer-and-release-packaging.md))

| Feature | Scope |
|---|---|
| Custom themed setup bootstrapper (`xsecure-setup.exe`) wrapping WiX v5 MSI (`xsecure-x64.msi`): single UAC prompt, light/dark UI, optional autostart / browser-host / CLI-PATH toggles, **Launch xsecure** finish screen | v1 (**M4**) |
| Silent / enterprise MSI install (`msiexec /i ... /quiet`), in-place upgrades preserving `%ProgramData%\xsecure\`, and safe uninstall running `--cleanup-killswitch` | v1 (**M4**) |
| Portable `.zip` release + Chrome/Edge and Firefox extension archives + `SHA256SUMS.txt` | v1 (**M4**) |
| `licenses/` + `NOTICE` + corresponding-source links bundled and shown during setup ([ADR 0008](adr/0008-license-gpl-2.md)) | v1 (**M4**) |
| Automated staging (`scripts/package.ps1`) and tag-triggered GitHub Release workflow (`.github/workflows/release.yml`, optional Authenticode signing hook) | v1 (**M4**) |

## Browser extension (Chrome, Edge, Firefox, [ADR 0009](adr/0009-browser-extension.md))

Talks to the service through a native-messaging host (`xsecure-native-host.exe`) that only allows a fixed set of methods. It never reads credentials or exports profiles.

| Feature | Scope |
|---|---|
| Toolbar badge with connection state and latency | v1 |
| Popup: connect/disconnect, server picker (groups, search, ping, Auto fastest), mode, routing-profile switcher | v1 |
| Current site: route indicator (via VPN / direct, and which rule matched) | v1 |
| One-click **Via VPN** / **Direct** for the current site (registrable domain or exact host), mapped onto the active routing profile | v1 |
| Related domains: add the CDN/API hosts the tab loaded with one click | v1 |
| Context menus: route site, import a selected share link, add a selected URL as a subscription (with confirmation) | v1 |
| Browser-only mode: proxy just this browser through the local SOCKS port, Windows proxy untouched | v1 |
| WebRTC leak protection while connected | v1 |
| Keyboard shortcut to toggle; English and Persian (RTL) | v1 |
| Rule edits apply live without reconnecting (service-wide, [ADR 0005](adr/0005-split-tunneling-model.md)) | v1 |
| "Blocked here? Try via VPN" hint on failed page loads | v1.x |
| Temporary rules (session / 1 hour) | v1.x |
| Per-site PAC routing in browser-only mode | v1.x |
| Safari | Later |

## Not planned

- Root-only Android tricks (SNI spoofing and similar)
- Running engine binaries downloaded at runtime (supply-chain risk; engines only ship inside signed app updates)
- Our own server infrastructure or accounts: xsecure is a client only

## Decisions to revisit

- v1 scope is now large. Suggested internal milestones, all before the v1 release:
  - **M1:** sing-box outbounds + split tunneling
  - **M2:** SOCKS sidecars (xray, tor, psiphon)
  - **M1b:** live apply of routing/settings changes while connected (service-wide, used by the app and the extension, [ADR 0005](adr/0005-split-tunneling-model.md)), then the browser extension and native-messaging host ([ADR 0009](adr/0009-browser-extension.md)). It only needs M1 features, so it can land before M2; it starts with the live rule-set reload spike.
  - **M3:** AmneziaWG sidecar, OpenVPN and OpenConnect in sing-box, IKEv2 kernel tunnel, and the Windscribe/Mullvad driver backends (after the VM spike in ADR 0006)
  - **M4:** Packaging, custom themed installer & release workflow — `licenses/` + `NOTICE`, `scripts/package.ps1`, WiX v5 MSI (`xsecure-x64.msi`) wrapped in a custom themed setup bootstrapper (`xsecure-setup.exe`), portable zip, and tag-triggered `.github/workflows/release.yml` ([ADR 0010](adr/0010-installer-and-release-packaging.md))
- Installer decided: **WiX v5 MSI + custom themed setup bootstrapper** ([ADR 0010](adr/0010-installer-and-release-packaging.md)), rather than MSIX, so `LocalSystem` service registration and M3 kernel drivers (`ovpn-dco-win` and split-tunnel drivers) install cleanly in one step.
- `psiphon-tunnel-core` is verified as `GPL-3.0-or-later` (`ConsoleClient/main.go`).
- License decided: GPL-2.0, so Windscribe code can be ported ([ADR 0008](adr/0008-license-gpl-2.md)). ZedSecure is AGPL-3.0, which is incompatible with GPL-2.0, so **we do not copy ZedSecure code**.
