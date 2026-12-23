# Se7en Pro: user-facing options inventory

Scope: WARP, WARP MASQUE / Aether, VPN Gate, DNSTT, Tor, Psiphon, and chaining. Veep is excluded.
Date: 2026-12-23. Read-only inventory. No code was changed or run.

## Source and method

- Source root (third-party, untrusted, read only): `<se7en clone>\repo`. The scratchpad can be cleared, so re-fetch the repo if these references are needed again.
- Paths below are relative to that root and point into `Se7enPro/`, except where a full path is given.
- Labels are the English text the UI shows. Localized strings come from `Resources/Strings.en.xaml`, keyed as `Loc_*`. Hard-coded text is marked "(hard-coded)".
- "Key" is the C# property in `Models/UserSettings.cs`. Persisted JSON names are camelCase via `[JsonPropertyName]`, for example `aetherFragment`.
- "Default" is the `UserSettings.cs` initializer unless another source is given.
- Visibility rules are summarized from XAML bindings. They were not run.

## Structure findings

- Settings tabs (`ViewModels/SettingsViewModel.cs:21-31`): General, Network, Psiphon, Aether, Tor, Shard, Chained, Foxy. There is **no WARP tab, no VPN Gate tab, and no DNSTT tab**.
- WARP is configured on the **Aether** tab (the "Gool" protocol and the Cloudflare edge options) and on the **Chained** tab (the outer WARP leg of each chain).
- VPN Gate has **no settings of its own**. Its only selector is the outer WARP leg on the Chained tab.
- **DNSTT is not implemented.** A case-insensitive search for `dnstt` across the whole repo returns zero matches, including the strings. Nothing to inventory.
- Several keys are stored and loaded but have **no XAML binding** (not user-facing in these views). They are listed in section 9.

---

## 1. WARP (Cloudflare WARP, "Gool", WARP-on-WARP)

The Aether tab's protocol list is `masque`, `wireguard`, `warp`, `mim`. The `warp` entry is labelled "Gool". A `warp` selection maps to the WARP-on-WARP connection method (`SettingsViewModel.cs:252-253`, `2390-2391`).

| Option (as shown) | Key | Allowed values (as shown) | Default | file:line |
|---|---|---|---|---|
| Protocol Type | `AetherProtocol` | `masque` = MASQUE; `wireguard` = WireGuard; `warp` = Gool; `mim` = MASQUE on MASQUE | `masque` | `UserSettings.cs:144`; `Views/Settings/AetherSettingsView.xaml:74`; `SettingsViewModel.cs:2359-2365` |
| gool mode (label text is lowercase) | `AetherGoolMode` | `masque` = WireGuard over MASQUE; `masque_h2` = WireGuard over MASQUE (HTTP/2); `classic` = Classic WARP-in-WARP | `masque` | `UserSettings.cs:210`; `AetherSettingsView.xaml:77-90`; `SettingsViewModel.cs:3131-3135`, `3326`. Shown when `IsAetherWiwSelected` (protocol `warp` or `warp_on_warp`, `:2512`) |
| Transport Protocol | `AetherMasqueTransport` (mirrored by `AetherMasqueQuic`) | `h2` = HTTP/2 (TCP); `h3` = HTTP/3 (QUIC) | `h2` | `UserSettings.cs:373-391` (`h3` sets quic true); `AetherSettingsView.xaml:92-104`; `SettingsViewModel.cs:2806-2810`, `2828`. Hidden while the connection is forced to HTTP/2 (`ShowForcedH2`, `xaml:109`) |
| HTTP/3 Opener (hard-coded) | `AetherMasqueOpener` | `auto` = Auto; `stun` = STUN; `quic-v2` = QUIC v2; `off` = Off | `auto` | `UserSettings.cs:370`; `AetherSettingsView.xaml:110-120`; `SettingsViewModel.cs:2812-2818`. Shown only when HTTP/3 is active |
| IP Version (`Loc_aetherIpVersion`) | `AetherIpVersion`; per-protocol `AetherIpVersionMasque`, `AetherIpVersionMim`, `AetherIpVersionWireguard`, `AetherIpVersionWarp` | `4` = IPv4; `6` = IPv6; `dual` = IPv4 + IPv6 | `4` | `UserSettings.cs:177-189`; `AetherSettingsView.xaml:122-131`; `SettingsViewModel.cs:2707-2712` |
| Fast Mode / Balanced Mode / Resilient (preset radios, `Loc_aetherFastMode`, `Loc_aetherBalancedMode`, `Loc_aetherResilientMode`) | Sets `AetherScanMode` and `AetherNoize` together | Fast, Balanced, Resilient (`IsAetherFastMode`, `IsAetherBalancedMode`, `IsAetherResilientMode`) | n/a | `AetherSettingsView.xaml:132-150`; `SettingsViewModel.cs:2476-2479` |
| Edge IP Scan Mode (`Loc_aetherScanMode`) | `AetherScanMode`; per-protocol `AetherScanModeMasque`, `AetherScanModeMim`, `AetherScanModeWireguard`, `AetherScanModeWarp` | `turbo` = Turbo (Fastest Handshake); `balanced` = Balanced (Recommended); `thorough` = Thorough Benchmark; `verified` = Verified (Measured Edges Only); `ironclad` = Ironclad (Ultra Resilient) | `turbo` | `UserSettings.cs:147-159`; `AetherSettingsView.xaml:323-335` (Advanced expander); `SettingsViewModel.cs:2643-2650` |
| Noise / Jitter Obfuscation (`Loc_aetherNoise`) | `AetherNoize`; per-protocol `AetherNoizeMasque`, `AetherNoizeMim`, `AetherNoizeWireguard`, `AetherNoizeWarp` | Presets (radios): Auto, Normal, Strong (mapping not traced). Detailed list: `default` = Automatic; `off` = Disabled; `light` = Light (Low CPU); `firewall` = Firewall (Stateful DPI Bypass); `balanced` = Balanced (Recommended); `gfw` = GFW (Great Firewall Bypass); `aggressive` = Aggressive (Deep DPI Bypass) | `balanced`. Per protocol: masque `firewall`, mim `firewall`, wireguard `balanced`, warp `balanced` | `UserSettings.cs:162-174`; `AetherSettingsView.xaml:336-362` (radios at 348-352, detailed list at 358); `SettingsViewModel.cs:2465-2468`, `2674-2683` |
| MTU (`Loc_mtu`; hint "Tunnel packet size (576–1380)"; "Find best" button) | `AetherMtuMasque`, `AetherMtuWireguard`, `AetherMtuWarp`, `AetherMtuMim` (the active one is shown) | Free integer. Hint says 576–1380; not enforced here | `1280` each | `UserSettings.cs:591-600`; `AetherSettingsView.xaml:363-391` (textbox 379, scan button 380) |
| Manual Endpoint Override (`Loc_aetherManualEndpoint`) | `AetherManualPeer` (also stored per protocol, for example `AetherEndpointWarp`, `SettingsViewModel.cs:2594`) | Free text `IP:port`. Placeholder per protocol: warp `162.159.192.1:2408`; wireguard `162.159.193.1:2408`; mim `engage.cloudflareclient.com:2408` | `""` | `UserSettings.cs:192`, `288-297`; `AetherSettingsView.xaml:392-401`; `SettingsViewModel.cs:2527-2533`. Hidden when multi-hop peers are set (`ShowManualPeer`, `:2422-2425`) |
| Outer Endpoint Override / Inner Endpoint Override (WARP-in-WARP, classic Gool only) | `AetherWiwOuterPeer`, `AetherWiwInnerPeer` | Free text `IP:port`. Placeholders `162.159.192.1:2408` and `188.114.96.1:2408` | `""` | `UserSettings.cs:300-303`; `AetherSettingsView.xaml:425-433`; visible when `ShowMultiHopPeers` (`SettingsViewModel.cs:2421`) |
| Outer Endpoint Override / Inner Endpoint Override (MASQUE on MASQUE) | `AetherMimOuterPeer`, `AetherMimInnerPeer` | Free text `IP:port`. Placeholders `162.159.192.1:2408` and `engage.cloudflareclient.com:2408` | `""` | `UserSettings.cs:306-309`; `AetherSettingsView.xaml:441-450` (visible for mim) |
| Public NAT64 relay (`Loc_aetherGoolNat64Title`) | `AetherGoolNat64` | `off` = Off; `auto` = Auto (NL, GB, FI, US); `NL` = Netherlands; `GB` = United Kingdom; `FI` = Finland; `US` = United States | `""` (normalized) | `UserSettings.cs:261`; `AetherSettingsView.xaml:402-416`; `SettingsViewModel.cs:3166-3173` |
| Upstream Proxy / Exit Node (`AetherUpstreamProxyLabel`) | `AetherUpstreamProxy` | Free text URL. Hint: `socks5://127.0.0.1:10808` or `http://…` | `""` | `UserSettings.cs:264`; `AetherSettingsView.xaml:451-457`; `SettingsViewModel.cs:3647-3649`. Upstream proxy is not used in Direct mode for some protocols (see Psiphon section for the same restriction) |
| H3 Foreign Exit Handshake (`--handshake-via`) (`Loc_aetherHandshakeViaTitle`) | `AetherHandshakeVia` (preset dropdown `SelectedAetherHandshakeViaPreset`) | Presets: `""` = Off (Direct); `DE` = Germany; `NL` = Netherlands; `GB` = United Kingdom; `US` = United States; `FR` = France; `FI` = Finland; `SE` = Sweden. Free text also accepts a country code or a `socks5://` / `http://` URL | `""` | `UserSettings.cs:258`; `AetherSettingsView.xaml:458-481`; `SettingsViewModel.cs:3210-3219`. Shown only with HTTP/3 transport (`CanUseHandshakeVia`) |
| Use Cached Endpoints (Fast Reconnect) (`Loc_aetherFastReconnect`) | `AetherCacheEdges` | on / off | on (`true`) | `UserSettings.cs:327`; `AetherSettingsView.xaml:299-311` |
| MASQUE SNI (`Loc_aetherMasqueSni`) | `AetherMasqueSni` (preset dropdown `SelectedAetherMasqueSniPreset`) | Free text, comma-separated names. Presets: `""` = Default (www.cloudflare.com), then `MasqueSniProbe.PresetSnis` (for example github.com, speedtest.net, npmjs.com, and the ChatGPT set) | `""` | `UserSettings.cs:255`; `AetherSettingsView.xaml:152-206`; `SettingsViewModel.cs:3513-3526`; `Services/Aether/MasqueSniProbe.cs:54-`. Actions: Test/Upload button (`ScanAetherMasqueSniCommand`, `xaml:168-171`), "Test all SNI presets and custom names" checkbox (`xaml:200`) |
| Fragment Client Hello (MASQUE) (`Loc_aetherFragment`) | `AetherFragment` | on / off | off | `UserSettings.cs:397`; `AetherSettingsView.xaml:271-285` (MASQUE only) |
| Fragment Size Range (`Loc_aetherFragmentSize`) | `AetherFragmentSize` | Free text `min-max` bytes (hint "e.g. 100-200") | `16-32` | `UserSettings.cs:400`; `AetherSettingsView.xaml:521-537` (shown when fragmentation is on) |
| Fragment Delay Range (`Loc_aetherFragmentDelay`) | `AetherFragmentDelay` | Free text `min-max` ms (hint "e.g. 10-20 ms") | `2-10` | `UserSettings.cs:403`; `AetherSettingsView.xaml:521-537` |
| Fragment Client Hello (WireGuard) (`Loc_aetherFragment`) | `AetherFragmentWireguard` | on / off | off | `UserSettings.cs:282`; `AetherSettingsView.xaml:495-507` (wireguard only) |
| Split ClientHello on gool (`GoolFragmentLabel`) | `AetherGoolFragment` (nullable; when unset it follows `AetherFragment` or `AetherFragmentWireguard`) | on / off | unset (`null`) | `UserSettings.cs:279`; `AetherSettingsView.xaml:508-520`; `SettingsViewModel.cs:2428-2431`, `3327` |
| Encrypted ClientHello (ECH) (`EchLabel`) | `AetherEch` | on / off | off | `UserSettings.cs:367`; `AetherSettingsView.xaml:286-298`; `SettingsViewModel.cs:3332` |
| Verify TLS certificates (`TlsVerifyLabel`) | `AetherTlsVerify` | on / off | off | `UserSettings.cs:213`; `AetherSettingsView.xaml:482-494`; `SettingsViewModel.cs:3334` |
| Identity Acquisition Method (`Loc_aetherIdentityMethod`) | `AetherIdentityAcquisitionMethod` | `default` = Automatic; `direct` = Direct; `ech` = ECH; `lantern` = Lantern; `veep` = Veep; `v2ray` = V2Ray; `shard` = SHARD; `foxy` = Foxy | `default` | `UserSettings.cs:141`; `AetherSettingsView.xaml:538-550`; `SettingsViewModel.cs:2877-2887`. Actions: per-protocol "fetch" buttons (`xaml:658, 745, 832, 919`) and "Fetch & Save Identities" / cancel (`xaml:936, 943`) |

Aether "Refresh" for identity status (`xaml:576`) is an action, not a setting.

---

## 2. Aether / MASQUE: scope note

The MASQUE rows are in section 1. The Aether tab is the single place for WARP, MASQUE, WireGuard, and MASQUE-on-MASQUE settings.

---

## 3. Psiphon (Psiphon tab)

Strings: `Loc_psiphonSectionTitle` = "Psiphon & Conduit Engine Controls" (`Strings.en.xaml:593`).

| Option (as shown) | Key | Allowed values (as shown) | Default | file:line |
|---|---|---|---|---|
| Protocol Mode (`Loc_protocolModeLabel`) | `ProtocolMode` | `auto` = Automatic Negotiation; `direct` = Direct Connection; `cdn_fronting` = CDN Domain Fronting; `conduit` = Conduit Relay | `auto` | `UserSettings.cs:85`; `Views/Settings/PsiphonSettingsView.xaml:34-35`; `SettingsViewModel.cs:1929-1935` |
| Beast Mode (`Loc_beastModeLabel`) | `BeastMode` | on / off | off | `UserSettings.cs:88`; `PsiphonSettingsView.xaml:47-50`, `65-68`; shown for direct and CDN fronting (`ShowBeastMode`, `SettingsViewModel.cs:1981`) |
| Skip TLS Certificate Verification (`Loc_skipCertVerifyLabel`) | `CdnFrontingSkipCertVerify` | on / off | off | `UserSettings.cs:97`; `PsiphonSettingsView.xaml:80-83` |
| Auto-find Clean IPs & SNI (`Loc_autoFindCleanIpLabel`) | `AutoFindIpAndSni` | on / off | off | `UserSettings.cs:100`; `PsiphonSettingsView.xaml:95-98`; CDN fronting only (`CanUseAutoFind`, `SettingsViewModel.cs:1982`) |
| CDN Corpus (`Loc_cdnCorpus`): provider toggles | `FrontedMeekCDNScanBuiltInSets` (list of provider keys) | Keys and labels: `cloudflare` = Cloudflare; `google` = Google; `psiphon-akamai` = Psiphon (Akamai); `fastly` = Fastly; `psiphon-bunny` = Psiphon Bunny; `cloudfront` = CloudFront; `vercel` = Vercel; `github` = GitHub; `curated-fronting` = Curated Fronting; `legacy-android-overrides` = Legacy Android | `psiphon-akamai`, `fastly` | `UserSettings.cs:107-109`; `SettingsViewModel.cs:2119-2130`; `PsiphonSettingsView.xaml:109-124` |
| CDN Corpus presets | (writes the same list) | Cloudflare + Google (`cloudflare,google`); Akamai + Fastly (`psiphon-akamai,fastly`); All (10); Clear (`xaml:196-209`) | n/a | `xaml:196-209`; `SettingsViewModel.cs:2184-2237` |
| Save Found IPs & SNI (`Loc_saveFoundIpLabel`) | `SaveFoundIpsAndSni` | on / off | off | `UserSettings.cs:103`; `PsiphonSettingsView.xaml:223-226` |
| Establish Timeout (`Loc_establishTimeoutLabel`) | `EstablishTunnelTimeoutSeconds` | `0` = Forever (no timeout); `120` = 2 minutes; `300` = 5 minutes (recommended); `600` = 10 minutes; `1800` = 30 minutes | `300` | `UserSettings.cs:114`; `PsiphonSettingsView.xaml:238-241`; `SettingsViewModel.cs:2089-2096` |
| Custom CDN Fronting IPs (`Loc_customCdnIpsLabel`) | `CdnFrontingCustomIpList` | Free text, one IP per line | `""` | `UserSettings.cs:91`; `PsiphonSettingsView.xaml:257-263` |
| Custom SNI Hostnames (`Loc_customSniLabel`) | `CdnFrontingCustomSni` | Free text, one hostname per line | `""` | `UserSettings.cs:94`; `PsiphonSettingsView.xaml:269-274` |
| Reject Censored Relays (`Loc_conduitRejectCensored`) | `ConduitRejectCensoredCountries` | on / off | on | `UserSettings.cs:123`; `PsiphonSettingsView.xaml:290-293` |
| Conduit Station Selection (`Loc_conduitStationSelection`) | `ConduitMode` | `auto` = Auto Relay; `public` = Public Network; `peer` = Personal Peering | `auto` | `UserSettings.cs:117`; `PsiphonSettingsView.xaml:305-308`; `SettingsViewModel.cs:2006-2011` |
| Personal Peering / Compartment ID (`Loc_conduitPeerToken`) | `ConduitCompartmentId` | Free text (hint `Loc_conduitPeerTokenHint`) | `""` | `UserSettings.cs:120`; `PsiphonSettingsView.xaml:318-320` (shown for peer mode; the visibility binding was not traced) |
| Enable Upstream Proxy (`Loc_upstreamProxyEnable`) | `UpstreamProxyEnabled` | on / off | on | `UserSettings.cs:61`; `PsiphonSettingsView.xaml:365-368` |
| Proxy Protocol Type (`Loc_upstreamProxyScheme`) | `UpstreamProxyScheme` | `http` = HTTP / HTTPS Proxy; `socks5` = SOCKS5 Proxy (Recommended); `socks5h` = SOCKS5H Proxy (Remote DNS); `socks4a` = SOCKS4A Proxy (Legacy) | `http` | `UserSettings.cs:64`; `PsiphonSettingsView.xaml:408-411`; `SettingsViewModel.cs:1427-1433` |
| Proxy Host / IP (`Loc_upstreamHost`) | `UpstreamProxy` (combined host, port, and credentials string), plus `ProxyHost` in the UI | Free text, for example `127.0.0.1` or `proxy.corp` | `""` | `UserSettings.cs:58`; `PsiphonSettingsView.xaml:426-428` |
| Proxy Port (`Loc_upstreamPort`) | (part of `UpstreamProxy`) | Free text (hint `10808`) | `""` | `PsiphonSettingsView.xaml:440-446` |
| Proxy Auth Username (`Loc_upstreamAuthUser`) | `UpstreamProxyUsername` | Free text (optional) | `""` | `UserSettings.cs:67`; `PsiphonSettingsView.xaml:462-467` |
| Proxy Auth Password (`Loc_upstreamAuthPass`) | `UpstreamProxyPassword` | Free text (optional). Disabled for `socks4a` (`SupportsProxyPassword`, `SettingsViewModel.cs:1551-1552`) | `""` | `UserSettings.cs:70`; `PsiphonSettingsView.xaml:473-478` |
| Clear (upstream proxy) | (action) | Erases host, port, and credentials | n/a | `PsiphonSettingsView.xaml:341` (`ClearUpstreamProxyCommand`) |

Upstream proxy restriction: the proxy is used only in Direct Connection mode. It is disabled in Automatic Negotiation, Conduit, and CDN Fronting (`SettingsViewModel.cs:1985-1995`).

---

## 4. Tor (Tor tab)

Strings: `Loc_torOptionsTitle` = "Tor Options" (`Strings.en.xaml:881`); `Loc_torCoreTitle` = "Tor Core" (`:877`).

| Option (as shown) | Key | Allowed values (as shown) | Default | file:line |
|---|---|---|---|---|
| Bridge preset: Meek CDN77 (hard-coded) | `TorBridges` (written by command `ApplyMeekCdn77Command`) | Button action | n/a | `Views/Settings/TorSettingsView.xaml:32` |
| Bridge preset: Snowflake CDN77 (hard-coded) | `TorBridges` (`ApplySnowflakeCdn77Command`) | Button action | n/a | `TorSettingsView.xaml:33` |
| obfs4 (Anti-timing) (`Loc_obfs4Antitiming`) | `TorBridges` (`ApplyObfs4IatCommand`) | Button action | n/a | `TorSettingsView.xaml:34`; `Strings.en.xaml:544` |
| obfs4 (Public) (`Loc_obfs4Public`) | `TorBridges` (`ApplyObfs4PublicCommand`) | Button action | n/a | `TorSettingsView.xaml:35`; `Strings.en.xaml:545` |
| Clear (`Loc_torClearBridges`) | `TorBridges` (`ClearTorBridgesCommand`) | Button action | n/a | `TorSettingsView.xaml:36`; `Strings.en.xaml:874` |
| Bridges text box (hint `Loc_torBridgesInputHint`: one bridge line per row) | `TorBridges` | Free text, one bridge line per row. Accepts obfs4, meek_lite, webtunnel, and conjure lines (`Loc_torBridgesFootnote`) | `""` (direct Tor) | `UserSettings.cs:409`; `TorSettingsView.xaml:39-40`; `Strings.en.xaml:872-873` |
| Tor exit country (`TorExitCountryLabel`; the tooltip says "Fewer relays in a country means slower circuits") | `TorExitCountry` | `auto` = Auto; any code in `CountryHelper.TorExitCountryCodes` (`Services/CountryHelper.cs:17-`, starting AT, AU, BE, BG, BR, CA, CH, CZ, DE, DK, ES, FI…) | `auto` | `UserSettings.cs:406`; `SettingsViewModel.cs:3731-3759`; `Services/CountryHelper.cs:17`, `60`; the picker is on the Home page (`ViewModels/HomeViewModel.cs:652` labels Tor methods "Exit country"). The Settings Tor view has no exit control |

When a country has no known Tor exit, StrictNodes is off and Tor can fall back to another country (`Services/Tor/TorEngine.cs:164-172`).

---

## 5. VPN Gate

VPN Gate is an OpenVPN exit reached through a chain (`SettingsViewModel.cs:4024-4026`). It has **no country, server, or protocol settings**. `Services/VpnGate*.cs` read no user settings (grep returned no `Settings.` references). Its only selector is the outer WARP leg, shown for the WARP sub-mode.

| Option (as shown) | Key | Allowed values (as shown) | Default | file:line |
|---|---|---|---|---|
| Chained Mode entry: "VPN Gate over WARP" | `ChainedSubMode` = `vpngate_warp` | (entry in the chain list) | n/a | `SettingsViewModel.cs:4024`; `ConnectionMethod.cs:325` (token `vpngate_over_warp`) |
| Chained Mode entry: "VPN Gate over Lantern" | `ChainedSubMode` = `vpngate_lantern` | (entry) | n/a | `SettingsViewModel.cs:4025` |
| Chained Mode entry: "VPN Gate over Foxy" | `ChainedSubMode` = `vpngate_foxy` | (entry) | n/a | `SettingsViewModel.cs:4026` |
| OUTER WARP TRANSPORT (shown for VPN Gate over WARP only) (`Loc_OUTERWARPTRANSPORT`) | `ChainedVpnGateOuterTransport` | `auto` = Auto (try MASQUE, then WireGuard, then WoW); `masque` = MASQUE; `wireguard` = WireGuard; `warp_on_warp` = WoW (WARP on WARP). See section 6b | `auto` | `UserSettings.cs:345`; `Views/Settings/ChainedSettingsView.xaml:260-266`; `SettingsViewModel.cs:3987-3993` |
| Info text: relay list and connection use WARP (`Loc_VpnGateInfo`) | (none) | Read-only text | n/a | `Strings.en.xaml:1509`; `ChainedSettingsView.xaml:263` |
| Info text: VPN Gate over Lantern (`Loc_VpnGateLanternInfo`) | (none) | Read-only text (no selector) | n/a | `Strings.en.xaml:1529`; `ChainedSettingsView.xaml:271` |
| Info text: VPN Gate over Foxy (`Loc_VpnGateFoxyInfo`) | (none) | Read-only text (no selector) | n/a | `Strings.en.xaml:1530`; `ChainedSettingsView.xaml:277` |

---

## 6. Chaining

### 6a. Chain selection (Chained tab)

Label: "Chained Mode" (`Loc_chainedMode`, `Strings.en.xaml:162`). Description: "Select multi-hop encapsulation or proxy upstream chaining method" (`:163`). Heading: "Chained Tunnel Architecture" (`:160`).

Chain entries. Key = `ChainedSubMode` value; the label is the English text shown.

| Option (as shown) | Key | Category | Default | file:line |
|---|---|---|---|---|
| WARP over V2Ray | `warp_v2ray` | WARP | (default is `psiphon_warp`) | `SettingsViewModel.cs:4003` |
| Psiphon over WARP | `psiphon_warp` | Psiphon | yes (`UserSettings.cs:364`) | `:4005` |
| Psiphon over V2Ray | `psiphon_v2ray` | Psiphon | | `:4006` |
| Psiphon over Foxy | `psiphon_foxy` | Psiphon | | `:4007` (no outer selector; info only, `ChainedSettingsView.xaml:245`) |
| Psiphon over Lantern | `psiphon_lantern` | Psiphon | | `:4008` (info only, `xaml:311`) |
| Psiphon over Tor | `psiphon_tor` | Psiphon | | `:4009` (bridges shared with Tor, `xaml:253-257`) |
| Tor over WARP | `tor_warp` | Tor | | `:4011` |
| Tor over V2Ray | `tor_v2ray` | Tor | | `:4012` |
| Tor over Lantern | `tor_lantern` | Tor | | `:4013` (info only, `xaml:291`) |
| Foxy over WARP | `foxy_warp` | Foxy | | `:4015` |
| Foxy over V2Ray | `foxy_v2ray` | Foxy | | `:4016` |
| Lantern over WARP | `lantern_warp` | Lantern | | `:4018` |
| V2Ray (Direct) | `v2ray` | V2Ray | | `:4022` |
| VPN Gate over WARP / Lantern / Foxy | `vpngate_warp`, `vpngate_lantern`, `vpngate_foxy` | VPN Gate | | `:4024-4026` (section 5) |
| Proton over WARP | `usque_proton` | Proton | | `:4028` (section 6e) |

Not inventoried per scope: the `veep_warp` entry (`:4020`) is Veep and is excluded.

Storage: the chosen chain is stored as `ConnectionMethod` using these tokens: `psiphon_over_warp`, `tor_over_warp`, `tor_over_lantern`, `vpngate_over_warp`, `usque_proton`, and so on (`Services/ConnectionMethod.cs:263-293`). The chain-list key is a different spelling (`psiphon_warp`). The mapping between the two is in `ViewModels/HomeViewModel.cs:450-475`. The default `ConnectionMethod` is `wireguard` (`UserSettings.cs:132`).

### 6b. Outer leg transport (WARP-based chains)

Label: "OUTER WARP TRANSPORT" (`Loc_OUTERWARPTRANSPORT`, `Strings.en.xaml:551`). The longer description "Encapsulation method for WARP tunnel leg" is `Loc_chainedOuterTransportDesc` (`:165`).

| Option (as shown) | Key | Allowed values (as shown) | Default | file:line |
|---|---|---|---|---|
| OUTER WARP TRANSPORT: Psiphon over WARP | `ChainedPsiphonOuterTransport` | `auto` = Auto; `masque` = MASQUE; `wireguard` = WireGuard; `warp_on_warp` = WoW (WARP on WARP) | `auto` | `UserSettings.cs:333`; `ChainedSettingsView.xaml:84` |
| OUTER WARP TRANSPORT: Tor over WARP | `ChainedTorOuterTransport` | (same) | `auto` | `UserSettings.cs:336`; `xaml:117` |
| OUTER WARP TRANSPORT: Foxy over WARP | `ChainedFoxyOuterTransport` | (same) | `auto` | `UserSettings.cs:339`; `xaml:150` |
| OUTER WARP TRANSPORT: Lantern over WARP | `ChainedLanternOuterTransport` | (same) | `auto` | `UserSettings.cs:342`; `xaml:182` |
| OUTER WARP TRANSPORT: VPN Gate over WARP | `ChainedVpnGateOuterTransport` | (same) | `auto` | `UserSettings.cs:345`; `xaml:265` |
| OUTER WARP TRANSPORT: Proton over WARP | `ChainedProtonOuterTransport` | (same) | `auto` | `UserSettings.cs:348`; `xaml:285` |
| Generic outer transport | `ChainedOuterTransport` | (same) | `auto` | `UserSettings.cs:330`; loaded in `SettingsViewModel.cs:304`. Not bound in the Chained view; the consumer was not traced |

Each selector has a per-option explanation (`Loc_AutoTryMASQUEthenWireGuardthenWoWr`, `Loc_MASQUEHTTP3fallingbacktoHTTP2withT`, `Loc_WireGuardSingleWARPtunnelblockedon`, `Loc_WoWWARPonWARPslowestforthemostfilt`).

Veep's outer selector (`ChainedVeepOuterTransport`, `UserSettings.cs:361`, `xaml:214`) is excluded.

### 6c. V2Ray / Xray / Sing-box chain (Chained tab, V2Ray section)

Heading: "Core & Upstream Bridge" (`Loc_v2rayCoreAndBridge`, `Strings.en.xaml:971`). The section appears for V2Ray-based chains (`ChainedSettingsView.xaml:316`).

| Option (as shown) | Key | Allowed values (as shown) | Default | file:line |
|---|---|---|---|---|
| Core (`Xray Core` / `Sing-Box Core`) | `V2RayCore` | `xray` = Xray Core; `sing_box` = Sing-Box Core | `xray` | `UserSettings.cs:496`; `ChainedSettingsView.xaml:351, 388`; `SettingsViewModel.cs:334` |
| Route DNS through V2Ray (`Loc_RouteDNSthroughV2Ray`) | `V2RayRouteDnsThroughV2Ray` | on / off (Xray) | on | `UserSettings.cs:523`; `xaml:437` |
| Enable Multiplexing (Mux) (`Loc_EnableMultiplexingMux`) | `V2RayEnableMux` | on / off (Xray) | off | `UserSettings.cs:520`; `xaml:462` |
| TLS Fragmentation (Bypass DPI) (`Loc_v2rayFragmentLabel` / `Loc_TLSFragmentation`) | `V2RayEnableFragment` | on / off (Xray) | off | `UserSettings.cs:526`; `xaml:480` |
| Target Packets (`Loc_v2rayFragmentPacketsLabel`) | `V2RayFragmentPackets` | Text (for example `tlshello`) | `tlshello` | `UserSettings.cs:529`; `xaml:497` (shown when fragmentation on) |
| Fragment Length (`Loc_v2rayFragmentLengthLabel`) | `V2RayFragmentLength` | Text `min-max` (for example `100-200`) | `100-200` | `UserSettings.cs:532`; `xaml:502` |
| Interval (`Loc_v2rayFragmentIntervalLabel`) | `V2RayFragmentInterval` | Text `min-max` (for example `10-20`) | `10-20` | `UserSettings.cs:535`; `xaml:507` |
| Route DNS via Sing-Box (`Loc_singboxRouteDns`) | `SingBoxRouteDnsThroughCore` | on / off (Sing-box) | on | `UserSettings.cs:541`; `xaml:523` |
| Sing-Box Mux (`Loc_EnableMultiplexingMux`) | `SingBoxEnableMux` | on / off (Sing-box) | off | `UserSettings.cs:544`; `xaml:548` |
| Mux Protocol (`Loc_singboxMuxProtocolLabel`) | `SingBoxMuxProtocol` | Values: `h2mux` (default), `smux`, `yamux`. The normalizer accepts `smux` and `yamux` and maps anything else to `h2mux` (`Services/V2Ray/V2RayConfigBuilder.cs:34`). The dropdown source was not located | `h2mux` | `UserSettings.cs:547`; `xaml:580` |
| TLS/Mux Padding (`Loc_singboxMuxPaddingLabel`) | `SingBoxMuxPadding` | on / off | off | `UserSettings.cs:550`; `xaml:585` |
| Sing-Box TLS Fragment (`Loc_singboxFragmentLabel`) | `SingBoxEnableFragment` | on / off | off | `UserSettings.cs:553`; `xaml:566` (TLS mode only, per `Loc_singboxFragmentDesc`) |
| Fragment Fallback Delay (`Loc_singboxFragmentFallbackDelayLabel`) | `SingBoxFragmentFallbackDelay` | Text (for example `500ms`) | `500ms` | `UserSettings.cs:556`; `xaml:594` |
| Config profiles: Add Config, Import Link, Manual Entry, Ping All, sort cycle, Remove timed out, Clear All, per-row copy link / edit / delete, and "active" radio | `V2RayActiveConfigId` (active selection) | Actions and a single active profile | n/a | `UserSettings.cs:559`; `ChainedSettingsView.xaml:618-822`; labels `Loc_configListAddConfig`, `Loc_configListImportLink`, `Loc_configListManualEntry`, `Loc_configListPingAll`, `Loc_clearAllRules` |

Inbound ports (`V2RayInboundPort` = 10808, `UserSettings.cs:517`; `SingBoxInboundPort` = 10808, `:538`) are loaded in `SettingsViewModel.cs:335`, `342` but **have no binding** in the Chained view.

### 6d. Psiphon over Tor and Tor bridges

Shared bridges: "Optional custom bridges, one per line. Shared with Tor settings. Leave blank for direct Tor." (`Loc_TorChainInfo`, `Strings.en.xaml:1508`; `ChainedSettingsView.xaml:249-257`). The same `TorBridges` setting is used.

### 6e. Proton over WARP

Hint: "Next connection uses the selected Aether profile and its WARP identity with a separate Proton guest session. IPv4 only." (`Loc_ProtonAetherHint`, `Strings.en.xaml:1528`). The outer selector is `ChainedProtonOuterTransport` (section 6b; `ChainedSettingsView.xaml:280-285`).

### 6f. Info-only chain entries (no selectors)

Each shows a description and no option. Foxy and Lantern internals are not inventoried.

- Psiphon over Foxy: `xaml:245` (`Loc_FoxyPsiphonChainHint`).
- Psiphon over Lantern: `xaml:311` (`Loc_PsiphonLanternHint`).
- Tor over Lantern: `xaml:291` (`Loc_TorLanternInfo`).
- VPN Gate over Lantern / Foxy: see section 5.

---

## 7. DNSTT

**No options. DNSTT is not implemented.** A case-insensitive search for `dnstt` across the repo found no matches in code, XAML, or strings. The closest related setting is custom DNS in the Network tab (`CustomDnsUdp`, `CustomDnsDot`, `CustomDnsDoh`, `CustomDnsStrict`, `UserSettings.cs:499-508`). That is not DNSTT and is out of scope here.

---

## 8. Settings tab labels (reference)

- Tab names (`Strings.en.xaml`): Psiphon `:838`, Aether `:833`, Tor `:841`, Chained `:834`. "Warp" exists as `Loc_tabWarp` (`:843`), but no WARP tab is wired in `SettingsTab`.
- Aether section title: "Aether & Cloudflare Warp" (`Loc_aetherSectionTitle`, `:82`). Core description: "Cloudflare WARP, MASQUE, and WireGuard Client" (`Loc_aetherCoreDesc`, `:31`).
- Aether protocol description: "Aether core tunnelling protocol" (`Loc_aetherProtocolDesc`, `:69`).

---

## 9. Stored but not user-facing (no XAML binding found)

These keys are loaded or saved in `SettingsViewModel.cs` and exist in `UserSettings.cs`, but no view binds them. Treat them as not configurable in the UI.

- **Aether TLS and fingerprint:** `AetherTlsCiphers` (`UserSettings.cs:216`), `AetherTlsGroups` (`:219`), `AetherTlsSigalgs` (`:225`), `AetherTlsAlps` (`:228`), `AetherTlsFingerprint` (`:231`), `AetherTls13Ciphers` (`:234`), `AetherTlsKeyShares` (`:237`), `AetherDisableGrease` (`:222`), `AetherDisableOcspStapling` (`:240`), `AetherDisableSct` (`:243`), `AetherDisableSessionTicket` (`:246`), `AetherDisableExtensionPermutation` (`:249`), `AetherEnableEchGrease` (`:252`). ALPS modes exist (`SettingsViewModel.cs:3651-3655`) but are unbound.
- **Aether ECH domain and DNS:** `AetherEchDomain` (`:267`), `AetherEchDns` (`:270`).
- **Aether Tor:** `AetherTor` (`:273`) and `AetherTorRelays` (`:276`). Labels exist: "Carry Tor inside the tunnel" (`SettingsViewModel.cs:3337`) and "Use running Tor relays as bridges" (`:3340`), but no view binds them.
- **Aether exit location:** `AetherExitLoc`, `AetherExitLocMasque`, `AetherExitLocMim`, `AetherExitLocWireguard`, `AetherExitLocWarp` (`UserSettings.cs:312-324`), `AetherExitLocSecs` (`:285`). The label "Exit Location Filter" (`Loc_aetherExitLoc`, `Strings.en.xaml:36`) exists, but no view binds it.
- **Aether per-protocol endpoints:** `AetherEndpointMasque`, `AetherEndpointMim`, `AetherEndpointWireguard`, `AetherEndpointWarp` (`UserSettings.cs:288-297`). They are written from the manual endpoint field (for example `SettingsViewModel.cs:2594`), not bound directly.
- **Inbound ports:** `V2RayInboundPort`, `SingBoxInboundPort` (section 6c).

---

## 10. Excluded or out of scope

- **Veep:** `veep_warp` chain entry (`SettingsViewModel.cs:4020`), `VeepRegion` (`UserSettings.cs:138`), `ChainedVeepOuterTransport` (`:361`), Veep identity method (`SettingsViewModel.cs:2883`).
- **Foxy, Lantern, SHARD, Ultrasurf internals:** only their chain entries and identity-method labels are listed above. Their option sets were not inventoried.
- **Network tab (ports, LAN sharing, TUN, custom DNS):** not in the requested topics.

## Caveats

- Ranges and validation were not traced for most free-text fields. The ranges quoted are hint text or defaults.
- Visibility is summarized from bindings. Runtime behavior was not verified.
- Some labels are hard-coded in XAML or in `SettingsViewModel.cs`; those are marked "(hard-coded)" or quoted as stored.
- Strings past line 923 of `Strings.en.xaml` were looked up by key and are quoted from those matches.
- `Services/V2Ray/V2RayConfigBuilder.cs:34` is the only source for the mux value set. The dropdown's source list was not found.
