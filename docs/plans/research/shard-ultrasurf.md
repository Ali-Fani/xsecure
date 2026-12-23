# SHARD and Ultrasurf (UltraCore): research

Date: 2026-12-23. Research only: nothing was built or run, and no binary was downloaded. This is not legal advice.

Third-party app examined (untrusted data, read only): Se7en Pro v1.1.0, commit `5d66ed8`, MIT (`LICENSE`, "Copyright (c) 2026 kng7-p"). Paths marked *S7* are relative to its `Se7enPro/` folder. Its MIT licence covers its own code, not bundled binaries, server lists or other people's servers. We copy no code.

Marks: **[V]** verified in source or on an official page during this research. **[U]** unverified (secondary source, inference, or not checked).

## Verdicts

| Item | Verdict |
|---|---|
| SHARD as Se7en ships it (auto-fetched list of public nodes) | **No-go** |
| SHARD technique (Xray fragmentation on the user's own VLESS/Trojan servers) | **Go, only this way** |
| Ultrasurf bundled, downloaded or driven by xsecure | **No-go** |
| Ultrasurf installed and run by the user, xsecure pointing at its local proxy | **Only this way**, and low value |

---

## 1. SHARD

### What it is and who runs it

- Not a protocol or an engine. It is stock Xray-core running VLESS or Trojan nodes (WS, HTTPUpgrade, XHTTP, gRPC, H2, TCP) with TLS ClientHello fragmentation. **[V]** *S7* `Services/Shard/ShardEngine.cs:456` (schemes), `:492` (transports), `:1310-1343` (fragment), `:1694-1899` (outbound).
- Nobody runs a "SHARD service". The servers belong to unidentified third parties whose configs are collected from public lists. **[V]**
- Se7en credits the idea to [MSN-GUARD](https://github.com/mbm110/MSN-GUARD), an Android VPN stating AGPL-3.0 (*S7* `../README.md:90`). **[V]** AGPL is incompatible with GPL-2.0 for copying, the same rule as ZedSecure.

### How Se7en uses it

- It copies `xray.exe` to `Se7enPro.Shard.exe` and runs it as a local SOCKS/HTTP proxy, default port 1824 (`ShardEngine.cs:61`, `:1073-1076`). **[V]**
- Before connecting it races up to 3 slices of 24 candidates through a temporary Xray and HTTP probes (`:63-74`, `:843-952`). **[V]**
- For nodes with a `host` on a Cloudflare CDN port, it replaces the server address with each of several hard-coded or remote Cloudflare edge IPs (`:89-107`, `:600-632`). "Paths" in the UI is nodes × edge IPs. **[V]**
- It can also use SHARD as a temporary proxy to register identities for other engines (`Services/Identity/IdentityProvisioner.cs:1384-1400`, `:1658-1671`). **[V]**
- "Full Tunnel" sends everything to the node (default). **[V]**
- "Smart Split" proxies only a hard-coded list of sites and geo-IPs. Other TLS goes **direct** with fragmentation, and `.ir`/Iranian IPs go direct, so most traffic leaves with the user's real IP (`:1430-1688`). The UI does call it "Direct TLS Fragmentation". **[V]**

### Binaries, credentials, server lists

| Thing | Source |
|---|---|
| Binary | Xray-core, committed at *S7* `Resources/xray/xray.exe`. Xray is MPL-2.0. **[U]** its version and match to upstream were not checked |
| Seed list | `Resources/shard/shard-seed.txt`: 105 `vless://` lines, 11 distinct `host` values, 13 distinct UUIDs. Header names patterniha/Free-Configs and 28 upstream lists. **[V]** |
| Live list | `https://raw.githubusercontent.com/mbm110/MSN-GUARD/master/remote/shard-nodes.txt`, fallback `…/patterniha/Free-Configs/main/configs.txt` (`ShardEngine.cs:76-77`), refreshed every 6 h (`:212`, `:240`). **[V]** |
| Edge IPs | `…/MSN-GUARD/master/remote/policy.json` (`:78`), seed `Resources/shard/policy.json` **[V]** |

- Fetched 2026-12-23, the MSN-GUARD list appeared identical to patterniha's: "42 configs from 14 healthy nodes", 43 upstream sources, UUIDs and server addresses included. **[V]** (read through a fetch summary, not compared byte for byte)
- [patterniha/Free-Configs](https://github.com/patterniha/Free-Configs) is MIT per its repository page. It filters about 36 other public repos. No statement that any server operator consented was found. **[V]** for the absence on the pages read.
- Integrity: the only check is that the hard-coded URLs are on GitHub hosts (`:80-87`, `:270`). There is no signature or hash. Whoever controls either repo, or any upstream list they scrape, can choose the servers users connect to. The parser also honors `allowInsecure` from the list (`:516-518`, `:1748`); the current seed sets it on no line. **[V]**

### Licence and legality

- The technique and Xray are free to use. We already bundle Xray (`engines/versions.toml`, 26.11.9). **[V]**
- **The node list is the problem, plainly:** the MIT licence on a list repo does not grant permission to use the servers in it. The UUIDs are access credentials scraped and re-published. Some are likely private, resold or abused accounts **[U]**. Shipping or auto-fetching them means xsecure hands every user credentials for servers nobody authorized us to use. That is an access-control problem, not a licensing detail.
- Privacy and safety: unknown operators see each user's destinations, timing and any unencrypted data. Lists like this are an easy place to plant a logging server **[U]** (risk, not an observed case).
- Cloudflare: several reports say Self-Serve Subscription Agreement §2.2.1(j) bars VPN or similar proxy use without written permission, and that Workers proxies get blocked. **[U]** secondary sources ([example](https://bufanche.com/guides/cloudflare-workers-node-banned/)); the official text was not read. This falls mainly on whoever deploys the node.
- [docs/features.md](../../features.md) says xsecure is a client only and ships no server infrastructure. A built-in public pool goes against that.

### Every user-facing option

XAML is *S7* `Views/Settings/ShardSettingsView.xaml`; keys are in `Models/UserSettings.cs`.

| Option | Values / default | file:line |
|---|---|---|
| Connection method "SHARD" | select | `Services/ConnectionMethod.cs:190-194` |
| Update from Cloud (refresh pool) | button | `xaml:32` |
| Active nodes / edge multiplier / total paths / sync time | read-only | `xaml:54-87` |
| Full Tunnel | `shardSmartSplit=false` (default) | `xaml:134-190`; `UserSettings.cs:429-430` |
| Smart Split | `shardSmartSplit=true` | `xaml:193-249` |
| Auto-Rotate IP on Reconnect | `shardRotateIp`, default on | `xaml:266`; `UserSettings.cs:432-433` |
| Rotate IP Now | button | `xaml:285`; `ShardEngine.cs:122-143` |
| Clean Cloudflare IP / custom edge endpoint | `shardCustomCfIp`, free text, default empty. Replaces the address of **all** nodes | `xaml:323`; `UserSettings.cs:426-427`; `ShardEngine.cs:585-607` |
| Clear | button | `xaml:324` |
| Presets 104.16.0.1, 172.67.0.1, 104.17.0.1, 104.18.0.1, 162.159.192.1 | buttons | `xaml:335-339` |
| MTU | `shardMtu`, 576–1460, default 1280 | `xaml:358`; `UserSettings.cs:435-436` |
| Find best MTU | button | `xaml:359` |
| Auto-scan before connect | `shardAutoScanMtu`, default on | `xaml:381`; `UserSettings.cs:438-439` |
| "SHARD" as identity-acquisition method (Aether tab) | choice | `ViewModels/SettingsViewModel.cs:2885` |

Global settings also affect it: LAN sharing adds SOCKS/HTTP authentication and binds `0.0.0.0` (`ShardEngine.cs:1226-1230`); custom DNS applies in Full Tunnel (`:1388-1426`).

### Chaining and UDP

- Se7en: SHARD is **neither entry nor exit** of any chain. `ChainedEngine` only cancels or stops it (`Services/ChainedEngine.cs:1117`, `:1185`), and `psiphon_over_shard` maps to plain Psiphon (`ConnectionMethod.cs:337`). It has no upstream-proxy option. **[V]**
- Se7en UDP: the SOCKS inbound enables UDP (`ShardEngine.cs:1235`) and TUN treats SHARD as UDP-capable (`Services/Tun/MihomoConfigBuilder.cs:16`). Smart Split blocks most proxied-or-unmatched UDP 443 (`:1650-1656`). **[V]** Whether UDP works depends on the node. Cloudflare Workers-hosted nodes open outbound TCP only, so general UDP likely fails on them **[U]**.
- xsecure: two-hop chaining accepts only sing-box-kind profiles (`crates/xsecure-core/src/singbox/mod.rs:861-867`). A VLESS/Trojan node without Xray-only features can be entry or exit. One with `fragment` runs through Xray and cannot be chained. **[V]** for the sing-box check, **[U]** that every fragment profile classifies as Xray.

### What "only this way" means, and effort

- Already there: the user imports their own VLESS/Trojan link or subscription; `fragment=packets,length,interval` runs through the Xray sidecar (`crates/xsecure-core/src/links/mod.rs:345-364`, `sidecar/xray.rs`). **[V]**
- Possible gap: links with Xray `fm` (finalmask) and `cs` (cipher suites) parameters. Our code has no `finalmask` handling, so those settings would be lost **[V]** for no match in `xsecure-core`; **[U]** what import does with such a link. The [FinalMask docs](https://xtls.github.io/en/config/transports/finalmask.html) describe `lengths`, `delays`, `maxSplit`; **[U]** that our pinned 26.11.9 accepts them. `dialMode` in the seed (35 lines) is ignored by Se7en itself and may need a fork **[U]**.
- Effort: **small** for `fm`/`cs` pass-through with strict validation (parser, export, Xray builder, tests). `fm` is raw JSON from an untrusted link, so it needs an allowlist, not pass-through. **Small to medium** more for a "custom clean IP" override or edge scan. A serverless "fragment direct traffic" mode (Smart Split without the node) is a separate **medium** routing feature and hides no IP.

---

## 2. Ultrasurf (UltraCore)

### What it is and who runs it

- A closed-source freeware circumvention client and its server network, run by UltraReach Internet Corp. (USA). **[V]** [ultrasurf.us](https://ultrasurf.us/). Official downloads: Windows `usf.exe`, iOS, Android (beta), Chrome extension. **[V]**
- Local proxy: HTTP on `127.0.0.1:9666` by default, TLS-like to its servers on 443. **[U]** third-party analyses, mostly 2012-era, for example the [Tor Project/Appelbaum analysis](https://media.torproject.org/misc/2012-04-16-ultrasurf-analysis.pdf) (not read in full).
- "UltraCore": no official page read mentions it, or any SDK, CLI or library. **[V]** for those pages. Se7en's name for an embedded core has no source I found.

### How Se7en uses it: it does not

- **There is no Ultrasurf code or binary in this repository.** No engine class, connection method, setting, tab, project entry or executable. A search for `ultrasurf|ultracore|u1tra` in *S7* matches only the four string files, `Views/AboutPage.xaml`, and `geosite.dat`. The git history is a single commit. **[V]**
- What remains is leftover or aspirational UI text: a "Ultrasurf / UltraCore" badge on About (`Views/AboutPage.xaml:265`) and strings that no XAML or C# references.
- So its binary source, credentials and server list cannot be established from this app. **[V]** Whether an earlier or private build had it is **[U]**.

### Options

None are reachable. Unused strings describe intended ones (`Resources/Strings.en.xaml`): Ultrasurf tab `:842`, log filter `:485`, engine card `:923-924` ("Ultrareach private proxy cloud"), TUN instability and DNS-leak warning `:928-930`, upstream SOCKS5/HTTP proxy `:951`, "over WARP" `:175-177`, "over V2Ray / Xray / Sing-Box" `:174`, `:1025-1026`.

### Licence and terms

From the [Terms of Use](https://ultrasurf.us/terms/), last updated 2022-05-28 **[V]**:

- "free for your personal use".
- "UltraReach grants to you to use and distribute this software", but "you are not allowed to disassemble, decompile, or reverse engineer such software."
- "You will not use the Ultrasurf for commercial purposes".
- Trademarks "may not be used in connection with any product or service that is not provided by UltraReach."
- No clause on bundling inside another product. The page still contains "[INSERT NAME OF COMPANY]".

What that means, plainly:

- The distribution grant is not an open-source licence. It gives no right to modify, restricts commercial use, and can change. Putting it in a GPL-2.0-or-later product's installer is at best unclear; do not do it without written permission.
- Extracting a "core" from the client, or re-implementing its protocol from the binary to reach their servers, breaks the reverse-engineering ban and uses a private service without permission. **Do not do this.** An "UltraCore" of unknown origin would most likely be exactly that **[U]**.
- Using the name in our UI as if it were a built-in feature conflicts with the trademark clause.
- A GUI client of this kind also has no documented headless mode to supervise **[U]**, and features.md rules out downloading engine binaries at runtime.
- The download page publishes SHA256 `05995f45d3449cf0542547f80feadbdabf1bb65ac47f4e948e572e3204d77696` for `usf.exe` and mentions a signature **[V]** (file not downloaded or checked).

### Only this way, chaining, UDP, effort

- The user installs and runs Ultrasurf themselves; in xsecure they add an HTTP upstream profile `127.0.0.1:9666` (HTTP upstreams are v1). Ultrasurf's process must be excluded from TUN and the kill switch, or its traffic loops or is blocked. **[U]** none of this was tested, including that our parser accepts a loopback server.
- UDP: **none**. It is an HTTP proxy. **[U]** (port and type from third parties). DNS must go over DoH/TCP through the proxy, or lookups leak or fail.
- Chaining: plausible as **entry** (first hop) for a TCP-based exit, if Ultrasurf permits `CONNECT` to the exit's port **[U]**. UDP-based exits (Hysteria2, TUIC, WireGuard) cannot work over it. As **exit** behind another xsecure hop it does not work: the hop would be asked to reach `127.0.0.1` on the remote side. It would need Ultrasurf's own upstream-proxy setting **[U]**.
- Effort: **none to small** (a help note). A supervised integration is not recommended at any effort.

## Sources

- https://ultrasurf.us/ , https://ultrasurf.us/terms/ , https://ultrasurf.us/download/
- https://media.torproject.org/misc/2012-04-16-ultrasurf-analysis.pdf
- https://github.com/mbm110/MSN-GUARD
- https://github.com/patterniha/Free-Configs
- https://xtls.github.io/en/config/transports/finalmask.html
- https://bufanche.com/guides/cloudflare-workers-node-banned/
