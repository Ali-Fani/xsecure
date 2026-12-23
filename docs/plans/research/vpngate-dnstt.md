# VPN Gate and DNSTT: research (2026-12-23)

Scope: research only, no code changed. Order of work: VPN Gate first, then DNSTT.

**Claim marks.** **[V]** = verified, with the source. **[U]** = unverified (inference, or not checked). Line numbers are from commit `47080ae`.

**How the facts were gathered.** VPN Gate pages and one API snapshot were downloaded on 2026-12-23 and parsed as data. The dnstt repository was cloned and read, not built. `sing-box check` (pinned 1.14.10) was run on two hand-made configs outside the repo. No VPN Gate relay or DNS tunnel was contacted.

## Decisions needed from the owner

1. **Tsukuba "Academic Use Only" relays.** Hide them by default (recommended), label them, or treat them like any other relay.
2. **First-use consent for VPN Gate** that states the central logging (recommended: required).
3. **Where VPN Gate lives in the UI.** A built-in source on the Servers page (recommended) or a user-added subscription URL.
4. **DNSTT upstream types in the first version.** SOCKS5 and SSH (recommended), or also HTTP.

## Headline findings

- VPN Gate needs **no new binary**. The existing native OpenVPN endpoint runs its configs.
- A VPN Gate connection **does not authenticate the relay** in any useful sense (section 1.6), and the project **logs source IP and destinations centrally** (section 1.9). It must not be presented as private or anonymous.
- DNSTT needs one new Go binary built from source (CC0).
- DNSTT's `-udp` mode would be **broken by our current TUN rule order** (section 2.6).
- `AGENTS.md` still names WinUI as the app, but `scripts/package.ps1:140-230` ships the Tauri app in `ui/desktop` (ADR 0011). UI steps below target `ui/desktop`. **[V]**

---

## 1. VPN Gate

### 1.1 How it works

- An academic experiment run at the University of Tsukuba. Volunteers host the relays. **[V]** <https://www.vpngate.net/en/about_overview.aspx>, <https://www.vpngate.net/en/about_us.aspx>
- Relays run SoftEther, which offers SSL-VPN, L2TP/IPsec, OpenVPN and MS-SSTP. We would use OpenVPN only. **[V]** about_overview.aspx
- The list is at `https://www.vpngate.net/api/iphone/`. The home page says: use the CSV list "to make your own VPN Gate client app". **[V]** <https://www.vpngate.net/en/>

### 1.2 API format (snapshot of 2026-12-23)

All **[V]** from the downloaded response (1,320,265 bytes):

- Line 1 `*vpn_servers`, line 2 a header starting with `#`, then one row per relay, then `*`.
- 15 comma-separated columns: `HostName, IP, Score, Ping, Speed, CountryLong, CountryShort, NumVpnSessions, Uptime, TotalUsers, TotalTraffic, LogType, Operator, Message, OpenVPN_ConfigData_Base64`.
- 98 rows, although the home page says 4,896 relays are listed. The API is a subset.
- `LogType` was `2weeks` in all rows. Countries: JP 45, KR 39, RU 5, US 4, AU 2, TH 2, VN 1.
- 86 configs use TCP, 12 UDP. Ports: 17 on 443, 15 on 995, 66 other.
- Every config has the same directive set: `client, dev tun, proto, remote, cipher AES-128-CBC, data-ciphers AES-128-CBC, auth SHA1, resolv-retry, nobind, persist-key, persist-tun, verb 3`, plus `<ca>`, `<cert>`, `<key>`.
- Each config has exactly one `remote`, equal to the row's IP column.
- All 98 carry the **same CA** (ISRG Root X1) and the **same client certificate**, which the file calls a dummy pair.
- No `remote-cert-tls`, no `verify-x509-name`.

Units of `Speed` (bit/s), `Ping` (ms) and `Uptime` (ms) are inferred from matching them to the HTML table. **[U]**

Plain HTTP also answers on `/api/iphone/` **[V]** (status 200). Never use it.

### 1.3 Terms, academic use, mirrors

- No terms-of-use or licence for the API or the data was found on the home, overview, FAQ, abuse, about or mirror pages. Absence of terms is not a grant. **[U]**
- The operator text on the Tsukuba-run relays (`public-vpn-*`) reads "Daiyuu Nobori, Japan. Academic Use Only." **[V]** home page and CSV. What counts as academic use is not defined on the pages read. **[U]**
- The service is free and states it will never be paid. **[V]** <https://www.vpngate.net/en/about_faq.aspx>
- The project says it may cooperate with authorities that ask it to limit use from their region. **[V]** about_us.aspx
- Mirrors are `http://` URLs on volunteers' IP addresses and ports, changing daily. **[V]** <https://www.vpngate.net/en/sites.aspx>. A list fetched from one has no integrity, so **do not use mirrors** in the first version. If vpngate.net is blocked, fetch the list through an active xsecure connection (`FetchOptions.proxy`, `crates/xsecure-service/src/subscriptions.rs:31`) or let the user import a saved CSV file.

### 1.4 Reference app (Se7en Pro)

- Licence: MIT, "Copyright (c) 2026 kng7-p (King Network)". **[V]** its `LICENSE`. Nothing was copied.
- Runs VPN Gate through bundled `mihomo.exe`, only chained over WARP, Lantern or Foxy. **[V]** `Se7enPro/Services/VpnGateEngine.cs`, `README.md:62-70`
- Fetches over HTTPS through the outer proxy, no redirects, 8 MiB cap, 24 h cache fallback. **[V]** `VpnGateEngine.cs`
- Takes TCP relays only, requires `remote` to equal the row IP, rejects non-public IPv4, keeps one relay per /24, at most 8, optional preference for port 443, sorts `public-vpn` relays last, and uses a URL-test group. **[V]** `Services/VpnGateConfig.cs`
- It builds its own config from extracted fields and does not pass the `.ovpn` through. **[V]** same file. This is the right idea.
- **No DNSTT.** A search found no `dnstt`, `slipstream` or `vaydns`; the only "DNS tunnel" hits are an unrelated UI warning (`Resources/Strings.*.xaml`). **[V]**

### 1.5 Engine, binary, licence

- Native `openvpn-client` endpoint in the already pinned sing-box 1.14.10 (`engines/versions.toml`, built by `crates/xsecure-core/src/links/openvpn.rs:218`). Nothing new to ship or pin. **[V]**
- `sing-box check` accepts AES-128-CBC with SHA1 fallback, the ISRG CA, the dummy client pair and `detour` through a SOCKS outbound; it also accepts an outbound that detours through the endpoint. **[V]** local run. `check` does not prove the handshake or traffic works. **[U]**
- Our importer already allows every directive these configs use (`openvpn.rs:19-64`). **[V]** A full parse of all rows through our parser was not run. **[U]**
- The configs have `auth-user-pass` commented out, while the website gives `vpn` / `vpn` for its clients. **[V]** Whether OpenVPN relays accept sing-box without credentials needs a live test. **[U]**

### 1.6 List trust: what to validate and what to drop

The list is attacker-controllable input: any volunteer is a row, and the operator name and message are free text.

**Recommended: never store or run the downloaded `.ovpn` text.** Extract a few fields, check them, and generate a canonical config from our own template. All **[U]** as design.

| Item | Rule |
|---|---|
| Transport | HTTPS to `www.vpngate.net` only; redirects off; cap about 4 MiB (`MAX_INPUT`, `store.rs:16`); cap row count and row length |
| Rows | Exactly 15 columns; skip bad rows, do not fail the whole list |
| `IP` | Canonical IPv4, global unicast only (reject private, loopback, link-local, CGNAT, multicast, reserved, documentation, benchmark) |
| `remote` | Exactly one, host equal to the `IP` column, port 1-65535 |
| `proto` | `tcp` or `udp` |
| `<ca>` | Compare with a pinned fingerprint of ISRG Root X1; skip the row otherwise |
| `<cert>`, `<key>` | Well-formed PEM, size-capped. Do not log |
| Cipher, auth | Allow AES-128-CBC and GCM ciphers, SHA1 and SHA256 |
| Everything else | Drop: `compress`, `comp-lzo`, `redirect-gateway`, `setenv`, `fragment`, extra `remote`, any script or path directive |
| Text columns | Strip control and bidi characters, cap length, render as plain text. `Message` is never a link |
| Profile name | Built by us (country + IP), not from `Operator` |

Why one public `remote` matters: our builder turns OpenVPN server addresses into **direct** route rules (`native_hosts`, `singbox/mod.rs:892`). A hostile extra `remote` could otherwise punch a direct route to a LAN address or a chosen domain. **[V]** mechanism; the current parser keeps every `remote` line (`openvpn.rs:254`).

**Server-pushed options.** A hostile relay can push routes, DNS and other settings. sing-box offers `route_no_pull` and `pull_filters`. **[V]** <https://raw.githubusercontent.com/SagerNet/sing-box/v1.14.10/docs/configuration/endpoint/openvpn-client.md>. Recommend `route_no_pull: true` for VPN Gate profiles. It also ignores pushed DNS, which is fine because our DNS goes through `proxy`; confirm the interface address is still pushed. **[U]** Keep compression off (`allow_compression` defaults to `no`, same doc). **[V]**

**Relay authentication.** The config trusts any certificate that chains to a public root and checks no name. Our builder sets `remote_certificate_tls: none` when the file does not ask (`openvpn.rs:280`). So anyone holding any certificate under that root could impersonate a relay. **[V]** for the config and builder; the attack was not tried. **[U]** At least set `remote_certificate_tls: "server"` for VPN Gate. What name relays present (possibly under `opengw.net`) needs a live look before adding a name check. **[U]** sing-box matches exact name or prefix, not suffix. **[V]** same doc.

**Cipher.** AES-128-CBC with HMAC-SHA1 is weaker than the AEAD default but usable. **[U]** (judgement)

### 1.7 User options

| Option | Values | Default |
|---|---|---|
| Enable VPN Gate source | on/off, with consent text | off |
| Refresh now / auto refresh | manual, 1 h, 6 h, 24 h | manual + refresh if older than 24 h |
| Fetch route | direct, or through current connection | through current connection when connected |
| Import list from file | CSV | - |
| Country filter | any, or a set | any |
| Transport | any, TCP, UDP | any |
| Port | any, 443 only | any |
| Sort | score, ping, speed, sessions, uptime, local TCP ping | score |
| Include academic-use relays | on/off | off (decision 1) |
| Max relays kept | 10-100 | all |
| One per /24 | on/off | on |
| Auto-failover to next relay | on/off | on |
| Connect through (first hop) | existing chain picker | none |
| Keep this relay | copy to a normal saved server | - |

All **[U]** (proposal). Every column the API offers is covered by filter or sort.

### 1.8 Chaining, TCP/UDP

- **As exit** (PC → first hop → VPN Gate): supported today for native endpoints (`singbox/mod.rs:861-883`). TCP relays work over any native first hop. UDP relays need a UDP-capable first hop (`needs_udp`, line 877). **[V]**
- **As entry** (PC → VPN Gate → server): the code path allows an endpoint as first hop (`build_chain`, `mod.rs:904`) and `sing-box check` accepts it. **[V]** Live behaviour not tested. **[U]**
- **Traffic.** UDP from apps is carried inside the VPN over either transport (`supports_udp()` excludes only other protocols, `profile.rs:386`). **[V]** Actual UDP quality per relay is unknown; TCP relays suffer TCP-over-TCP. **[U]**
- **IPv6.** Relays appear IPv4-only; make sure IPv6 is rejected, not leaked. **[U]**
- **Auto / URL test.** OpenVPN profiles are excluded from server groups because each would log in at once (`profile.rs:396`, `ipc_server.rs:1997`). **[V]** VPN Gate therefore needs its own picker: TCP ping outside the tunnel (`bypass.rs`), then try candidates in order, verify with a URL test, move on after failure. UDP relays cannot be TCP-pinged. **[U]**

### 1.9 Privacy and legal risks, plainly

- **Your IP and what you visit are logged centrally.** Connect and disconnect logs, including the client's raw IP and hostname, traffic counts, and destination hostnames, IPs and ports, are sent to logging servers owned by SoftEther Corporation and kept three months or more. Disclosed to police, prosecutors, lawyers or courts. **[V]** <https://www.vpngate.net/en/about_abuse.aspx>
- **Each relay keeps packet headers** of all your connections for two weeks or more. **[V]** same page
- Relays **add part of your VPN session ID to the User-Agent of plain HTTP requests.** **[V]** same page
- **Fetching the list is logged too.** **[V]** same page
- **The relay operator is a stranger** who can see all unencrypted traffic and metadata. **[V]** (nature of the design; about_us.aspx says each volunteer is responsible for their server)
- Your traffic exits from someone's home or office connection; in some countries using or reaching VPN Gate may be unlawful. **[U]** Not legal advice.
- The list is hosted in one known place and relay IPs are public, so censors can block them. **[U]**

Suggested consent text: "VPN Gate servers are run by volunteers. The project records your IP address and the sites you connect to, and can hand them to authorities. Do not use it for anything private."

### 1.10 Implementation steps

1. `crates/xsecure-core/src/vpngate.rs` (new): pure CSV parser, field validation, canonical config, returning `Profile` plus metadata (country, score, ping, speed, sessions, uptime, academic flag). Reuse `Protocol::OpenVpn`.
2. `links/openvpn.rs`: allow `route-nopull` to reach the endpoint (it is allowlisted at line 45 but `openvpn_endpoint` does not emit `route_no_pull`). **[V]** The canonical template can then carry `route-nopull` and `remote-cert-tls server`, needing no new profile field.
3. `crates/xsecure-ipc/src/lib.rs`: `vpngate.refresh`, `vpngate.list`, `vpngate.connect` / import; settings for options. Regenerate `docs/ipc-schema.json`.
4. `crates/xsecure-service`: new `vpngate.rs` (fetch with `subscriptions.rs` WinHTTP, cache under the state dir), `store.rs` (source settings, cached metadata; stable ids keyed by IP+port+proto), `ipc_server.rs` (failover). Do not add the methods to the native-host allowlist (`xsecure-native-host/src/lib.rs:32`).
5. `ui/desktop/src`: new tab beside `components/servers/SubscriptionsTab.tsx`, `pages/ServersPage.tsx`, `lib/ipc-types.ts`, `lib/ipc-mock.ts`, `i18n/en.json`, `i18n/fa.json`.
6. Docs: `docs/features.md`, `CHANGELOG.md`, version bumps. No `engines/` or notices change.

No new crate is needed (base64 is already handled in `links`). **[U]**

### 1.11 Offline tests

- Fixture CSV with synthetic certificates: header/footer, CRLF, 14 and 16 columns, bad base64, huge row.
- Each rejected IP class; `remote` differing from the IP column; two `remote` lines; hostname `remote`; wrong CA; `up`, `plugin` directives (row skipped or directive absent from output).
- Text columns with control or bidi characters.
- Golden endpoint JSON plus `sing-box check` (existing harness, `crates/xsecure-core/tests/singbox.rs`).
- Chain: TCP relay over TCP-only hop passes; UDP relay over TCP-only hop refused.
- Failover with a fake connector; refresh keeps ids; failed refresh keeps the cache.
- Fuzz the parser with truncated and random input.

### 1.12 Open questions

- Do relays accept sing-box without `vpn`/`vpn`? Does the handshake work at all with 1.14.10 and SoftEther? (needs one live test, which is logged by VPN Gate)
- What certificate name and EKU do relays present?
- Does `route_no_pull` keep the pushed tunnel address?
- Is there a written permission or restriction for third-party clients beyond the home-page sentence? Asking the project is cheap.

---

## 2. DNSTT

### 2.1 How it works

A local TCP port is carried inside DNS messages to a server the user (or a provider) runs as the authoritative server for a subdomain. Layers: application → smux → Noise `NK_25519_ChaChaPoly_BLAKE2s` (server authenticated by public key, client anonymous) → KCP → DNS → DoH / DoT / UDP. **[V]** <https://www.bamsoftware.com/software/dnstt/>, upstream `README`

It is **only a TCP forwarder**, not a proxy. The server must forward to a SOCKS, HTTP or SSH service. **[V]** README "How to make a proxy"

There is no public server list; the user supplies domain and key. So there is no list-trust problem, but `dnstt://` links or subscriptions, if added, are untrusted input.

### 2.2 Upstream, licence, build

- Repo `https://www.bamsoftware.com/git/dnstt.git`, David Fifield. **[V]**
- Licence: CC0 1.0 (`COPYING`); `README` says public domain. **[V]** Compatible with our distribution. **[U]** (not legal advice)
- Latest tag `v1.20260501.0`, commit `0c5c52a57d899c05428c116898941761a2ed83c2`, a PGP-signed annotated tag. **[V]** clone. The signature was not verified. **[U]**
- The project page offers a git clone and `dnstt-20260501.zip` with a signature, and no binaries. **[V]** So **build from source**. Unofficial prebuilt repos and forks exist; do not use them.
- `go.mod`: go 1.21; utls v1.6.6, kcp-go v5.6.8, smux v1.5.24, flynn/noise v1.0.0, x/crypto v0.21.0, x/net v0.23.0; `go.sum` pins hashes. **[V]**
- Dependency licences (expected MIT / BSD / Apache, all linked into a separate executable) must be collected for `THIRD-PARTY-NOTICES.md`. **[U]**
- These dependencies are old; run `govulncheck` before shipping. **[U]** Bumping them means carrying our own `go.mod`.
- Pinning: clone and `git checkout` the commit, `go build -trimpath -buildvcs=false -ldflags="-s -w" ./dnstt-client` with a fixed Go version, record `exe_sha256` under `[dnstt]` with `source = "local"`, as for Psiphon and AWG (`engines/versions.toml`, `scripts/build-local-engines.ps1`). **[V]** pattern. Windows build not tried. **[U]**

### 2.3 Every client option

All **[V]** `dnstt-client/main.go`:

| Flag / argument | Meaning | UI field |
|---|---|---|
| `-doh URL` | DoH resolver | Mode = DoH, resolver URL |
| `-dot HOST:PORT` | DoT resolver | Mode = DoT, resolver host, port 853 |
| `-udp HOST:PORT` | plaintext DNS resolver, or the tunnel server itself | Mode = UDP, resolver host, port 53 |
| `-pubkey HEX` | server key, 64 hex digits | Public key |
| `-pubkey-file PATH` | same from a file | not exposed (no user paths) |
| `-utls SPEC` | TLS fingerprint, `name` or weighted list such as `3*Firefox,2*Chrome,1*iOS`; `none` disables | Advanced: preset list + custom |
| `DOMAIN` | tunnel zone | Domain |
| `LOCALADDR` | local listener | chosen by the service |

Exactly one of `-doh`, `-dot`, `-udp`.

`-utls` names: `none, random, Firefox, Firefox_55/56/63/65/99/102/105/120, Chrome, Chrome_58/62/70/72/83/87/96/100/102/120, iOS, iOS_11_1/12_1/13/14`. Default `4*random,3*Firefox_120,1*Firefox_105,3*Chrome_120,1*Chrome_102,1*iOS_14,1*iOS_13`. It applies to DoH and DoT only. **[V]** `utls.go`, `main.go`

Not options (fixed in code): 32 concurrent DoH senders, poll delay 0.5-10 s, stream idle timeout 2 min, payload MTU derived from the domain length (fails below 80 bytes). **[V]** `main.go`, `dns.go`. Server-side flags (`-mtu` etc.) are not ours.

Our own profile options:

- Upstream type: SOCKS5 (optional user/password), SSH (user, password or private key), HTTP (optional user/password).
- Remote DNS stays the global setting.

The argument vector carries resolver, domain and public key. `AGENTS.md` rule 2 says user strings never reach engine command lines, and dnstt has no config file. **[V]** So either (a) strictly validate each value and pass it as a separate argv element, or (b) write a small first-party wrapper that reads JSON, like `xsecure-awg`. (a) is smaller and needs an explicit exception to the rule; (b) keeps the rule. **Recommend (b)** if the wrapper can reuse upstream code with little patching; `dnstt-client` is `package main`, so (b) means copying its `main.go` (CC0 allows it). Owner's call. **[U]**

Validation: DoH must be `https://` with a host, no userinfo, no control characters; DoT/UDP must be `host:port`; key exactly 64 hex; domain valid DNS labels; `utls` only from the known names and integer weights; no value may start with `-`.

### 2.4 Resolver modes

| Mode | Local observer sees | Speed / use |
|---|---|---|
| DoH | TLS to a known resolver; can likely infer a tunnel from volume | recommended default |
| DoT | TLS to port 853, easy to block | alternative |
| UDP | **the tunnel itself and its domain** | upstream says testing only for covertness |

**[V]** README "Covertness". In all modes the resolver can see that it is a tunnel and where it ends, but not the contents. Resolver rate limits make throughput low and variable. **[U]**

### 2.5 Engine and behaviour

- New SOCKS-style sidecar (kind B): `dnstt-client` listens on `127.0.0.1:<free port>`; sing-box gets a `socks`, `ssh` or `http` outbound **to that port**. The existing `sidecar_outbound` only makes `socks` (`singbox/mod.rs:812`), so SSH and HTTP need the builder extended. **[V]**
- **The local port has no authentication** (plain `net.ListenTCP`). Any local process can use it, so require upstream credentials, or warn when there are none. **[V]** `main.go`; risk **[U]**
- **Readiness.** The listener opens *before* the Noise handshake, so `TcpConnect` readiness succeeds on a dead tunnel. Require a real URL test through the outbound. **[V]** order in `run()`; effect **[U]**
- **Silent death.** If the smux session closes, the accept loop keeps running and every stream fails while the process stays alive. The watcher needs a periodic probe, or restart on `opening stream` log lines. **[U]** (read from `run()` and `handle()`)
- Logs go to stderr with session ids and errors; scrub the domain and resolver from anything shown to other clients. **[U]**
- SSH upstream: our SSH outbound sets no host key (`singbox/outbound.rs:208-214`). **[V]** Noise already authenticates the dnstt server, so this is acceptable only when SSH runs on that server. **[U]**

### 2.6 Loops and DNS under TUN (must fix)

1. **Rule order.** `hijack-dns` comes before the sidecar `direct` rule (`singbox/mod.rs:537-544`). **[V]** `dnstt-client -udp host:53` sends port-53 DNS packets, so they would be sniffed and hijacked into our resolver, which needs the tunnel: a deadlock. Put a `process_path` direct rule for dnstt **before** `hijack-dns` (for dnstt only, so other rules do not change). **[U]** until tested with `strict_route`.
2. **Resolver hostname.** dnstt resolves the DoH/DoT host with the system resolver. On Windows that lookup is likely made by the DNS Client service, so the `process_path` DNS rule (`mod.rs:712`) may not match. Put the resolver host in `server_hosts` (make it `Profile.server`) so it resolves locally and is routed direct. **[U]**
3. **Kill switch** permits sidecar binaries by path (`killswitch.rs:122`, `sidecar.rs:107`). **[V]** Add `dnstt-client.exe`.
4. In the DoH path `Transport.Proxy` is nil and the uTLS dialer is a plain `net.Dialer`, so dnstt **cannot be told to use a proxy**. **[V]** `main.go`, `utls.go`

### 2.7 Chaining, TCP/UDP

- **As exit** (PC → first hop → DNSTT): not possible without patching dnstt (2.6 item 4). Routing its process through the first hop by rule is possible in theory; do not offer it. **[U]**
- **As entry** (PC → DNSTT → server): possible in principle, TCP only. Today both hops must be native sing-box (`singbox/mod.rs:862-866`), so this needs new code. **[V]** Very slow. Defer. **[U]**
- **TCP only.** One TCP stream per connection; SOCKS UDP ASSOCIATE cannot cross a TCP forwarder. Set `supports_udp() = false` so UDP is rejected, DNS uses TCP/DoH, and nothing leaks. **[U]** design; the mechanism exists (`profile.rs:386`, `mod.rs:598`). **[V]**
- Exclude from Auto, groups and bulk URL tests (slow, and load on a small server). **[U]**

### 2.8 Privacy and legal risks, plainly

- A DNS tunnel is **recognisable** by volume and patterns, even over DoH; with UDP it is obvious. **[V]** README
- The **resolver learns the tunnel domain** and your IP; the domain owner is tied to whoever registered it. **[V]** for domain; **[U]** for registration
- The **server operator sees all your traffic** that is not itself encrypted, and your destinations. **[V]** README
- `dnstt` does no traffic padding or shaping. **[V]** project page
- Heavy query volume may breach a public resolver's terms and get you rate limited; circumvention may be unlawful where you are. **[U]**

### 2.9 Implementation steps

1. `helpers/` wrapper or upstream build: `scripts/build-local-engines.ps1`, `engines/versions.toml` `[dnstt]`, `scripts/package.ps1`, `licenses/THIRD-PARTY-NOTICES.md` (plus CC0 text and dependency notices).
2. `crates/xsecure-core`: `profile.rs` (`Protocol::Dnstt { mode, resolver, pubkey, utls, upstream }`, `supports_udp` false), `protocol.rs` (`SidecarKind::Dnstt`), `sidecar/dnstt.rs` (validation and spec), `links/` (only if a share format is chosen), `singbox/mod.rs` (upstream outbound types, rule order).
3. `crates/xsecure-service`: `sidecar.rs` (`DnsttSidecar`, pin, binary paths, URL-test readiness, health), `supervisor.rs` (cleanup list at line 490), `ipc_server.rs` (manual create/edit, secrets hidden as for others).
4. `crates/xsecure-ipc` and `docs/ipc-schema.json`.
5. `ui/desktop/src`: form in `components/servers/AddVpnTab.tsx` and `profile-fields.ts`, i18n, mock.
6. Docs: `features.md` (move DNSTT out of "Later"), ADR 0002 if the sidecar rules change, `CHANGELOG.md`.

A new `Protocol` variant changes stored state; check older builds handle an unknown variant before release. **[U]**

### 2.10 Offline tests

- Validation table for every field, including values starting with `-`, spaces, NULs, non-HTTPS DoH.
- Exact argv or wrapper JSON per mode and `utls` value.
- Golden sing-box config per upstream type, plus `sing-box check`; assert the dnstt direct rule precedes `hijack-dns` and UDP is rejected.
- Secrets absent from `profiles.list`, logs and errors.
- Missing or wrong-hash binary fails cleanly.
- **Local end to end, no internet:** build `dnstt-server` too (test only), run `dnstt-client -udp 127.0.0.1:5300` against it with a throwaway key and a loopback SOCKS server. This also tests the silent-death case by restarting the server.
- Elevated TUN test for the `-udp :53` rule order and the kill switch.

### 2.11 Open questions

- Wrapper or direct argv (2.3)?
- Is there a share-link format worth supporting? Upstream defines none. **[V]** (none in README) Others' formats are not standard. **[U]**
- Upstream only, or also the variants in `docs/todo-protocols.md:6` (VayDNS, MasterDNS)? This report covers upstream only.
- Does Windows actually need items 1 and 2 of 2.6, and does `strict_route` interfere?
