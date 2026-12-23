# Research: Lantern, Proton (free) and "Foxy" (Firefox / Mozilla VPN)

Date: 2026-12-23. Research only; no code was changed. This is an engineering reading of published terms, not legal advice.

**Labels:** *verified* = read in the cited file or page. *Unverified* = secondary source, or not checked. *Judgement* = my conclusion from verified facts.

**Se7en Pro** references are relative to its repository root ([KNG7-P/Se7en-Pro](https://github.com/KNG7-P/Se7en-Pro) at `5d66ed8`). It was read, never built or run, and nothing was copied. It is MIT, "Copyright (c) 2026 kng7-p" (verified, `LICENSE`). That licence covers Se7en's own code only; it grants nothing about any provider's service or about the third-party binaries it bundles.

## Recommendation

| Provider | Verdict | Route | Effort |
|---|---|---|---|
| **Proton free** | **Go, only this way** | The user generates a WireGuard `.conf` in their own Proton account and imports it | S (docs, a test, optional UI hint) |
| **Lantern** | **Only this way, and ask Lantern first** | Lantern's own open-source `lanternd`, unmodified, built from a pinned commit, run as a SOCKS sidecar. Never extract its server list into our engine | M to L, after a spike |
| **Foxy (Firefox built-in VPN)** | **No-go** | None. It works only inside Firefox | None |
| Mozilla VPN (paid) | **No-go** as an integration | Official app only | None |

## 1. Proton VPN free

### Legitimate route

- Proton documents third-party WireGuard clients: sign in at account.protonvpn.com, Downloads, WireGuard configuration, then download the `.conf`. Free accounts can do this; the only option they get is VPN Accelerator (verified, [support page](https://protonvpn.com/support/wireguard-configurations)).
- xsecure already parses WireGuard `.conf` (verified, `crates/xsecure-core/src/links/wireguard.rs:24`) and runs WireGuard natively in sing-box (verified, `docs/features.md`). No new engine, dependency or Proton API call is needed. A real Proton file has not been tested against our parser (unverified).
- Each file is tied to one server. To change server, the user generates another file.
- The free plan allows 1 device (verified, [free VPN page](https://protonvpn.com/free-vpn)). About 10 free countries (unverified, third-party reviews).
- Configs expire. Persistent certificates last up to 365 days and can be extended on the same downloads page (unverified, community sources). We should show a clear message when a handshake stops working.
- The official Windows app is GPL-3.0 (verified, [ProtonVPN/win-app](https://github.com/ProtonVPN/win-app)). There is no reason to take code from it.

### Terms

From [Proton's terms](https://proton.me/legal/terms), "Last modified: December 14, 2026" (all verified):

- Accounts registered by bots or automated methods are not authorised.
- Multiple free accounts are prohibited.
- Automated access that is distinguishable from normal human client behaviour, shows abuse, or attempts to circumvent security controls is prohibited.

A hand-downloaded config used in a standard WireGuard client is the documented use (judgement: compliant). Automating the account sign-in or config generation inside xsecure would run into these clauses; do not do it.

### What Se7en does

- It does not use the user's account. A bundled Go helper creates a **guest (credentialless) session** automatically against Proton's private app API (verified, `tools/ProtonAether/session.go:174`).
- It **presents itself as Proton's official Android app** and submits made-up device details for the registration challenge (verified, `tools/ProtonAether/session.go:98-106`, `:150-175`).
- The helper's README says it follows another third-party project's "compatibility behavior" (verified, `tools/ProtonAether/README.md`).
- **Judgement: this violates Proton's terms** (automated registration) **and circumvents Proton's controls on which clients may create guest sessions.** Do not adopt it.
- The helper is MIT (verified, `tools/ProtonAether/NOTICE`). The licence does not make the API use permitted.

### Chaining

A Proton profile is a native WireGuard endpoint, so it works with the existing two-hop feature as either hop (verified by code, `crates/xsecure-core/src/singbox/mod.rs:857-889`; not tested live):

- **As first hop:** WireGuard carries UDP, so any chainable exit works.
- **As exit:** the first hop must support UDP.
- Proton's terms on abuse and Proton's free-plan limits still apply inside a chain.

## 2. Lantern

### Source and licence

- [getlantern/lantern](https://github.com/getlantern/lantern) (app, `510a587`) and [getlantern/radiance](https://github.com/getlantern/radiance) (core, `ea33a3b`) are both **GPL-3.0**; [lantern-box](https://github.com/getlantern/lantern-box) (extra protocols) is GPL-3.0 (verified, GitHub licence metadata).
- Latest release v11.0.1, 2026-12-17, includes a Windows installer (verified, GitHub releases).

### Can a Windows daemon be built from source?

**Yes on paper.** Not built here (unverified).

- Radiance ships `cmd/lanternd`, a standalone daemon with a `lantern` CLI, including Windows service support (verified, [README](https://github.com/getlantern/radiance#readme), `cmd/lanternd/lanternd_windows.go`). `make build-daemon` produces `lanternd.exe` (verified, `Makefile`).
- It needs Go 1.26.12 and a set of Lantern's own forks pinned by `replace` lines, including a modified sing-box (verified, `go.mod`).
- A `novpn` build tag swaps the TUN inbound for a local SOCKS/HTTP inbound, address set by `RADIANCE_SOCKS_ADDRESS`, default `127.0.0.1:1080` (verified, `vpn/boxoptions_novpn.go`). This is exactly our sidecar shape ([ADR 0002](../../adr/0002-socks-sidecar-engines.md)). The tag was added for Lantern's Android "stealth" build ([PR 486](https://github.com/getlantern/radiance/pull/486)); whether it builds and works on Windows is **unverified** and is the first thing to spike.

### Integration facts to settle in the spike

- The control pipe is fixed at `\\.\pipe\Lantern\lantern` (verified, `ipc/conn_windows.go:20`). It will collide with an installed official Lantern.
- That pipe admits SYSTEM, Administrators and interactive users, then checks that the caller is an admin or the owner (verified, `ipc/conn_windows.go:26`, `ipc/middlewares.go:83-110`). Review this before running it under our LocalSystem service; prefer a lower-privileged account.
- The daemon fetches its configuration and creates an anonymous user itself (verified, `config/fetcher.go:93`). The free tier needs no account (verified, [FAQ](https://lantern.io/faq)).
- It has telemetry and a data cap for free users (verified, Radiance's `telemetry/` directory and `account/datacap.go`). Show the cap and tell users what is sent; what exactly is sent was not checked.

### Terms

- [Lantern's terms](https://lantern.io/terms), "Last updated: November 2025" (verified): a limited, non-transferable licence to use the service for personal, non-commercial purposes; no use of Lantern's name or logo without written consent; no unauthorised access; no disrupting the service.
- They say nothing either way about third-party clients or a modified or repackaged official client (verified by reading; judgement on the absence).
- GPL-3.0 lets us build and ship the code. It does **not** grant use of Lantern's servers.
- A developer asked whether third parties may use Lantern's config API and convert its servers for other clients. The issue is open with no reply seen ([radiance#784](https://github.com/getlantern/radiance/issues/784), verified).
- **Action:** ask support@lantern.io for permission to bundle `lanternd`, and to use the name "Lantern" in our UI.

### Our licensing

- A separate, unmodified GPL-3.0 executable over SOCKS is the same pattern as `psiphon-tunnel-core` and `xsecure-awg` (verified, `AGENTS.md`, `docs/features.md`). Ship the licence text and corresponding source for the pinned commit and its forks.
- Never link Radiance into our GPL-2.0-or-later crates.
- The `novpn` tag is a build option, not a source change. If we have to patch (for example the pipe name), publish the patches.

### What Se7en does

- Bundles a `lanternd.exe` (about 98 MB), runs it for up to 18 seconds only to **harvest the server list**, then kills it (verified, `Se7enPro/Services/Lantern/LanternEngine.cs:207-297`).
- Feeds those servers and credentials into **its own stock sing-box**, keeping VLESS, Hysteria2 and Shadowsocks and filtering for nodes it marks free (verified, same file, `:71-116`, and `Prepare`).
- Ships a **seed file of Lantern server credentials** (verified, `Se7enPro/Resources/lantern/servers-seed.json`).
- **Judgement:** this uses Lantern's infrastructure outside Lantern's client and redistributes its credentials, which is outside the personal licence the terms grant. It bypasses whatever the official client enforces; whether the data cap is also enforced on the server was not checked. Do not adopt it.
- No licence or source notice sits beside the bundled GPL-3.0 binary in `Resources/lantern` (verified); a GPL compliance gap we must not repeat.

### Chaining

- **Today it cannot be chained.** xsecure only chains native sing-box profiles; sidecars are refused as either hop (verified, `crates/xsecure-core/src/singbox/mod.rs:863`).
- Sidecar processes are routed direct to avoid loops (verified, `crates/xsecure-core/src/singbox/mod.rs:543`).
- Lantern as a **first hop** would need the chain code to accept a SOCKS sidecar. Lantern **as exit** (Lantern over our server) would need `lanternd`'s own traffic routed through the first hop; Radiance sets `AutoDetectInterface` (verified, `vpn/boxoptions.go`), which may bind past our TUN. Unverified, and UDP transports would need a UDP-capable first hop. Ship without chaining first.

### Effort

M to L: build and pin in `scripts/fetch-engines.ps1` or a build step, a new sidecar kind, readiness and error handling, pipe and data-directory isolation, licences. Frequent upstream releases and forked dependencies add upkeep (judgement).

## 3. "Foxy": Firefox built-in VPN and Mozilla VPN

### They are two different products

- **Firefox built-in VPN:** free, needs a Mozilla account, covers **only browsing inside Firefox** (desktop and Android), uncapped from 2026-11-10 to 2027-01-31 (verified, [Mozilla blog](https://www.firefox.com/en-US/blog/built-in-vpn-unlimited-data/)). Normally capped at 50 GB a month, served through Fastly (unverified, secondary and search summaries).
- **Mozilla VPN:** paid subscription only, run with Mullvad; client source is mostly MPL-2.0 (verified, [subscription terms](https://www.mozilla.org/en-US/about/legal/terms/subscription-services/), effective 2026-09-16, and [mozilla-vpn-client](https://github.com/mozilla-mobile/mozilla-vpn-client)).

### Legitimate route

- **Built-in VPN: none for xsecure.** No config download or third-party client programme was found (unverified absence). Mozilla offers it as a Firefox feature. The proxy client code in Firefox is open (MPL-2.0, `toolkit/components/ipprotection/`, verified), but an open client does not grant other apps access to the service.
- Users can simply turn it on in Firefox while xsecure is connected; Firefox's traffic then goes through our tunnel first (judgement, not tested).
- **Mozilla VPN:** use the official app. No official config download was found (unverified). Users who want a WireGuard file can buy from a provider that offers one (for example Mullvad directly; unverified here) and import it.

### Terms

- No terms specific to the built-in VPN were found. The [Mozilla account terms](https://www.mozilla.org/en-US/about/legal/terms/services/) and [Firefox terms](https://www.mozilla.org/en-US/about/legal/terms/firefox/) apply, and the [acceptable use policy](https://www.mozilla.org/en-US/about/legal/acceptable-use/) forbids disrupting Mozilla's services (verified). No clause explicitly naming third-party clients was found.
- The paid terms grant personal use and forbid transfer or resale (verified).

### What Se7en does

It reimplements the Firefox feature as a system-wide tunnel. **Judgement: this circumvents access controls in several ways and is outside what Mozilla offers. Do not adopt any of it.**

- **Passes itself off as Mozilla software:** an OAuth client ID that appears in Firefox's source, and a Mozilla VPN user agent (verified, `Se7enPro/Services/Foxy/FxaClient.cs:19`, `GuardianClient.cs:19`).
- **Defeats bot protection** on Mozilla's sign-in service and imitates a Firefox TLS fingerprint (verified, `Se7enPro/Services/Foxy/FastlyChallengeSolver.cs`, `tools/FxaCore/firefoxtls.go`).
- **Evades Mozilla's region block** (HTTP 451, which Firefox's own code defines as "region not served") (verified, `GuardianClient.cs:82-137`; Firefox `fxa/GuardianClient.sys.mjs`).
- **Rotates several accounts** when one runs out of quota (verified, `Se7enPro/Services/Foxy/FoxyEngine.cs:892-915`).
- Takes a service limited to one browser and applies it to the whole device.

### Chaining and effort

Not applicable. There is no legitimate integration to chain.

## Cross-cutting notes

- **Binary supply:** do not reuse any executable from Se7en. Engines come only from our pinned upstream builds (`docs/features.md`, "Not planned").
- **Trademarks:** name a provider only to describe compatibility; no logos, no implied endorsement. Lantern requires written consent (above).

## Next steps

1. Proton: import a real free-account `.conf`, connect in TUN mode and as each hop, then add a short help text ("get your config from your Proton account").
2. Lantern: email Lantern. In parallel, a time-boxed spike: build `lanternd` with `novpn` on Windows, check SOCKS TCP and UDP, pipe collision, privileges, telemetry and behaviour under our TUN.
3. Foxy: drop it from the roadmap, or list it in `docs/features.md` under "Not planned".
