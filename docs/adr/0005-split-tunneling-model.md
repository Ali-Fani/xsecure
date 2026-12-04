# ADR 0005: Split-tunneling model

- Status: Accepted
- Date: 2026-11-20

## Context

"Proper" split tunneling is the product's headline feature. It means matching on:
- **apps**
- **IPs/CIDRs**
- **hosts** (domains)
- **geo** (GeoIP country, GeoSite category)

in either of two modes:
- **inclusive:** only the listed traffic goes through the VPN
- **exclusive:** everything goes through the VPN except the listed traffic

## Decision

### Model (in `xsecure-core`)

```rust
enum SplitMode { Off, Include, Exclude }

struct SplitTunnel {
    mode: SplitMode,
    apps:    Vec<AppMatch>,     // Path("C:\\…\\app.exe") | Name("app.exe")
    ips:     Vec<IpNet>,        // 1.2.3.4/32, 2001:db8::/32
    domains: Vec<DomainMatch>,  // Exact | Suffix | Keyword | Regex
    geoip:   Vec<String>,       // "ir", "cn", "private"
    geosite: Vec<String>,       // "category-ads-all", "ir"
}
```

There is one split-tunnel set per **routing profile**, and the user picks the active routing profile independently of the server. A global **block** list (ads and trackers through geosite) is separate from split tunneling.

### Compilation to sing-box

1. Fixed rules always come first:
   - `sniff`
   - DNS hijack (`protocol: dns`)
   - the server's own IP → `direct`, which avoids loops
   - block list → `reject`
2. The user's matchers become **separate** route rules with the same outbound. Inside one sing-box rule, the address fields OR together but are **AND**ed with `process_*` (confirmed in the ADR 0006 spike, 2026-11-20):
   - one rule with `process_path` / `process_name`
   - one rule with `ip_cidr` + `domain` / `domain_suffix` / `domain_keyword` / `domain_regex`
   - geo `rule_set`s go in their own rule, because separate rule-sets OR together but merge with the address fields
3. Mode decides the outbound:
   - **Include:** matched → `proxy`, `final: direct`
   - **Exclude:** matched → `direct`, `final: proxy`
   - **Off:** `final: proxy`
   - Private and LAN destinations (sing-box `ip_is_private`) → `direct` come after the user's rules and before the final UDP reject, so a listed private CIDR is honored and unlisted LAN traffic stays direct.
4. DNS follows the same split. Domains that go direct resolve through the system or local DNS, and proxied domains resolve through remote DNS over the proxy. This prevents DNS leaks in Include mode and avoids broken geo-CDN answers in Exclude mode.
5. Geo uses sing-box **remote rule-sets** (`.srs`), downloaded through `proxy` with a local cache. The sources are configurable, and the defaults are the SagerNet geoip/geosite rule-set repos plus a regional source (for example Chocolate4U Iran rules).

Golden-file tests cover every mode × matcher-type combination.

### Applying changes while connected (planned, added 2026-11-20)

Today every routing or settings change applies only on the next connect, and the UI says
"Reconnect for changes to take effect". A TUN reconnect costs ~13 s on the dev machine, so this
is the main friction in day-to-day use, and it would make the browser extension
([ADR 0009](0009-browser-extension.md)) feel broken. The service will apply changes itself, in
three tiers, and tell the client which one happened:

1. **Live, no restart: matcher edits.** The user's domains, IPs/CIDRs and apps compile into two
   **local sing-box rule-sets** in the run directory (`type: local`, `format: source`):
   `user-proxy` and `user-direct`. The route and DNS rules reference them with fixed outbounds
   (`user-direct` → `direct` / local DNS, `user-proxy` → `proxy` / remote DNS). Apps get their own
   headless rule inside the set, so the AND-with-`process_*` caveat above still holds. sing-box
   reloads a local rule-set when its file changes, so an edit is a rewrite of one file (tmp +
   rename). On Windows the rename can fail while sing-box holds the file open, so it is retried
   up to 10 times, 20 ms apart; if all attempts fail, the file is rewritten in place (not atomic)
   and a WARN is logged. Switching to another routing profile **with the same mode** and the same geo lists is
   also just a rewrite.
2. **Live through the clash API: server switch.** Optionally, the config lists every compatible
   server in a `selector` outbound (the current `urltest` group becomes one member), and a server
   change is `PUT /proxies/proxy`. Credentials of all those servers then sit in `config.json`,
   which is already in the SYSTEM + Administrators run directory. `cache_file.store_selected` must
   be off so a stale choice is not restored.
3. **Automatic restart in place: everything else.** Mode changes (Off / Include / Exclude, because
   they change `final` and DNS `final`), new GeoIP/GeoSite names (new rule-set definitions), DNS
   servers, rule-set URLs, TUN ↔ System proxy, and the proxy port. The service restarts the engine
   itself with the same profile instead of asking the user to: the kill switch stays up through
   it (fail-closed), System-proxy mode keeps the same port, and the TUN path remembers that the
   IPv6 address failed on this machine so the retry (2–3 s) is skipped.

IPC: mutating `routing.*` and `settings.set` calls return `{ applied: "live" | "restarting" |
"next_connect" }` (`next_connect` when disconnected); a `restarting` result is followed by the
usual `state` events. The UI replaces the reconnect notice with "Applied" or "Applying…".

**Spike first** on the pinned sing-box 1.14.4, on Windows: local rule-set reload on file change
(latency, the tmp + rename pattern, both route and DNS rules picking it up), whether open
connections are kept or reset, `selector` switching with a `direct` member, and how long a
restart in place takes in each mode. If local reload is unreliable, tier 1 falls back to tier 3.

### Platform notes

- **OpenVPN and IKEv2** don't run through sing-box. Their rules compile to routes, plus a reused signed driver for app rules: Windscribe's (include and exclude), or Mullvad's as the exclude-only fallback. Hostnames must be exact, and GeoSite isn't available ([ADR 0006](0006-interface-tunnels.md)). The model stays the same; `xsecure-core` validates it against the protocol kind.
- **Windows, kinds A and B:** sing-box resolves the owning process for TUN traffic (confirmed in the spike). "Direct" traffic still passes through the TUN and out the physical interface from userspace.
  - Kernel bypass for these kinds is not planned. The split-tunnel drivers are used only for OpenVPN and IKEv2.
  - `strict_route: true` prevents leaks outside the TUN.
  - Other VPN clients' drivers (for example Windscribe's) broke process lookup in the spike. The service detects known VPN clients and warns the user.
- **App picker:** the UI lists installed apps (Start menu shortcuts, the uninstall registry key, UWP packages) and running processes. A rule stores the exe **path**, plus the name as a fallback. UWP/Store apps match by their package's exe path and are a known gap to test.
- **Linux and macOS:** the same model works, since `process_path` is supported. On macOS, apps inside `.app` bundles have to be matched by the binary inside the bundle.

## Consequences

- One rule **model** serves every platform and protocol. It compiles to two backends: sing-box rules (kinds A and B), and routes plus a driver (OpenVPN and IKEv2). Each backend has its own golden tests.
- For kinds A and B, "direct" traffic in Exclude mode still costs a userspace hop. This is fine for v1 and should be revisited if users report performance problems with games or streaming.
- Apps that tunnel themselves or bypass routing (other VPNs, some anti-cheat) are not supported, and we document that.
