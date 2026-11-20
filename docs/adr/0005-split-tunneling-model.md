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
   - private and LAN ranges → `direct`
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
4. DNS follows the same split. Domains that go direct resolve through the system or local DNS, and proxied domains resolve through remote DNS over the proxy. This prevents DNS leaks in Include mode and avoids broken geo-CDN answers in Exclude mode.
5. Geo uses sing-box **remote rule-sets** (`.srs`), downloaded through `proxy` with a local cache. The sources are configurable, and the defaults are the SagerNet geoip/geosite rule-set repos plus a regional source (for example Chocolate4U Iran rules).

Golden-file tests cover every mode × matcher-type combination.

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
