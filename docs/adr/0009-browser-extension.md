# ADR 0009: Browser extension (Chrome, Edge, Firefox) over native messaging

- Status: Accepted
- Date: 2026-11-20 (implemented 2026-11-21)

## Context

Most split-tunnel edits start in the browser: a site is blocked, slow, or geo-fenced, and the user
wants it "via VPN" or "direct" without opening the app, finding the routing profile, typing the
domain and reconnecting. Users also want to switch servers and see the connection state from the
toolbar.

Constraints:
- The service is the only component that may change state ([ADR 0003](0003-rust-core-privileged-service.md)).
  It listens on `\\.\pipe\xsecure` only; there is no TCP listener, and we do not want one.
- Browsers cannot open named pipes. The sanctioned bridge is **native messaging**: the browser
  starts a registered host executable and talks to it over stdin/stdout.
- Store policies (Chrome Web Store, Edge Add-ons, Firefox AMO) forbid remote code and penalise
  broad permissions.
- The split-tunnel model stays as in [ADR 0005](0005-split-tunneling-model.md): one matcher list
  plus a mode per routing profile.

## Decision

### Components

```
browser extension (MV3, TypeScript)  ──native messaging (stdio, 4-byte length + JSON)──▶
xsecure-native-host.exe (Rust, runs as the user)  ──\\.\pipe\xsecure (hello, protocol 1)──▶
xsecure-service
```

- **`extensions/browser/`**: one TypeScript MV3 codebase, built into a Chrome/Edge package and a
  Firefox package (`browser_specific_settings`, event page instead of service worker where
  needed). No remote code, no analytics. Licensed **MIT**, like the WinUI app: it is a separate
  program that only exchanges messages, and contains no GPL or ported code
  ([ADR 0008](0008-license-gpl-2.md)).
- **`crates/xsecure-native-host/`**: a small Rust binary (GPL-2.0-or-later) that reuses
  `xsecure-ipc`. One process per `connectNative` port; it forwards `state` and (throttled)
  `traffic` events while the port is open, and exits when the browser closes stdin.
- Host manifests (`com.xsecure.native`) are registered by the installer for Chrome, Edge,
  Chromium-based browsers that read the Chrome key, and Firefox, with `allowed_origins` /
  `allowed_extensions` pinned to our published extension IDs (plus a dev ID in debug builds).

### Security rules

- **The native host is an allowlist, not a pass-through.** Allowed: `status`, `profiles.list`,
  `profiles.ping`, `connect`, `disconnect`, `routing.list`, `routing.activate`, the new
  `routing.add_domains` / `routing.remove_domains` / `routing.match` (below), `connections.list`
  (host, rule and chain fields only). User-confirmed only (the extension must show a confirm
  step in its own popup, never act on page content alone): `profiles.import`, `subscriptions.add`.
  **Denied:** `profiles.export` (it returns credentials), `profiles.remove`, `settings.set`,
  `routing.set`, `routing.upsert`, `routing.remove`, `subscriptions.remove`, `logs.tail`.
- The host also checks the caller it was started for (Chrome passes the origin in argv; Firefox
  passes the extension ID) against the same pinned list, as defence in depth.
- Message size caps: 64 KiB extension → host, 1 MiB host → extension (Chrome's limit).
- Web pages can never reach the host: no `externally_connectable`, and content scripts (if any)
  only read the selection for the context menu.
- The extension stores nothing secret. Subscription URLs entered through it go straight to the
  service and are never kept in extension storage.
- Permissions, as the manifests declare them:
  - Required on Chrome and Edge: `nativeMessaging`, `storage`, `activeTab`, `contextMenus`, `proxy`,
    `webRequest`, and host permission `<all_urls>`.
  - Required on Firefox: `nativeMessaging`, `storage`, `activeTab`, `contextMenus`, `webRequest`,
    and `<all_urls>`.
  - Optional on both: `privacy` (WebRTC policy), `notifications`. Optional on Firefox only: `proxy`
    (browser-only mode).
  - `webRequest` observes the hosts a tab loads, so the popup can list related domains.
  - `<all_urls>` lets that observation run on any site; without it, related-domain discovery
    would only work on hosts the user had granted.
  - `webNavigation` (blocked-site hint, v1.x) is not declared yet; it must be added to both
    manifests before that feature ships.
  - Update 2026-12-04: this supersedes the earlier optional-permission design, where `webRequest`
    and per-site hosts were requested when the feature was turned on. These are now install-time
    permissions, so Chrome and Firefox show a broader install warning, and Chrome also grants
    `proxy` at install. This is an owner decision.

### "Route this site" maps onto the existing model

The popup offers **Via VPN** / **Direct** for the current tab's site (registrable domain by
default, with an option for the exact host). The service translates the action against the
**active routing profile**, so ADR 0005 does not change:

| Active profile mode | "Via VPN" | "Direct" |
|---|---|---|
| Exclude | remove the site's matcher (traffic is proxied by default) | add `suffix:<site>` |
| Include | add `suffix:<site>` | remove the site's matcher |
| Off / none | offer to create and activate an "Exclude" profile named *Browser rules* | same |

If the site is covered by a matcher the extension cannot remove (GeoSite, GeoIP, keyword, regex,
an IP range), `routing.match` reports which rule wins and the popup says so instead of silently
doing nothing.

New IPC methods (backwards compatible, protocol 1):
- `routing.add_domains { id?, domains: [DomainMatch] }` and `routing.remove_domains { id?, domains }`:
  atomic edits of one profile's domain list (default: the active profile), so two UIs editing at
  once cannot overwrite each other as a read-modify-write of `routing.upsert` would.
- `routing.match { host }` → `{ outbound: "proxy" | "direct" | "unknown", rule?: string }`:
  a pure function in `xsecure-core` over the active split set (exact/suffix/keyword/regex/IP).
  GeoSite/GeoIP give `unknown` with the rule-set name, since their contents live in sing-box.

### Applying rule changes without a reconnect

Today a routing change applies on the next connect, in the WinUI app as much as here. The fix is
service-wide and lands before this extension: see *Applying changes while connected* in
[ADR 0005](0005-split-tunneling-model.md). The extension relies on the same `applied` result the
app gets.

### Features

**v1**
- Toolbar badge: connected / connecting / failed / service not running, with current latency.
- Popup: connect/disconnect, server picker with groups, search, TCP ping and *Auto (fastest)*,
  mode (TUN / System proxy / Browser only), routing-profile switcher.
- Current site: route indicator ("via VPN, rule `suffix:example.com`" / "direct"), one-click
  **Via VPN** / **Direct**, choice of registrable domain or exact host.
- **Related domains**: list the other hosts the tab loaded (CDNs, APIs, video hosts) and add them
  with one click, because blocked sites rarely work through their main domain alone.
- Context menus: *Route this site via VPN / direct*, *Import share link into xsecure* (selected
  `vless://`, `trojan://`, … text or link), *Add as subscription* (selected `https://` URL); both
  imports confirm in the popup first.
- **Browser-only mode**: connect in System-proxy mode without touching the Windows proxy, and
  point only this browser at `127.0.0.1:<proxy_port>` through the `proxy` API, as SOCKS5 so DNS
  resolves remotely. Uses the configurable proxy port added in M1.
- **WebRTC leak protection** while connected (`webRTCIPHandlingPolicy:
  disable_non_proxied_udp` on Chromium, `media.peerconnection` policy via `privacy` on Firefox).
- Keyboard shortcut to toggle the connection; English and Persian (RTL) strings shared with the app.

**v1.x**
- **Blocked-site hint**: when a top-level load fails with a reset/timeout/DNS error while the
  site is routed direct, offer "Try via VPN".
- Temporary rules ("via VPN for this session / 1 hour"), stored in the service with an expiry.
- Per-site routing in browser-only mode through a generated PAC script, without touching the
  service's profiles.
- Safari (macOS) once the macOS client exists.

## Consequences

- The service keeps a single local entry point (the pipe); the extension adds no listener and no
  new trust boundary beyond the user's own session, which can already open the pipe.
- A compromised extension can switch servers and edit domain rules, but cannot read credentials,
  export profiles, change the kill switch or DNS, or delete anything.
- We publish and sign in three stores, and pin their extension IDs in the host manifest, so the
  extension IDs must stay stable across releases.
- The live-apply work in ADR 0005 decides whether rule edits feel instant; until it lands, edits
  show "applies on reconnect" exactly like the app does today.
- System-proxy and browser-only modes leave the loopback mixed port unauthenticated, as today;
  any local process can use it. Optional inbound auth is a v1.x follow-up.
