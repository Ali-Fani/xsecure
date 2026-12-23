# Known issues, logging and how to diagnose them

This page tracks known failures, operational behaviours, resolved M1 bugs, and where to look in
the logs.

"Confirmed" means the cause is in the code in this repository. "Resolved" means the fix has landed.

## Where the logs are

| Process | File | Notes |
| --- | --- | --- |
| WinUI app | `%LOCALAPPDATA%\xsecure\logs\ui-YYYYMMDD.log` | Always on. Settings → **Logs** → *Open log folder*. |
| Service, installed | `%ProgramData%\xsecure\logs\service-YYYYMMDD.log` | Directory is SYSTEM + Administrators only, so open it from an elevated Explorer window. |
| Service, `--console` | `<state dir>\logs\service-YYYYMMDD.log` **and** stderr | stderr is mirrored verbatim, so the terminal output and the file match. |

Both logs are plain UTF-8, one event per line, appended, and safe to tail while the app runs (the
UI opens the file with `FileShare.ReadWrite`, the service appends and flushes every line).

Format:

```
2026-11-20T12:38:20.669Z WARN  startup: kill switch cleanup failed: FwpmTransactionBegin0: 0x00000005
2026-11-20 16:08:24.390 [INFO] connected to the service (hello accepted)
```

### Raising detail

- Service: set `XSECURE_LOG=debug` before starting it (`$env:XSECURE_LOG='debug'` in PowerShell).
  `debug` adds one line per IPC request with its duration, per client connect/disconnect, and the
  kill-switch and adapter steps. `warn` is the quietest useful level.
- UI: no switch yet; it logs every action the user triggers, every failed or slow (>250 ms) IPC
  call, and every crash. Add temporary `Log.Info(...)` lines if you need more.
- `xsecure-service --console --log-dir <path>` writes the log somewhere easier to reach (useful
  when the state dir is a scratch directory).

### What the lines mean

| Line | Meaning |
| --- | --- |
| `logger started: … pid N` | First line of a run. Compare `pid` to tell runs apart. |
| `pipe accepted at \\.\pipe\xsecure` | The pipe exists; clients can connect. Missing → the service failed before this point. |
| `client connected (N active)` | A connection was accepted. `N` above 1 means a second UI/CLI. |
| `<method> took N ms` / `answered in N ms` | A request that ran longer than 500 ms (service) / 250 ms (UI). |
| `<method> failed in N ms: …` | The request returned an error. |
| `sing-box spawned pid N (+2.6s)` | The engine process started, and how long after connect began. |
| `tun adapter xsecure-tun up`, `sing-box healthy` | The two readiness gates; `connect` answers only after the second. |
| `engine restarting (attempt N)` / `engine running again after a restart` | The watcher noticed the engine died and restarted it. |
| `PANIC at file:line: message` | The service panicked; the NEXT line may be missing, so this is the last record. |
| `[ERROR] WinUI unhandled exception` | A crash in the app, with `.NET` stack trace. |

## Problems

### 1. "Connect" hangs for 10–25 seconds

Confirmed, by design. `connect` is synchronous on the service side and only answers once the engine
is healthy: sing-box starts, the Wintun adapter appears, and the clash health check succeeds. On
this machine that took **12.9 s** for TUN (see `elevated-tun.txt`). The supervisor gives up after
20 s in TUN mode, 10 s in system-proxy mode. The UI allows 60 s for that single call.

Symptom: the button stays disabled, nothing else on Home updates, and after a while it works or
reports an error.

Log: `sing-box spawned`, `tun adapter … up (+…)`, `sing-box healthy (+…)`, `engine running after …`.

Workaround: none needed. If it ends in `connect failed after …`, the next line has the engine's own
error text, and `run\sing-box.log` in the state dir has the full engine log.

### 2. The rest of the UI freezes while connecting (and Disconnect may not work)

Resolved. `connect()` now clones state, cancels any prior in-flight connect, and drops the `Inner`
mutex before starting `Supervisor::start_with` (serialized by `connect_op`). `disconnect`,
`profiles.*`, `routing.*`, and `settings.*` respond without waiting for the 10–25 s engine startup,
and clicking **Cancel** in the UI aborts `Supervisor::start_with` within ~200 ms.

### 3. TUN start fails on machines where IPv6 is disabled on the adapters

Confirmed. sing-box rejects the config with
`configure tun interface: set ipv6 address: Element not found` when IPv6 binding is disabled for the
new adapter (another VPN client commonly does this). The service retries once, IPv4-only, which
costs roughly 2–3 extra seconds and makes IPv6 traffic be blocked rather than leaked.

Log: a `WARN TUN IPv6 address failed; retrying IPv4-only: …` line between two
`sing-box spawned pid …` lines.

State detail: the UI shows "IPv6 unavailable on the tunnel adapter…IPv6 traffic is blocked
instead".

### 4. `xsecure-tun` adapter lingers after a crash or a fast reconnect

Confirmed in the code. After a hard kill of the service, the Wintun adapter can outlive the engine.
The supervisor waits 10 s for it to disappear, then retries with `xsecure-tun2` instead of
colliding with it.

Log: `WARN adapter xsecure-tun still present after 10s; retrying as xsecure-tun2`.

Workaround: the second name works; the stale adapter goes away on reboot or can be removed in
Device Manager → Network adapters. It is also a common reason a fresh connect takes ~25 s.

### 5. Kill switch cannot be enabled, connect refuses

Confirmed. The kill switch is Windows Filtering Platform filters, which need administrator rights.
Pointing the service at a WFP transaction from an unelevated process fails with
`FwpmTransactionBegin0: 0x00000005` (ACCESS_DENIED). With the setting on, `connect` refuses rather
than leaking: *"kill switch could not be enabled; not connecting"*.

Log: `WARN startup: kill switch cleanup failed: FwpmTransactionBegin0: 0x00000005` on start, and
`ERROR kill switch enable failed: …` on connect.

Workaround: run the service elevated (installed service, or `--console` from an Administrator
terminal) or turn the kill switch off.

### 6. No internet after the service crashed while the kill switch was on

Confirmed, by design (fail-closed). The filters are persistent: the service only removes them when
the setting is off at startup, on `disconnect`, or with the recovery command below. A crash
therefore keeps the machine blocked until the service is back.

```
xsecure-service --cleanup-killswitch      # elevated
```

Log: the cleanup writes `kill switch cleanup: N filter(s) before/after` so you can confirm it ran.

### 7. The UI says "Service not running" although the service is up

Suspected/possible causes, all visible in the two logs:

- The service never got as far as `pipe accepted at …` — read its log for the failure before that
  line (state-dir ACL, another instance holding the name, `--engine-dir` missing).
- Someone else created `\\.\pipe\xsecure` first: the service creates its first instance with
  `FILE_FLAG_FIRST_PIPE_INSTANCE`, so it refuses rather than trusting an impostor.
- The 32-connection cap (`MAX_CONNECTIONS`) was hit; then the accept loop closes the new connection.
  Each UI restart adds one connection.
- The client opened the pipe with `GENERIC_READ|GENERIC_WRITE` instead of
  `FILE_READ_DATA|FILE_WRITE_DATA`; the DACL denies `FILE_APPEND_DATA`, so the open fails with
  error 5.

UI log: `service connection unavailable, retrying every 2 s: IOException: …` with the Win32 error
inside the message (2/3 = no pipe, 5 = access denied, 231 = pipe busy).

### 8. Subscription refresh while connected with kill switch on

Resolved for active connections: when `system_proxy` mode is running, subscription fetches use the
active loopback mixed proxy (`http://127.0.0.1:<port>`), and in TUN mode WinHTTP flows through the
allowed TUN interface. When disconnected with stale kill-switch filters left behind, physical-NIC
fetches are still blocked by design (fail-closed), and failures preserve existing profiles.

### 9. The Servers page "ping" can hang for a long time

Resolved. `tcp_ms` now resolves hostnames via `resolve_with_timeout` (bounded by `PING_TIMEOUT` =
3 s and capped at 32 concurrent lookups) instead of an unbounded `ToSocketAddrs` call.

### 10. `status` sometimes shows no delay ("—") while connected

Confirmed, by design trade-off. `status` uses `try_lock` on the service's inner state so it can
never stall behind a long operation; while a connect is in progress it therefore skips the clash
`/proxies/.../delay` probe and returns no `delay_ms`. Once the connect finishes, the next poll has
it again.

### 11. Traffic counters stay at zero right after opening the app

Confirmed. The service only polls clash `/connections` when at least one client is subscribed, and
the first sample after a (re)subscribe is the baseline for the rate, i.e. 0. Totals appear with the
first sample; rates with the second (about one second later).

### 12. Two app windows fight over split tunneling

Resolved for single-profile edits: the WinUI app now uses granular `routing.upsert`,
`routing.remove`, and `routing.activate` IPC methods instead of replacing the entire routing set.
`routing.set` remains available for bulk sync.

### 13. The app crashes on start or on a page, and the log ends mid-action

The last line before the gap is the context. Crashes are now captured on three paths:

- `Application.UnhandledException` → `[ERROR] WinUI unhandled exception` + stack.
- `AppDomain.UnhandledException` → `[ERROR] AppDomain unhandled exception (terminating: true)`.
- `TaskScheduler.UnobservedTaskException` → `[ERROR] Unobserved task exception` (marked observed,
  so it does not tear the process down).

Not captured, because nothing in-process can be: stack overflows, access violations inside native
WinUI/Windows App SDK code, and a crash inside the logger itself. Those leave an entry in the
Windows Event Viewer under *Windows Logs → Application* (source `.NET Runtime` or
`Application Error`). Check there if the UI log simply stops.

The service installs its own panic hook and writes `PANIC at file:line: message`; a service that
vanishes without that line was killed (Job Object / SCM stop / Task Manager), not a panic.

### 14. `--selftest` does nothing / the app will not start from a copied exe

Confirmed. `--selftest` is compiled only in `DEBUG` (`#if DEBUG` in `App.xaml.cs`), and the app is a
self-contained Windows App SDK build: it needs the whole output folder next to the exe
(`Microsoft.WindowsAppRuntime…`, the WinUI DLLs), not just `Xsecure.App.exe`.

### 15. Running with `--console` without `--engine-dir` cannot find sing-box

Confirmed. The default engine dir is `<dir of the exe>\engines`, and `target\debug\engines` does not
exist in a development build (`engines\bin` in the repo root does). Pass
`--engine-dir engines\bin` or the engine start fails with a missing-exe error.

### 16. Routing and settings changes only apply after reconnecting

Resolved. Matcher edits and same-mode/same-geo routing profile switches now rewrite the local `sing-box` rule-set files (`user-direct.json` / `user-proxy.json`) cleanly without restarting (`applied: "live"`). Mode, GeoIP/GeoSite, DNS, rule-set URL, and proxy-port changes trigger an automatic in-place engine restart (`applied: "restarting"`) with kill switch preserved and IPv4 TUN retry skipped when already detected. See *Applying changes while connected* in [ADR 0005](adr/0005-split-tunneling-model.md).

### 17. Split canvas: enable/disable and targets are per group, not per rule line

Open. On the desktop (Tauri) split canvas, the power switch and the VPN/Direct target apply to a whole
matcher family (Domains, IPs / CIDRs, GeoIP / GeoSite) or to one app, never to a single domain, CIDR or geo entry.
Per-entry control needs the wire format of `domains` / `ips` / `geoip` / `geosite` to become a list of
`{ value, enabled }` objects (`crates/xsecure-ipc/src/split.rs`, then `collect` in `crates/xsecure-core/src/singbox/mod.rs`,
`match_host`, and the canvas Inspector).

### 18. Split canvas: a pinned group target is ignored while the split mode is `Off`

Open. `rule_groups.<group>.target` only takes effect when `SplitMode` is `Include` or `Exclude`; in `Off`
the builder emits no matcher rules, so the canvas dims the three rule groups and disables the My System pill.
A future fix could emit pinned groups even in `Off` (build step in `build_with_proxies`) and let the canvas
show them as active.

### 19. Kernel-tunnel "app split needs a driver" warning counts disabled app routes

Open. `ipc_server.rs` checks `!split.apps.is_empty() || !split.app_routes.is_empty()` before warning that app
split-tunneling needs the signed driver (and before the conflicting-VPN warning). Entries with `enabled: false`
still trigger it, so a profile whose only app rules are switched off shows a false warning. Filter on `ar.enabled`
at both call sites.

### 20. Per-app usage has gaps by design

Open. The service samples sing-box `/connections` twice a second, so a connection that opens and closes between
two samples (and the last bytes before any connection closes) has no known app or path. Those bytes stay in the
totals and are shown as **Unidentified**. System Proxy mode only sees apps that use the proxy, and OpenVPN/IKEv2
bypass sing-box, so they have no usage data at all. Bytes recorded before this feature have no app or path.

### 21. The WinUI client drops named split-tunnel groups when it saves a profile

Open. `ui/windows` (`Ipc/Wire.cs`, `SplitTunnel`) has no `groups` field, and **Save** on its Split page sends a
whole profile through `routing.upsert`, which replaces the stored one. Named groups made in another client are
deleted (as `app_routes` and `rule_groups` already are). The browser extension only calls
`routing.add_domains` / `routing.remove_domains`, so it keeps groups, but it does not show them: its
per-site state looks at the base `domains` list only, and a group entry can override what it reports.

### 22. Named groups are only partly honoured on OpenVPN and IKEv2

Open. Those tunnels split by IP route in one direction per mode. Routes take the groups whose target is that
direction (IP ranges and exact host names), narrowed by longer opposite IP ranges. Suffix, keyword and regex
entries, and names in opposite-target groups, cannot be applied; the connection warning says so.

### 23. A download can go direct if the tunnel rebuilds while it runs

In TUN mode with the kill switch off, a subscription refresh or provider request that is already
running can finish outside the tunnel if the connection is rebuilt at that moment (for example after
a WARP identity change), showing your own address to that server. Keep the kill switch on if that
matters. Not fixed yet (`wait_for_route` in `ipc_server.rs`).

## Reporting a hang or a crash

In the WinUI app, click the bug icon in the top bar (or **Report a bug** on **Logs** / **Settings**) to preview scrubbed diagnostics and submit a bug report directly to Sentry (or copy the scrubbed report to the clipboard for GitHub Issues if Sentry DSN is not embedded).

Automatic crash/error reporting to Sentry is **opt-in** under **Settings → Automatic error reporting (Sentry)**. All share links, credentials, UUIDs, user paths, and non-loopback IPv4 addresses are scrubbed before sending. For local/release builds, Sentry DSN is configured via `-p:SentryDsn=...` (or the `SENTRY_DSN` GitHub Actions secret) or overridden at runtime with `XSECURE_SENTRY_DSN`.

Or attach manually:

1. The UI log for the day, and the service log for the same window (both are plain text).
2. What was clicked just before it froze, and whether the process died or only stopped repainting.
3. `xsecure-service --killswitch-status` (elevated) if networking looks broken after a crash.

With `XSECURE_LOG=debug` on the service, a freeze shows up as a `disconnect requested` line with no
following request lines — that is the mutex blocked by `connect`, issue 2 above.
