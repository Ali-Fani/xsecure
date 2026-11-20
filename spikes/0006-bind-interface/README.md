# Spike: sing-box routing through another adapter (ADR 0006)

**Question:** can a sing-box TUN with auto_route and strict_route act as the router? The idea is that it sends only *matched* traffic out through a second VPN adapter that has **no routes**, using a `direct` outbound with `bind_interface`. Everything else goes out the physical NIC.

**Setup.** This runs locally and needs no VPN server.
- **`fakevpn`** (a copy of sing-box renamed to `fakevpn.exe`) plays the role of openvpn.exe, AmneziaWG and so on:
  - It creates the adapter `xs-fakevpn` with `auto_route: false`. That matches `route-nopull`: an adapter with no routes.
  - Whatever arrives on that adapter is sent out the physical NIC, and every connection is logged.
- **`router`** (sing-box) owns the default route (`xs-router`).
  - `curl.exe`, `1.1.1.1/32` and `example.com` → outbound `vpn` (bound to `xs-fakevpn`)
  - everything else → `direct`
  - `fakevpn.exe` itself → `direct`, so there is no loop

**Pass criteria:**
1. `fakevpn.log` shows connections from curl to api.ipify.org, from Test-NetConnection to 1.1.1.1, and to example.com.
2. `fakevpn.log` shows **no** connection to the PowerShell `Invoke-WebRequest` host (`www.msftconnecttest.com`).
3. `router.log` shows `outbound/direct[vpn]` for the matched flows and `outbound/direct[direct]` for the rest.
4. `route print` shows no default route on `xs-fakevpn`.

**How to run:** in an **elevated** PowerShell, run `.\spike.ps1`. The results go to `results.txt`.

## Results (2026-11-20, sing-box 1.14.4, Windows 11)

| Run | Change | Outcome |
|---|---|---|
| 1 | — | Everything `direct`. **Config bug:** sing-box ANDs `process_*` with the address fields inside one rule (ADR 0005 fixed). |
| 2 | Split the rules | IP and domain rules → `vpn` ✅. But `vpn` traffic **looped back into the router TUN** (about 2,200 connections from 172.20.0.1), and 0 reached fakevpn. curl's process was not looked up. |
| 3 | fakevpn gets a 0/0 route, metric 9000 | Still loops, 0 reached fakevpn. |
| 4 (matrix) | strict_route off / system stack / `inet4_bind_address` / all three / no route | **0 connections reached fakevpn in every variant.** With Windscribe and ExpressVPN quit, curl's process was found and matched (`match[4] … => route(vpn)`). |

**Conclusions:**
- ✅ Split-tunnel rule matching on Windows works: process (once Windscribe and ExpressVPN were quit), IP and sniffed domain.
- ❌ **Run 5 (matrix rerun with `-DisableKeepAlive`, valid):** every variant loops, including C and D with `inet4_bind_address` (the userspace version of Windscribe's source-IP rewrite). Between about 2,000 and 4,200 `vpn` connections came back in from 172.20.0.1, and **0 reached fakevpn** in any variant. The loop storm also starved direct traffic (T2 timed out). **Verdict: sing-box cannot steer traffic into a second adapter on this Windows setup. ADR 0006 as designed is rejected.**
- ⚠️ **Run 4 variants B–E are invalid.** PowerShell reused kept-alive HTTP connections from variant A, so T2 and T3 never reached the router (variant C's log has no 1.1.1.1 at all). Only variant A and runs 2–3 tested the `vpn` path. The matrix now uses `-DisableKeepAlive` and must be rerun.
- ❌ On sing-box 1.14.4 (runs 2–3 and variant A), a `direct` outbound with `bind_interface` on a **second Wintun/TUN adapter** never delivered a packet to that adapter. Most attempts looped back into the router's own TUN.
- ⚠️ The fake VPN is itself a sing-box TUN, so we haven't tested this against a real OpenVPN-DCO, wireguard-nt or RAS adapter. The fake harness can't prove the design works, but the evidence is against it.
- ⚠️ Other VPN clients on the machine (Windscribe's WFP driver) can break process lookup. The service should detect conflicting VPN software and warn about it.
