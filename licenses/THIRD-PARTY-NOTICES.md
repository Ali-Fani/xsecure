# Third-Party Notices & Corresponding Source Offers

This file documents the third-party software bundled or redistributed with **xsecure** (Windows x64) alongside exact upstream versions, licenses, and corresponding source locations per [ADR 0008](../docs/adr/0008-license-gpl-2.md) and [ADR 0010](../docs/adr/0010-installer-and-release-packaging.md).

## 1. Windows App SDK Runtime (Microsoft Corporation)

`Xsecure.App.exe` is distributed as a self-contained WinUI 3 application bundling the **Microsoft Windows App SDK** (`1.8.260921001`) runtime files. Redistribution and end-user use of those runtime components are governed by the **Microsoft Software License Terms — Windows App SDK**:

- Official license terms: <https://learn.microsoft.com/en-us/windows/apps/windows-app-sdk/downloads>
- By installing or using `Xsecure.App.exe`, you agree to the Microsoft Software License Terms for the bundled Windows App SDK runtime components, which restrict reverse engineering, redistribution outside the application, and transfer of Microsoft warranties/liability.
- `CommunityToolkit.Mvvm` (`8.4.2`) is licensed under the MIT License (<https://github.com/CommunityToolkit/dotnet>).

## 2. Bundled Separate-Process Engines (`engines/`)

These binaries are invoked only as separate OS processes over loopback/TUN interfaces (`ADR 0001`, `ADR 0002`, `ADR 0008`) and remain unmodified except for our first-party `xsecure-awg.exe`:

| Component | Version / Tag | License | Upstream Repository & Corresponding Source |
|---|---|---|---|
| **sing-box** (`sing-box.exe`) | `1.14.10` (`v1.14.10`) | GPL-3.0-or-later | <https://github.com/SagerNet/sing-box/tree/v1.14.10> |
| **Xray-core** (`xray.exe`) | `26.11.9` (`v26.11.9`) | MPL-2.0 | <https://github.com/XTLS/Xray-core/tree/v26.11.9> |
| **Tor Expert Bundle** (`tor.exe`, `lyrebird.exe`, `conjure-client.exe`) | `16.0.1` (`tor-0.4.9.16`) | BSD-3-Clause | <https://gitlab.torproject.org/tpo/core/tor> / <https://dist.torproject.org/torbrowser/16.0.1/> |
| **psiphon-tunnel-core** (`psiphon-tunnel-core.exe`, when bundled) | `2.0.43` (`v2.0.43`, commit `66e249dde58a8f90fed17d3773d987942f100425`) | GPL-3.0-or-later | <https://github.com/Psiphon-Labs/psiphon-tunnel-core/tree/66e249dde58a8f90fed17d3773d987942f100425> |
| **xsecure-awg** (`xsecure-awg.exe`) | `0.1.0` | GPL-3.0-or-later | Included in `helpers/xsecure-awg/` (<https://github.com/Ali-Fani/xsecure>) |
| **amneziawg-go** (linked by `xsecure-awg`) | `v0.2.19` | MIT | <https://github.com/amnezia-vpn/amneziawg-go/tree/v0.2.19> |
| **gVisor** (linked by `xsecure-awg`) | `2025-05-03` (`39ed1f5ac29c`) | Apache-2.0 | <https://github.com/google/gvisor/tree/39ed1f5ac29c> |
| **Wintun** (embedded by `sing-box.exe` / `amneziawg-go`) | — | Prebuilt binary license | <https://www.wintun.net/> |

## 3. Corresponding Source Offer (GPL)

Source code for **xsecure** (`GPL-2.0-or-later`), `xsecure-awg` (`GPL-3.0-or-later`), and exact upstream source tags/commits for bundled GPL engines (`sing-box`, `psiphon-tunnel-core`) are available at <https://github.com/Ali-Fani/xsecure> and on each GitHub Release page. Written source requests are honored in accordance with GPLv2 Section 3 / GPLv3 Section 6.
