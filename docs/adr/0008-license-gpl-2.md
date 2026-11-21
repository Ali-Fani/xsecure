# ADR 0008: License is GPL-2.0, so Windscribe code can be ported

- Status: Accepted
- Date: 2026-11-20

## Context

The Windscribe Desktop-App ([research notes](../research/windscribe-desktop.md)) has proven Windows code we want to port:
- WFP kill-switch and leak-protection filters
- OpenVPN management channel
- IKEv2 over RAS
- route surgery and hostname routes for split tunneling
- the user-mode agent for its WFP split-tunnel driver, whose signed binary we redistribute ([ADR 0006](0006-interface-tunnels.md))
- later, the Linux and macOS split tunnels

That repo is licensed **GPL-2.0**. Its LICENSE file is GPL v2, and the source headers we checked don't add "or later". Porting or translating its code makes our work a derivative, so xsecure must be distributable under GPL-2.0.

## Decision

- xsecure is licensed **GPL-2.0-or-later** for our own code.
- Files ported from Windscribe are **GPL-2.0-only**. The project as a whole is distributed under **GPL-2.0**.
- Every source file carries an SPDX header:
  - our code: `// SPDX-License-Identifier: GPL-2.0-or-later`
  - ported code: `// SPDX-License-Identifier: GPL-2.0-only`, plus the original copyright line and a `Ported from Windscribe/Desktop-App <path>@<commit>` line
- A `NOTICE` file (added with the first ported file) lists every ported file, its origin and its commit.
- Before porting, **check each file's own header**, because a few files can carry different terms.

### Dependencies and bundled engines

- **Rust crates:** allowed licenses are MIT, BSD-2/3, ISC, Zlib, Unicode-3.0, MPL-2.0, and dual "MIT OR Apache-2.0" crates (we take MIT). **Apache-2.0-only and GPL-3.0-only crates are not allowed**, because they are incompatible with GPL-2.0. `cargo-deny` enforces this in CI.
- **The WinUI 3 UI (`ui/windows`) is licensed MIT, not GPL** (decided 2026-11-20).
  - **Why:** the UI bundles the Windows App SDK runtime, and that runtime is **not** MIT. It's under the *Microsoft Software License Terms – Windows App SDK*. Those allow redistributing the binplaced files, but require distributors and end users to agree to terms protecting Microsoft. That is an added restriction a GPL-licensed program can't carry.
  - **Why MIT works:** the UI is a separate program that only talks to the service over the named pipe. It contains no GPL code and no ported Windscribe code, so it's aggregation and can be MIT. License text: `ui/windows/LICENSE`, SPDX `MIT` in every UI file.
  - **Rules:**
    - Never copy GPL or ported code into `ui/`.
    - The installer must show Microsoft's Windows App SDK terms for that component.
    - Package versions are pinned in the csproj.
  - **Other packages:** CommunityToolkit.Mvvm is MIT. Microsoft.Windows.SDK.BuildTools is build-time only and not redistributed.
- **Bundled engines run as separate processes and are not linked:**
  - sing-box (GPL-3.0-or-later), xray (MPL-2.0), tor + lyrebird (BSD-3-Clause), psiphon-tunnel-core (GPL-3.0-or-later, verified in `ConsoleClient/main.go`), openvpn (GPL-2.0), openconnect (LGPL-2.1), tunsocks (BSD-3-Clause, modified BSD / lwIP license from `russdill/tunsocks`), wintun (prebuilt, redistributable under its own license)
  - Drivers: ovpn-dco-win (MIT), WindscribeSplitTunnel (GPL-2.0), mullvad-split-tunnel (MPL-2.0 option)
  - Our own `xsecure-awg` helper (`helpers/xsecure-awg/`) is a **separate program** under GPL-3.0-or-later (or MIT), because it links gVisor (Apache-2.0). It must never contain GPL-2.0-only ported code.
  - These count as **aggregation**, not one combined work, so their licenses don't change ours.
  - We still meet each one's terms: we ship their license texts in `licenses/`, offer their corresponding source (a link to the exact tag plus a source archive in each release), and keep them unmodified.
- **Windows system DLLs** (WFP, RAS, DPAPI) fall under the GPL's system library exception.

## Consequences

- We can port Windscribe's tested code instead of rewriting it, which saves the most time on the kill switch, OpenVPN/IKEv2 handling and the split-tunnel agent.
- xsecure is copyleft: anyone distributing a build must provide its source. A closed or commercial version is not possible without rewriting every ported file.
- There is no Apache-2.0-only Rust code. Most crates are dual-licensed, but some (for example parts of the `windows` crate family) must be checked. `windows-rs` is "MIT OR Apache-2.0", which is fine.
- Moving to GPL-3 later would require removing or rewriting the GPL-2.0-only ported files.
