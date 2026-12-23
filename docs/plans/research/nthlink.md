# Research — nthLink

Public web and source review, 2026-12-23. No signup, binary testing or VPN/API access. Production behaviour remains unverified.

## Recommendation

**Don't add a provider now.** The missing piece is authorized, renewable access to working configurations. The [Android template](https://github.com/nthlink/nthlink-os-android#readme) leaves retrieval to the developer. The [Windows SDK example](https://github.com/nthlink/nthlink-os-windows-sdk#readme) expects an API key and administrator privileges. Neither documents a public feed or a supported headless SOCKS interface. Reconsider if nthLink offers written integration permission and a supported configuration API or redistributable Windows proxy.

## Operator and funding

[Google Play](https://play.google.com/store/apps/details?id=com.nthlink.android.client&hl=en_US) identifies Advanced Circuiting Inc as developer and [Apple](https://apps.apple.com/us/app/nthlink/id1467297604) names it as seller. The [project FAQ](https://www.nthlink.com/#faq) dates the project to 2016 and credits Open Technology Fund, Google Jigsaw, Cure53, Include Security and Plaintext Design collectively as sponsors and partners. The FAQ does not distinguish cash funding from technical and audit work. Current grants, amounts and ultimate funding sources were not independently verified.

## What's public

- The [Windows](https://github.com/nthlink/nthlink-os-windows/blob/main/LICENSE), [Android](https://github.com/nthlink/nthlink-os-android/blob/main/LICENSE), [iOS](https://github.com/nthlink/nthlink-os-ios/blob/main/LICENSE) and [macOS](https://github.com/nthlink/nthlink-os-macos/blob/main/LICENSE) app repositories carry BSD-3-Clause licences. Release parity is unverified. The [WPF project](https://github.com/nthlink/nthlink-os-windows/blob/main/nthLink.Wpf/nthLink.Wpf.csproj) references a separate SDK project. Android explicitly requires implementing both backend and VPN logic with Leaf/Outline.
- [GitHub's repository inventory](https://api.github.com/orgs/nthlink/repos) identifies Apache-2.0 on the Outline app forks and no detected licence for [nthlink-outline](https://github.com/nthlink/nthlink-outline), the Windows SDK example or CARE. Treat reuse rights as unresolved for those projects. Keep Apache-only code out of the GPL-2.0 build per [project rules](../../../AGENTS.md).
- No complete production directory, credential issuer or server deployment was identified in that inventory. [CARE](https://github.com/nthlink/care-project-pub#readme) recommends an abstract configuration ID. The vendor retains authentication, endpoints, credentials and final configuration. Its use in production by nthLink is unverified.

## Transport and discovery

The [public Outline wrapper](https://github.com/nthlink/nthlink-outline/blob/main/outline.go) implements Shadowsocks TCP streams and UDP packets with a supplied address, cipher and secret. TCP optionally uses a prefix in the initial salt for traffic camouflage. The [policy](https://www.nthlink.com/policies) also lists shadowsocks-libev and Outline. The [website](https://www.nthlink.com/#how-it-works) advertises 256-bit AEAD with the spelling “Chacha2020”. ChaCha20-IETF-Poly1305 is a plausible reading, **not a verified configuration**.

The website describes mobile clients calculating new addresses based on location and device and retrying after blocks. The [template](https://github.com/nthlink/nthlink-os-android#readme) expects JSON from `getConfig()`. Its [model](https://github.com/nthlink/nthlink-os-android/blob/main/core/src/main/java/com/nthlink/android/core/model/Config.kt) includes protocol, host/IPs, port, password, cipher, SNI, WebSocket path/host and custom configuration. These fields alone cannot establish live WebSocket or TLS use. The Windows SDK key initializes the SDK. It should not be assumed to be a tunnel password. Bootstrap URLs, key issuance, response authentication, discovery obfuscation, rotation and the current Windows transport mix are unverified. TCP prefixing describes tunnel traffic only.

## Terms, privacy and security

- [Terms §§3–8](https://www.nthlink.com/terms) require age 18+, lawful use and a personal, non-commercial, non-transferable service licence. Access can be terminated without notice. No explicit third-party client ban or affirmative grant for distributing shared access was found. **Assessment** — obtain permission covering client distribution, credentials, branding and expected traffic before implementation.
- [Policy](https://www.nthlink.com/policies) claims no registration or activity tracking, anonymized country/OS counts, hashed IPs in website logs, possible support correspondence retention and limited court-ordered disclosure. The [FAQ](https://www.nthlink.com/#faq) acknowledges IP, device type and OS collection. [Google Play](https://play.google.com/store/apps/details?id=com.nthlink.android.client&hl=en_US) describes hashed client IPs in security logs. Avoid promising zero logging. Retention periods and operational compliance are unverified.
- The [audit section](https://www.nthlink.com/policies) lists Cure53 in 2019 and 2020 and Include Security in 2023, and claims verified remediation. The links inspected point to auditor homepages. Report contents, scope and fixes could not be independently confirmed. No substantiated compromise was identified in the reviewed sources. Incident coverage was limited.
- **Iran** — [Persian distribution guidance](https://www.nthlink.com/fa) and a September 2026 [Google Play review](https://play.google.com/store/apps/details?id=com.nthlink.android.client) reporting mixed results across Iranian operators indicate relevance. The review is anecdotal. No current reachability or safety guarantee follows.

## xsecure fit and estimated effort

Engineering estimates based on the [provider contracts](../../architecture.md#the-provider-layer) and [sidecar ADR](../../adr/0002-socks-sidecar-engines.md). Estimates exclude permission, vendor development and field validation.

| Vendor deliverable | Proposed contracts | Estimate and main risks |
|---|---|---|
| Approved, refreshable standard Shadowsocks configurations | **Source** plus existing Shadowsocks driver and sing-box | M, roughly 2–4 engineer-weeks. Verify cipher and prefix compatibility first. Handle expiry, blocked bootstrap, bounded parsing, protected credentials and redacted errors. |
| Supported headless Windows client handling discovery internally | **SidecarEngine** plus a **Driver** for the stored provider selection. Add a Source only for separate enrollment or discovery. | L, roughly 4–8 engineer-weeks. Require loopback SOCKS, no competing TUN or system routes, pinning, readiness, shutdown, DNS/UDP and kill-switch tests. Review redistribution and privilege requirements. |
| Public templates and GUI SDK alone | No viable contract combination established | Unbounded. A new protocol driver alone cannot supply credentials or reproduce server recovery. |

Keep ordinary user-authorized Shadowsocks imports generic. Do not market these as nthLink support or ship embedded vendor keys.
