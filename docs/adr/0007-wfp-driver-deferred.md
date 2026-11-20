# ADR 0007: No WFP driver of our own; reuse already-signed drivers

- Status: Accepted (revised 2026-11-20)
- Date: 2026-11-20

## Context

App split tunneling for VPNs that own an adapter (OpenVPN, IKEv2) needs a WFP callout driver ([ADR 0006](0006-interface-tunnels.md)). Shipping a driver of our own requires:
- an **EV code-signing certificate**, about $230–400/yr, issued to a registered organisation
- registration in the Windows Hardware Developer Program (Partner Center)
- **attestation signing** of every build
- testing with memory integrity (HVCI) on

US and EU CAs and Microsoft Partner Center restrict entities in sanctioned countries. Open-source certificates (Certum Open Source, SignPath) are not EV, so they can't sign drivers.

Already-signed, redistributable drivers cover everything v1 needs:

| Driver | Signed by | License | Use |
|---|---|---|---|
| Wintun | WireGuard LLC | GPL-2.0 source, permissive prebuilt DLL | TUN for sing-box and OpenVPN |
| wireguard-nt | WireGuard LLC | Same model as Wintun | Optional fast path for WireGuard (later) |
| ovpn-dco-win | OpenVPN Inc | MIT | Fast OpenVPN |
| TAP-Windows6 | OpenVPN Inc | GPL-2.0 family | Legacy `dev tap` configs |
| **WindscribeSplitTunnel** | Windscribe Limited | GPL-2.0 | **Primary:** app include and exclude for OpenVPN and IKEv2 |
| **mullvad-split-tunnel** ≥ 1.3 | Mullvad VPN AB | MPL-2.0 / GPL-3.0+ | **Fallback:** app exclude only, when Windscribe's driver can't load (for example, Windscribe is installed) |

Considered and not chosen: **WinDivert**. It has been unmaintained since 2022/2023, and every packet would take a userspace round trip.

## Decision

- v1 ships **no kernel code of our own**. Drivers are used unmodified, pinned by SHA-256, and their licenses and source links are shipped in `licenses/`.
- App split tunneling for OpenVPN and IKEv2 uses Windscribe's driver (include and exclude), with Mullvad's driver as the exclude-only fallback ([ADR 0006](0006-interface-tunnels.md)).
- **Our own driver is reconsidered only if** all of these hold:
  - both reused drivers become unusable (revoked, blocklisted or broken by Windows), or the Windscribe GUID clash affects too many users
  - an eligible legal entity and an EV certificate are available
  - the design would be Windscribe's driver rebuilt with our own callout GUIDs (GPL-2.0, which we may port), which also removes the clash
- **App and installer code signing** (user mode): Certum Open Source Code Signing (about €69/yr) or the SignPath Foundation (free for open source). Check eligibility for the signing entity's country first.

## Consequences

- No EV certificate, no Partner Center and no kernel debugging in v1.
- We depend on third-party signers. If one of them is revoked or blocklisted, only the feature built on that driver breaks.
- Inclusive app rules for OpenVPN and IKEv2 disappear when only the Mullvad fallback can load. They always work for every protocol that runs through sing-box.
