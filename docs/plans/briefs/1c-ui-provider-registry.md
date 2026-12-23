# 1C · Desktop provider registry (Gemini)

Base 031e997. Paths under ui/desktop/src. Extract four existing Add VPN forms and their editor metadata. No visual or behavioral change. MIT SPDX on TS/TSX. No packages, lockfiles, versions, Rust/Tauri, service calls beyond existing actions, new settings, CSS, or generated forms.

## Owned files

- components/servers/{AddVpnTab.tsx,profile-fields.ts}, pages/settings/registry.ts, i18n/index.tsx
- New providers/{types.ts,index.ts,strings.ts,fields.ts}, providers/{tor,psiphon,openconnect,ikev2}/index.tsx and providers/{warp,vpngate,aether,dnstt}/index.ts
- New test/provider-registry.test.tsx and additions to test/add-vpn.test.tsx

Everything else is read-only. **F8 is done.** Compare crates/xsecure-core/src/profile.rs:401–410 with lib/format.ts:48–63, lib/ipc-mock.ts:729–783, pages/StatisticsPage.tsx:35 and test/auto-stats.test.tsx:180–210. AWG uses xsecure-awg, IKEv2 kernel-tunnel, OpenVPN/OpenConnect sing-box. Preserve mock eligibility (:205–211), clipboard heuristics (lib/clipboard-import.ts:13), IPC DTOs (lib/ipc-types.ts:387–415), existing link builder (lib/ikev2-link.ts:23–41) and service reasons. No generic RPC or guessed 1B payloads.

## Contract

In providers/types.ts use type-only imports for Field, SettingsTab, TranslationKey, LucideIcon, ComponentType and CustomEngineProfileParams.

```ts
type AddId = "tor" | "psiphon" | "openconnect" | "ikev2"
type ProviderId = AddId | "warp" | "vpngate" | "aether" | "dnstt"
type Draft = Record<string, string | boolean>
type FormProps = { draft: Draft, patch: (change: Draft) => void }
type Submission = { error: TranslationKey } | { custom: CustomEngineProfileParams } | { link: string }
interface AddForm {
  visible: boolean
  labelKey: TranslationKey
  descKey: TranslationKey
  nameKey: TranslationKey
  icon: LucideIcon
  initial: Draft
  Fields: ComponentType<FormProps>
  prepare: (draft: Draft, trimmedName: string) => Submission
}
interface ProviderUi {
  id: ProviderId
  addServer?: AddForm
  settingsTab?: SettingsTab
  profileFields?: Record<string, Field[]>
}
```

Export types. Each leaf default-exports a descriptor. Export PROVIDERS: readonly ProviderUi[] from providers/index.ts in AddId order followed by the four id-only reservations. Export ADD_FORMS filtered to defined, visible forms. Append defined settingsTab entries to pages/settings/registry.ts:28–35 (none today). Keep existing five tabs, groups, remembered IDs, keyboard navigation and RTL (pages/SettingsPage.tsx:10–38). No unavailable tiles or empty headings.

Keep data imports acyclic. Move editor constructors from profile-fields.ts:28–35 to providers/fields.ts, export and reuse them. Move only Tor, Psiphon, OpenConnect and IkeV2 arrays (:59–60,66–75,81) to their descriptors. Merge into PROTOCOL_FIELDS, rejecting duplicate serde keys. Preserve case, order within arrays, required/secret flags, options, VARIANTS and conversions (:85ff). Keep provider strings separate from React imports. In providers/strings.ts export pure mergeStrings(base, parts) over EN/FA pairs and an empty literal providerStrings list. Reject duplicate keys including base and unequal locale key sets. Merge before deriving TranslationKey and exporting en/fa in i18n/index.tsx:8–11,88. Preserve literal English keys, existing JSON and all translations. Future namespaced pairs enter this list.

## Exact behavior (AddVpnTab.tsx)

- Keep props :32–38, shell, WireGuard default and links last, paste/drop/file controls and callbacks :77–101,211–298. Insert ADD_FORMS between them. Copy :67–75 icons, labels, descriptions and :299–316 placeholders. Psiphon stays hidden. Preserve wrappers, classes, test IDs, field order, labels, direction, password masking and submit spinner :453–462.
- Keep shared name, busy and per-ID drafts in the parent, initialized once from :47–62. Patch immutably by ID with functional updates. Render only active Fields. Preserve drafts on switches. No credential persistence, logs or new error detail. Narrow draft values with String/Boolean for controlled inputs. Keep name validation :30,106–110,176–182 and busy timing.
- Copy Fields and pure prepare logic together. Tor :111–129,318–337 trims CRLF lines and validates only enabled bridges. Psiphon :130–140,338–348 uppercases two letters and omits blank/AUTO. OpenConnect :141–162,349–410 keeps 443, anyconnect, host and integer port guards, trimmed optionals and untrimmed password. IKEv2 :175–208,411–451 validates host and credentials, calls buildIkeV2Link with existing auth and encoding.
- Parent handles error via existing translated toast. For custom call ipc.addCustomProfile once, clear shared name, Tor bridge text and OC password across drafts before awaiting onCustomAdded(id) (:163–173). For link await onImportText only, clear name and IKE password only on true. Keep duplicate/error behavior and finally release busy. No second success notification.

## Gate

Vitest with mock IPC only. Assert exact tile order/default, hidden Psiphon and reservations, unique IDs/serde keys, unchanged editor fields (including secret flags), unchanged Settings order, EN/FA key parity and collision failures. Test a synthetic contribution without production registration. Exercise each prepare branch including hidden Psiphon, invalid name/bridge/host/port/credentials, exact success payloads, switch-away/back drafts, cross-form clearing, false import, pending double-submit and rejected IPC recovery. Retain IKEv2, .ovpn, editor, Settings, localization and F8 tests. Run npm run typecheck, npm test and npm run build from ui/desktop.
