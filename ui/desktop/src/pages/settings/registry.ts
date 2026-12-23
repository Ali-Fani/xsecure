// SPDX-License-Identifier: MIT

import type { ComponentType } from "react";
import { Cable, Link2, Palette, Server, SlidersHorizontal, type LucideIcon } from "lucide-react";
import type { TranslationKey } from "@/i18n";
import { PROVIDERS } from "@/providers";
import type { ProviderUi } from "@/providers/types";
import { AppearanceTab } from "./AppearanceTab";
import { ChainingTab } from "./ChainingTab";
import { ConnectionTab } from "./ConnectionTab";
import { GeneralTab } from "./GeneralTab";
import { SystemTab } from "./SystemTab";

/** Side-list headings, in display order. A group with no tabs is not shown. */
export const SETTINGS_GROUPS = [
  { id: "app", labelKey: "settings_group_app" },
  { id: "protocols", labelKey: "settings_group_protocols" },
] as const satisfies readonly { id: string; labelKey: TranslationKey }[];

export interface SettingsTab {
  /** Unique; also remembered locally and used in the `settings-tab-<id>` test id. */
  id: string;
  group: (typeof SETTINGS_GROUPS)[number]["id"];
  labelKey: TranslationKey;
  icon: LucideIcon;
  component: ComponentType;
}

const BASE_SETTINGS_TABS: readonly SettingsTab[] = [
  { id: "general", group: "app", labelKey: "settings_tab_general", icon: SlidersHorizontal, component: GeneralTab },
  { id: "appearance", group: "app", labelKey: "settings_appearance", icon: Palette, component: AppearanceTab },
  { id: "connection", group: "app", labelKey: "settings_tab_connection", icon: Cable, component: ConnectionTab },
  { id: "chaining", group: "app", labelKey: "settings_tab_chaining", icon: Link2, component: ChainingTab },
  { id: "system", group: "app", labelKey: "settings_tab_system", icon: Server, component: SystemTab },
];

export function mergeSettingsTabs(
  base: readonly SettingsTab[],
  providers: readonly Pick<ProviderUi, "settingsTab">[]
): readonly SettingsTab[] {
  const seen = new Set(base.map((tab) => tab.id));
  const extra: SettingsTab[] = [];
  for (const provider of providers) {
    if (!provider.settingsTab) continue;
    if (seen.has(provider.settingsTab.id)) {
      throw new Error(`Duplicate settings tab id: ${provider.settingsTab.id}`);
    }
    seen.add(provider.settingsTab.id);
    extra.push(provider.settingsTab);
  }
  return [...base, ...extra];
}

/** To add a tab (e.g. a protocol): attach `settingsTab` to its provider descriptor, or add a core tab above. */
export const SETTINGS_TABS: readonly SettingsTab[] = mergeSettingsTabs(BASE_SETTINGS_TABS, PROVIDERS);
