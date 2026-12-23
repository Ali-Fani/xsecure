// SPDX-License-Identifier: MIT

import type { ComponentType } from "react";
import { Cable, Link2, Palette, Server, SlidersHorizontal, type LucideIcon } from "lucide-react";
import type { TranslationKey } from "@/i18n";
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

/** To add a tab (e.g. a protocol): write its component file and add one line here. */
export const SETTINGS_TABS: readonly SettingsTab[] = [
  { id: "general", group: "app", labelKey: "settings_tab_general", icon: SlidersHorizontal, component: GeneralTab },
  { id: "appearance", group: "app", labelKey: "settings_appearance", icon: Palette, component: AppearanceTab },
  { id: "connection", group: "app", labelKey: "settings_tab_connection", icon: Cable, component: ConnectionTab },
  { id: "chaining", group: "app", labelKey: "settings_tab_chaining", icon: Link2, component: ChainingTab },
  { id: "system", group: "app", labelKey: "settings_tab_system", icon: Server, component: SystemTab },
];
