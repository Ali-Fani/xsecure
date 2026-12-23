// SPDX-License-Identifier: MIT

import type { ComponentType } from "react";
import type { LucideIcon } from "lucide-react";
import type { Field } from "@/components/servers/profile-fields";
import type { TranslationKey } from "@/i18n";
import type { CustomEngineProfileParams } from "@/lib/ipc-types";
import type { SettingsTab } from "@/pages/settings/registry";

export type AddId = "tor" | "psiphon" | "openconnect" | "ikev2";
export type ProviderId = AddId | "warp" | "vpngate" | "aether" | "dnstt";
export type Draft = Record<string, string | boolean>;
export type FormProps = { draft: Draft; patch: (change: Draft) => void };
export type Submission =
  | { error: TranslationKey }
  | { custom: CustomEngineProfileParams }
  | { link: string };

export interface AddForm {
  visible: boolean;
  labelKey: TranslationKey;
  descKey: TranslationKey;
  nameKey: TranslationKey;
  icon: LucideIcon;
  initial: Draft;
  Fields: ComponentType<FormProps>;
  prepare: (draft: Draft, trimmedName: string) => Submission;
}

export interface ProviderUi {
  id: ProviderId;
  addServer?: AddForm;
  settingsTab?: SettingsTab;
  /** Also offers the settings screen as a card on Add VPN, with this description. */
  addDescKey?: TranslationKey;
  profileFields?: Record<string, Field[]>;
}
