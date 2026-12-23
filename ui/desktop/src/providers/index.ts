// SPDX-License-Identifier: MIT

import aether from "./aether";
import dnstt from "./dnstt";
import ikev2 from "./ikev2";
import openconnect from "./openconnect";
import psiphon from "./psiphon";
import tor from "./tor";
import type { AddForm, ProviderId, ProviderUi } from "./types";
import vpngate from "./vpngate";
import warp from "./warp";

export type { AddForm, AddId, Draft, FormProps, ProviderId, ProviderUi, Submission } from "./types";

export interface RegisteredAddForm extends AddForm {
  id: ProviderId;
}

export function collectProviders(list: readonly ProviderUi[]): readonly ProviderUi[] {
  const seen = new Set<string>();
  for (const provider of list) {
    if (seen.has(provider.id)) {
      throw new Error(`Duplicate provider id: ${provider.id}`);
    }
    seen.add(provider.id);
  }
  return list;
}

export function visibleAddForms(providers: readonly ProviderUi[]): readonly RegisteredAddForm[] {
  return providers.flatMap((provider) =>
    provider.addServer?.visible ? [{ id: provider.id, ...provider.addServer }] : []
  );
}

export const PROVIDERS: readonly ProviderUi[] = collectProviders([
  tor,
  psiphon,
  openconnect,
  ikev2,
  warp,
  vpngate,
  aether,
  dnstt,
]);

export const ADD_FORMS: readonly RegisteredAddForm[] = visibleAddForms(PROVIDERS);
