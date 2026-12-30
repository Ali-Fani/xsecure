// SPDX-License-Identifier: MIT

import { engineDisplayName } from "@/lib/format";
import type { ProfileSummary } from "@/lib/ipc-types";
import { PROVIDERS } from "@/providers";

export type ServerOriginKind = "subscription" | "provider" | "manual";

export interface ServerOrigin {
  key: string;
  kind: ServerOriginKind;
  label: string;
  groupName: string | null;
  providerId: string | null;
}

export interface ServerOriginGroup {
  origin: ServerOrigin;
  profiles: ProfileSummary[];
}

const ORIGIN_ORDER: Record<ServerOriginKind, number> = {
  subscription: 0,
  provider: 1,
  manual: 2,
};

export function providerDisplayName(source: string, t: (k: string) => string): string {
  const provider = PROVIDERS.find((p) => p.id === source);
  const labelKey = provider?.settingsTab?.labelKey ?? provider?.addServer?.labelKey;
  return labelKey ? t(labelKey) : source;
}

export function getServerOrigin(profile: ProfileSummary, t: (k: string) => string): ServerOrigin {
  const group = profile.group?.trim();
  if (group) {
    return {
      key: `sub:${group}`,
      kind: "subscription",
      label: group,
      groupName: group,
      providerId: null,
    };
  }
  const source = profile.source?.trim();
  if (source) {
    return {
      key: `provider:${source}`,
      kind: "provider",
      label: providerDisplayName(source, t),
      groupName: null,
      providerId: source,
    };
  }
  return {
    key: "manual",
    kind: "manual",
    label: t("group_manual"),
    groupName: null,
    providerId: null,
  };
}

export function groupProfilesByOrigin(
  profiles: ProfileSummary[],
  t: (k: string) => string
): ServerOriginGroup[] {
  const buckets = new Map<string, ServerOriginGroup>();
  for (const profile of profiles) {
    const origin = getServerOrigin(profile, t);
    const existing = buckets.get(origin.key);
    if (existing) {
      existing.profiles.push(profile);
    } else {
      buckets.set(origin.key, { origin, profiles: [profile] });
    }
  }
  return Array.from(buckets.values()).sort((a, b) => {
    const kindDiff = ORIGIN_ORDER[a.origin.kind] - ORIGIN_ORDER[b.origin.kind];
    if (kindDiff !== 0) return kindDiff;
    return a.origin.label.localeCompare(b.origin.label);
  });
}

export function matchesServerQuery(
  profile: ProfileSummary,
  origin: ServerOrigin,
  rawQuery: string,
  t: (k: string) => string
): boolean {
  const q = rawQuery.trim().toLowerCase();
  if (!q) return true;
  return [
    profile.name,
    profile.server,
    profile.protocol,
    profile.group ?? "",
    origin.label,
    profile.engine ?? "",
    engineDisplayName(profile.engine, t),
  ].some((value) => value.toLowerCase().includes(q));
}
