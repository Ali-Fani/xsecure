// SPDX-License-Identifier: MIT

import { AUTO_PROFILE_ID, type ProfileSummary, type Status } from "./ipc-types";

/** Select values for Auto carry the optional group: `__auto__` or `__auto__:<group>`. */
export function autoValue(group?: string | null): string {
  return group ? `${AUTO_PROFILE_ID}:${group}` : AUTO_PROFILE_ID;
}

export function parseSelection(value: string): { id: string; group: string | null } {
  const prefix = `${AUTO_PROFILE_ID}:`;
  return value.startsWith(prefix)
    ? { id: AUTO_PROFILE_ID, group: value.slice(prefix.length) }
    : { id: value, group: null };
}

export function profileGroups(profiles: ProfileSummary[]): string[] {
  return Array.from(new Set(profiles.flatMap((p) => (p.group ? [p.group] : [])))).sort();
}

export function isAuto(status: Status): boolean {
  return status.active_profile_id === AUTO_PROFILE_ID;
}

/** The server actually carrying traffic: the resolved one in Auto, else the active one. */
export function effectiveServerId(status: Status): string | null {
  if (isAuto(status)) return status.resolved_profile_id ?? null;
  return status.active_profile_id ?? null;
}
