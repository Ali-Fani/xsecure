// SPDX-License-Identifier: MIT

// "Connect through": this PC -> the `via` server -> the selected server -> internet.
// Mirrors the service's rules so only servers it will accept are offered.

import type { ProfileSummary } from "@/lib/ipc-types";

/** Engines that are sing-box itself; anything else is a sidecar or a kernel tunnel. */
const NATIVE_ENGINES = ["sing-box", "openvpn", "openconnect"];
const UNCHAINABLE_PROTOCOLS = ["ikev2", "tor", "psiphon", "amneziawg", "awg", "shadowtls"];

export function supportsChaining(p: ProfileSummary): boolean {
  return (!p.engine || NATIVE_ENGINES.includes(p.engine)) && !UNCHAINABLE_PROTOCOLS.includes(p.protocol);
}

export type ChainBlock = "unsupported" | "used_as_via" | "no_candidates";

export interface ChainOptions {
  /** Servers that can be the first hop of the target. */
  candidates: ProfileSummary[];
  /** Why none can be chosen; null when there is at least one. */
  blocked: ChainBlock | null;
}

export function chainOptions(target: ProfileSummary, profiles: ProfileSummary[]): ChainOptions {
  const none = (blocked: ChainBlock): ChainOptions => ({ candidates: [], blocked });
  if (!supportsChaining(target)) return none("unsupported");
  if (profiles.some((p) => p.via === target.id)) return none("used_as_via");
  const candidates = profiles.filter((p) => p.id !== target.id && !p.via && supportsChaining(p));
  return candidates.length ? { candidates, blocked: null } : none("no_candidates");
}
