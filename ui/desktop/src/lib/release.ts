// SPDX-License-Identifier: MIT

export type ReleaseKind = "alpha" | "beta" | "prerelease" | "stable";

/** Classifies a SemVer string by its pre-release label. */
export function releaseKind(version: string): ReleaseKind {
  const core = version.split("+")[0];
  const dash = core.indexOf("-");
  if (dash < 0) return "stable";
  const label = core.slice(dash + 1).toLowerCase();
  if (label.startsWith("alpha")) return "alpha";
  if (label.startsWith("beta")) return "beta";
  return "prerelease";
}
