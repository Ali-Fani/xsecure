// SPDX-License-Identifier: MIT

export function latencyClass(ms: number): string {
  if (ms < 150) return "text-vpn";
  if (ms <= 400) return "text-warning";
  return "text-destructive";
}
