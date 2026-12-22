// SPDX-License-Identifier: MIT

import { cn } from "@/lib/utils";
import type { QualityReport, Tier } from "@/lib/ip-quality";

export const TIER_STYLE: Record<Tier, string> = {
  S: "border-vpn/50 bg-vpn/15 text-vpn",
  A: "border-vpn/30 bg-vpn/8 text-vpn",
  B: "border-warning/45 bg-warning/12 text-warning",
  C: "border-destructive/45 bg-destructive/12 text-destructive",
};

/** Tier letter over score, so the rank never depends on color alone. */
export function QualityBadge({ report, className }: { report: QualityReport; className?: string }) {
  return (
    <span
      className={cn(
        "flex h-11 w-11 shrink-0 flex-col items-center justify-center rounded-lg border leading-none",
        TIER_STYLE[report.tier],
        className
      )}
    >
      <span className="text-base font-bold">{report.tier}</span>
      <span className="mt-0.5 text-[10px] font-medium tabular-nums">{report.final_score}</span>
    </span>
  );
}
