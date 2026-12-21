// SPDX-License-Identifier: MIT

import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useI18n } from "@/i18n";
import { formatTemplate } from "@/lib/format";
import type { ServerQuality } from "@/lib/ipc-types";
import { GRADE_BARS, qualityGrade, type QualityGrade } from "@/lib/quality";
import { cn } from "@/lib/utils";

const FILL: Record<QualityGrade, string> = {
  excellent: "bg-vpn",
  good: "bg-vpn",
  fair: "bg-warning",
  poor: "bg-destructive",
};

/** Four signal bars plus a word, so quality never relies on color alone. */
export function SignalBars({ quality, className }: { quality: ServerQuality; className?: string }) {
  const { t } = useI18n();
  const grade = qualityGrade(quality);
  const filled = GRADE_BARS[grade];
  const word = t(`quality_${grade}`);
  const details = formatTemplate(
    t("quality_details"),
    quality.delay_ms,
    quality.jitter_ms,
    quality.loss_pct
  );

  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span
          tabIndex={0}
          role="img"
          aria-label={`${t("quality_label")}: ${word}. ${details}`}
          data-testid="signal-bars"
          data-grade={grade}
          className={cn(
            "inline-flex shrink-0 items-center gap-1.5 rounded-sm text-xs font-medium text-foreground outline-none focus-visible:ring-2 focus-visible:ring-ring",
            className
          )}
        >
          <span className="flex h-3.5 items-end gap-0.5" dir="ltr" aria-hidden>
            {[1, 2, 3, 4].map((n) => (
              <span
                key={n}
                className={cn("w-[3px] rounded-full", n <= filled ? FILL[grade] : "bg-muted-foreground/25")}
                style={{ height: `${25 * n}%` }}
              />
            ))}
          </span>
          {word}
        </span>
      </TooltipTrigger>
      <TooltipContent>{details}</TooltipContent>
    </Tooltip>
  );
}
