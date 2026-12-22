// SPDX-License-Identifier: MIT

import { formatBytes } from "@/lib/format";
import { Grow } from "@/lib/motion";
import { cn } from "@/lib/utils";

/** A byte count kept left-to-right so the unit never jumps sides in Persian. */
export function Bytes({ value, className }: { value: number; className?: string }) {
  return (
    <bdi dir="ltr" className={cn("tabular-nums", className)}>
      {formatBytes(value)}
    </bdi>
  );
}

export type SeriesKey = "tunnel" | "direct" | "unidentified" | "down" | "up";

/** One color meaning everywhere: green = tunnel, blue = direct, gray = unidentified. */
export const SERIES_FILL: Record<SeriesKey, string> = {
  tunnel: "bg-vpn",
  direct: "bg-direct",
  unidentified: "bg-muted-foreground/40",
  // Download and upload are not paths, so they use two shades of one neutral.
  down: "bg-foreground/65",
  up: "bg-foreground/30",
};

export function Swatch({ series }: { series: SeriesKey }) {
  return <span aria-hidden className={cn("h-2.5 w-2.5 shrink-0 rounded-[3px]", SERIES_FILL[series])} />;
}

export interface Segment {
  series: SeriesKey;
  value: number;
}

/** Thin rounded split bar with 2px gaps. `max` leaves the rest of the track empty. */
export function SplitBar({
  segments,
  max,
  className,
}: {
  segments: Segment[];
  max?: number;
  className?: string;
}) {
  const sum = segments.reduce((n, s) => n + s.value, 0);
  const scale = max ?? sum;
  return (
    <div aria-hidden className={cn("h-2 w-full overflow-hidden rounded-full bg-muted", className)}>
      {sum > 0 && scale > 0 && (
        <Grow
          dimension="width"
          from="0%"
          value={`${Math.min(100, (sum / scale) * 100)}%`}
          className="flex h-full gap-0.5 overflow-hidden rounded-full"
          style={{ minWidth: "0.375rem" }}
        >
          {segments
            .filter((s) => s.value > 0)
            .map((s) => (
              <Grow
                as="span"
                dimension="flexGrow"
                value={s.value}
                key={s.series}
                data-series={s.series}
                className={cn("h-full min-w-0.5", SERIES_FILL[s.series])}
                style={{ flexBasis: 0 }}
              />
            ))}
        </Grow>
      )}
    </div>
  );
}

/** Small segmented control used for ranges and filters. */
export function Segmented<T extends string | number>({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: T;
  options: { value: T; label: string; testId?: string }[];
  onChange: (v: T) => void;
}) {
  return (
    <div role="group" aria-label={label} className="inline-flex shrink-0 gap-0.5 rounded-full bg-muted/70 p-0.5">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          aria-pressed={value === o.value}
          data-testid={o.testId}
          onClick={() => onChange(o.value)}
          className={cn(
            "cursor-pointer rounded-full px-2.5 py-1 text-xs font-medium outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring",
            value === o.value
              ? "bg-background text-foreground shadow-sm"
              : "text-muted-foreground hover:text-foreground"
          )}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}
