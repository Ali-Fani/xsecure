// SPDX-License-Identifier: MIT

import { Layers, Rss, User } from "lucide-react";
import type { ServerOrigin } from "@/lib/server-origin";
import { cn } from "@/lib/utils";
import { PROVIDERS } from "@/providers";

export function OriginIcon({
  origin,
  className,
}: {
  origin: ServerOrigin;
  className?: string;
}) {
  if (origin.kind === "subscription") {
    return <Rss aria-hidden className={className} />;
  }
  if (origin.kind === "provider") {
    const Icon = PROVIDERS.find((p) => p.id === origin.providerId)?.settingsTab?.icon ?? Layers;
    return <Icon aria-hidden className={className} />;
  }
  return <User aria-hidden className={className} />;
}

const ORIGIN_TINT: Record<ServerOrigin["kind"], string> = {
  subscription: "border-primary/25 bg-primary/10 text-primary",
  provider: "border-direct/25 bg-direct/10 text-direct",
  manual: "border-border/80 bg-muted text-muted-foreground",
};

export function ServerOriginBadge({
  origin,
  className,
  testId,
}: {
  origin: ServerOrigin;
  className?: string;
  testId?: string;
}) {
  return (
    <span
      data-testid={testId}
      className={cn(
        "inline-flex max-w-full min-w-0 items-center gap-1 rounded-md border px-1.5 py-0.5 text-[11px] font-medium leading-tight",
        ORIGIN_TINT[origin.kind],
        className
      )}
    >
      <OriginIcon origin={origin} className="h-3 w-3 shrink-0" />
      <bdi className="truncate">{origin.label}</bdi>
    </span>
  );
}
