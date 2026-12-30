// SPDX-License-Identifier: MIT

import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Check, ChevronDown, Loader2, Search, X } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { OriginIcon } from "@/components/ServerOriginBadge";
import { useI18n } from "@/i18n";
import { engineDisplayName } from "@/lib/format";
import type { PingEntry, ProfileSummary } from "@/lib/ipc-types";
import { latencyClass } from "@/lib/latency";
import {
  groupProfilesByOrigin,
  matchesServerQuery,
  type ServerOriginGroup,
} from "@/lib/server-origin";
import { cn } from "@/lib/utils";

export interface PickerTriggerProps {
  testId: string;
  ariaLabel: string;
  disabled?: boolean;
  busy?: boolean;
  leadingIcon?: ReactNode;
  primary: ReactNode;
  mutedPrimary?: boolean;
  secondary?: ReactNode;
  trailing?: ReactNode;
  onOpen: () => void;
}

export function PickerTrigger({
  testId,
  ariaLabel,
  disabled,
  busy,
  leadingIcon,
  primary,
  mutedPrimary,
  secondary,
  trailing,
  onOpen,
}: PickerTriggerProps) {
  return (
    <button
      type="button"
      data-testid={testId}
      aria-label={ariaLabel}
      aria-haspopup="dialog"
      disabled={disabled}
      onClick={onOpen}
      onKeyDown={(e) => {
        if (!disabled && e.key === "ArrowDown") {
          e.preventDefault();
          onOpen();
        }
      }}
      className="flex min-h-[54px] w-full cursor-pointer items-center justify-between gap-2 rounded-lg border border-input bg-background/60 px-3 py-2 text-start shadow-xs transition-colors hover:bg-accent/50 focus:outline-none focus:ring-2 focus:ring-ring disabled:cursor-not-allowed disabled:opacity-50"
    >
      <span className="flex min-w-0 flex-1 items-center gap-2.5">
        {leadingIcon && <span className="shrink-0">{leadingIcon}</span>}
        <span className="min-w-0 flex-1">
          <span
            className={cn(
              "block truncate text-sm font-medium leading-tight",
              mutedPrimary && "text-muted-foreground"
            )}
          >
            {primary}
          </span>
          {secondary && (
            <span className="mt-1 flex min-w-0 items-center gap-1.5">{secondary}</span>
          )}
        </span>
      </span>
      <span className="flex shrink-0 items-center gap-2">
        {trailing}
        {busy ? (
          <Loader2 aria-hidden className="h-4 w-4 animate-spin text-muted-foreground" />
        ) : (
          <ChevronDown aria-hidden className="h-4 w-4 text-muted-foreground opacity-70" />
        )}
      </span>
    </button>
  );
}

export interface ServerRowMeta {
  allowed: boolean;
  isCurrent: boolean;
  badge?: ReactNode;
  disabledReason?: string | null;
  warningReason?: string | null;
}

export interface TopSectionContext {
  query: string;
  originFilter: string;
  allGroups: ServerOriginGroup[];
  close: () => void;
}

export interface ServerPickerDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: string;
  profiles: ProfileSummary[];
  pings: Record<string, PingEntry>;
  selectedId: string | null;
  onSelectProfile: (profile: ProfileSummary) => void;
  getRowMeta?: (profile: ProfileSummary) => ServerRowMeta;
  renderTopSection?: (ctx: TopSectionContext) => ReactNode;
}

export function ServerPickerDialog({
  open,
  onOpenChange,
  title,
  description,
  profiles,
  pings,
  selectedId,
  onSelectProfile,
  getRowMeta,
  renderTopSection,
}: ServerPickerDialogProps) {
  const { t } = useI18n();
  const [query, setQuery] = useState("");
  const [originFilter, setOriginFilter] = useState("all");

  useEffect(() => {
    if (open) {
      setQuery("");
      setOriginFilter("all");
    }
  }, [open]);

  const allGroups = useMemo(() => groupProfilesByOrigin(profiles, t), [profiles, t]);
  const activeFilter =
    originFilter === "all" || allGroups.some((g) => g.origin.key === originFilter)
      ? originFilter
      : "all";

  const visibleGroups = useMemo(() => {
    return allGroups
      .filter((g) => activeFilter === "all" || g.origin.key === activeFilter)
      .map((g) => ({
        origin: g.origin,
        profiles: g.profiles.filter((p) => matchesServerQuery(p, g.origin, query, t)),
      }))
      .filter((g) => g.profiles.length > 0);
  }, [activeFilter, allGroups, query, t]);

  const close = () => onOpenChange(false);
  const topContent = renderTopSection?.({
    query,
    originFilter: activeFilter,
    allGroups,
    close,
  });

  const filterPill = (
    key: string,
    label: ReactNode,
    count: number,
    icon?: ReactNode
  ) => {
    const active = activeFilter === key;
    return (
      <button
        key={key}
        type="button"
        data-testid={`picker-filter-${key}`}
        aria-pressed={active}
        onClick={() => setOriginFilter(key)}
        className={cn(
          "inline-flex max-w-full items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer focus:outline-none focus:ring-2 focus:ring-ring",
          active
            ? "border-primary/40 bg-primary text-primary-foreground"
            : "border-transparent bg-muted/70 text-muted-foreground hover:bg-muted hover:text-foreground"
        )}
      >
        {icon}
        <span className="truncate">{label}</span>
        <span
          className={cn(
            "rounded-full px-1.5 py-0.2 text-[10px] tabular-nums",
            active ? "bg-primary-foreground/20 text-primary-foreground" : "bg-background/70 text-muted-foreground"
          )}
        >
          {count}
        </span>
      </button>
    );
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>

        <div className="relative">
          <Search
            aria-hidden
            className="pointer-events-none absolute start-2.5 top-2.5 h-4 w-4 text-muted-foreground"
          />
          <Input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label={t("path_search")}
            placeholder={t("picker_search_placeholder")}
            className="ps-8 pe-8"
          />
          {query && (
            <button
              type="button"
              aria-label={t("picker_clear_search")}
              onClick={() => setQuery("")}
              className="absolute end-1.5 top-1.5 rounded-md p-1 text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer focus:outline-none focus:ring-2 focus:ring-ring"
            >
              <X aria-hidden className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        {allGroups.length > 1 && (
          <div
            role="group"
            aria-label={t("picker_filter_origin")}
            className="flex flex-wrap gap-1.5"
          >
            {filterPill("all", t("picker_all"), profiles.length)}
            {allGroups.map((g) =>
              filterPill(
                g.origin.key,
                <bdi>{g.origin.label}</bdi>,
                g.profiles.length,
                <OriginIcon origin={g.origin} className="h-3 w-3 shrink-0" />
              )
            )}
          </div>
        )}

        <div className="max-h-80 space-y-3 overflow-y-auto pe-1">
          {topContent}

          {visibleGroups.map((g) => {
            const typeSuffix =
              g.origin.kind === "subscription"
                ? t("origin_subscription")
                : g.origin.kind === "provider"
                ? t("origin_provider")
                : null;
            return (
              <section
                key={g.origin.key}
                aria-label={g.origin.label}
                data-testid={`picker-group-${g.origin.key}`}
              >
                <div className="sticky top-0 z-10 flex items-center justify-between gap-2 border-b border-border/60 bg-card/95 px-1 py-1.5 text-xs font-semibold backdrop-blur-xs">
                  <div className="flex min-w-0 items-center gap-1.5">
                    <OriginIcon
                      origin={g.origin}
                      className={cn(
                        "h-3.5 w-3.5 shrink-0",
                        g.origin.kind === "subscription"
                          ? "text-primary"
                          : g.origin.kind === "provider"
                          ? "text-direct"
                          : "text-muted-foreground"
                      )}
                    />
                    <bdi className="truncate text-foreground/90">{g.origin.label}</bdi>
                    {typeSuffix && (
                      <span className="shrink-0 font-normal text-muted-foreground">
                        · {typeSuffix}
                      </span>
                    )}
                  </div>
                  <span className="shrink-0 rounded-full bg-muted px-1.5 py-0.5 text-[10px] font-medium tabular-nums text-muted-foreground">
                    {g.profiles.length}
                  </span>
                </div>
                <ul className="mt-1 space-y-0.5">
                  {g.profiles.map((p) => {
                    const meta: ServerRowMeta = getRowMeta
                      ? getRowMeta(p)
                      : { allowed: true, isCurrent: p.id === selectedId };
                    const ping = pings[p.id];
                    const ms = ping && !ping.error && ping.ms != null ? ping.ms : null;
                    const customEngine =
                      p.engine && p.engine !== "sing-box"
                        ? engineDisplayName(p.engine, t)
                        : "";

                    return (
                      <li key={p.id}>
                        {/* aria-disabled, not disabled: the reason stays reachable by keyboard. */}
                        <button
                          type="button"
                          aria-pressed={meta.isCurrent}
                          aria-disabled={!meta.allowed}
                          onClick={() => {
                            if (meta.allowed) onSelectProfile(p);
                          }}
                          className={cn(
                            "flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-start text-sm transition-colors focus:outline-none focus:ring-2 focus:ring-inset focus:ring-ring",
                            meta.isCurrent
                              ? "bg-primary/10 ring-1 ring-inset ring-primary/25"
                              : meta.allowed
                              ? "cursor-pointer hover:bg-accent"
                              : "cursor-not-allowed"
                          )}
                        >
                          <span className="min-w-0 flex-1 space-y-0.5">
                            <bdi
                              className={cn(
                                "block truncate font-medium leading-tight",
                                !meta.allowed && "opacity-50"
                              )}
                            >
                              {p.name}
                            </bdi>
                            <span className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
                              <span
                                className={cn(
                                  "font-mono uppercase tracking-wide",
                                  !meta.allowed && "opacity-60"
                                )}
                              >
                                {p.protocol}
                              </span>
                              {customEngine && (
                                <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
                                  {customEngine}
                                </Badge>
                              )}
                              {p.tcp_only && (
                                <Badge variant="warning" className="px-1.5 py-0 text-[10px]">
                                  {t("tcp_only_badge")}
                                </Badge>
                              )}
                              {meta.badge}
                            </span>
                            {!meta.allowed && meta.disabledReason && (
                              <span dir="auto" className="block text-xs text-muted-foreground">
                                {meta.disabledReason}
                              </span>
                            )}
                            {meta.allowed && meta.warningReason && (
                              <span dir="auto" className="block text-xs text-warning">
                                {meta.warningReason}
                              </span>
                            )}
                          </span>
                          <span className="flex shrink-0 items-center gap-2">
                            {ms != null ? (
                              <span
                                className={cn("text-xs tabular-nums", latencyClass(ms))}
                                dir="ltr"
                              >
                                {ms} ms
                              </span>
                            ) : ping ? (
                              <span className="text-xs text-destructive">
                                {t("profiles_ping_failed")}
                              </span>
                            ) : null}
                            {meta.isCurrent && (
                              <Check aria-hidden className="h-4 w-4 shrink-0 text-primary" />
                            )}
                          </span>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              </section>
            );
          })}

          {visibleGroups.length === 0 && !topContent && (
            <p className="py-6 text-center text-sm text-muted-foreground">{t("path_no_match")}</p>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
