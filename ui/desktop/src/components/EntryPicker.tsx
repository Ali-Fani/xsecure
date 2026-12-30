// SPDX-License-Identifier: MIT

import { useState } from "react";
import { Check } from "lucide-react";
import { ServerOriginBadge } from "@/components/ServerOriginBadge";
import { PickerTrigger, ServerPickerDialog } from "@/components/ServerPickerDialog";
import { useApp } from "@/state/app-state";
import { useI18n } from "@/i18n";
import { formatTemplate } from "@/lib/format";
import { latencyClass } from "@/lib/latency";
import { getServerOrigin } from "@/lib/server-origin";
import { cn } from "@/lib/utils";

/** Searchable, group-filterable list of every server, to choose the global entry server from. */
export function EntryPicker() {
  const { t } = useI18n();
  const { profiles, pings, chain, chainItems, entryBusy, setChainEntry } = useApp();
  const [open, setOpen] = useState(false);

  const entry = chain?.entry ?? null;
  const current = profiles.find((p) => p.id === entry) ?? null;
  const currentOrigin = current ? getServerOrigin(current, t) : null;
  const currentPing = current ? pings[current.id] : undefined;
  const currentMs = currentPing && !currentPing.error && currentPing.ms != null ? currentPing.ms : null;
  const label = current?.name ?? t("path_none");

  const choose = (id: string | null) => {
    setOpen(false);
    if (id !== entry) void setChainEntry(id);
  };

  return (
    <>
      <PickerTrigger
        testId="entry-picker"
        ariaLabel={formatTemplate(t("path_entry_button"), label)}
        disabled={!chain || entryBusy}
        busy={entryBusy}
        onOpen={() => setOpen(true)}
        primary={current ? <bdi>{current.name}</bdi> : t("path_none")}
        mutedPrimary={!current}
        secondary={
          current && currentOrigin ? (
            <>
              <ServerOriginBadge origin={currentOrigin} />
              <span className="shrink-0 font-mono text-[11px] uppercase text-muted-foreground">
                {current.protocol}
              </span>
            </>
          ) : (
            <span className="truncate text-xs text-muted-foreground">{t("path_none_hint")}</span>
          )
        }
        trailing={
          currentMs != null ? (
            <span className={cn("text-xs tabular-nums", latencyClass(currentMs))} dir="ltr">
              {currentMs} ms
            </span>
          ) : current && currentPing ? (
            <span className="text-xs text-destructive">{t("profiles_ping_failed")}</span>
          ) : null
        }
      />

      <ServerPickerDialog
        open={open}
        onOpenChange={setOpen}
        title={t("path_choose_entry")}
        description={t("path_choose_entry_desc")}
        profiles={profiles}
        pings={pings}
        selectedId={entry}
        onSelectProfile={(p) => choose(p.id)}
        getRowMeta={(p) => {
          const item = chainItems[p.id];
          // The current entry is never greyed out, whatever the selected exit is.
          const allowed = p.id === entry || !!item?.as_entry;
          return {
            allowed,
            isCurrent: p.id === entry,
            disabledReason: !allowed ? item?.entry_reason : null,
          };
        }}
        renderTopSection={({ query, originFilter }) => {
          const q = query.trim().toLowerCase();
          const showNone =
            originFilter === "all" &&
            (!q ||
              t("path_none").toLowerCase().includes(q) ||
              t("path_none_hint").toLowerCase().includes(q));
          if (!showNone) return null;
          return (
            <button
              type="button"
              aria-pressed={entry === null}
              onClick={() => choose(null)}
              className={cn(
                "flex w-full cursor-pointer items-center gap-2 rounded-lg border px-2.5 py-2 text-start text-sm transition-colors focus:outline-none focus:ring-2 focus:ring-inset focus:ring-ring",
                entry === null
                  ? "border-primary/30 bg-primary/10"
                  : "border-transparent hover:bg-accent"
              )}
            >
              <span className="min-w-0 flex-1">
                <bdi className="block truncate font-medium">{t("path_none")}</bdi>
                <span className="block text-xs text-muted-foreground">{t("path_none_hint")}</span>
              </span>
              {entry === null && <Check aria-hidden className="h-4 w-4 shrink-0 text-primary" />}
            </button>
          );
        }}
      />
    </>
  );
}
