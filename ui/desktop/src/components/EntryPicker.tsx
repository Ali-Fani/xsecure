// SPDX-License-Identifier: MIT

import { useState } from "react";
import { Check, ChevronDown, Loader2, Search } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { useApp } from "@/state/app-state";
import { useI18n } from "@/i18n";
import { formatTemplate } from "@/lib/format";
import { cn } from "@/lib/utils";

/** Searchable list of every server, to choose the global entry server from. */
export function EntryPicker() {
  const { t } = useI18n();
  const { profiles, chain, chainItems, entryBusy, setChainEntry } = useApp();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");

  const entry = chain?.entry ?? null;
  const current = profiles.find((p) => p.id === entry);
  const label = current?.name ?? t("path_none");
  const q = query.trim().toLowerCase();
  const visible = profiles.filter((p) =>
    [p.name, p.server, p.protocol, p.group ?? ""].some((v) => v.toLowerCase().includes(q))
  );

  const choose = (id: string | null) => {
    setOpen(false);
    if (id !== entry) void setChainEntry(id);
  };

  const option = (id: string | null, name: string, allowed: boolean, reason?: string | null) => (
    <li key={id ?? ""}>
      {/* aria-disabled, not disabled: the reason stays reachable by keyboard. */}
      <button
        type="button"
        aria-pressed={id === entry}
        aria-disabled={!allowed}
        onClick={() => allowed && choose(id)}
        className={cn(
          "flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-start text-sm focus:outline-none focus:ring-2 focus:ring-inset focus:ring-ring",
          allowed ? "cursor-pointer hover:bg-accent" : "cursor-not-allowed"
        )}
      >
        <span className="min-w-0 flex-1">
          <bdi className={cn("block truncate", !allowed && "opacity-50")}>{name}</bdi>
          {!allowed && reason && (
            <span dir="auto" className="block text-xs text-muted-foreground">
              {reason}
            </span>
          )}
        </span>
        {id === entry && <Check aria-hidden className="h-4 w-4 shrink-0 text-primary" />}
      </button>
    </li>
  );

  return (
    <>
      <Button
        variant="outline"
        className="w-full justify-between font-normal"
        data-testid="entry-picker"
        aria-label={formatTemplate(t("path_entry_button"), label)}
        aria-haspopup="dialog"
        disabled={!chain || entryBusy}
        onClick={() => {
          setQuery("");
          setOpen(true);
        }}
      >
        <bdi className="truncate">{label}</bdi>
        {entryBusy ? <Loader2 className="h-4 w-4 animate-spin" /> : <ChevronDown className="h-4 w-4 opacity-50" />}
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>{t("path_choose_entry")}</DialogTitle>
            <DialogDescription>{t("path_choose_entry_desc")}</DialogDescription>
          </DialogHeader>
          <div className="relative">
            <Search className="pointer-events-none absolute start-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
            <Input
              autoFocus
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              aria-label={t("path_search")}
              placeholder={t("path_search")}
              className="ps-8"
            />
          </div>
          <ul className="max-h-72 space-y-0.5 overflow-y-auto">
            {option(null, t("path_none"), true)}
            {visible.map((p) => {
              const item = chainItems[p.id];
              // The current entry is never greyed out, whatever the selected exit is.
              return option(p.id, p.name, p.id === entry || !!item?.as_entry, item?.entry_reason);
            })}
          </ul>
          {visible.length === 0 && <p className="text-center text-sm text-muted-foreground">{t("path_no_match")}</p>}
        </DialogContent>
      </Dialog>
    </>
  );
}
