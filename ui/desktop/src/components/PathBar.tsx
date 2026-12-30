// SPDX-License-Identifier: MIT

import { ArrowRight, Globe, Monitor } from "lucide-react";
import { EntryPicker } from "@/components/EntryPicker";
import { useApp } from "@/state/app-state";
import { useI18n } from "@/i18n";

/** This PC → [entry] → [exit] → internet. The exit control is passed in as children. */
export function PathBar({ children }: { children: React.ReactNode }) {
  const { t } = useI18n();
  const { status, switchingTargetId, chain, chainItems, exitId } = useApp();
  const switching = status.state === "switching" || switchingTargetId !== null;
  const blocked = chain?.entry && exitId ? chainItems[exitId] : undefined;

  const arrow = (
    <span className="flex h-[54px] shrink-0 items-center">
      <ArrowRight aria-hidden className="h-4 w-4 text-muted-foreground rtl:rotate-180" />
    </span>
  );
  const end = (icon: React.ReactNode, label: string) => (
    <span className="flex h-[54px] shrink-0 items-center gap-1.5 text-sm font-medium">
      {icon}
      {label}
    </span>
  );
  const slot = "min-w-48 flex-1 space-y-1.5";

  return (
    <div role="group" aria-label={t("path_label")} data-testid="path-bar" className="space-y-1.5">
      <div className="flex flex-wrap items-end gap-2">
        {end(<Monitor aria-hidden className="h-4 w-4 text-muted-foreground" />, t("path_this_pc"))}
        {arrow}
        <div className={slot}>
          <span className="block text-xs font-medium text-muted-foreground">{t("path_entry")}</span>
          <EntryPicker />
        </div>
        {arrow}
        <div className={slot}>
          <span className="flex items-center justify-between gap-2 text-xs font-medium text-muted-foreground">
            {t("path_exit")}
            {switching && <span className="text-warning">{t("status_switching")}</span>}
          </span>
          {children}
        </div>
        {arrow}
        {end(<Globe aria-hidden className="h-4 w-4 text-muted-foreground" />, t("path_internet"))}
      </div>
      {blocked?.as_exit === false && (
        <p role="status" className="text-xs text-warning" data-testid="path-exit-reason">
          {t("path_exit_blocked")} <bdi>{blocked.exit_reason}</bdi>
        </p>
      )}
    </div>
  );
}
