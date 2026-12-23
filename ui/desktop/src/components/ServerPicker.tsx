// SPDX-License-Identifier: MIT

import { Sparkles } from "lucide-react";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectSeparator,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useApp } from "@/state/app-state";
import { useI18n } from "@/i18n";
import { autoValue, isAuto, parseSelection, profileGroups } from "@/lib/auto";
import { formatTemplate } from "@/lib/format";
import { AUTO_PROFILE_ID } from "@/lib/ipc-types";
import { latencyClass } from "@/lib/latency";
import { cn } from "@/lib/utils";

/** Home server dropdown: Auto entries pinned on top, then servers with their known delay. */
export function ServerPicker({ disabled }: { disabled?: boolean }) {
  const { t } = useI18n();
  const { profiles, status, selectedProfileId, autoGroup, pings, selectServer, chain, chainItems } = useApp();

  const connected = status.state === "running";
  const id = connected
    ? status.active_profile_id ?? ""
    : selectedProfileId ?? profiles[0]?.id ?? "";
  const group = connected && isAuto(status) ? status.auto_group ?? null : autoGroup;
  const value = id === AUTO_PROFILE_ID ? autoValue(group) : id;

  const groups = profileGroups(profiles);
  // A single group covering every server would only duplicate the plain Auto entry.
  const showGroups = groups.length > 1 || profiles.some((p) => !p.group);
  const autoGroups = showGroups ? groups : groups.filter((g) => g === group);

  return (
    <Select
      value={value}
      onValueChange={(v) => {
        const next = parseSelection(v);
        void selectServer(next.id, next.group);
      }}
      disabled={disabled}
    >
      <SelectTrigger aria-label={t("home_server")} data-testid="home-server-select">
        {/* flex!: the trigger line-clamps its direct spans, which would stack the icon. */}
        <span className="flex! min-w-0 items-center gap-2">
          {id === AUTO_PROFILE_ID && <Sparkles className="h-4 w-4 shrink-0 text-vpn" />}
          <span className="truncate">
            <SelectValue placeholder={t("home_pick_server")} />
          </span>
        </span>
      </SelectTrigger>
      <SelectContent>
        <SelectItem
          value={AUTO_PROFILE_ID}
          icon={<Sparkles className="h-4 w-4 text-vpn" />}
          description={t("auto_entry_desc")}
        >
          {t("auto_name")}
        </SelectItem>
        {autoGroups.map((g) => (
          <SelectItem
            key={g}
            value={autoValue(g)}
            icon={<Sparkles className="h-4 w-4 text-vpn" />}
          >
            {formatTemplate(t("auto_group_name"), g)}
          </SelectItem>
        ))}
        <SelectSeparator />
        {profiles.map((p) => {
          const ping = pings[p.id];
          const ms = ping && !ping.error ? ping.ms : null;
          return (
            <SelectItem
              key={p.id}
              value={p.id}
              description={
                p.id === chain?.entry ? (
                  <span className="text-primary">{t("path_current_entry")}</span>
                ) : chain?.entry && chainItems[p.id]?.as_exit === false ? (
                  <span className="block text-warning" dir="auto">
                    {chainItems[p.id].exit_reason}
                  </span>
                ) : undefined
              }
              trailing={
                ms != null ? (
                  <span className={cn("text-xs tabular-nums", latencyClass(ms))} dir="ltr">
                    {ms} ms
                  </span>
                ) : ping ? (
                  <span className="text-xs text-destructive">{t("profiles_ping_failed")}</span>
                ) : null
              }
            >
              {p.name}
            </SelectItem>
          );
        })}
      </SelectContent>
    </Select>
  );
}
