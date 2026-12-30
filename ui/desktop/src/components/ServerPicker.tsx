// SPDX-License-Identifier: MIT

import { useState } from "react";
import { Check, Sparkles } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { ServerOriginBadge } from "@/components/ServerOriginBadge";
import { PickerTrigger, ServerPickerDialog } from "@/components/ServerPickerDialog";
import { useApp } from "@/state/app-state";
import { useI18n } from "@/i18n";
import { isAuto, profileGroups } from "@/lib/auto";
import { formatTemplate } from "@/lib/format";
import { AUTO_PROFILE_ID } from "@/lib/ipc-types";
import { latencyClass } from "@/lib/latency";
import { getServerOrigin, type ServerOrigin } from "@/lib/server-origin";
import { cn } from "@/lib/utils";

/** Home exit server picker: Auto entries pinned on top, then servers grouped by subscription, provider, or manual. */
export function ServerPicker({ disabled }: { disabled?: boolean }) {
  const { t } = useI18n();
  const { profiles, status, selectedProfileId, autoGroup, pings, selectServer, chain, chainItems } =
    useApp();
  const [open, setOpen] = useState(false);

  const connected = status.state === "running";
  const id = connected ? status.active_profile_id ?? "" : selectedProfileId ?? profiles[0]?.id ?? "";
  const group = connected && isAuto(status) ? status.auto_group ?? null : autoGroup;
  const isAutoSelected = id === AUTO_PROFILE_ID;

  const selectedProfile = !isAutoSelected ? profiles.find((p) => p.id === id) ?? null : null;
  const selectedOrigin = selectedProfile ? getServerOrigin(selectedProfile, t) : null;
  const selectedPing = selectedProfile ? pings[selectedProfile.id] : undefined;
  const selectedMs =
    selectedPing && !selectedPing.error && selectedPing.ms != null ? selectedPing.ms : null;

  const resolvedProfile =
    isAutoSelected && connected && status.resolved_profile_id
      ? profiles.find((p) => p.id === status.resolved_profile_id) ?? null
      : null;

  const groups = profileGroups(profiles);
  // A single group covering every server would only duplicate the plain Auto entry.
  const showGroups = groups.length > 1 || profiles.some((p) => !p.group);
  const autoGroups = showGroups ? groups : groups.filter((g) => g === group);

  const autoGroupOrigin = (g: string): ServerOrigin => ({
    key: `sub:${g}`,
    kind: "subscription",
    label: g,
    groupName: g,
    providerId: null,
  });

  let primary: React.ReactNode;
  let secondary: React.ReactNode;
  let trailing: React.ReactNode = null;
  let leadingIcon: React.ReactNode = null;
  let mutedPrimary = false;

  if (isAutoSelected) {
    leadingIcon = <Sparkles aria-hidden className="h-4 w-4 text-vpn" />;
    primary = group ? formatTemplate(t("auto_group_name"), group) : t("auto_name");
    if (group) {
      secondary = (
        <>
          <ServerOriginBadge origin={autoGroupOrigin(group)} />
          {resolvedProfile && (
            <bdi className="truncate text-xs text-muted-foreground">{resolvedProfile.name}</bdi>
          )}
        </>
      );
    } else if (resolvedProfile) {
      secondary = (
        <>
          <ServerOriginBadge origin={getServerOrigin(resolvedProfile, t)} />
          <bdi className="truncate text-xs text-muted-foreground">{resolvedProfile.name}</bdi>
        </>
      );
    } else {
      secondary = (
        <span className="truncate text-xs text-muted-foreground">{t("auto_scope_all")}</span>
      );
    }
  } else if (selectedProfile && selectedOrigin) {
    primary = <bdi>{selectedProfile.name}</bdi>;
    secondary = (
      <>
        <ServerOriginBadge origin={selectedOrigin} />
        <span className="shrink-0 font-mono text-[11px] uppercase text-muted-foreground">
          {selectedProfile.protocol}
        </span>
        {selectedProfile.id === chain?.entry && (
          <span className="shrink-0 text-[11px] font-medium text-primary">
            {t("path_current_entry")}
          </span>
        )}
      </>
    );
    trailing =
      selectedMs != null ? (
        <span className={cn("text-xs tabular-nums", latencyClass(selectedMs))} dir="ltr">
          {selectedMs} ms
        </span>
      ) : selectedPing ? (
        <span className="text-xs text-destructive">{t("profiles_ping_failed")}</span>
      ) : null;
  } else {
    primary = t("home_pick_server");
    mutedPrimary = true;
    secondary = (
      <span className="truncate text-xs text-muted-foreground">{t("home_select_server")}</span>
    );
  }

  return (
    <>
      <PickerTrigger
        testId="home-server-select"
        ariaLabel={t("home_server")}
        disabled={disabled}
        leadingIcon={leadingIcon}
        primary={primary}
        mutedPrimary={mutedPrimary}
        secondary={secondary}
        trailing={trailing}
        onOpen={() => setOpen(true)}
      />

      <ServerPickerDialog
        open={open}
        onOpenChange={setOpen}
        title={t("path_choose_exit")}
        description={t("path_choose_exit_desc")}
        profiles={profiles}
        pings={pings}
        selectedId={isAutoSelected ? null : id}
        onSelectProfile={(p) => {
          setOpen(false);
          void selectServer(p.id, null);
        }}
        getRowMeta={(p) => ({
          allowed: true,
          isCurrent: !isAutoSelected && p.id === id,
          badge:
            p.id === chain?.entry ? (
              <Badge variant="outline" className="border-primary/50 px-1.5 py-0 text-[10px]">
                {t("path_current_entry")}
              </Badge>
            ) : null,
          warningReason:
            chain?.entry && chainItems[p.id]?.as_exit === false
              ? chainItems[p.id].exit_reason
              : null,
        })}
        renderTopSection={({ query, originFilter, close }) => {
          const q = query.trim().toLowerCase();
          const autoWord = t("auto_badge").toLowerCase();
          const matchesAuto = (fields: string[]) =>
            !q || fields.some((f) => f.toLowerCase().includes(q));

          const options: Array<{ group: string | null; label: string; desc: string }> = [];
          if (originFilter === "all") {
            const plainLabel = t("auto_name");
            const plainDesc = t("auto_entry_desc");
            if (matchesAuto(["auto", autoWord, plainLabel, plainDesc])) {
              options.push({ group: null, label: plainLabel, desc: plainDesc });
            }
            for (const g of autoGroups) {
              const gLabel = formatTemplate(t("auto_group_name"), g);
              const gDesc = formatTemplate(t("picker_auto_group_desc"), g);
              if (matchesAuto(["auto", autoWord, g, gLabel, gDesc])) {
                options.push({ group: g, label: gLabel, desc: gDesc });
              }
            }
          } else if (originFilter.startsWith("sub:")) {
            const g = originFilter.slice(4);
            if (groups.includes(g)) {
              const gLabel = formatTemplate(t("auto_group_name"), g);
              const gDesc = formatTemplate(t("picker_auto_group_desc"), g);
              if (matchesAuto(["auto", autoWord, g, gLabel, gDesc])) {
                options.push({ group: g, label: gLabel, desc: gDesc });
              }
            }
          }

          if (options.length === 0) return null;

          return (
            <section aria-label={t("picker_auto_section")} data-testid="picker-auto-section">
              <div className="mb-1 flex items-center gap-1.5 px-1 text-xs font-semibold text-vpn">
                <Sparkles aria-hidden className="h-3.5 w-3.5 shrink-0" />
                <span>{t("picker_auto_section")}</span>
              </div>
              <ul className="space-y-1">
                {options.map((opt) => {
                  const selected = isAutoSelected && group === opt.group;
                  return (
                    <li key={opt.group ?? "__all__"}>
                      <button
                        type="button"
                        aria-pressed={selected}
                        onClick={() => {
                          close();
                          void selectServer(AUTO_PROFILE_ID, opt.group);
                        }}
                        className={cn(
                          "flex w-full cursor-pointer items-center gap-2.5 rounded-lg border px-2.5 py-2 text-start text-sm transition-colors focus:outline-none focus:ring-2 focus:ring-inset focus:ring-ring",
                          selected
                            ? "border-vpn/50 bg-vpn/15"
                            : "border-vpn/25 bg-vpn/5 hover:border-vpn/40 hover:bg-vpn/10"
                        )}
                      >
                        <Sparkles aria-hidden className="h-4 w-4 shrink-0 text-vpn" />
                        <span className="min-w-0 flex-1">
                          <bdi className="block truncate font-medium leading-tight">{opt.label}</bdi>
                          <span className="block truncate text-xs text-muted-foreground">
                            {opt.desc}
                          </span>
                        </span>
                        {selected && <Check aria-hidden className="h-4 w-4 shrink-0 text-vpn" />}
                      </button>
                    </li>
                  );
                })}
              </ul>
            </section>
          );
        }}
      />
    </>
  );
}
