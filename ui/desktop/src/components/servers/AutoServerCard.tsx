// SPDX-License-Identifier: MIT

import { CheckCircle2, Loader2, Sparkles } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { SignalBars } from "@/components/SignalBars";
import { useApp } from "@/state/app-state";
import { useI18n } from "@/i18n";
import { isAuto, profileGroups } from "@/lib/auto";
import { AUTO_PROFILE_ID } from "@/lib/ipc-types";
import { cn } from "@/lib/utils";

const ALL = "__all__";

export function AutoServerCard() {
  const { t } = useI18n();
  const {
    profiles,
    status,
    selectedProfileId,
    autoGroup,
    setAutoGroup,
    selectServer,
    switchingTargetId,
  } = useApp();

  const active = isAuto(status);
  const selected = !status.active_profile_id && selectedProfileId === AUTO_PROFILE_ID;
  const scope = active ? status.auto_group ?? null : autoGroup;
  const groups = profileGroups(profiles);
  const current = active ? profiles.find((p) => p.id === status.resolved_profile_id) : undefined;
  const busy = switchingTargetId === AUTO_PROFILE_ID || (active && status.state === "starting");

  const use = () => void selectServer(AUTO_PROFILE_ID, scope);
  const changeScope = (value: string) => {
    const group = value === ALL ? null : value;
    // Only an Auto that is already chosen applies the new scope right away.
    if (active || selected) void selectServer(AUTO_PROFILE_ID, group);
    else setAutoGroup(group);
  };

  return (
    <Card
      data-testid="server-card-auto"
      onClick={use}
      className={cn(
        "cursor-pointer bg-gradient-to-br from-vpn/10 via-card to-card transition-colors hover:border-vpn/60",
        active ? "border-vpn" : selected ? "border-primary/60" : "border-vpn/25"
      )}
    >
      <CardContent className="flex flex-wrap items-center gap-x-4 gap-y-3 p-4">
        <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-vpn/15 text-vpn">
          {busy ? (
            <Loader2 className="h-5 w-5 animate-spin motion-reduce:animate-none" />
          ) : (
            <Sparkles className="h-5 w-5" />
          )}
        </span>
        <div className="min-w-0 flex-1 basis-56 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <p className="font-semibold">{t("auto_name")}</p>
            {active && (
              <Badge variant="vpn">
                <CheckCircle2 className="h-3 w-3" />
                {t("server_active_badge")}
              </Badge>
            )}
          </div>
          <div className="flex min-h-5 flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
            <span className="min-w-0 break-words" data-testid="auto-card-pick">
              {busy
                ? t("auto_finding")
                : current
                ? `${t("auto_using")} ${current.name}`
                : t("auto_card_desc")}
            </span>
            {active && !busy && status.quality && <SignalBars quality={status.quality} />}
          </div>
        </div>
        <div
          className="flex flex-wrap items-center gap-2"
          onClick={(e) => e.stopPropagation()}
        >
          {groups.length > 0 && (
            <Select value={scope ?? ALL} onValueChange={changeScope}>
              <SelectTrigger className="w-44" aria-label={t("auto_scope")} data-testid="auto-scope">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={ALL}>{t("auto_scope_all")}</SelectItem>
                {groups.map((g) => (
                  <SelectItem key={g} value={g}>
                    {g}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          )}
          <Button
            variant={active || selected ? "outline" : "default"}
            aria-pressed={active || selected}
            data-testid="auto-use"
            onClick={use}
          >
            {(active || selected) && <CheckCircle2 className="h-4 w-4 text-vpn" />}
            {active || selected ? t("auto_selected") : t("auto_use")}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
