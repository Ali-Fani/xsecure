// SPDX-License-Identifier: MIT

import { useId } from "react";
import { Shield, Wifi } from "lucide-react";
import { useI18n } from "@/i18n";
import type { RouteTarget } from "@/lib/ipc-types";

/** Direct or VPN, as two radio cards. */
export function TargetChoice({
  value,
  onChange,
  testId,
}: {
  value: RouteTarget;
  onChange: (t: RouteTarget) => void;
  testId: string;
}) {
  const { t } = useI18n();
  const name = useId();
  return (
    <fieldset>
      <legend className="mb-1.5 text-sm font-medium">{t("split_group_route")}</legend>
      <div className="grid grid-cols-2 gap-2">
        {(["Direct", "Proxy"] as const).map((target) => {
          const proxy = target === "Proxy";
          const Icon = proxy ? Shield : Wifi;
          return (
            <label
              key={target}
              className={`flex cursor-pointer items-center justify-center gap-2 rounded-lg border px-3 py-2 text-sm font-semibold has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-ring ${
                value === target
                  ? proxy
                    ? "border-vpn bg-vpn/15 text-vpn"
                    : "border-direct bg-direct/15 text-direct"
                  : "text-muted-foreground hover:bg-accent"
              }`}
            >
              <input
                type="radio"
                className="sr-only"
                name={name}
                data-testid={`${testId}-${target}`}
                checked={value === target}
                onChange={() => onChange(target)}
              />
              <Icon aria-hidden className="h-4 w-4" />
              {t(proxy ? "split_route_vpn" : "split_route_direct")}
            </label>
          );
        })}
      </div>
    </fieldset>
  );
}
