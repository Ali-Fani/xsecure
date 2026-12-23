// SPDX-License-Identifier: MIT

import { useApp } from "@/state/app-state";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";

/** "entry → exit" with the address the ISP sees and the one websites see. */
export function PathSummary({ className, testId = "path-summary" }: { className?: string; testId?: string }) {
  const { t, isRtl } = useI18n();
  const { profiles, status, chain, chainPath, exitId, exitIsAuto } = useApp();

  const name = (id: string | null | undefined) => profiles.find((p) => p.id === id)?.name;
  const entry = name(chain?.entry);
  const exit = name(exitId) ?? (exitIsAuto ? t("auto_name") : null);
  const running = status.state === "running";
  const missing = t(running ? "path_checking" : "path_not_connected");

  const address = (label: string, hint: string, ip: string | null | undefined, country?: string | null) => (
    <div className="flex items-baseline gap-1.5" title={hint}>
      <dt className="shrink-0 font-semibold">
        {label}
        <span className="sr-only"> ({hint})</span>
      </dt>
      <dd className="min-w-0 break-all">
        {ip ? (
          <>
            <bdi dir="ltr" className="font-mono">
              {ip}
            </bdi>
            {country && <bdi className="ms-1">{country}</bdi>}
          </>
        ) : (
          <span className="text-muted-foreground">{missing}</span>
        )}
      </dd>
    </div>
  );

  return (
    <div data-testid={testId} className={cn("space-y-1 text-xs", className)}>
      {exit ? (
        <p className="break-words font-medium">
          {entry && (
            <>
              <bdi>{entry}</bdi>
              <span aria-hidden> {isRtl ? "←" : "→"} </span>
              <span className="sr-only">, </span>
            </>
          )}
          <bdi>{exit}</bdi>
        </p>
      ) : (
        <p className="text-muted-foreground">{t("split_vpn_tunnel_desc")}</p>
      )}
      <dl className="space-y-0.5">
        {address(t("path_in"), t("path_in_hint"), running ? chainPath?.in_ip : null)}
        {address(t("path_out"), t("path_out_hint"), running ? chainPath?.out_ip : null, chainPath?.out_country)}
      </dl>
    </div>
  );
}
