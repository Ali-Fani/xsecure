// SPDX-License-Identifier: MIT

import { Server } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Bytes, SplitBar } from "@/components/stats/parts";
import { useI18n } from "@/i18n";
import { formatDuration } from "@/lib/format";
import { useFlip } from "@/lib/motion";
import type { ProfileUsage } from "@/lib/ipc-types";

/** `tunnelOnly`: newer services count tunnel bytes per server, so the bar can be green. */
export function ServerTable({ servers, tunnelOnly }: { servers: ProfileUsage[]; tunnelOnly: boolean }) {
  const { t } = useI18n();
  const table = useFlip<HTMLTableElement>();
  const total = (p: ProfileUsage) => p.up_bytes + p.down_bytes;
  const sorted = [...servers].sort((a, b) => total(b) - total(a));
  const top = Math.max(0, ...sorted.map(total));
  const head = "pb-2 ps-3 text-end font-medium whitespace-nowrap";
  const cell = "py-2.5 ps-3 text-end text-xs whitespace-nowrap tabular-nums";

  return (
    <Card>
      <CardHeader className="pb-3">
        <div className="flex items-center gap-2">
          <Server className="h-4 w-4 text-primary" />
          <CardTitle className="text-base">{t("stats_per_server")}</CardTitle>
        </div>
        {tunnelOnly && <CardDescription className="text-xs">{t("stats_per_server_desc")}</CardDescription>}
      </CardHeader>
      <CardContent>
        {sorted.length === 0 ? (
          <p className="py-8 text-center text-sm text-muted-foreground">{t("stats_empty_servers")}</p>
        ) : (
          <table ref={table} className="relative w-full text-sm">
            <thead>
              <tr className="border-b text-xs text-muted-foreground">
                <th className="pb-2 text-start font-medium">{t("stats_col_server")}</th>
                <th className={head}>{t("stats_col_download")}</th>
                <th className={head}>{t("stats_col_upload")}</th>
                <th className={head}>{t("stats_col_total")}</th>
                <th className={head}>{t("stats_col_duration")}</th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {sorted.map((p) => (
                <tr key={p.profile_id} data-flip-key={p.profile_id}>
                  <td className="w-full max-w-0 py-2.5">
                    <p className="truncate font-medium" title={p.name}>
                      {p.name}
                    </p>
                    <SplitBar
                      className="mt-1.5 h-1.5"
                      max={top}
                      segments={[{ series: tunnelOnly ? "tunnel" : "down", value: total(p) }]}
                    />
                  </td>
                  <td className={cell}>
                    <Bytes value={p.down_bytes} />
                  </td>
                  <td className={cell}>
                    <Bytes value={p.up_bytes} />
                  </td>
                  <td className={`${cell} font-semibold`}>
                    <Bytes value={total(p)} />
                  </td>
                  <td className={`${cell} text-muted-foreground`}>{formatDuration(p.duration_secs)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </CardContent>
    </Card>
  );
}
