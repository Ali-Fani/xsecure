// SPDX-License-Identifier: MIT

import { Handle, Position, type NodeProps } from "@xyflow/react";
import { Shield, Wifi } from "lucide-react";
import { formatRate } from "@/lib/format";
import { useSplitCtx } from "../context";

export interface SinkData extends Record<string, unknown> {
  kind: "proxy" | "direct";
  serverName?: string;
  engine?: string | null;
  running?: boolean;
  delayMs?: number | null;
  ruleCount?: number;
  rate?: number;
}

export function TargetSinkNode({ data }: NodeProps) {
  const d = data as SinkData;
  const c = useSplitCtx();
  const proxy = d.kind === "proxy";
  const Icon = proxy ? Shield : Wifi;
  return (
    <div
      id={`split-target-${d.kind}`}
      data-testid={`sink-${d.kind}`}
      dir={c.isRtl ? "rtl" : "ltr"}
      className={`w-64 rounded-2xl border-2 bg-card p-4 shadow-sm ${
        proxy ? "border-vpn/40" : "border-direct/40"
      }`}
    >
      <div className="flex items-center gap-3">
        <div
          className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl ${
            proxy ? "bg-vpn/15 text-vpn" : "bg-direct/15 text-direct"
          }`}
        >
          <Icon className="h-5 w-5" />
        </div>
        <div className="min-w-0">
          <p className={`text-sm font-semibold ${proxy ? "text-vpn" : "text-direct"}`}>
            {proxy ? c.t("split_vpn_tunnel") : c.t("split_direct_net")}
          </p>
          <p className="truncate text-xs text-muted-foreground">
            {proxy
              ? d.serverName || c.t("split_vpn_tunnel_desc")
              : c.t("split_direct_net_desc")}
          </p>
        </div>
      </div>
      <div className="mt-2 flex flex-wrap gap-1.5 text-[10px]">
        {proxy && d.engine && (
          <span className="rounded bg-muted px-1.5 py-0.5 font-mono">{d.engine}</span>
        )}
        {proxy && (
          <span className="rounded bg-muted px-1.5 py-0.5">
            {d.running ? c.t("status_connected") : c.t("status_stopped")}
            {d.running && d.delayMs != null ? ` · ${d.delayMs} ms` : ""}
          </span>
        )}
        {!proxy && d.ruleCount != null && (
          <span className="rounded bg-muted px-1.5 py-0.5">{d.ruleCount}</span>
        )}
      </div>
      {c.liveTraffic && c.running && (
        <p data-testid={`sink-rate-${d.kind}`} className="mt-2 font-mono text-xs font-semibold tabular-nums">
          {formatRate(d.rate ?? 0)}
        </p>
      )}
      <Handle
        type="target"
        id="in"
        position={c.isRtl ? Position.Right : Position.Left}
        className={proxy ? "!bg-vpn" : "!bg-direct"}
      />
    </div>
  );
}
