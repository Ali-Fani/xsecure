// SPDX-License-Identifier: MIT

import { Handle, Position, type NodeProps } from "@xyflow/react";
import { AppWindow, Power, X } from "lucide-react";
import type { RouteTarget } from "@/lib/ipc";
import { useSplitCtx } from "../context";
import { appNodeId } from "../layout";

export interface AppNodeData extends Record<string, unknown> {
  appKey: string;
  baseName: string;
  exact: boolean;
  target: RouteTarget;
  iconBase64?: string;
  enabled: boolean;
}

export function AppRuleNode({ data, selected }: NodeProps) {
  const d = data as AppNodeData;
  const c = useSplitCtx();
  const proxy = d.target === "Proxy";
  const count = c.liveTraffic && c.running ? (c.connectionCounts[d.appKey] ?? 0) : 0;
  const q = c.searchQuery.trim().toLowerCase();
  const dim = (q !== "" && !d.appKey.includes(q)) || !d.enabled;
  const hl = c.highlightId === appNodeId(d.appKey);
  return (
    <div
      data-testid={`node-app-${d.appKey}`}
      dir={c.isRtl ? "rtl" : "ltr"}
      className={`w-64 rounded-xl border bg-card p-2.5 shadow-xs transition-opacity ${
        selected ? "border-primary" : ""
      } ${hl ? "ring-2 ring-primary" : ""} ${dim ? (d.enabled ? "opacity-30" : "opacity-50") : ""}`}
    >
      <div className="flex items-center gap-2.5">
        <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-secondary">
          {d.iconBase64 ? (
            <img src={`data:image/png;base64,${d.iconBase64}`} alt="" className="h-5 w-5 object-contain" />
          ) : (
            <AppWindow className="h-4 w-4" />
          )}
        </div>
        <p dir="auto" title={d.baseName} className="min-w-0 flex-1 truncate text-start text-sm font-medium">
          {d.baseName}
        </p>
        <button
          type="button"
          aria-label={c.t("btn_remove")}
          onClick={() => c.removeApps([d.appKey])}
          className="nodrag cursor-pointer rounded p-1 text-muted-foreground hover:text-destructive"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      </div>
      <div className="mt-1.5 flex items-center gap-1.5">
        <button
          type="button"
          onClick={() => c.toggleExact(d.appKey)}
          title={c.t("split_resilient_hint")}
          className="nodrag min-w-0 flex-1 cursor-pointer truncate text-start text-[10px] text-muted-foreground underline-offset-2 hover:text-foreground hover:underline"
        >
          {d.exact ? c.t("split_match_path") : c.t("split_match_name")}
        </button>
        {count > 0 && (
          <span
            data-testid={`conn-count-${d.appKey}`}
            className="rounded-full bg-primary/15 px-1.5 py-0.5 text-[10px] font-semibold text-primary"
          >
            {count}
          </span>
        )}
        <button
          type="button"
          role="switch"
          aria-checked={d.enabled}
          aria-label={d.enabled ? c.t("split_disable") : c.t("split_enable")}
          title={d.enabled ? c.t("split_disable") : c.t("split_enable")}
          data-testid={`toggle-enabled-${d.appKey}`}
          onClick={() => c.setRouteEnabled([d.appKey], !d.enabled)}
          className={`nodrag cursor-pointer rounded p-1 ${
            d.enabled ? "text-primary hover:bg-primary/10" : "text-muted-foreground hover:bg-muted"
          }`}
        >
          <Power className="h-3.5 w-3.5" />
        </button>
        <button
          type="button"
          data-testid={`toggle-app-${d.appKey}`}
          onClick={() => c.flipRoute(d.appKey)}
          className={`nodrag cursor-pointer rounded-md px-2 py-0.5 text-[11px] font-bold transition-colors ${
            proxy ? "bg-vpn/15 text-vpn hover:bg-vpn/25" : "bg-direct/15 text-direct hover:bg-direct/25"
          }`}
        >
          {proxy ? c.t("split_route_vpn") : c.t("split_route_direct")}
        </button>
      </div>
      <Handle
        type="source"
        id="out"
        position={c.isRtl ? Position.Left : Position.Right}
        className={proxy ? "!bg-vpn" : "!bg-direct"}
      />
    </div>
  );
}
