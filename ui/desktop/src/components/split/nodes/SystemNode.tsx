// SPDX-License-Identifier: MIT

import { Handle, Position, type NodeProps } from "@xyflow/react";
import { Laptop } from "lucide-react";
import { useSplitCtx } from "../context";
import { SYSTEM_ID } from "../layout";

export function SystemNode(_props: NodeProps) {
  const c = useSplitCtx();
  const proxy = c.systemTarget === "Proxy";
  const off = c.mode === "Off";
  const hl = c.highlightId === SYSTEM_ID;
  return (
    <div
      data-testid="node-my-system"
      dir={c.isRtl ? "rtl" : "ltr"}
      className={`w-64 rounded-xl border-2 bg-card p-3 shadow-sm ${hl ? "ring-2 ring-primary" : ""}`}
    >
      <div className="flex items-center gap-3">
        <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-muted">
          <Laptop className="h-5 w-5" />
        </div>
        <div className="min-w-0 flex-1">
          <p className="truncate text-sm font-semibold">{c.t("split_my_system")}</p>
          <p className="truncate text-[11px] text-muted-foreground">{c.t("split_my_system_desc")}</p>
        </div>
        <button
          type="button"
          data-testid="toggle-my-system"
          disabled={off}
          title={off ? c.t("split_off_hint") : undefined}
          onClick={() => c.setSystemTarget(proxy ? "Direct" : "Proxy")}
          className={`nodrag cursor-pointer rounded-md px-2.5 py-1 text-[11px] font-bold transition-colors disabled:cursor-not-allowed disabled:opacity-60 ${
            proxy ? "bg-vpn/15 text-vpn hover:bg-vpn/25" : "bg-direct/15 text-direct hover:bg-direct/25"
          }`}
        >
          {proxy ? c.t("split_route_vpn") : c.t("split_route_direct")}
        </button>
      </div>
      <div className="mt-2 flex items-center justify-between text-[10px] text-muted-foreground">
        <span>{off ? c.t("split_rules_inactive") : c.t("split_rules_active")}</span>
        <button
          type="button"
          role="switch"
          aria-checked={!off}
          data-testid="toggle-rules"
          onClick={() => c.setRulesEnabled(off)}
          className={`nodrag cursor-pointer rounded-full px-2 py-0.5 font-semibold ${
            off ? "bg-muted text-muted-foreground" : "bg-primary/15 text-primary"
          }`}
        >
          {off ? c.t("split_rules_off") : c.t("split_rules_on")}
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
