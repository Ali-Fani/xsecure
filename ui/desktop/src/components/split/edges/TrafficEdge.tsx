// SPDX-License-Identifier: MIT

import {
  BaseEdge,
  EdgeLabelRenderer,
  getBezierPath,
  type EdgeProps,
} from "@xyflow/react";
import { useState } from "react";
import type { RouteTarget } from "@/lib/ipc";
import { formatRate } from "@/lib/format";
import { useSplitCtx } from "../context";

export interface TrafficEdgeData extends Record<string, unknown> {
  target: RouteTarget;
  sourceKey: string | null; // app key, or "__system__", or null for read-only rule edges
  active?: boolean; // live traffic present
  linked?: boolean; // follows My System (opposite)
  disabled?: boolean; // entry or rule group switched off / rules inactive
}

export function TrafficEdge(props: EdgeProps) {
  const { id, sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, selected } = props;
  const d = props.data as TrafficEdgeData;
  const c = useSplitCtx();
  const [hover, setHover] = useState(false);
  const [path, lx, ly] = getBezierPath({
    sourceX,
    sourceY,
    targetX,
    targetY,
    sourcePosition,
    targetPosition,
  });
  const stroke = d.target === "Proxy" ? "var(--vpn)" : "var(--direct)";
  const linked = !!d.linked;
  const isGroup = !!d.sourceKey?.startsWith("rules:");
  const off = !!d.disabled;
  const rate = d.sourceKey ? c.rates[d.sourceKey] : undefined;
  const total = rate ? rate.up + rate.down : 0;
  const meter = c.liveTraffic && c.running && d.sourceKey !== null && !off;
  // 1 KB/s -> ~2.5px, 10 MB/s -> ~6px (log scale), idle stays thin
  const meterWidth = total > 0 ? Math.min(7, 2.2 + Math.log10(1 + total / 1024) * 1.1) : 2.2;
  const dots = total > 0 ? Math.min(4, 1 + Math.floor(Math.log10(1 + total / 1024))) : 0;
  const dur = total > 0 ? Math.max(0.8, 3 - Math.log10(1 + total / 1024) * 0.5) : 0;
  const lit = c.highlightTarget !== null && props.source === c.highlightId;
  const animated = (c.running || lit) && !off;
  return (
    <>
      <BaseEdge
        id={id}
        path={path}
        interactionWidth={24}
        style={{
          stroke,
          strokeWidth: lit ? 4 : selected ? 3.5 : meter ? meterWidth : 2.2,
          strokeOpacity: lit || selected ? 1 : off ? 0.22 : 0.85,
          strokeDasharray: off ? "4 6" : linked && !animated ? "2 6" : undefined,
          filter: lit ? `drop-shadow(0 0 6px ${stroke})` : undefined,
        }}
        className={animated ? "wire-animated" : undefined}
      />
      {meter &&
        Array.from({ length: dots }, (_, i) => (
          <circle key={i} r={3.5} fill={stroke} data-testid={`flow-dot-${d.sourceKey}`}>
            <animateMotion dur={`${dur}s`} begin={`${(i * dur) / dots}s`} repeatCount="indefinite" path={path} />
          </circle>
        ))}
      {meter && total > 0 && (
        <EdgeLabelRenderer>
          <div
            data-testid={`edge-meter-${d.sourceKey}`}
            style={{ transform: `translate(-50%, -150%) translate(${lx}px, ${ly}px)` }}
            className="nodrag nopan pointer-events-none absolute rounded-md border bg-card/90 px-1.5 py-0.5 font-mono text-[10px] tabular-nums shadow-sm"
          >
            ↓ {formatRate(rate!.down)} · ↑ {formatRate(rate!.up)}
          </div>
        </EdgeLabelRenderer>
      )}
      {/* wide invisible hover area so the quick-flip pill can appear */}
      <path
        d={path}
        fill="none"
        stroke="transparent"
        strokeWidth={28}
        onMouseEnter={() => setHover(true)}
        onMouseLeave={() => setHover(false)}
      />
      {d.sourceKey && !off && (hover || selected) && (
        <EdgeLabelRenderer>
          <button
            type="button"
            data-testid={`edge-flip-${d.sourceKey}`}
            onMouseEnter={() => setHover(true)}
            onMouseLeave={() => setHover(false)}
            onClick={() =>
              d.sourceKey === "__system__"
                ? c.setSystemTarget(d.target === "Proxy" ? "Direct" : "Proxy")
                : d.sourceKey!.startsWith("group:")
                  ? c.updateNamedGroup(d.sourceKey!.slice(6), { target: d.target === "Proxy" ? "Direct" : "Proxy" })
                  : isGroup
                  ? c.setGroupTarget(d.sourceKey!.slice(6) as never, d.target === "Proxy" ? "Direct" : "Proxy")
                  : c.flipRoute(d.sourceKey!)
            }
            style={{ transform: `translate(-50%, -50%) translate(${lx}px, ${ly}px)` }}
            className="nodrag nopan pointer-events-auto absolute cursor-pointer rounded-full border bg-card px-2 py-0.5 text-[10px] font-bold shadow"
          >
            {linked && isGroup
              ? c.t("split_rules_follow")
              : `${c.t("split_route_vpn")} ↔ ${c.t("split_route_direct")}`}
          </button>
        </EdgeLabelRenderer>
      )}
    </>
  );
}
