// SPDX-License-Identifier: MIT

import { Handle, Position, type NodeProps } from "@xyflow/react";
import { Folder, Plus, Power } from "lucide-react";
import type { RouteTarget } from "@/lib/ipc";
import { Badge } from "@/components/ui/badge";
import { useSplitCtx } from "../context";
import { groupNodeId } from "../layout";

export interface NamedGroupData extends Record<string, unknown> {
  groupId: string;
  name: string;
  count: number;
  preview: Array<{ text: string; ltr: boolean }>;
  enabled: boolean;
  target: RouteTarget;
}

export function NamedGroupNode({ data }: NodeProps) {
  const d = data as NamedGroupData;
  const c = useSplitCtx();
  const id = groupNodeId(d.groupId);
  const proxy = d.target === "Proxy";
  const inactive = c.mode === "Off";
  const active = d.enabled && !inactive;
  const open = () => c.openInspector(`group:${d.groupId}`);
  return (
    <div
      role="button"
      tabIndex={0}
      data-testid={`node-group-${d.groupId}`}
      dir={c.isRtl ? "rtl" : "ltr"}
      onClick={open}
      onKeyDown={(e) => {
        if (e.key !== "Enter" && e.key !== " ") return;
        e.preventDefault();
        open();
      }}
      className={`w-64 cursor-pointer rounded-xl border bg-card p-2.5 text-start shadow-xs hover:border-primary/40 ${
        c.highlightId === id ? "ring-2 ring-primary" : ""
      } ${active ? "" : "opacity-50"}`}
    >
      {/* Same fixed-height rows as the rule boxes, so saved positions keep fitting. */}
      <div className="flex items-center gap-2.5">
        <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-secondary">
          <Folder className="h-4 w-4" />
        </div>
        <div className="min-w-0 flex-1">
          <p
            dir="auto"
            title={d.name}
            className={`truncate text-[13px] font-semibold leading-4 ${c.isRtl ? "text-right" : "text-left"}`}
          >
            {d.name}
          </p>
          <p className="truncate text-[11px] leading-4 text-muted-foreground">{c.t("split_group_custom_desc")}</p>
        </div>
        <button
          type="button"
          role="switch"
          aria-checked={d.enabled}
          aria-label={`${c.t(d.enabled ? "split_disable" : "split_enable")}: ${d.name}`}
          title={c.t(d.enabled ? "split_disable" : "split_enable")}
          data-testid={`toggle-enabled-group-${d.groupId}`}
          onClick={(e) => {
            e.stopPropagation();
            c.updateNamedGroup(d.groupId, { enabled: !d.enabled });
          }}
          onKeyDown={(e) => e.stopPropagation()}
          className={`nodrag cursor-pointer rounded p-1 ${
            d.enabled ? "text-primary hover:bg-primary/10" : "text-muted-foreground hover:bg-muted"
          }`}
        >
          <Power className="h-3.5 w-3.5" />
        </button>
      </div>
      <div className="mt-1.5 flex h-[18px] items-center gap-1 overflow-hidden">
        {d.preview.length === 0 && (
          <span className="truncate text-[10px] text-muted-foreground">{c.t("split_group_empty")}</span>
        )}
        {d.preview.map((p, i) => (
          <bdi
            key={i}
            dir={p.ltr ? "ltr" : "auto"}
            className="min-w-0 truncate rounded bg-muted px-1.5 font-mono text-[10px] leading-[18px]"
          >
            {p.text}
          </bdi>
        ))}
        <span className="ms-auto shrink-0 rounded-full bg-muted px-2 text-[11px] font-semibold leading-[18px]">
          {d.count}
        </span>
        <button
          type="button"
          data-testid={`add-rule-group-${d.groupId}`}
          aria-label={`${c.t("split_group_add_label")}: ${d.name}`}
          title={c.t("split_group_add_label")}
          onClick={(e) => {
            e.stopPropagation();
            c.addRule(`group:${d.groupId}`);
          }}
          onKeyDown={(e) => e.stopPropagation()}
          className="nodrag flex h-[18px] w-[18px] shrink-0 cursor-pointer items-center justify-center rounded-full bg-primary/15 text-primary hover:bg-primary/25"
        >
          <Plus className="h-3 w-3" />
        </button>
      </div>
      <div className="mt-1.5 flex h-[18px] items-center gap-1.5 text-[10px] text-muted-foreground">
        <button
          type="button"
          data-testid={`flip-group-${d.groupId}`}
          aria-label={`${d.name}: ${c.t(proxy ? "split_route_vpn" : "split_route_direct")}`}
          title={`${c.t("split_route_vpn")} ↔ ${c.t("split_route_direct")}`}
          onClick={(e) => {
            e.stopPropagation();
            c.updateNamedGroup(d.groupId, { target: proxy ? "Direct" : "Proxy" });
          }}
          onKeyDown={(e) => e.stopPropagation()}
          className="nodrag shrink-0 cursor-pointer rounded-full"
        >
          <Badge variant={proxy ? "vpn" : "direct"} className="h-[18px] px-1.5 text-[10px] font-bold">
            {c.t(proxy ? "split_route_vpn" : "split_route_direct")}
          </Badge>
        </button>
        <span className="truncate">
          {inactive
            ? c.t("split_rules_inactive")
            : d.enabled
              ? c.t(proxy ? "split_always_vpn" : "split_always_direct")
              : c.t("split_group_off")}
        </span>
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
