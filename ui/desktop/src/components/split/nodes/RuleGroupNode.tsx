// SPDX-License-Identifier: MIT

import { Handle, Position, type NodeProps } from "@xyflow/react";
import { Globe2, Network, Power, Shield } from "lucide-react";
import type { RouteTarget } from "@/lib/ipc";
import type { GroupKey } from "@/lib/split-helpers";
import { useSplitCtx, type InspectorSection } from "../context";

export interface RuleGroupData extends Record<string, unknown> {
  nodeId: string;
  kind: GroupKey;
  count: number;
  preview: string[];
  enabled: boolean;
  target: RouteTarget;
  /** true when the group has no explicit target and follows My System. */
  following: boolean;
}

const ICONS = { domains: Globe2, ips: Network, geo: Shield };
const LABELS = {
  domains: "split_group_domains",
  ips: "split_group_ips",
  geo: "split_group_geo",
};
const SECTION: Record<GroupKey, InspectorSection> = {
  domains: "domains",
  ips: "domains",
  geo: "geo",
};

export function RuleGroupNode({ data }: NodeProps) {
  const d = data as RuleGroupData;
  const c = useSplitCtx();
  const Icon = ICONS[d.kind];
  const proxy = d.target === "Proxy";
  const hl = c.highlightId === d.nodeId;
  const inactive = c.mode === "Off";
  const active = d.enabled && !inactive;
  return (
    <div
      role="button"
      tabIndex={0}
      data-testid={`node-rules-${d.kind}`}
      dir={c.isRtl ? "rtl" : "ltr"}
      onClick={() => c.openInspector(SECTION[d.kind])}
      onKeyDown={(e) => e.key === "Enter" && c.openInspector(SECTION[d.kind])}
      className={`w-64 cursor-pointer rounded-xl border bg-card p-3 text-start shadow-xs hover:border-primary/40 ${
        hl ? "ring-2 ring-primary" : ""
      } ${active ? "" : "opacity-50"}`}
    >
      <div className="flex items-center gap-2.5">
        <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-secondary">
          <Icon className="h-4 w-4" />
        </div>
        <p className="min-w-0 flex-1 truncate text-sm font-medium">{c.t(LABELS[d.kind])}</p>
        <span className="rounded-full bg-muted px-2 py-0.5 text-[11px] font-semibold">{d.count}</span>
        <button
          type="button"
          role="switch"
          aria-checked={d.enabled}
          aria-label={d.enabled ? c.t("split_disable") : c.t("split_enable")}
          title={d.enabled ? c.t("split_disable") : c.t("split_enable")}
          data-testid={`toggle-enabled-rules-${d.kind}`}
          onClick={(e) => {
            e.stopPropagation();
            c.setGroupEnabled(d.kind, !d.enabled);
          }}
          className={`nodrag cursor-pointer rounded p-1 ${
            d.enabled ? "text-primary hover:bg-primary/10" : "text-muted-foreground hover:bg-muted"
          }`}
        >
          <Power className="h-3.5 w-3.5" />
        </button>
      </div>
      {d.preview.length > 0 && (
        <div className="mt-2 flex flex-wrap gap-1">
          {d.preview.map((p) => (
            <span key={p} className="max-w-full truncate rounded bg-muted px-1.5 py-0.5 font-mono text-[10px]">
              {p}
            </span>
          ))}
        </div>
      )}
      <p className="mt-1.5 text-[10px] text-muted-foreground">
        {inactive
          ? c.t("split_rules_inactive")
          : d.following
            ? c.t("split_follows")
            : c.t("split_pinned")}
      </p>
      <Handle
        type="source"
        id="out"
        position={c.isRtl ? Position.Left : Position.Right}
        className={proxy ? "!bg-vpn" : "!bg-direct"}
      />
    </div>
  );
}
