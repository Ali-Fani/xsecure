// SPDX-License-Identifier: MIT

import { Handle, Position, type NodeProps } from "@xyflow/react";
import { Globe2, Network, Plus, Power, Shield } from "lucide-react";
import type { RouteTarget } from "@/lib/ipc";
import type { GroupKey } from "@/lib/split-helpers";
import { Badge } from "@/components/ui/badge";
import { useSplitCtx, type InspectorSection } from "../context";

export interface RuleGroupData extends Record<string, unknown> {
  nodeId: string;
  kind: GroupKey;
  count: number;
  /** `ltr` marks host and address patterns that must not be reordered in RTL. */
  preview: Array<{ text: string; ltr: boolean }>;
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
const SUBTITLES = {
  domains: "split_group_domains_desc",
  ips: "split_group_ips_desc",
  geo: "split_group_geo_desc",
};
const SECTION: Record<GroupKey, InspectorSection> = {
  domains: "domains",
  ips: "ips",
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
      onKeyDown={(e) => {
        if (e.key !== "Enter" && e.key !== " ") return;
        e.preventDefault();
        c.openInspector(SECTION[d.kind]);
      }}
      className={`w-64 cursor-pointer rounded-xl border bg-card p-2.5 text-start shadow-xs hover:border-primary/40 ${
        hl ? "ring-2 ring-primary" : ""
      } ${active ? "" : "opacity-50"}`}
    >
      {/* Every row is one fixed-height line: taller cards would overlap saved node positions. */}
      <div className="flex items-center gap-2.5">
        <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-secondary">
          <Icon className="h-4 w-4" />
        </div>
        <div className="min-w-0 flex-1">
          <p className="truncate text-[13px] font-semibold leading-4">{c.t(LABELS[d.kind])}</p>
          <p className="truncate text-[11px] leading-4 text-muted-foreground">{c.t(SUBTITLES[d.kind])}</p>
        </div>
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
        {d.kind !== "geo" && (
          <button
            type="button"
            data-testid={`add-rule-${d.kind}`}
            aria-label={c.t(d.kind === "ips" ? "split_add_ip_label" : "split_add_domain_label")}
            title={c.t(d.kind === "ips" ? "split_add_ip_label" : "split_add_domain_label")}
            onClick={(e) => {
              e.stopPropagation();
              c.addRule(d.kind as "domains" | "ips");
            }}
            onKeyDown={(e) => e.stopPropagation()}
            className="nodrag flex h-[18px] w-[18px] shrink-0 cursor-pointer items-center justify-center rounded-full bg-primary/15 text-primary hover:bg-primary/25"
          >
            <Plus className="h-3 w-3" />
          </button>
        )}
      </div>
      <div
        data-testid={`rules-outcome-${d.kind}`}
        className="mt-1.5 flex h-[18px] items-center gap-1.5 text-[10px] text-muted-foreground"
      >
        {active ? (
          <>
            <Badge variant={proxy ? "vpn" : "direct"} className="h-[18px] shrink-0 px-1.5 text-[10px] font-bold">
              {proxy ? c.t("split_route_vpn") : c.t("split_route_direct")}
            </Badge>
            <span className="truncate">
              {d.following
                ? c.t("split_auto_opposite")
                : proxy
                  ? c.t("split_always_vpn")
                  : c.t("split_always_direct")}
            </span>
          </>
        ) : (
          <span className="truncate">{inactive ? c.t("split_rules_inactive") : c.t("split_group_off")}</span>
        )}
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
