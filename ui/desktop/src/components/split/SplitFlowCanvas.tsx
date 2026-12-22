// SPDX-License-Identifier: MIT

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Background,
  BackgroundVariant,
  Controls,
  MiniMap,
  Panel,
  ReactFlow,
  ReactFlowProvider,
  applyNodeChanges,
  useReactFlow,
  type Connection,
  type Edge,
  type EdgeChange,
  type Node,
  type NodeChange,
} from "@xyflow/react";
import { useI18n } from "@/i18n";
import { useTheme } from "@/lib/theme";
import { Button } from "@/components/ui/button";
import type {
  AppRoute,
  ConnectionInfo,
  RouteMatchResult,
  RouteTarget,
  RunningAppInfo,
  SplitMode,
  SplitTunnel,
} from "@/lib/ipc";
import type { NamedGroup } from "@/lib/ipc-types";
import { groupRuleCount, groupsOf } from "@/lib/groups";
import {
  effectiveGroupTarget,
  extractBaseName,
  formatDomainPreview,
  groupConfig,
  isExactPathMatcher,
  matcherKey,
  matcherValue,
  type GroupKey,
} from "@/lib/split-helpers";
import { SplitCtx, type AddSection, type InspectorSection, type SplitCanvasCtx } from "./context";
import {
  RULE_DOMAINS,
  RULE_GEO,
  RULE_IPS,
  SINK_DIRECT,
  SINK_PROXY,
  SYSTEM_ID,
  appNodeId,
  clearLayout,
  computeAutoLayout,
  countConnectionsByProcess,
  groupNodeId,
  loadLayout,
  matchedNodeId,
  mirrorXY,
  resolvePositions,
  saveLayout,
  type Positions,
  type Rate,
  type XY,
} from "./layout";
import { SystemNode } from "./nodes/SystemNode";
import { AppRuleNode, type AppNodeData } from "./nodes/AppRuleNode";
import { RuleGroupNode, type RuleGroupData } from "./nodes/RuleGroupNode";
import { TargetSinkNode, type SinkData } from "./nodes/TargetSinkNode";
import { NamedGroupNode, type NamedGroupData } from "./nodes/NamedGroupNode";
import { TrafficEdge, type TrafficEdgeData } from "./edges/TrafficEdge";

const nodeTypes = {
  system: SystemNode,
  appRule: AppRuleNode,
  ruleGroup: RuleGroupNode,
  namedGroup: NamedGroupNode,
  sink: TargetSinkNode,
};
const edgeTypes = { traffic: TrafficEdge };

/** Rule boxes and named groups: their wires are rewired, never deleted. */
const isBoxKey = (id: string | null | undefined) => !!id && (id.startsWith("rules:") || id.startsWith("group:"));

export interface SplitFlowCanvasProps {
  profileId: string;
  split: SplitTunnel;
  appRoutes: AppRoute[];
  mode: SplitMode;
  systemTarget: RouteTarget;
  running: boolean;
  serverName?: string;
  engine?: string | null;
  delayMs?: number | null;
  connections: ConnectionInfo[];
  rates: Record<string, Rate>;
  knownApps: RunningAppInfo[];
  liveTraffic: boolean;
  showMiniMap: boolean;
  searchQuery: string;
  testResult: RouteMatchResult | null;
  layoutNonce: number;
  onSetSystemTarget: (t: RouteTarget) => void;
  onSetRouteTarget: (keys: string[], t: RouteTarget) => void;
  onFlipRoute: (key: string) => void;
  onSetGroupTarget: (key: GroupKey, t: RouteTarget) => void;
  onSetGroupEnabled: (key: GroupKey, on: boolean) => void;
  onSetRouteEnabled: (keys: string[], on: boolean) => void;
  onSetRulesEnabled: (on: boolean) => void;
  onRemoveApps: (keys: string[]) => void;
  onToggleExact: (key: string) => void;
  onOpenInspector: (s: InspectorSection) => void;
  onAddRule: (s: AddSection) => void;
  onUpdateNamedGroup: (id: string, patch: Partial<NamedGroup>) => void;
}

function Inner(p: SplitFlowCanvasProps) {
  const { t, isRtl } = useI18n();
  const { resolved } = useTheme();
  const rf = useReactFlow();
  const groupInfo = (key: GroupKey) => {
    const cfg = groupConfig(p.split, key);
    return { ...cfg, effective: effectiveGroupTarget(p.split, key), following: cfg.target === null };
  };
  const rulesInactive = p.mode === "Off";
  const appKeys = useMemo(() => p.appRoutes.map((r) => matcherKey(r.matcher)), [p.appRoutes]);
  const connectionCounts = useMemo(() => countConnectionsByProcess(p.connections), [p.connections]);

  const iconByKey = useMemo(() => {
    const m: Record<string, string> = {};
    for (const a of p.knownApps) if (a.icon_base64) m[extractBaseName(a.name).toLowerCase()] = a.icon_base64;
    return m;
  }, [p.knownApps]);

  const namedGroups = groupsOf(p.split);
  const testedGroup = p.testResult?.group
    ? namedGroups
        .filter((g) => g.name === p.testResult!.group)
        .sort((a, b) => Number(b.enabled !== false) - Number(a.enabled !== false))[0]
    : undefined;
  const highlightId = testedGroup
    ? groupNodeId(testedGroup.id)
    : p.testResult
      ? matchedNodeId(p.testResult.rule, appKeys)
      : null;
  const highlightTarget: RouteTarget | null = p.testResult
    ? p.testResult.outbound === "proxy"
      ? "Proxy"
      : "Direct"
    : null;

  const sinkRates = useMemo(() => {
    const out: Record<RouteTarget, number> = { Proxy: 0, Direct: 0 };
    const add = (target: RouteTarget, r?: Rate) => {
      if (r) out[target] += r.up + r.down;
    };
    add(p.systemTarget, p.rates[SYSTEM_ID]);
    for (const r of p.appRoutes) add(r.target, p.rates[matcherKey(r.matcher)]);
    return out;
  }, [p.rates, p.appRoutes, p.systemTarget]);

  // ---- Nodes -------------------------------------------------------------
  const toDisplay = useCallback((pos: XY) => (isRtl ? mirrorXY(pos) : pos), [isRtl]);
  const [nodes, setNodes] = useState<Node[]>([]);
  const posRef = useRef<Positions>({});
  const lastProfile = useRef<string | null>(null);

  const lastGroupIds = useRef<string[]>([]);
  const fitTimer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(fitTimer.current), []);

  useEffect(() => {
    const groupIds = groupsOf(p.split).map((g) => g.id);
    if (lastProfile.current !== p.profileId) {
      lastProfile.current = p.profileId;
      posRef.current = loadLayout(p.profileId);
    } else if (groupIds.join() !== lastGroupIds.current.join()) {
      // With no arrangement of the user's own, reflow so groups sit above the apps.
      if (!Object.keys(loadLayout(p.profileId)).length) posRef.current = {};
      // A new box may be out of view. This moves the viewport only.
      if (groupIds.some((id) => !lastGroupIds.current.includes(id))) {
        window.clearTimeout(fitTimer.current);
        fitTimer.current = window.setTimeout(() => void rf.fitView({ padding: 0.2, duration: 200 }), 60);
      }
    }
    lastGroupIds.current = groupIds;

    const preview = <T,>(arr: T[]) => arr.slice(0, 2);
    const defs: Array<{ id: string; type: string; data: Record<string, unknown>; extra?: Partial<Node> }> = [
      { id: SYSTEM_ID, type: "system", data: {}, extra: { deletable: false } },
      {
        id: RULE_DOMAINS,
        type: "ruleGroup",
        data: {
          nodeId: RULE_DOMAINS,
          kind: "domains",
          enabled: groupInfo("domains").enabled,
          target: groupInfo("domains").effective,
          following: groupInfo("domains").following,
          count: p.split.domains.length,
          preview: preview(p.split.domains).map((d) => ({
            text: formatDomainPreview(d, t),
            ltr: "Exact" in d || "Suffix" in d,
          })),
        } satisfies RuleGroupData,
        extra: { deletable: false },
      },
      {
        id: RULE_IPS,
        type: "ruleGroup",
        data: {
          nodeId: RULE_IPS,
          kind: "ips",
          enabled: groupInfo("ips").enabled,
          target: groupInfo("ips").effective,
          following: groupInfo("ips").following,
          count: p.split.ips.length,
          preview: preview(p.split.ips).map((text) => ({ text, ltr: true })),
        } satisfies RuleGroupData,
        extra: { deletable: false },
      },
      {
        id: RULE_GEO,
        type: "ruleGroup",
        data: {
          nodeId: RULE_GEO,
          kind: "geo",
          enabled: groupInfo("geo").enabled,
          target: groupInfo("geo").effective,
          following: groupInfo("geo").following,
          count: p.split.geoip.length + p.split.geosite.length,
          preview: preview([
            ...p.split.geoip.map((g) => `geoip:${g}`),
            ...p.split.geosite.map((g) => `geosite:${g}`),
          ]).map((text) => ({ text, ltr: true })),
        } satisfies RuleGroupData,
        extra: { deletable: false },
      },
      ...groupsOf(p.split).map((g) => ({
        id: groupNodeId(g.id),
        type: "namedGroup",
        data: {
          groupId: g.id,
          name: g.name,
          enabled: g.enabled !== false,
          target: g.target,
          count: groupRuleCount(g),
          preview: preview([
            ...g.domains.map((d) => ({ text: formatDomainPreview(d, t), ltr: "Exact" in d || "Suffix" in d })),
            ...g.ips.map((text) => ({ text, ltr: true })),
          ]),
        } satisfies NamedGroupData,
        extra: { deletable: false },
      })),
      ...p.appRoutes.map((r) => {
        const key = matcherKey(r.matcher);
        return {
          id: appNodeId(key),
          type: "appRule",
          data: {
            appKey: key,
            baseName: extractBaseName(matcherValue(r.matcher)),
            exact: isExactPathMatcher(r.matcher),
            target: r.target,
            iconBase64: iconByKey[key],
            enabled: r.enabled !== false,
          } satisfies AppNodeData,
        };
      }),
      {
        id: SINK_PROXY,
        type: "sink",
        data: {
          kind: "proxy",
          serverName: p.serverName,
          engine: p.engine,
          running: p.running,
          delayMs: p.delayMs,
          rate: sinkRates.Proxy,
        } satisfies SinkData,
        extra: { deletable: false },
      },
      {
        id: SINK_DIRECT,
        type: "sink",
        data: {
          kind: "direct",
          ruleCount:
            p.split.domains.length +
            p.split.ips.length +
            p.split.geoip.length +
            p.split.geosite.length +
            groupsOf(p.split).reduce((n, g) => n + groupRuleCount(g), 0),
          rate: sinkRates.Direct,
        } satisfies SinkData,
        extra: { deletable: false },
      },
    ];
    // posRef holds canonical (left-to-right) coordinates; RTL only mirrors what is displayed.
    const resolved = resolvePositions(defs.map((d) => d.id), appKeys, posRef.current, false);
    posRef.current = { ...posRef.current, ...resolved };
    setNodes((prev) => {
      const sel = new Set(prev.filter((n) => n.selected).map((n) => n.id));
      return defs.map((d) => ({
        id: d.id,
        type: d.type,
        data: d.data,
        position: toDisplay(resolved[d.id]),
        selected: sel.has(d.id),
        ...d.extra,
      }));
    });
  }, [p.profileId, p.split, p.mode, p.appRoutes, p.serverName, p.engine, p.running, p.delayMs, isRtl, appKeys, iconByKey, sinkRates, t]);

  const onNodesChange = useCallback((changes: NodeChange[]) => {
    setNodes((prev) => applyNodeChanges(changes, prev));
  }, []);

  const persist = useCallback(
    (current: Node[]) => {
      const next: Positions = { ...posRef.current };
      for (const n of current) next[n.id] = toDisplay({ x: n.position.x, y: n.position.y }); // mirror is self-inverse
      posRef.current = next;
      saveLayout(p.profileId, next);
    },
    [p.profileId, toDisplay]
  );

  // Auto-layout button
  const lastNonce = useRef(p.layoutNonce);
  useEffect(() => {
    if (lastNonce.current === p.layoutNonce) return;
    lastNonce.current = p.layoutNonce;
    clearLayout(p.profileId);
    const auto = computeAutoLayout(appKeys, false, groupsOf(p.split).map((g) => g.id));
    posRef.current = auto;
    setNodes((prev) => prev.map((n) => ({ ...n, position: auto[n.id] ? toDisplay(auto[n.id]) : n.position })));
    saveLayout(p.profileId, auto);
    window.setTimeout(() => void rf.fitView({ padding: 0.2, duration: 200 }), 30);
  }, [p.layoutNonce, p.profileId, p.split, appKeys, toDisplay, rf]);

  // ---- Edges -------------------------------------------------------------
  const [selectedEdges, setSelectedEdges] = useState<Set<string>>(new Set());
  const edges = useMemo<Edge[]>(() => {
    const mk = (
      id: string,
      source: string,
      target: RouteTarget,
      sourceKey: string | null,
      editable: boolean,
      active = false,
      linked = false,
      disabled = false
    ): Edge => ({
      id,
      source,
      sourceHandle: "out",
      target: target === "Proxy" ? SINK_PROXY : SINK_DIRECT,
      targetHandle: "in",
      type: "traffic",
      selected: selectedEdges.has(id),
      deletable: editable && sourceKey !== SYSTEM_ID && !isBoxKey(sourceKey),
      reconnectable: editable,
      data: { target, sourceKey, active, linked, disabled } satisfies TrafficEdgeData,
    });
    return [
      mk(`e:${SYSTEM_ID}`, SYSTEM_ID, p.systemTarget, SYSTEM_ID, !rulesInactive, false, false),
      ...(["domains", "ips", "geo"] as GroupKey[]).map((k) => {
        const id = k === "domains" ? RULE_DOMAINS : k === "ips" ? RULE_IPS : RULE_GEO;
        const g = groupInfo(k);
        return mk(`e:${id}`, id, g.effective, id, true, false, g.following, !g.enabled || rulesInactive);
      }),
      ...groupsOf(p.split).map((g) => {
        const id = groupNodeId(g.id);
        return mk(`e:${id}`, id, g.target, id, true, false, false, g.enabled === false || rulesInactive);
      }),
      ...p.appRoutes.map((r) => {
        const key = matcherKey(r.matcher);
        return mk(
          `e:${appNodeId(key)}`,
          appNodeId(key),
          r.target,
          key,
          true,
          (connectionCounts[key] ?? 0) > 0,
          false,
          r.enabled === false
        );
      }),
    ];
  }, [p.appRoutes, p.split, p.systemTarget, rulesInactive, selectedEdges, connectionCounts]);

  const onEdgesChange = useCallback((changes: EdgeChange[]) => {
    setSelectedEdges((prev) => {
      const next = new Set(prev);
      for (const c of changes) {
        if (c.type === "select") {
          if (c.selected) next.add(c.id);
          else next.delete(c.id);
        }
      }
      return next;
    });
  }, []);

  const applyTarget = useCallback(
    (sourceId: string, sinkId: string) => {
      const target: RouteTarget = sinkId === SINK_PROXY ? "Proxy" : "Direct";
      if (sourceId === SYSTEM_ID) p.onSetSystemTarget(target);
      else if (sourceId.startsWith("rules:")) p.onSetGroupTarget(sourceId.slice(6) as GroupKey, target);
      else if (sourceId.startsWith("group:")) p.onUpdateNamedGroup(sourceId.slice(6), { target });
      else if (sourceId.startsWith("app:")) p.onSetRouteTarget([sourceId.slice(4)], target);
    },
    [p]
  );

  const onConnect = useCallback(
    (c: Connection) => c.source && c.target && applyTarget(c.source, c.target),
    [applyTarget]
  );
  const onReconnect = useCallback(
    (_old: Edge, c: Connection) => c.source && c.target && applyTarget(c.source, c.target),
    [applyTarget]
  );
  const isValidConnection = useCallback(
    (c: Connection | Edge) =>
      (c.source === SYSTEM_ID || c.source.startsWith("app:") || isBoxKey(c.source)) &&
      (c.target === SINK_PROXY || c.target === SINK_DIRECT),
    []
  );

  const onNodesDelete = useCallback(
    (deleted: Node[]) => {
      const keys = deleted.filter((n) => n.id.startsWith("app:")).map((n) => n.id.slice(4));
      if (keys.length) p.onRemoveApps(keys);
    },
    [p]
  );
  const onEdgesDelete = useCallback(
    (deleted: Edge[]) => {
      const keys = deleted
        .map((e) => (e.data as TrafficEdgeData | undefined)?.sourceKey)
        .filter((k): k is string => !!k && k !== SYSTEM_ID && !isBoxKey(k));
      if (keys.length) p.onRemoveApps(keys);
    },
    [p]
  );

  const selectedApps = nodes.filter((n) => n.selected && n.id.startsWith("app:")).map((n) => n.id.slice(4));

  const ctx: SplitCanvasCtx = {
    isRtl,
    running: p.running,
    liveTraffic: p.liveTraffic,
    systemTarget: p.systemTarget,
    mode: p.mode,
    connectionCounts,
    rates: p.rates,
    highlightId,
    highlightTarget,
    searchQuery: p.searchQuery,
    setSystemTarget: p.onSetSystemTarget,
    flipRoute: p.onFlipRoute,
    setGroupTarget: p.onSetGroupTarget,
    setGroupEnabled: p.onSetGroupEnabled,
    setRouteEnabled: p.onSetRouteEnabled,
    setRulesEnabled: p.onSetRulesEnabled,
    setRouteTarget: p.onSetRouteTarget,
    removeApps: p.onRemoveApps,
    toggleExact: p.onToggleExact,
    openInspector: p.onOpenInspector,
    addRule: p.onAddRule,
    updateNamedGroup: p.onUpdateNamedGroup,
    t,
  };

  return (
    <SplitCtx.Provider value={ctx}>
      <div
        dir="ltr"
        data-testid="split-canvas"
        className="@container h-full w-full"
        onKeyDown={(e) => {
          const el = e.target as HTMLElement;
          if (el.closest("input, textarea, select, [contenteditable]") || e.ctrlKey || e.metaKey || e.altKey) return;
          if (selectedApps.length === 0) return;
          const k = e.key.toLowerCase();
          if (k === "v") p.onSetRouteTarget(selectedApps, "Proxy");
          else if (k === "d") p.onSetRouteTarget(selectedApps, "Direct");
          else if (k === "e") {
            const allOn = p.appRoutes
              .filter((r) => selectedApps.includes(matcherKey(r.matcher)))
              .every((r) => r.enabled !== false);
            p.onSetRouteEnabled(selectedApps, !allOn);
          }
        }}
      >
        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={nodeTypes}
          edgeTypes={edgeTypes}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          onConnect={onConnect}
          onReconnect={onReconnect}
          onNodesDelete={onNodesDelete}
          onEdgesDelete={onEdgesDelete}
          onNodeDragStop={(_e, _n, all) => persist(all)}
          isValidConnection={isValidConnection}
          connectionRadius={48}
          reconnectRadius={24}
          connectionLineStyle={{ strokeWidth: 3, strokeDasharray: "6 4", stroke: "var(--primary)" }}
          colorMode={resolved === "dark" ? "dark" : "light"}
          selectionOnDrag
          panOnDrag={[1, 2]}
          multiSelectionKeyCode="Shift"
          fitView
          fitViewOptions={{ padding: 0.2 }}
          minZoom={0.2}
          maxZoom={2}
          proOptions={{ hideAttribution: true }}
        >
          <Background variant={BackgroundVariant.Dots} gap={20} size={1.2} />
          <Controls position={isRtl ? "bottom-right" : "bottom-left"} />
          {p.showMiniMap && <MiniMap pannable zoomable position={isRtl ? "bottom-left" : "bottom-right"} />}
          <Panel position={isRtl ? "top-left" : "top-right"}>
            <div
              dir={isRtl ? "rtl" : "ltr"}
              data-testid="split-legend"
              className="hidden rounded-lg border @[28rem]:block bg-card/90 px-2.5 py-1.5 text-[10px] text-muted-foreground shadow-sm"
            >
              <p>── {t("split_legend_pinned")}</p>
              <p>··· {t("split_legend_follows")}</p>
              <p>╌╌ {t("split_legend_off")}</p>
              <p className="mt-1 opacity-70">{t("split_legend_keys")}</p>
            </div>
          </Panel>
          {selectedApps.length >= 2 && (
            <Panel position="bottom-center">
              <div
                dir={isRtl ? "rtl" : "ltr"}
                data-testid="bulk-panel"
                className="flex items-center gap-2 rounded-xl border bg-card px-3 py-2 shadow-lg"
              >
                <span className="text-xs text-muted-foreground">{selectedApps.length}</span>
                <Button size="sm" variant="outline" onClick={() => p.onSetRouteTarget(selectedApps, "Proxy")}>
                  {t("split_bulk_vpn")}
                </Button>
                <Button size="sm" variant="outline" onClick={() => p.onSetRouteTarget(selectedApps, "Direct")}>
                  {t("split_bulk_direct")}
                </Button>
                <Button size="sm" variant="outline" onClick={() => p.onSetRouteEnabled(selectedApps, false)}>
                  {t("split_disable")}
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  className="text-destructive hover:text-destructive"
                  onClick={() => p.onRemoveApps(selectedApps)}
                >
                  {t("split_bulk_remove")}
                </Button>
              </div>
            </Panel>
          )}
        </ReactFlow>
      </div>
    </SplitCtx.Provider>
  );
}

export function SplitFlowCanvas(props: SplitFlowCanvasProps) {
  return (
    <ReactFlowProvider>
      <Inner {...props} />
    </ReactFlowProvider>
  );
}
