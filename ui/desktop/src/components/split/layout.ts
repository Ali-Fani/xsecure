// SPDX-License-Identifier: MIT

export interface XY {
  x: number;
  y: number;
}
export type Positions = Record<string, XY>;

export const SYSTEM_ID = "__system__";
export const SINK_PROXY = "sink:proxy";
export const SINK_DIRECT = "sink:direct";
export const RULE_DOMAINS = "rules:domains";
export const RULE_IPS = "rules:ips";
export const RULE_GEO = "rules:geo";
export const RULE_IDS = [RULE_DOMAINS, RULE_IPS, RULE_GEO];
export const appNodeId = (key: string) => `app:${key}`;
export const groupNodeId = (id: string) => `group:${id}`;

const COL_GAP = 520;
const ROW_H = 110;
const SLOT_TOLERANCE = 40;

export const layoutStorageKey = (profileId: string) => `xsecure:split-layout:v2:${profileId}`;

/** Fixed (non-app) node ids in source-column order. */
const SOURCE_FIXED = [SYSTEM_ID, ...RULE_IDS];

function columnX(isRtl: boolean) {
  // Sources on the left in LTR, on the right in RTL; sinks opposite.
  return isRtl ? { source: COL_GAP, sink: 0 } : { source: 0, sink: COL_GAP };
}

/** Slot position for the i-th source-column entry. */
export function sourceSlot(index: number, isRtl: boolean): XY {
  return { x: columnX(isRtl).source, y: index * ROW_H };
}

/** Full auto-layout for every node id. */
export function computeAutoLayout(appKeys: string[], isRtl: boolean, groupIds: string[] = []): Positions {
  const out: Positions = {};
  const sources = [...SOURCE_FIXED, ...groupIds.map(groupNodeId), ...appKeys.map(appNodeId)];
  sources.forEach((id, i) => {
    out[id] = sourceSlot(i, isRtl);
  });
  const midY = Math.max(0, ((sources.length - 1) * ROW_H) / 2);
  const sinkX = columnX(isRtl).sink;
  // The VPN output also shows its path and addresses, so it needs the taller half.
  out[SINK_PROXY] = { x: sinkX, y: midY - 130 };
  out[SINK_DIRECT] = { x: sinkX, y: midY + 90 };
  return out;
}

export function loadLayout(profileId: string): Positions {
  try {
    const raw = window.localStorage.getItem(layoutStorageKey(profileId));
    if (!raw) return {};
    const parsed = JSON.parse(raw) as Positions;
    const out: Positions = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (v && Number.isFinite(v.x) && Number.isFinite(v.y)) out[k] = { x: v.x, y: v.y };
    }
    return out;
  } catch {
    return {};
  }
}

export function saveLayout(profileId: string, positions: Positions) {
  try {
    window.localStorage.setItem(layoutStorageKey(profileId), JSON.stringify(positions));
  } catch {
    /* storage unavailable: layout simply isn't persisted */
  }
}

export function clearLayout(profileId: string) {
  try {
    window.localStorage.removeItem(layoutStorageKey(profileId));
  } catch {
    /* ignore */
  }
}

/**
 * Resolve final positions: saved positions win; nodes without one get the next
 * free source-column slot (or the auto position for sinks / fixed nodes) so they
 * never collide with user-arranged nodes.
 */
export function resolvePositions(
  nodeIds: string[],
  appKeys: string[],
  saved: Positions,
  isRtl: boolean
): Positions {
  const groupIds = nodeIds.filter((id) => id.startsWith("group:")).map((id) => id.slice(6));
  const auto = computeAutoLayout(appKeys, isRtl, groupIds);
  const out: Positions = {};
  const occupied: XY[] = [];
  for (const id of nodeIds) {
    if (saved[id]) {
      out[id] = saved[id];
      occupied.push(saved[id]);
    }
  }
  let slot = 0;
  const free = (p: XY) =>
    !occupied.some((o) => Math.abs(o.x - p.x) < SLOT_TOLERANCE && Math.abs(o.y - p.y) < SLOT_TOLERANCE);
  const covered = (p: XY) =>
    occupied.some((o) => Math.abs(o.x - p.x) < 260 && Math.abs(o.y - p.y) < ROW_H - 10);
  for (const id of nodeIds) {
    if (out[id]) continue;
    const group = id.startsWith("group:");
    if (group || id.startsWith("app:") || id === SYSTEM_ID || id.startsWith("rules:")) {
      let p = sourceSlot(slot, isRtl);
      // A new group must not land on a box that was dragged between two slots.
      while (group ? covered(p) : !free(p)) {
        slot += 1;
        p = sourceSlot(slot, isRtl);
      }
      slot += 1;
      out[id] = p;
      occupied.push(p);
    } else {
      out[id] = auto[id] ?? { x: 0, y: 0 };
      occupied.push(out[id]);
    }
  }
  return out;
}

/** Mirror one point across the column axis (self-inverse: canonical <-> RTL display). */
export function mirrorXY(p: XY): XY {
  return { x: COL_GAP - p.x, y: p.y };
}

/** Mirror x-coordinates horizontally (used when the language direction flips). */
export function mirrorPositions(positions: Positions): Positions {
  const out: Positions = {};
  for (const [k, v] of Object.entries(positions)) out[k] = { x: COL_GAP - v.x, y: v.y };
  return out;
}

/** Map a route-tester result onto the canvas node that most likely produced it. */
export function matchedNodeId(rule: string | null | undefined, appKeys: string[]): string {
  if (!rule) return SYSTEM_ID;
  const r = rule.trim().toLowerCase();
  const app = appKeys.find((k) => r === k || r.includes(k));
  if (app) return appNodeId(app);
  if (r.startsWith("geoip") || r.startsWith("geosite") || r === "private") return RULE_GEO;
  if (/^[0-9a-f:.]+(\/\d+)?$/.test(r) || r.startsWith("ip")) return RULE_IPS;
  if (/^(exact|suffix|keyword|regex|domain)/.test(r)) return RULE_DOMAINS;
  return SYSTEM_ID;
}

/** Case-insensitive app counts keyed by `matcherKey` from connections' process names. */
export function countConnectionsByProcess(
  connections: Array<{ process: string }>
): Record<string, number> {
  const out: Record<string, number> = {};
  for (const c of connections) {
    const base = (c.process.split(/[\\/]/).pop() ?? "").toLowerCase();
    if (!base) continue;
    out[base] = (out[base] ?? 0) + 1;
  }
  return out;
}

export interface Rate {
  up: number;
  down: number;
}
export type ConnTotals = Map<string, { up: number; down: number }>;

/**
 * Turn cumulative per-connection byte counters into bytes/sec per app key.
 * Connections whose process is not a configured app count towards `__system__`.
 * A connection seen for the first time contributes nothing (no baseline yet).
 */
export function computeRates(
  prev: ConnTotals,
  conns: Array<{ id: string; process: string; upload: number; download: number }>,
  dtSec: number,
  appKeys: string[]
): { rates: Record<string, Rate>; next: ConnTotals } {
  const known = new Set(appKeys);
  const rates: Record<string, Rate> = {};
  const next: ConnTotals = new Map();
  const dt = Math.max(dtSec, 0.001);
  for (const c of conns) {
    next.set(c.id, { up: c.upload, down: c.download });
    const before = prev.get(c.id);
    if (!before) continue;
    const base = (c.process.split(/[\\/]/).pop() ?? "").toLowerCase();
    const key = known.has(base) ? base : SYSTEM_ID;
    const r = (rates[key] ??= { up: 0, down: 0 });
    r.up += Math.max(0, c.upload - before.up) / dt;
    r.down += Math.max(0, c.download - before.down) / dt;
  }
  return { rates, next };
}
