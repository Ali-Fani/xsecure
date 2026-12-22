// SPDX-License-Identifier: MIT

import { createContext, useContext } from "react";
import type { RouteTarget, SplitMode } from "@/lib/ipc";
import type { NamedGroup } from "@/lib/ipc-types";
import type { GroupKey } from "@/lib/split-helpers";
import type { Rate } from "./layout";

export type InspectorSection = "domains" | "ips" | "geo" | "tester" | `group:${string}`;
/** A section that has an add field. */
export type AddSection = "domains" | "ips" | `group:${string}`;

export interface SplitCanvasCtx {
  isRtl: boolean;
  running: boolean;
  liveTraffic: boolean;
  systemTarget: RouteTarget;
  mode: SplitMode;
  connectionCounts: Record<string, number>;
  rates: Record<string, Rate>;
  highlightId: string | null;
  highlightTarget: RouteTarget | null;
  searchQuery: string;
  setSystemTarget: (t: RouteTarget) => void;
  flipRoute: (key: string) => void;
  setGroupTarget: (key: GroupKey, t: RouteTarget) => void;
  setGroupEnabled: (key: GroupKey, on: boolean) => void;
  setRouteEnabled: (keys: string[], on: boolean) => void;
  setRulesEnabled: (on: boolean) => void;
  setRouteTarget: (keys: string[], t: RouteTarget) => void;
  removeApps: (keys: string[]) => void;
  toggleExact: (key: string) => void;
  openInspector: (s: InspectorSection) => void;
  /** Opens a rule section with its add field focused. */
  addRule: (s: AddSection) => void;
  updateNamedGroup: (id: string, patch: Partial<NamedGroup>) => void;
  t: (key: string) => string;
}

export const SplitCtx = createContext<SplitCanvasCtx | null>(null);

export function useSplitCtx(): SplitCanvasCtx {
  const v = useContext(SplitCtx);
  if (!v) throw new Error("SplitCtx missing");
  return v;
}
