// SPDX-License-Identifier: MIT

import { beforeEach, describe, expect, it } from "vitest";
import {
  RULE_DOMAINS,
  RULE_GEO,
  RULE_IPS,
  SINK_DIRECT,
  SINK_PROXY,
  SYSTEM_ID,
  appNodeId,
  computeAutoLayout,
  computeRates,
  countConnectionsByProcess,
  loadLayout,
  matchedNodeId,
  mirrorPositions,
  mirrorXY,
  resolvePositions,
  saveLayout,
} from "./layout";

describe("split layout", () => {
  beforeEach(() => window.localStorage.clear());

  it("places sources and sinks in opposite columns, flipped for RTL", () => {
    const ltr = computeAutoLayout(["a.exe"], false);
    const rtl = computeAutoLayout(["a.exe"], true);
    expect(ltr[SYSTEM_ID].x).toBeLessThan(ltr[SINK_PROXY].x);
    expect(rtl[SYSTEM_ID].x).toBeGreaterThan(rtl[SINK_PROXY].x);
    expect(ltr[SINK_PROXY].y).toBeLessThan(ltr[SINK_DIRECT].y);
  });

  it("persists per-profile layouts and ignores corrupt data", () => {
    saveLayout("p1", { [SYSTEM_ID]: { x: 5, y: 6 } });
    expect(loadLayout("p1")[SYSTEM_ID]).toEqual({ x: 5, y: 6 });
    expect(loadLayout("p2")).toEqual({});
    window.localStorage.setItem("xsecure:split-layout:v2:bad", "{nope");
    expect(loadLayout("bad")).toEqual({});
  });

  it("puts new nodes in the next free slot without colliding", () => {
    const ids = [SYSTEM_ID, RULE_DOMAINS, appNodeId("a.exe")];
    const saved = { [SYSTEM_ID]: { x: 0, y: 0 } };
    const out = resolvePositions(ids, ["a.exe"], saved, false);
    expect(out[SYSTEM_ID]).toEqual({ x: 0, y: 0 });
    expect(out[RULE_DOMAINS]).not.toEqual(out[SYSTEM_ID]);
    expect(out[appNodeId("a.exe")]).not.toEqual(out[RULE_DOMAINS]);
  });

  it("mirrors x coordinates", () => {
    const m = mirrorPositions({ a: { x: 0, y: 3 } });
    expect(m.a.y).toBe(3);
    expect(m.a.x).toBeGreaterThan(0);
  });

  it("mirrors a point back to itself (canonical frame round-trips in RTL)", () => {
    const p = { x: 123, y: 45 };
    expect(mirrorXY(mirrorXY(p))).toEqual(p);
    const ltr = computeAutoLayout(["a.exe"], false);
    const rtl = computeAutoLayout(["a.exe"], true);
    expect(mirrorXY(ltr[SYSTEM_ID])).toEqual(rtl[SYSTEM_ID]);
    expect(mirrorXY(ltr[SINK_PROXY]).x).toBe(rtl[SINK_PROXY].x);
  });

  it("maps tester rules to nodes", () => {
    expect(matchedNodeId(null, [])).toBe(SYSTEM_ID);
    expect(matchedNodeId("suffix:ir", [])).toBe(RULE_DOMAINS);
    expect(matchedNodeId("192.168.0.0/16", [])).toBe(RULE_IPS);
    expect(matchedNodeId("geoip:private", [])).toBe(RULE_GEO);
    expect(matchedNodeId("chrome.exe", ["chrome.exe"])).toBe(appNodeId("chrome.exe"));
  });

  it("counts connections by process base name", () => {
    expect(
      countConnectionsByProcess([{ process: "C:\\x\\Chrome.exe" }, { process: "chrome.exe" }, { process: "" }])
    ).toEqual({ "chrome.exe": 2 });
  });
});

describe("computeRates", () => {
  it("derives per-app and system rates from counter deltas", () => {
    const conns1 = [
      { id: "1", process: "chrome.exe", upload: 100, download: 1000 },
      { id: "2", process: "other.exe", upload: 0, download: 0 },
    ];
    const first = computeRates(new Map(), conns1, 1, ["chrome.exe"]);
    expect(first.rates).toEqual({});
    const conns2 = [
      { id: "1", process: "C:\\x\\Chrome.exe", upload: 300, download: 3000 },
      { id: "2", process: "other.exe", upload: 50, download: 0 },
      { id: "3", process: "new.exe", upload: 9, download: 9 },
    ];
    const { rates } = computeRates(first.next, conns2, 2, ["chrome.exe"]);
    expect(rates["chrome.exe"]).toEqual({ up: 100, down: 1000 });
    expect(rates[SYSTEM_ID]).toEqual({ up: 25, down: 0 });
  });
});
