// SPDX-License-Identifier: MIT

import { describe, expect, it } from "vitest";
import type { SplitTunnel } from "./ipc-types";
import { effectiveGroupTarget, followedTarget, groupConfig, withAppRoutes, withGroup } from "./split-helpers";

const base: SplitTunnel = { mode: "Exclude", apps: [], ips: [], domains: [], geoip: [], geosite: [] };

describe("rule groups", () => {
  it("follows the mode by default and keeps the wire clean", () => {
    expect(followedTarget("Exclude")).toBe("Direct");
    expect(followedTarget("Include")).toBe("Proxy");
    expect(effectiveGroupTarget(base, "domains")).toBe("Direct");
    expect(groupConfig(base, "geo")).toEqual({ enabled: true, target: null });
  });

  it("pins, disables and restores defaults without leaving rule_groups behind", () => {
    const pinned = withGroup(base, "ips", { target: "Proxy" });
    expect(effectiveGroupTarget(pinned, "ips")).toBe("Proxy");
    expect(effectiveGroupTarget({ ...pinned, mode: "Include" }, "ips")).toBe("Proxy");
    const off = withGroup(pinned, "ips", { enabled: false });
    expect(groupConfig(off, "ips")).toEqual({ enabled: false, target: "Proxy" });
    const reset = withGroup(withGroup(off, "ips", { enabled: true }), "ips", { target: null });
    expect(reset.rule_groups).toBeUndefined();
  });

  it("excludes disabled app routes from the legacy apps projection", () => {
    const out = withAppRoutes(base, [
      { matcher: { Name: "a.exe" }, target: "Direct" },
      { matcher: { Name: "b.exe" }, target: "Direct", enabled: false },
    ]);
    expect(out.apps).toEqual([{ Name: "a.exe" }]);
    expect(out.app_routes).toHaveLength(2);
  });
});
