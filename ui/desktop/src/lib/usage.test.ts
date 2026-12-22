// SPDX-License-Identifier: MIT

import { describe, expect, it } from "vitest";
import { appDisplayName, appLabel } from "./app-names";
import { GRADE_BARS, isStable, qualityGrade } from "./quality";
import { calendarDays, niceByteMax, unidentifiedBytes } from "./usage";

describe("quality grading", () => {
  const q = (delay_ms: number, jitter_ms = 0, loss_pct = 0) => ({ delay_ms, jitter_ms, loss_pct });

  it("grades by delay, variation and failures", () => {
    expect(qualityGrade(q(80, 10))).toBe("excellent");
    expect(qualityGrade(q(200))).toBe("good");
    expect(qualityGrade(q(100, 120))).toBe("fair");
    expect(qualityGrade(q(100, 0, 30))).toBe("fair");
    expect(qualityGrade(q(900))).toBe("poor");
    expect(qualityGrade(q(20, 0, 60))).toBe("poor");
    expect(GRADE_BARS.excellent).toBe(4);
    expect(GRADE_BARS.poor).toBe(1);
  });

  it("calls a link stable only without failures or big variation", () => {
    expect(isStable(q(80, 10))).toBe(true);
    expect(isStable(q(80, 50))).toBe(false);
    expect(isStable(q(80, 0, 10))).toBe(false);
  });
});

describe("app names", () => {
  it("uses friendly names and tidies unknown file names", () => {
    expect(appDisplayName("chrome.exe")).toBe("Chrome");
    expect(appDisplayName("my-sync_tool.exe")).toBe("My Sync Tool");
    expect(appDisplayName("daemon")).toBe("Daemon");
  });

  it("translates the two special keys", () => {
    const t = (k: string) => `<${k}>`;
    expect(appLabel("", t)).toBe("<app_unknown>");
    expect(appLabel("*other*", t)).toBe("<app_other>");
  });
});

describe("usage helpers", () => {
  it("lays out every UTC day, leaving missing ones empty", () => {
    const day = { date: "2026-03-01", up_bytes: 1, down_bytes: 2, duration_secs: 3 };
    const days = calendarDays([day], 3, new Date("2026-03-02T23:30:00Z"));
    expect(days.map((d) => d.date)).toEqual(["2026-02-28", "2026-03-01", "2026-03-02"]);
    expect(days.map((d) => d.usage)).toEqual([null, day, null]);
  });

  it("never reports negative unidentified bytes", () => {
    const paths = { tunnel_up: 5, tunnel_down: 5, direct_up: 1, direct_down: 1 };
    expect(unidentifiedBytes(20, paths)).toBe(8);
    expect(unidentifiedBytes(3, paths)).toBe(0);
  });

  it("rounds the axis up to a clean value", () => {
    expect(niceByteMax(1.3 * 1024 ** 3)).toBe(2 * 1024 ** 3);
    expect(niceByteMax(0)).toBe(1024);
  });
});
