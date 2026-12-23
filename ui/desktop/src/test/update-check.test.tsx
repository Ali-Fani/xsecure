// SPDX-License-Identifier: MIT

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";
import App from "@/App";
import { ipc } from "@/lib/ipc";
import type { UpdateInfo } from "@/lib/ipc-types";
import { DEFAULT_UI_SETTINGS, mockBackend } from "@/lib/ipc-mock";

const HOUR = 60 * 60_000;

function info(extra: Partial<UpdateInfo>): UpdateInfo {
  return {
    available: false,
    current_version: "0.2.0-alpha.2",
    latest_version: null,
    channel: "beta",
    is_portable: false,
    ...extra,
  };
}

const advance = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));

/** Renders and lets the saved settings load, which is when the timers start. */
async function start() {
  render(<App />);
  await advance(100);
}

describe("background update check", () => {
  beforeEach(() => {
    window.localStorage.clear();
    vi.useFakeTimers();
    mockBackend.uiSettings = { ...DEFAULT_UI_SETTINGS };
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    mockBackend.uiSettings = { ...DEFAULT_UI_SETTINGS };
  });

  it("checks after start, announces an update, then waits a day", async () => {
    const check = vi
      .spyOn(ipc, "checkUpdates")
      .mockResolvedValue(info({ available: true, latest_version: "0.2.0-alpha.3" }));
    await start();
    await advance(5_000);
    expect(check).not.toHaveBeenCalled();
    await advance(6_000);
    expect(check).toHaveBeenCalledTimes(1);
    expect(check).toHaveBeenCalledWith("beta");
    expect(screen.getByText("Update available: 0.2.0-alpha.3")).toBeInTheDocument();
    await advance(20 * HOUR);
    expect(check).toHaveBeenCalledTimes(1);
    await advance(5 * HOUR);
    expect(check).toHaveBeenCalledTimes(2);
  });

  it("never checks when the setting is off", async () => {
    mockBackend.uiSettings = { ...DEFAULT_UI_SETTINGS, auto_check_updates: false };
    const check = vi.spyOn(ipc, "checkUpdates");
    await start();
    await advance(25 * HOUR);
    expect(check).not.toHaveBeenCalled();
  });

  it("stays quiet on failure and retries", async () => {
    const check = vi.spyOn(ipc, "checkUpdates").mockResolvedValue(info({ error: "offline" }));
    await start();
    await advance(11_000);
    expect(check).toHaveBeenCalledTimes(1);
    expect(screen.queryByText(/offline/)).toBeNull();
    await advance(HOUR / 2);
    expect(check).toHaveBeenCalledTimes(2);
  });

  it("reports a failed manual check instead of claiming to be up to date", async () => {
    vi.spyOn(ipc, "checkUpdates").mockResolvedValue(info({ error: "offline" }));
    await start();
    fireEvent.click(screen.getByTestId("nav-settings"));
    fireEvent.mouseDown(screen.getByTestId("settings-tab-general"));
    fireEvent.click(screen.getByText("Check now"));
    await advance(500);
    expect(screen.getByText("Update check failed: offline")).toBeInTheDocument();
    expect(screen.queryByText(/up to date/)).toBeNull();
  });
});
