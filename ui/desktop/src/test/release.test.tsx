// SPDX-License-Identifier: MIT

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import App from "@/App";
import { ipc } from "@/lib/ipc";
import { DEFAULT_UI_SETTINGS, mockBackend } from "@/lib/ipc-mock";
import { releaseKind } from "@/lib/release";

const builtVersion = mockBackend.appVersion;

async function openSettings() {
  render(<App />);
  fireEvent.click(screen.getByTestId("nav-settings"));
  fireEvent.mouseDown(screen.getByTestId("settings-tab-general"));
  return screen.findByTestId("updates-build-badge");
}

describe("release kind of the installed build", () => {
  beforeEach(() => {
    window.localStorage.clear();
    mockBackend.uiSettings = { ...DEFAULT_UI_SETTINGS };
  });
  afterEach(() => {
    mockBackend.appVersion = builtVersion;
    mockBackend.uiSettings = { ...DEFAULT_UI_SETTINGS };
    vi.restoreAllMocks();
  });

  it("classifies pre-release labels", () => {
    expect(releaseKind("0.2.0-alpha.2")).toBe("alpha");
    expect(releaseKind("0.2.0-beta.1")).toBe("beta");
    expect(releaseKind("0.2.0-rc.1")).toBe("prerelease");
    expect(releaseKind("0.2.0")).toBe("stable");
    expect(releaseKind("0.2.0+build-7")).toBe("stable");
  });

  it("badges an alpha build as Alpha and records an explicit Stable choice", async () => {
    mockBackend.appVersion = "0.2.0-alpha.2";
    const badge = await openSettings();
    await waitFor(() => expect(badge).toHaveTextContent("Alpha"));
    expect(screen.getByTestId("app-version")).toHaveTextContent("Current version: 0.2.0-alpha.2");

    const toggle = screen.getByTestId("updates-beta-switch");
    await waitFor(() => expect(toggle).toHaveAttribute("aria-checked", "true"));
    expect(mockBackend.uiSettings.update_channel_chosen).toBe(false);
    fireEvent.click(toggle);

    await waitFor(() => expect(mockBackend.uiSettings.update_channel_chosen).toBe(true));
    expect(mockBackend.uiSettings.update_channel).toBe("stable");
    expect(toggle).toHaveAttribute("aria-checked", "false");
    expect(badge).toHaveTextContent("Alpha");
  });

  it("badges a stable build as Stable even with the Beta channel on", async () => {
    mockBackend.appVersion = "0.2.0";
    mockBackend.uiSettings = { ...DEFAULT_UI_SETTINGS, update_channel: "beta" };
    const badge = await openSettings();
    await waitFor(() => expect(badge).toHaveTextContent("Stable"));
    await waitFor(() =>
      expect(screen.getByTestId("updates-beta-switch")).toHaveAttribute("aria-checked", "true")
    );
  });

  it("keeps the current version visible when an update is available", async () => {
    mockBackend.appVersion = "0.2.0-alpha.2";
    await openSettings();
    fireEvent.click(screen.getByText("Check now"));
    await waitFor(() => expect(screen.getAllByText(/Update available/).length).toBeGreaterThan(0));
    expect(screen.getByTestId("app-version")).toHaveTextContent("0.2.0-alpha.2");
  });

  it("shows a neutral placeholder while the version is loading", async () => {
    vi.spyOn(ipc, "getAppVersion").mockReturnValue(new Promise<string>(() => {}));
    const badge = await openSettings();
    expect(badge).toHaveTextContent("…");
    expect(badge).not.toHaveTextContent("Stable");
  });
});
