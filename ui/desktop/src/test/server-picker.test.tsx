// SPDX-License-Identifier: MIT

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import App from "@/App";
import { ipc, type ProfileSummary } from "@/lib/ipc";
import { mockBackend } from "@/lib/ipc-mock";
import {
  getServerOrigin,
  groupProfilesByOrigin,
  matchesServerQuery,
} from "@/lib/server-origin";

const t = (key: string) => {
  const dict: Record<string, string> = {
    group_manual: "Manual",
    warp_tab: "WARP",
    vpngate_title: "VPN Gate",
    engine_xray: "Xray",
  };
  return dict[key] ?? key;
};

const baseProfiles = [...mockBackend.profiles];
const initialSettings = { ...mockBackend.settings };

const manualProfile: ProfileSummary = {
  id: "manual-de-01",
  name: "Personal Berlin Node",
  server: "berlin.home.example",
  port: 443,
  protocol: "vless",
  group: null,
  engine: "sing-box",
};

const warpProfile: ProfileSummary = {
  id: "warp-main",
  name: "Cloudflare WARP",
  server: "engage.cloudflareclient.com",
  port: 2408,
  protocol: "wireguard",
  group: null,
  source: "warp",
  engine: "sing-box",
};

describe("server-origin helpers", () => {
  it("classifies subscription, provider, and manual profiles", () => {
    const sub: ProfileSummary = {
      id: "s1",
      name: "Paris",
      server: "fr.example.net",
      port: 443,
      protocol: "trojan",
      group: "Europe",
    };

    expect(getServerOrigin(sub, t)).toEqual({
      key: "sub:Europe",
      kind: "subscription",
      label: "Europe",
      groupName: "Europe",
      providerId: null,
    });

    expect(getServerOrigin(warpProfile, t)).toEqual({
      key: "provider:warp",
      kind: "provider",
      label: "WARP",
      groupName: null,
      providerId: "warp",
    });

    expect(
      getServerOrigin({ ...warpProfile, id: "vg-1", source: "vpngate" }, t).label
    ).toBe("VPN Gate");

    expect(
      getServerOrigin({ ...warpProfile, id: "unk-1", source: "custom-src" }, t)
    ).toEqual({
      key: "provider:custom-src",
      kind: "provider",
      label: "custom-src",
      groupName: null,
      providerId: "custom-src",
    });

    expect(getServerOrigin(manualProfile, t)).toEqual({
      key: "manual",
      kind: "manual",
      label: "Manual",
      groupName: null,
      providerId: null,
    });
  });

  it("groups subscriptions alphabetically, then providers, then manual without key collisions", () => {
    const subNamedManual: ProfileSummary = {
      id: "sub-man-1",
      name: "Edge Node",
      server: "edge.example.net",
      port: 443,
      protocol: "vless",
      group: "Manual",
    };
    const subAlpha: ProfileSummary = {
      id: "sub-a-1",
      name: "Zurich",
      server: "ch.example.net",
      port: 443,
      protocol: "vless",
      group: "Alpha",
    };
    const vgProfile: ProfileSummary = {
      id: "vg-1",
      name: "Japan Relay",
      server: "jp.vpngate.example",
      port: 443,
      protocol: "openvpn",
      source: "vpngate",
    };

    const grouped = groupProfilesByOrigin(
      [manualProfile, vgProfile, subNamedManual, warpProfile, subAlpha],
      t
    );

    expect(grouped.map((g) => g.origin.key)).toEqual([
      "sub:Alpha",
      "sub:Manual",
      "provider:vpngate",
      "provider:warp",
      "manual",
    ]);
    expect(grouped[1].profiles.map((p) => p.id)).toEqual(["sub-man-1"]);
    expect(grouped[4].profiles.map((p) => p.id)).toEqual(["manual-de-01"]);
  });

  it("matches queries across name, group/origin label, host, protocol, and engine", () => {
    const origin = getServerOrigin(manualProfile, t);
    expect(matchesServerQuery(manualProfile, origin, "", t)).toBe(true);
    expect(matchesServerQuery(manualProfile, origin, "berlin", t)).toBe(true);
    expect(matchesServerQuery(manualProfile, origin, "manual", t)).toBe(true);
    expect(matchesServerQuery(manualProfile, origin, "home.example", t)).toBe(true);
    expect(matchesServerQuery(manualProfile, origin, "vless", t)).toBe(true);
    expect(matchesServerQuery(manualProfile, origin, "nonexistent", t)).toBe(false);

    const xrayServer: ProfileSummary = {
      ...manualProfile,
      id: "x1",
      engine: "xray",
      group: "MySub",
    };
    const xrayOrigin = getServerOrigin(xrayServer, t);
    expect(matchesServerQuery(xrayServer, xrayOrigin, "mysub", t)).toBe(true);
    expect(matchesServerQuery(xrayServer, xrayOrigin, "xray", t)).toBe(true);
  });
});

describe("Home Entry & Exit pickers", () => {
  beforeEach(() => {
    window.localStorage.clear();
    mockBackend.profiles = [...baseProfiles, manualProfile, warpProfile];
    mockBackend.settings = { ...initialSettings };
    mockBackend.chainEntry = null;
  });

  afterEach(async () => {
    cleanup();
    vi.restoreAllMocks();
    mockBackend.profiles = [...baseProfiles];
    mockBackend.settings = { ...initialSettings };
    mockBackend.chainEntry = null;
    await mockBackend.disconnect();
  });

  it("shows origin badges on the Exit trigger and Hero card when connected", async () => {
    render(<App />);
    const exitBtn = await screen.findByTestId("home-server-select");
    await waitFor(() => expect(exitBtn).toHaveTextContent("Frankfurt #1 (VLESS Reality)"));
    expect(exitBtn).toHaveTextContent("Europe");

    await act(() => ipc.connect("manual-de-01", "tun"));
    await waitFor(() =>
      expect(screen.getByTestId("hero-server-name")).toHaveTextContent("Personal Berlin Node")
    );
    expect(screen.getByTestId("hero-server-origin")).toHaveTextContent("Manual");
    expect(exitBtn).toHaveTextContent("Manual");

    await act(() => ipc.connect("__auto__", "tun", "Europe"));
    await waitFor(() =>
      expect(screen.getByTestId("hero-server-name")).toHaveTextContent(
        "Frankfurt #1 (VLESS Reality)"
      )
    );
    expect(screen.getByTestId("hero-server-origin")).toHaveTextContent("Europe");
    expect(exitBtn).toHaveTextContent("Auto: Europe");
    expect(exitBtn).toHaveTextContent("Europe");
  });

  it("groups, filters, and searches servers in the Exit dialog", async () => {
    render(<App />);
    const exitBtn = await screen.findByTestId("home-server-select");
    await waitFor(() => expect(exitBtn).toHaveTextContent("Frankfurt #1"));

    fireEvent.click(exitBtn);
    const dialog = await screen.findByRole("dialog");

    expect(within(dialog).getByTestId("picker-group-sub:Europe")).toBeInTheDocument();
    expect(within(dialog).getByTestId("picker-group-sub:Americas")).toBeInTheDocument();
    expect(within(dialog).getByTestId("picker-group-provider:warp")).toBeInTheDocument();
    expect(within(dialog).getByTestId("picker-group-manual")).toBeInTheDocument();

    // Filter to subscription group: shows its Auto entry and only its servers.
    fireEvent.click(within(dialog).getByTestId("picker-filter-sub:Europe"));
    expect(within(dialog).getByTestId("picker-auto-section")).toHaveTextContent("Auto: Europe");
    expect(within(dialog).getByTestId("picker-group-sub:Europe")).toBeInTheDocument();
    expect(within(dialog).queryByTestId("picker-group-manual")).not.toBeInTheDocument();
    expect(within(dialog).queryByTestId("picker-group-provider:warp")).not.toBeInTheDocument();

    // Filter to Manual: hides Auto section and shows only manual servers.
    fireEvent.click(within(dialog).getByTestId("picker-filter-manual"));
    expect(within(dialog).queryByTestId("picker-auto-section")).not.toBeInTheDocument();
    expect(within(dialog).getByText("Personal Berlin Node")).toBeInTheDocument();

    // Reset to All and search by provider label.
    fireEvent.click(within(dialog).getByTestId("picker-filter-all"));
    fireEvent.change(within(dialog).getByRole("textbox", { name: "Search servers" }), {
      target: { value: "warp" },
    });
    expect(within(dialog).getByTestId("picker-group-provider:warp")).toBeInTheDocument();
    expect(within(dialog).queryByTestId("picker-group-sub:Europe")).not.toBeInTheDocument();

    fireEvent.click(within(dialog).getByText("Cloudflare WARP").closest("button")!);
    await waitFor(() => expect(exitBtn).toHaveTextContent("Cloudflare WARP"));
    expect(exitBtn).toHaveTextContent("WARP");
  });

  it("shows None hint when unset, groups servers, and shows origin badge on Entry trigger", async () => {
    render(<App />);
    const entryBtn = await screen.findByTestId("entry-picker");
    await waitFor(() => expect(entryBtn).toBeEnabled());
    expect(entryBtn).toHaveTextContent("None");
    expect(entryBtn).toHaveTextContent("Direct to exit");

    fireEvent.click(entryBtn);
    const dialog = await screen.findByRole("dialog");

    expect(within(dialog).getByTestId("picker-group-sub:Europe")).toBeInTheDocument();
    expect(within(dialog).getByTestId("picker-group-manual")).toBeInTheDocument();

    // Unusable entry server remains keyboard-reachable with aria-disabled="true".
    const xrayBtn = within(dialog).getByText("New York #1 (Xray)").closest("button")!;
    expect(xrayBtn).toHaveAttribute("aria-disabled", "true");
    expect(xrayBtn).toHaveTextContent("This kind of server cannot be an entry server.");

    fireEvent.click(within(dialog).getByTestId("picker-filter-manual"));
    fireEvent.click(within(dialog).getByText("Personal Berlin Node").closest("button")!);

    await waitFor(() => expect(entryBtn).toHaveTextContent("Personal Berlin Node"));
    expect(entryBtn).toHaveTextContent("Manual");
  });
});
