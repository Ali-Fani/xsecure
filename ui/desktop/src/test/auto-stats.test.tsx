// SPDX-License-Identifier: MIT

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import App from "@/App";
import { I18nProvider } from "@/i18n";
import { ipc } from "@/lib/ipc";
import { mockBackend } from "@/lib/ipc-mock";
import { engineDisplayName } from "@/lib/format";
import { ThemeProvider } from "@/lib/theme";
import { AppProvider, useApp } from "@/state/app-state";

const FRANKFURT = "Frankfurt #1 (VLESS Reality)";
const AMSTERDAM = "Amsterdam #2 (Hysteria2)";
const initialSettings = { ...mockBackend.settings };

beforeEach(async () => {
  window.localStorage.clear();
  await mockBackend.disconnect();
  mockBackend.settings = { ...initialSettings };
  mockBackend.resetMockUsage();
});

afterEach(() => {
  vi.restoreAllMocks();
});

const hero = () => screen.getByTestId("hero-server-name");
const rows = () => screen.queryAllByTestId("app-row").map((r) => r.getAttribute("data-app"));

describe("Auto server", () => {
  it("connects to Auto limited to the chosen subscription", async () => {
    const connect = vi.spyOn(ipc, "connect");
    render(<App />);
    await waitFor(() => expect(screen.getByTestId("home-server-select")).toHaveTextContent(FRANKFURT));

    fireEvent.click(screen.getByTestId("home-server-select"));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: /auto: europe/i }));
    await waitFor(() =>
      expect(screen.getByTestId("home-server-select")).toHaveTextContent("Auto: Europe")
    );
    fireEvent.click(screen.getByRole("button", { name: "Connect" }));

    await waitFor(() => expect(connect).toHaveBeenCalledWith("__auto__", "tun", "Europe"));
    await waitFor(() => expect(hero()).toHaveTextContent(FRANKFURT));
    expect(screen.getByTestId("hero-auto-badge")).toBeInTheDocument();
    expect(screen.getByTestId("hero-auto-line")).toHaveTextContent("Best of 2 servers · 82 ms · stable");
    expect(screen.getByTestId("latency-sub")).toHaveTextContent("±9 ms · 0% failed");
  });

  it("shows the resolved server on Home and Servers, and a manual pick leaves Auto", async () => {
    await mockBackend.connect("__auto__", "tun");
    render(<App />);
    await waitFor(() => expect(hero()).toHaveTextContent(FRANKFURT));
    expect(screen.getByTestId("signal-bars")).toHaveAttribute("data-grade", "excellent");

    fireEvent.click(screen.getByTestId("nav-servers"));
    expect(screen.getByTestId("auto-card-pick")).toHaveTextContent(`Now using ${FRANKFURT}`);
    expect(screen.getByTestId("server-card-de-fra-01")).toHaveTextContent("Active");

    fireEvent.click(screen.getByTestId("server-card-de-fra-01"));
    await waitFor(() => expect(mockBackend.status.active_profile_id).toBe("de-fra-01"));
  });

  it("keeps the Auto selection across a profile refresh", async () => {
    mockBackend.settings.last_profile_id = "__auto__";
    mockBackend.settings.last_group = "Europe";
    function Probe() {
      const { selectedProfileId, autoGroup, profiles, refreshProfiles } = useApp();
      return (
        <button onClick={() => void refreshProfiles()} data-testid="probe">
          {`${selectedProfileId}|${autoGroup}|${profiles.length}`}
        </button>
      );
    }
    render(
      <ThemeProvider>
        <I18nProvider>
          <AppProvider>
            <Probe />
          </AppProvider>
        </I18nProvider>
      </ThemeProvider>
    );
    await waitFor(() => expect(screen.getByTestId("probe")).toHaveTextContent("__auto__|Europe|4"));
    const list = vi.spyOn(ipc, "listProfiles");
    await act(async () => {
      fireEvent.click(screen.getByTestId("probe"));
    });
    expect(list).toHaveBeenCalled();
    expect(screen.getByTestId("probe")).toHaveTextContent("__auto__|Europe|4");
  });

  it("explains an automatic switch without showing the reason code", async () => {
    await mockBackend.connect("__auto__", "tun");
    render(<App />);
    await waitFor(() => expect(hero()).toHaveTextContent(FRANKFURT));

    act(() => mockBackend.simulateAutoSwitch("auto_failover"));

    expect(
      await screen.findByText(`${FRANKFURT} stopped responding. Switched to ${AMSTERDAM}.`)
    ).toBeInTheDocument();
    expect(hero()).toHaveTextContent(AMSTERDAM);
    expect(document.body.textContent).not.toContain("auto_failover");
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
});

describe("Statistics", () => {
  const open = async () => {
    render(<App />);
    fireEvent.click(screen.getByTestId("nav-stats"));
    await screen.findByTestId("apps-card");
  };

  it("filters apps by range, path and search, and expands the list", async () => {
    await open();
    // A fresh session has no app traffic while disconnected.
    expect(screen.getByTestId("apps-empty")).toHaveTextContent("Connect to see");

    fireEvent.click(screen.getByTestId("apps-range-all"));
    expect(rows()).toHaveLength(8);
    expect(rows()[0]).toBe("chrome.exe");
    fireEvent.click(screen.getByTestId("apps-show-all"));
    expect(rows()).toHaveLength(14);
    expect(rows()).toContain("");
    expect(rows()).toContain("*other*");

    fireEvent.click(screen.getByTestId("apps-filter-direct"));
    expect(rows()[0]).toBe("steam.exe");

    fireEvent.click(screen.getByTestId("apps-filter-all"));
    fireEvent.change(screen.getByTestId("apps-search"), { target: { value: "my sync" } });
    expect(rows()).toEqual(["my-sync_tool.exe"]);
    fireEvent.change(screen.getByTestId("apps-search"), { target: { value: "zzz" } });
    expect(screen.getByTestId("apps-no-match")).toBeInTheDocument();
  });

  it("does not reorder rows under the pointer", async () => {
    await open();
    fireEvent.click(screen.getByTestId("apps-range-all"));
    const before = rows();
    fireEvent.pointerEnter(screen.getAllByTestId("app-row")[0].parentElement!);
    const last = mockBackend.usage.by_app!.find((a) => a.app === before[7])!;
    last.all_time.tunnel_down += 1024 ** 4;
    fireEvent.click(screen.getByTestId("chart-range-30"));
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Reset session" }));
    });
    expect(rows()).toEqual(before);
    fireEvent.pointerLeave(screen.getAllByTestId("app-row")[0].parentElement!);
  });

  it("lays out every calendar day and switches the chart breakdown", async () => {
    await open();
    expect(screen.getAllByTestId("chart-day")).toHaveLength(7);
    expect(within(screen.getByTestId("chart-legend")).getByText("Unidentified")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("chart-range-30"));
    const days = screen.getAllByTestId("chart-day");
    expect(days).toHaveLength(30);
    expect(days[0].getAttribute("aria-label")).toContain("Not split");
    expect(days[26].getAttribute("aria-label")).toContain("No traffic");
    fireEvent.focus(days[29]);
    expect(screen.getByTestId("chart-tooltip")).toHaveTextContent("Tunnel");
    fireEvent.click(screen.getByTestId("chart-metric-io"));
    expect(within(screen.getByTestId("chart-legend")).getByText("Download")).toBeInTheDocument();
  });

  it("notes that OpenVPN on sing-box has no per-app data", async () => {
    await mockBackend.connect("de-fra-01", "tun");
    const profile = mockBackend.profiles.find((p) => p.id === "de-fra-01")!;
    vi.spyOn(ipc, "listProfiles").mockResolvedValue([{ ...profile, protocol: "openvpn" }]);
    await open();
    expect(await screen.findByTestId("apps-note")).toHaveTextContent("OpenVPN and IKEv2");
  });

  it("notes that the IKEv2 kernel tunnel has no per-app data", async () => {
    await mockBackend.connect("de-fra-01", "tun");
    mockBackend.simulateStatus({ engine: "kernel-tunnel" });
    await open();
    expect(screen.getByTestId("apps-note")).toHaveTextContent("OpenVPN and IKEv2");
  });

  it("degrades cleanly with an older service", async () => {
    mockBackend.simulateOlderService();
    await open();
    expect(screen.getByTestId("apps-old-service")).toBeInTheDocument();
    expect(screen.queryByTestId("chart-metric-paths")).not.toBeInTheDocument();
    expect(screen.queryByTestId("stats-all-time-total-paths")).not.toBeInTheDocument();
    expect(screen.getByTestId("stats-all-time-total")).toBeInTheDocument();
  });
});

it("labels the kernel-tunnel engine as IKEv2", () => {
  expect(engineDisplayName("kernel-tunnel", (key) => key)).toBe("engine_ikev2");
});

it("returns service engine names for IKEv2, OpenVPN and OpenConnect in the mock", async () => {
  const { added } = await mockBackend.importProfiles("ikev2://vpn.example.com\nopenvpn://vpn.example.com");
  const openConnect = await mockBackend.addCustomProfile({
    kind: "openconnect",
    host: "vpn.example.com",
    port: 443,
    protocol: "anyconnect",
  });
  try {
    expect(added).toHaveLength(2);
    expect([...added, openConnect].map((id) => mockBackend.profiles.find((p) => p.id === id)?.engine))
      .toEqual(["kernel-tunnel", "sing-box", "sing-box"]);
  } finally {
    for (const id of [...added, openConnect]) await mockBackend.removeProfile(id);
  }
});
