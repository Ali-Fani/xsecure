// SPDX-License-Identifier: MIT

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import App from "@/App";
import fa from "@/i18n/fa.json";
import { ipc } from "@/lib/ipc";
import { DEFAULT_UI_SETTINGS, mockBackend } from "@/lib/ipc-mock";

const IDS = ["general", "appearance", "connection", "chaining", "system", "warp", "vpngate"];
const initialSettings = { ...mockBackend.settings };

const tab = (id: string) => screen.getByTestId(`settings-tab-${id}`);
const open = (id: string) => fireEvent.mouseDown(tab(id));
const panel = () => screen.getByRole("tabpanel");

async function openSettings() {
  const view = render(<App />);
  // Wait for the saved settings, or the first save would start from the defaults.
  await screen.findByTestId("hero-server-name");
  fireEvent.click(screen.getByTestId("nav-settings"));
  return view;
}

describe("tabbed settings", () => {
  beforeEach(() => {
    window.localStorage.clear();
    mockBackend.settings = { ...initialSettings };
    mockBackend.uiSettings = { ...DEFAULT_UI_SETTINGS };
  });
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    mockBackend.settings = { ...initialSettings };
    mockBackend.uiSettings = { ...DEFAULT_UI_SETTINGS };
  });

  it("lists the app tabs, then the protocol tabs, and shows each one's controls", async () => {
    await openSettings();
    const list = screen.getByRole("tablist", { name: "Settings" });
    expect(list).toHaveAttribute("aria-orientation", "vertical");
    expect(within(list).getAllByRole("tab").map((x) => x.dataset.testid)).toEqual(
      IDS.map((id) => `settings-tab-${id}`)
    );
    expect(list).toHaveTextContent("Protocols");

    expect(tab("general")).toHaveAttribute("aria-selected", "true");
    expect(screen.getByTestId("updates-beta-switch")).toBeInTheDocument();
    open("appearance");
    expect(screen.getByTestId("settings-language-select")).toBeInTheDocument();
    expect(screen.queryByTestId("updates-beta-switch")).not.toBeInTheDocument();
    open("connection");
    expect(screen.getByTestId("settings-tun-ipv6")).toBeInTheDocument();
    open("chaining");
    expect(screen.getByTestId("entry-picker")).toBeInTheDocument();
    expect(screen.getByTestId("chaining-udp-note")).toHaveTextContent("UDP");
    open("system");
    expect(panel()).toHaveTextContent("Service component");
  });

  it("moves with Up, Down, Home and End", async () => {
    await openSettings();
    const press = async (key: string, expected: string) => {
      fireEvent.keyDown(document.activeElement!, { key });
      await waitFor(() => expect(tab(expected)).toHaveFocus());
      expect(tab(expected)).toHaveAttribute("aria-selected", "true");
    };
    tab("general").focus();
    await press("ArrowDown", "appearance");
    await press("End", "vpngate");
    await press("ArrowDown", "general");
    await press("ArrowUp", "vpngate");
    await press("Home", "general");
  });

  it("requires VPN Gate consent before refresh and adds a relay without connecting", async () => {
    const run = vi.spyOn(ipc, "vpnGateRun");
    const connect = vi.spyOn(ipc, "connect");
    const realRun = ipc.vpnGateRun.bind(ipc);
    const initialProfiles = [...mockBackend.profiles];
    try {
      await openSettings();
      open("vpngate");
      const consent = await screen.findByRole("button", { name: "I accept this logging" });
      expect(panel()).toHaveTextContent("VPN Gate logs your IP address");
      expect(screen.queryByRole("button", { name: "Refresh relays" })).toBeNull();
      expect(run).not.toHaveBeenCalled();
      fireEvent.click(consent);
      const refresh = await screen.findByRole("button", { name: "Refresh relays" });
      expect(run).toHaveBeenCalledExactlyOnceWith({ type: "accept_consent" });
      fireEvent.click(refresh);
      const add = await screen.findByRole("button", { name: "Add to Servers" });
      expect(panel()).toHaveTextContent("1.2 MB/s");
      expect(panel()).toHaveTextContent("01:00:00");
      let finish = () => {};
      const gate = new Promise<void>((resolve) => (finish = resolve));
      run.mockImplementationOnce(async (action) => {
        await gate;
        await realRun(action);
      });
      fireEvent.click(add);
      fireEvent.click(screen.getByTestId("nav-servers"));
      finish();
      expect(await screen.findByRole("button", { name: "Remove: VPN Gate d73554f47924" })).toBeInTheDocument();
      expect(run).toHaveBeenNthCalledWith(2, { type: "refresh" });
      expect(run).toHaveBeenNthCalledWith(3, { type: "add_relay", key: "192.0.2.1-443-tcp" });
      expect(connect).not.toHaveBeenCalled();
    } finally {
      mockBackend.profiles = initialProfiles;
    }
  });

  it("reopens the last tab, and ignores one that no longer exists", async () => {
    const view = await openSettings();
    open("chaining");
    view.unmount();
    await openSettings();
    expect(tab("chaining")).toHaveAttribute("aria-selected", "true");
    cleanup();
    window.localStorage.setItem("xsecure.settings.tab", "gone");
    await openSettings();
    expect(tab("general")).toHaveAttribute("aria-selected", "true");
  });

  it("opens System from the service pill on Home", async () => {
    render(<App />);
    fireEvent.click((await screen.findByText("Background Service", { selector: "button span" })).closest("button")!);
    expect(tab("system")).toHaveAttribute("aria-selected", "true");
  });

  it("is translated to Persian", async () => {
    mockBackend.uiSettings = { ...DEFAULT_UI_SETTINGS, language: "fa" };
    window.localStorage.setItem("xsecure.language", "fa");
    await openSettings();
    expect(tab("connection")).toHaveTextContent(fa.settings_tab_connection);
    open("chaining");
    expect(screen.getByTestId("chaining-udp-note")).toHaveTextContent(fa.settings_chaining_udp_note);
  });

  it("keeps a change made while another tab's save is still running", async () => {
    let release = () => {};
    const gate = new Promise<void>((resolve) => (release = resolve));
    const real = ipc.setSettings.bind(ipc);
    const set = vi.spyOn(ipc, "setSettings").mockImplementationOnce(async (next) => {
      await gate;
      return real(next);
    });
    await openSettings();
    open("connection");
    fireEvent.click(screen.getByTestId("settings-tun-ipv6"));
    open("general");
    open("connection");
    fireEvent.change(screen.getByDisplayValue("https://1.1.1.1/dns-query"), {
      target: { value: "https://9.9.9.9/dns-query" },
    });
    fireEvent.click(screen.getByText("Save DNS & rule-sets"));
    release();
    await waitFor(() => expect(set).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(mockBackend.settings.remote_dns).toBe("https://9.9.9.9/dns-query"));
    expect(mockBackend.settings.tun_ipv6).toBe(true);
  });

  it("keeps typed values when another setting on the tab is saved", async () => {
    await openSettings();
    open("connection");
    const dns = screen.getByDisplayValue("https://1.1.1.1/dns-query");
    fireEvent.change(dns, { target: { value: "https://9.9.9.9/dns-query" } });
    fireEvent.click(screen.getByTestId("settings-tun-ipv6"));
    await waitFor(() =>
      expect(screen.getByTestId("settings-tun-ipv6")).toHaveAttribute("aria-checked", "true")
    );
    expect(dns).toHaveValue("https://9.9.9.9/dns-query");
  });
});
