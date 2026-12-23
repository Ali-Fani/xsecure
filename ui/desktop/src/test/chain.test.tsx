// SPDX-License-Identifier: MIT

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import App from "@/App";
import { ipc } from "@/lib/ipc";
import { mockBackend } from "@/lib/ipc-mock";

const FRA = "Frankfurt #1 (VLESS Reality)";
const AMS = "Amsterdam #2 (Hysteria2)";
const NYC = "New York #1 (Xray)";

const entryButton = () => screen.getByTestId("entry-picker");
const openPicker = async () => {
  await waitFor(() => expect(entryButton()).toBeEnabled());
  fireEvent.click(entryButton());
  return screen.findByRole("dialog");
};
const option = (dialog: HTMLElement, name: string) => within(dialog).getByText(name).closest("button")!;
const connect = async () => {
  await waitFor(() => expect(screen.getByTestId("hero-server-name")).toBeInTheDocument());
  await act(() => ipc.connect("de-fra-01", "tun"));
};

describe("connection path", () => {
  beforeEach(() => window.localStorage.clear());
  afterEach(async () => {
    cleanup();
    vi.restoreAllMocks();
    vi.useRealTimers();
    mockBackend.chainEntry = null;
    await mockBackend.disconnect();
  });

  it("lists every server, searchable, with the reason on unusable ones", async () => {
    const set = vi.spyOn(ipc, "setChainEntry");
    render(<App />);
    const dialog = await openPicker();
    for (const p of mockBackend.profiles) expect(within(dialog).getByText(p.name)).toBeInTheDocument();
    const xray = option(dialog, NYC);
    expect(xray).toHaveAttribute("aria-disabled", "true");
    expect(xray).toHaveTextContent("This kind of server cannot be an entry server.");
    fireEvent.click(xray);
    expect(set).not.toHaveBeenCalled();

    fireEvent.change(within(dialog).getByRole("textbox", { name: "Search servers" }), {
      target: { value: "amster" },
    });
    expect(within(dialog).queryByText(NYC)).not.toBeInTheDocument();
    fireEvent.click(option(dialog, AMS));
    await waitFor(() => expect(entryButton()).toHaveTextContent(AMS));
    expect(set).toHaveBeenCalledWith("nl-ams-02");
  });

  it("shows the service's message when it refuses the entry", async () => {
    vi.spyOn(ipc, "setChainEntry").mockRejectedValue("The entry server did not answer.");
    render(<App />);
    fireEvent.click(option(await openPicker(), AMS));
    expect(await screen.findByRole("alert")).toHaveTextContent("The entry server did not answer.");
    expect(entryButton()).toHaveTextContent("None");
  });

  it("marks the entry and incompatible exits in the server list", async () => {
    mockBackend.chainEntry = "nl-ams-02";
    render(<App />);
    fireEvent.click(screen.getByTestId("nav-servers"));
    const entry = await screen.findByTestId("server-card-nl-ams-02");
    await waitFor(() => expect(within(entry).getByText("Entry")).toBeInTheDocument());
    expect(screen.getByTestId("exit-reason-us-nyc-01")).toHaveTextContent("cannot be used behind");
    expect(screen.queryByTestId("exit-reason-de-fra-01")).not.toBeInTheDocument();
  });

  it("shows the path and both addresses on the split page", async () => {
    mockBackend.chainEntry = "nl-ams-02";
    render(<App />);
    fireEvent.click(screen.getByTestId("nav-split"));
    const sink = await screen.findByTestId("sink-proxy");
    await waitFor(() => expect(sink).toHaveTextContent(AMS));
    expect(sink).toHaveTextContent(FRA);
    expect(sink).toHaveTextContent("Not connected");
    expect(screen.getByTestId("sink-direct")).not.toHaveTextContent(AMS);

    await act(() => ipc.connect("de-fra-01", "tun"));
    await waitFor(() => expect(sink).toHaveTextContent("198.51.100.7"));
    expect(sink).toHaveTextContent("203.0.113.24");
    expect(sink).toHaveTextContent("DE");
    fireEvent.click(screen.getByTestId("toggle-inspector"));
    expect(screen.getByTestId("inspector-path")).toHaveTextContent("198.51.100.7");
  });

  it("asks again, with growing waits, until the outgoing address is known", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const unknown = { entry: null, exit: null, in_ip: "203.0.113.24", out_ip: null, out_country: null };
    const path = vi.spyOn(ipc, "getChainPath").mockResolvedValue(unknown);
    render(<App />);
    await connect();
    await waitFor(() => expect(path).toHaveBeenCalledTimes(1));
    await act(() => vi.advanceTimersByTimeAsync(3_100));
    expect(path).toHaveBeenCalledTimes(3);
    path.mockResolvedValue({ ...unknown, out_ip: "198.51.100.7" });
    await act(() => vi.advanceTimersByTimeAsync(4_100));
    expect(path).toHaveBeenCalledTimes(4);
    await act(() => vi.advanceTimersByTimeAsync(120_000));
    expect(path).toHaveBeenCalledTimes(4);
  });
});
