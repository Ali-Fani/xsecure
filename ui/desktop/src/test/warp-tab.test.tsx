// SPDX-License-Identifier: MIT

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import App from "@/App";
import { mockBackend } from "@/lib/ipc-mock";
import { ipc } from "@/lib/ipc";
import { fromDraft } from "@/providers/warp/WarpTab";

async function openWarp() {
  render(<App />);
  await screen.findByTestId("hero-server-name");
  fireEvent.click(screen.getByTestId("nav-settings"));
  fireEvent.mouseDown(screen.getByTestId("settings-tab-warp"));
  return screen.findByTestId("warp-main");
}

const draft = {
  endpoint: " ",
  outer_endpoint: "",
  endpoint_family: "auto",
  tunnel_family: "both",
  mtu: "",
  keepalive: "25",
  reserved: "1, 2,3",
} as const;

describe("WARP settings", () => {
  beforeEach(() => {
    window.localStorage.clear();
    mockBackend.warp.reset();
  });
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("registers only after the terms are accepted", async () => {
    const run = vi.spyOn(ipc, "warpRun");
    const card = await openWarp();
    expect(screen.getByTestId("warp-shared-note")).toHaveTextContent("Everyone who uses this PC");
    const register = within(card).getByRole("button", { name: "Register with Cloudflare" });
    expect(register).toBeDisabled();
    expect(run).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(register);
    expect(await within(card).findByText("Registered by this app")).toBeInTheDocument();
    expect(run).toHaveBeenCalledWith({ type: "register", accept_terms: true, outer: false });
    expect(await screen.findByTestId("warp-outer")).toBeInTheDocument();
  });

  it("remembers that the terms were accepted and shows the data allowance", async () => {
    let card = await openWarp();
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(within(card).getByRole("button", { name: "Register with Cloudflare" }));
    expect(await within(card).findByTestId("warp-main-data")).toBeInTheDocument();

    // Removing the identity must not ask again, even after the page is rebuilt.
    fireEvent.click(within(card).getByRole("button", { name: "Remove" }));
    cleanup();
    card = await openWarp();
    expect(screen.queryByRole("checkbox")).toBeNull();
    expect(screen.getByText("You accepted Cloudflare's terms.")).toBeInTheDocument();
    expect(within(card).getByRole("button", { name: "Register with Cloudflare" })).toBeEnabled();
  });

  it("imports the user's identity and clears the pasted key", async () => {
    const card = await openWarp();
    const box = within(card).getByRole("textbox");
    fireEvent.change(box, { target: { value: "[Interface]\nPrivateKey = x" } });
    fireEvent.click(within(card).getByRole("button", { name: "Import" }));
    expect(await within(card).findByText("Your own identity")).toBeInTheDocument();
    expect(box).toHaveValue("");
  });

  it("keeps the outer identity and the options reachable without a main one", async () => {
    mockBackend.warp.run({ type: "import", text: "x", outer: true });
    await openWarp();
    const outer = await screen.findByTestId("warp-outer");
    expect(screen.getByRole("button", { name: "Save options" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Find a working endpoint" })).toBeDisabled();
    fireEvent.click(within(outer).getByRole("button", { name: "Remove" }));
    // With neither identity left there is nothing to nest.
    await waitFor(() => expect(screen.queryByTestId("warp-outer")).toBeNull());
  });

  it("turns the option fields into the wire form", () => {
    expect(fromDraft(draft)).toMatchObject({ endpoint: null, mtu: null, keepalive: 25, reserved: [1, 2, 3] });
    expect(fromDraft({ ...draft, mtu: "12a" })).toBe("warp_bad_number");
    expect(fromDraft({ ...draft, reserved: "1,2,256" })).toBe("warp_bad_reserved");
    expect(fromDraft({ ...draft, reserved: "1,2" })).toBe("warp_bad_reserved");
  });
});
