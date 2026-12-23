// SPDX-License-Identifier: MIT

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { I18nProvider } from "@/i18n";
import { ServerDetailModal } from "@/components/servers/ServerDetailModal";
import { chainOptions } from "@/lib/chain";
import { ipc, type ProfileSummary } from "@/lib/ipc";
import { MockIpcBackend } from "@/lib/ipc-mock";

const server = (id: string, extra: Partial<ProfileSummary> = {}): ProfileSummary => ({
  id,
  name: id,
  server: `${id}.example.com`,
  port: 443,
  protocol: "trojan",
  engine: "sing-box",
  ...extra,
});

const ids = (list: ProfileSummary[]) => list.map((p) => p.id);

describe("chain rules", () => {
  const all = [
    server("a"),
    server("b"),
    server("chained", { via: "b" }),
    server("xray", { protocol: "vless", engine: "xray" }),
    server("ike", { protocol: "ikev2", engine: "kernel-tunnel" }),
  ];

  it("offers only native servers without their own first hop", () => {
    expect(ids(chainOptions(all[0], all).candidates)).toEqual(["b"]);
  });

  it("says why a server cannot be chained", () => {
    expect(chainOptions(all[1], all).blocked).toBe("used_as_via");
    expect(chainOptions(all[3], all).blocked).toBe("unsupported");
    expect(chainOptions(all[4], all).blocked).toBe("unsupported");
    expect(chainOptions(all[0], [all[0]]).blocked).toBe("no_candidates");
  });

  it("is enforced by the mock, which clears the hop when its server is removed", async () => {
    const mock = new MockIpcBackend();
    mock.profiles = [server("a"), server("b"), server("c")];
    await expect(mock.setProfileVia("a", "a")).rejects.toThrow("itself");
    await mock.setProfileVia("a", "b");
    await expect(mock.setProfileVia("c", "a")).rejects.toThrow("two hops");
    await expect(mock.setProfileVia("b", "c")).rejects.toThrow("two hops");
    await mock.removeProfile("b");
    expect(mock.profiles.find((p) => p.id === "a")?.via).toBeUndefined();
  });
});

describe("Connect through", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  const open = (profiles: ProfileSummary[], onSaved = vi.fn()) => {
    vi.spyOn(ipc, "getProfile").mockResolvedValue({
      managed: false,
      profile: {
        name: "a",
        server: "a.example.com",
        port: 443,
        protocol: { Trojan: { password: "x", security: "None", transport: "Tcp", mux: false } },
      },
    });
    render(
      <I18nProvider initialLanguage="en">
        <ServerDetailModal profileId="a" profiles={profiles} onClose={vi.fn()} onSaved={onSaved} />
      </I18nProvider>
    );
    return onSaved;
  };

  const choose = async (option: string) => {
    fireEvent.keyDown(await screen.findByRole("combobox", { name: "Connect through" }), { key: "Enter" });
    fireEvent.click(await screen.findByRole("option", { name: option }));
  };

  it("saves the chosen first hop without editing the server", async () => {
    const set = vi.spyOn(ipc, "setProfileVia").mockResolvedValue();
    const onSaved = open([server("a"), server("b")]);
    await choose("b");
    await waitFor(() => expect(onSaved).toHaveBeenCalledWith("a"));
    expect(set).toHaveBeenCalledWith("a", "b");
  });

  it("clears the first hop and describes the path", async () => {
    const set = vi.spyOn(ipc, "setProfileVia").mockResolvedValue();
    open([server("a", { via: "b" }), server("b")]);
    expect(await screen.findByText(/this PC → \u2068b\u2069 → \u2068a\u2069 → internet/)).toBeInTheDocument();
    await choose("Direct (no first hop)");
    await waitFor(() => expect(set).toHaveBeenCalledWith("a", null));
  });

  it("shows the service's error", async () => {
    vi.spyOn(ipc, "setProfileVia").mockRejectedValue("Two hops maximum.");
    const { toast } = await import("sonner");
    const error = vi.spyOn(toast, "error");
    open([server("a"), server("b")]);
    await choose("b");
    await waitFor(() => expect(error).toHaveBeenCalledWith("Two hops maximum."));
  });

  it("explains why there is nothing to choose", async () => {
    open([server("a"), server("b", { via: "a" })]);
    expect(await screen.findByText(/Other servers connect through this one/)).toBeInTheDocument();
    expect(screen.queryByRole("combobox", { name: "Connect through" })).not.toBeInTheDocument();
  });
});
