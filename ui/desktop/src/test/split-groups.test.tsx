// SPDX-License-Identifier: MIT

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { toast } from "sonner";
import App from "@/App";
import { computeAutoLayout, resolvePositions, saveLayout, loadLayout } from "@/components/split/layout";
import en from "@/i18n/en.json";
import { groupNameError } from "@/lib/groups";
import { ipc } from "@/lib/ipc";
import { mockBackend } from "@/lib/ipc-mock";
import type { NamedGroup } from "@/lib/ipc-types";

const t = (key: string) => (en as Record<string, string>)[key];

const work = (over: Partial<NamedGroup> = {}): NamedGroup => ({
  id: "work",
  name: "Work",
  target: "Proxy",
  domains: [{ Suffix: "corp.example" }],
  ips: ["172.20.0.0/16"],
  ...over,
});

describe("Named rule groups", () => {
  let routing: typeof mockBackend.routing;
  beforeEach(() => {
    window.localStorage.clear();
    routing = structuredClone(mockBackend.routing);
  });
  afterEach(() => {
    cleanup();
    toast.dismiss();
    mockBackend.routing = routing;
  });

  const active = () => mockBackend.routing.routing.find((r) => r.id === mockBackend.routing.active)!;
  const groups = () => active().split.groups ?? [];
  const openPage = async () => {
    render(<App />);
    fireEvent.click(screen.getByTestId("nav-split"));
    await screen.findByTestId("node-app-discord.exe");
  };
  const openMenu = (el: HTMLElement) => fireEvent.keyDown(el, { key: "Enter" });
  const change = (testId: string, value: string) =>
    fireEvent.change(screen.getByTestId(testId), { target: { value } });
  const enter = (testId: string, value: string) => {
    change(testId, value);
    fireEvent.keyDown(screen.getByTestId(testId), { key: "Enter" });
  };
  const newGroup = async () => {
    openMenu(screen.getByTestId("add-rule"));
    fireEvent.click(await screen.findByTestId("menu-new-group"));
    await screen.findByTestId("new-group-name");
  };
  const openGroup = () => fireEvent.click(screen.getByTestId("node-group-work"));
  const undo = async () => fireEvent.click(await screen.findByRole("button", { name: t("split_undo") }));
  const chooseProfile = async (name: string) => {
    openMenu(screen.getByTestId("profile-select"));
    fireEvent.keyDown(await screen.findByRole("option", { name }), { key: "Enter" });
  };

  it("validates names", () => {
    expect(groupNameError("  ")).toBe("split_group_name_required");
    expect(groupNameError("x".repeat(65))).toBe("split_group_name_long");
    expect(groupNameError("a\u0007b")).toBe("split_group_name_chars");
    expect(groupNameError(` ${"x".repeat(64)} `)).toBeNull();
  });

  it("creates a group in one save, and a slow save cannot overwrite a newer one", async () => {
    await openPage();
    const real = ipc.upsertRouting.bind(ipc);
    const delays = [80, 0];
    const save = vi.spyOn(ipc, "upsertRouting").mockImplementation(async (profile) => {
      const copy = structuredClone(profile);
      await new Promise((r) => setTimeout(r, delays.shift() ?? 0));
      return real(copy);
    });
    await newGroup();
    change("new-group-name", "Streaming");
    change("new-group-rules", "video.example");
    fireEvent.click(screen.getByTestId("new-group-create"));
    await screen.findByTestId("group-panel");
    expect(save).toHaveBeenCalledTimes(1);
    enter("add-group", "music.example");
    await waitFor(() => expect(save).toHaveBeenCalledTimes(2));
    await waitFor(() =>
      expect(groups()[0]?.domains).toEqual([{ Suffix: "video.example" }, { Suffix: "music.example" }])
    );
    save.mockRestore();
  });

  it("creates a group with rules in one step and opens its panel", async () => {
    await openPage();
    await newGroup();
    fireEvent.click(screen.getByTestId("new-group-create"));
    expect(screen.getByText(t("split_group_name_required"))).toBeInTheDocument();
    expect(groups()).toEqual([]);

    change("new-group-name", "  Streaming  ");
    fireEvent.click(screen.getByTestId("new-group-target-Proxy"));
    change("new-group-rules", "video.example 203.0.113.0/24 nope/x");
    expect(screen.getByTestId("new-group-create")).toBeDisabled();
    change("new-group-rules", "video.example 203.0.113.0/24");
    fireEvent.click(screen.getByTestId("new-group-create"));

    await waitFor(() => expect(groups()).toHaveLength(1));
    expect(groups()[0]).toMatchObject({
      name: "Streaming",
      target: "Proxy",
      domains: [{ Suffix: "video.example" }],
      ips: ["203.0.113.0/24"],
    });
    expect(groups()[0].id).toMatch(/^[A-Za-z0-9_-]{1,64}$/);
    expect(await screen.findByTestId("group-name")).toHaveValue("Streaming");
    expect(screen.getByTestId(`node-group-${groups()[0].id}`)).toHaveTextContent("Streaming");
  });

  it("creates an empty group and warns about a repeated name", async () => {
    active().split.groups = [work()];
    await openPage();
    await newGroup();
    change("new-group-name", "work");
    expect(screen.getByText(t("split_group_name_taken"))).toBeInTheDocument();
    fireEvent.keyDown(screen.getByTestId("new-group-name"), { key: "Enter" });
    await waitFor(() => expect(groups()).toHaveLength(2));
    expect(groups()[1]).toMatchObject({ name: "work", domains: [], ips: [] });
  });

  it("adds to a group from the toolbar dialog", async () => {
    active().split.groups = [work()];
    await openPage();
    openMenu(screen.getByTestId("add-rule"));
    fireEvent.click(await screen.findByTestId("menu-add-rules"));
    openMenu(await screen.findByTestId("add-to"));
    fireEvent.keyDown(await screen.findByRole("option", { name: "Work" }), { key: "Enter" });
    change("add-dialog", "mail.example");
    expect(screen.getByTestId("add-dialog-preview")).toHaveTextContent("These will go: VPN");
    expect(screen.getByTestId("add-rule-dialog")).toHaveTextContent(t("split_overlap_hint"));
    fireEvent.keyDown(screen.getByTestId("add-dialog"), { key: "Enter" });
    await waitFor(() => expect(groups()[0].domains).toEqual([{ Suffix: "corp.example" }, { Suffix: "mail.example" }]));
    expect(active().split.domains).toHaveLength(2);
  });

  it("changes target by the badge, renames and disables, keeping rapid edits", async () => {
    active().split.groups = [work()];
    await openPage();
    fireEvent.click(screen.getByTestId("flip-group-work"));
    fireEvent.click(screen.getByTestId("toggle-enabled-group-work"));
    await waitFor(() => expect(groups()[0]).toMatchObject({ target: "Direct", enabled: false }));

    openGroup();
    enter("group-name", "Office");
    await waitFor(() => expect(groups()[0].name).toBe("Office"));
    enter("group-name", "   ");
    expect(screen.getByText(t("split_group_name_required"))).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("group-enabled"));
    fireEvent.click(screen.getByTestId("group-target-Proxy"));
    await waitFor(() => expect(groups()[0]).toMatchObject({ name: "Office", target: "Proxy", enabled: true }));
  });

  it("deletes after confirming and undoes, without touching unsaved text", async () => {
    active().split.groups = [work(), work({ id: "empty", name: "Empty", domains: [], ips: [] })];
    await openPage();
    fireEvent.click(screen.getByTestId("node-rules-domains"));
    fireEvent.click(screen.getByTestId("edit-text-domains"));
    fireEvent.change(document.getElementById("split-domains")!, { target: { value: "suffix:typed.example" } });

    openGroup();
    fireEvent.click(screen.getByTestId("group-delete"));
    fireEvent.click(await screen.findByTestId("group-delete-ok"));
    await waitFor(() => expect(groups().map((g) => g.id)).toEqual(["empty"]));
    await undo();
    await waitFor(() => expect(groups()).toEqual([work(), expect.objectContaining({ id: "empty" })]));
    expect((document.getElementById("split-domains") as HTMLTextAreaElement).value).toBe("suffix:typed.example");

    // An empty group goes without a question, and the last one leaves `groups` out.
    fireEvent.click(screen.getByTestId("node-group-empty"));
    fireEvent.click(screen.getByTestId("group-delete"));
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    await waitFor(() => expect(groups().map((g) => g.id)).toEqual(["work"]));
    openGroup();
    fireEvent.click(screen.getByTestId("group-delete"));
    fireEvent.click(await screen.findByTestId("group-delete-ok"));
    await waitFor(() => expect("groups" in active().split).toBe(false));
  });

  it("moves a rule from a standard list into a group and back with Undo", async () => {
    active().split.groups = [work()];
    await openPage();
    fireEvent.click(screen.getByTestId("node-rules-domains"));
    fireEvent.click(screen.getByTestId("edit-text-domains"));
    const text = () => (document.getElementById("split-domains") as HTMLTextAreaElement).value;
    fireEvent.change(document.getElementById("split-domains")!, {
      target: { value: "suffix:ir\nlocalhost\nsuffix:typed.example" },
    });
    openMenu(screen.getByRole("button", { name: "Move ir (With subdomains) to…" }));
    fireEvent.click(await screen.findByRole("menuitem", { name: "Work" }));
    await waitFor(() => expect(groups()[0].domains).toEqual([{ Suffix: "corp.example" }, { Suffix: "ir" }]));
    expect(active().split.domains).toEqual([{ Exact: "localhost" }]);
    expect(text()).toBe("localhost\nsuffix:typed.example");

    await undo();
    await waitFor(() => expect(active().split.domains).toEqual([{ Suffix: "ir" }, { Exact: "localhost" }]));
    expect(groups()[0]).toEqual(work());
    expect(text()).toBe("suffix:ir\nlocalhost\nsuffix:typed.example");
  });

  it("moves an address from a group to the standard lists, and removes with Undo", async () => {
    active().split.groups = [work()];
    await openPage();
    openGroup();
    openMenu(screen.getByRole("button", { name: "Move 172.20.0.0/16 (Range) to…" }));
    fireEvent.click(await screen.findByRole("menuitem", { name: t("split_standard_lists") }));
    await waitFor(() => expect(active().split.ips).toContain("172.20.0.0/16"));
    expect(groups()[0].ips).toEqual([]);

    toast.dismiss();
    await waitFor(() => expect(screen.queryByRole("button", { name: t("split_undo") })).not.toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: "Remove corp.example (With subdomains)" }));
    await waitFor(() => expect(groups()[0].domains).toEqual([]));
    await undo();
    await waitFor(() => expect(groups()[0].domains).toEqual([{ Suffix: "corp.example" }]));
  });

  it("skips entries saved elsewhere unless moved here", async () => {
    active().split.groups = [work()];
    await openPage();
    openGroup();
    change("add-group", "*.ir corp.example new.example");
    const preview = screen.getByTestId("add-group-preview");
    expect(preview).toHaveTextContent(`already in ${t("split_standard_lists")}`);
    expect(preview).toHaveTextContent("corp.example and its subdomains (already in the list)");
    fireEvent.keyDown(screen.getByTestId("add-group"), { key: "Enter" });
    await waitFor(() => expect(groups()[0].domains).toEqual([{ Suffix: "corp.example" }, { Suffix: "new.example" }]));
    expect(active().split.domains).toContainEqual({ Suffix: "ir" });

    change("add-group", "*.ir");
    expect(screen.getByTestId("add-group-submit")).toBeDisabled();
    fireEvent.click(screen.getByTestId("add-group-move"));
    fireEvent.click(screen.getByTestId("add-group-submit"));
    await waitFor(() => expect(groups()[0].domains).toContainEqual({ Suffix: "ir" }));
    expect(active().split.domains).toEqual([{ Exact: "localhost" }]);

    // The same from a standard section names the group.
    fireEvent.click(screen.getByTestId("node-rules-domains"));
    change("add-domains", "new.example");
    expect(screen.getByTestId("add-domains-preview")).toHaveTextContent("already in Work");
  });

  it("does not let a pending Undo land on another profile", async () => {
    active().split.groups = [work()];
    mockBackend.routing.routing[1].split.groups = [work({ domains: [], ips: [] })];
    await openPage();
    openGroup();
    fireEvent.click(screen.getByTestId("group-delete"));
    fireEvent.click(await screen.findByTestId("group-delete-ok"));
    await screen.findByRole("button", { name: t("split_undo") });
    await chooseProfile("Full Tunnel");
    await waitFor(() => expect(screen.queryByRole("button", { name: t("split_undo") })).not.toBeInTheDocument());
    expect(mockBackend.routing.routing[1].split.groups).toEqual([work({ domains: [], ips: [] })]);
  });

  it("puts groups between the rule boxes and apps without moving placed boxes", () => {
    const auto = computeAutoLayout(["a.exe"], false, ["g1"]);
    expect(auto["rules:geo"].y).toBeLessThan(auto["group:g1"].y);
    expect(auto["group:g1"].y).toBeLessThan(auto["app:a.exe"].y);

    const saved = { __system__: { x: 0, y: 0 }, "app:a.exe": { x: 0, y: 150 } };
    saveLayout("p", saved);
    const ids = ["__system__", "rules:domains", "group:g1", "app:a.exe"];
    const out = resolvePositions(ids, ["a.exe"], loadLayout("p"), false);
    expect(out.__system__).toEqual(saved.__system__);
    expect(out["app:a.exe"]).toEqual(saved["app:a.exe"]);
    for (const other of ["__system__", "rules:domains", "app:a.exe"]) {
      expect(Math.abs(out["group:g1"].y - out[other].y)).toBeGreaterThanOrEqual(100);
    }
  });

  it("keeps the saved arrangement when a group is added and removed", async () => {
    const saved = { "app:discord.exe": { x: 40, y: 700 }, "app:steam.exe": { x: 10, y: 20 } };
    saveLayout("default-exclude", saved);
    await openPage();
    await newGroup();
    enter("new-group-name", "Work");
    await waitFor(() => expect(groups()).toHaveLength(1));
    expect(loadLayout("default-exclude")).toEqual(saved);
  });

  it("shows the deciding group in the route tester", async () => {
    active().split.groups = [work()];
    await openPage();
    fireEvent.click(screen.getByTestId("toolbar-test-btn"));
    enter("tester-input", "mail.corp.example");
    expect(await screen.findByTestId("tester-group")).toHaveTextContent("Group: Work");
    expect(within(screen.getByTestId("test-result-pill")).getByText("Work")).toBeInTheDocument();
  });

  it("resolves overlapping rules to the more specific one, ties to Direct", async () => {
    const out = async (host: string) => {
      const r = await mockBackend.matchHost(host);
      return [r.outbound, r.group ?? null];
    };
    active().split.domains = [{ Suffix: "example.com" }, { Keyword: "shop" }, { Exact: "tie.test" }];
    active().split.ips = ["10.0.0.0/8", "2001:db8::/32"];
    active().split.groups = [
      work({
        domains: [{ Suffix: "vpn.example.com" }, { Exact: "shop.example.com" }, { Exact: "tie.test" }],
        ips: ["10.1.0.0/16", "2001:db8:1::/48"],
      }),
    ];
    expect(await out("a.example.com")).toEqual(["direct", null]);
    expect(await out("a.vpn.example.com")).toEqual(["proxy", "Work"]);
    expect(await out("shop.example.com")).toEqual(["proxy", "Work"]);
    expect(await out("tie.test")).toEqual(["direct", null]);
    expect(await out("10.1.2.3")).toEqual(["proxy", "Work"]);
    expect(await out("10.2.2.3")).toEqual(["direct", null]);
    expect(await out("2001:db8:1::5")).toEqual(["proxy", "Work"]);
    expect(await out("2001:db8:2::5")).toEqual(["direct", null]);

    active().split.groups![0].enabled = false;
    expect(await out("a.vpn.example.com")).toEqual(["direct", null]);
    active().split.groups![0].enabled = true;
    active().split.mode = "Off";
    expect((await mockBackend.matchHost("shop.example.com")).group).toBeUndefined();
  });
});
