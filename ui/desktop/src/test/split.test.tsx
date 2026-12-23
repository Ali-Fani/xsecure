// SPDX-License-Identifier: MIT

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, within, render, screen, waitFor } from "@testing-library/react";
import App from "@/App";
import en from "@/i18n/en.json";
import { ipc } from "@/lib/ipc";
import { mockBackend } from "@/lib/ipc-mock";
import { appendLines, formatDomainPreview } from "@/lib/split-helpers";

const t = (key: string) => (en as Record<string, string>)[key];

describe("split rule text helpers", () => {
  it("previews domain rules readably without making keyword or regex look like hosts", () => {
    expect(formatDomainPreview({ Suffix: "ir" }, t)).toBe("*.ir");
    expect(formatDomainPreview({ Suffix: ".example.com" }, t)).toBe("*.example.com");
    expect(formatDomainPreview({ Exact: "localhost" }, t)).toBe("localhost");
    expect(formatDomainPreview({ Keyword: "ads" }, t)).toBe("contains “ads”");
    expect(formatDomainPreview({ Regex: "^ads\\." }, t)).toBe("regex ^ads\\.");
  });

  it("adds preset entries to typed text without replacing it", () => {
    expect(appendLines("1.1.1.1\n", ["10.0.0.0/8"])).toBe("1.1.1.1\n10.0.0.0/8");
    expect(appendLines("10.0.0.0/8\n", ["10.0.0.0/8"])).toBe("10.0.0.0/8\n");
    expect(appendLines("", ["ir"])).toBe("ir");
  });
});

describe("Split tunneling page", () => {
  let routing: typeof mockBackend.routing;
  beforeEach(() => {
    window.localStorage.clear();
    routing = structuredClone(mockBackend.routing);
  });
  afterEach(() => {
    mockBackend.routing = routing;
  });

  const active = () => mockBackend.routing.routing.find((r) => r.id === mockBackend.routing.active)!;

  const openPage = async () => {
    render(<App />);
    fireEvent.click(screen.getByTestId("nav-split"));
    await screen.findByTestId("node-app-discord.exe");
  };
  const openMenu = (testId: string) => fireEvent.keyDown(screen.getByTestId(testId), { key: "Enter" });
  const box = (id: string) => document.getElementById(id) as HTMLTextAreaElement | null;
  const type = (id: string, value: string) => fireEvent.change(box(id)!, { target: { value } });
  const openText = (section: "domains" | "ips") => {
    if (!box(`split-${section}`)) fireEvent.click(screen.getByTestId(`edit-text-${section}`));
  };
  const openTab = (name: string) =>
    fireEvent.mouseDown(screen.getByRole("tab", { name: new RegExp(name) }), { button: 0 });

  it("opens a separate section with its own editor for each rule box", async () => {
    await openPage();
    fireEvent.click(screen.getByTestId("node-rules-domains"));
    expect(box("split-domains")).toBeNull();
    openText("domains");
    expect(box("split-domains")).not.toBeNull();
    expect(box("split-ips")).toBeNull();
    fireEvent.click(screen.getByTestId("node-rules-ips"));
    openText("ips");
    expect(box("split-ips")).not.toBeNull();
    expect(box("split-domains")).toBeNull();
    fireEvent.click(screen.getByTestId("node-rules-geo"));
    expect(screen.getByTestId("save-geo")).toBeInTheDocument();
    expect(box("split-ips")).toBeNull();
  });

  it("saves one section while keeping another's unsaved text, unsaved", async () => {
    await openPage();
    fireEvent.click(screen.getByTestId("node-rules-domains"));
    openText("domains");
    type("split-domains", "suffix:draft.example");
    fireEvent.click(screen.getByTestId("node-rules-ips"));
    openText("ips");
    type("split-ips", "203.0.113.0/24");
    fireEvent.click(screen.getByTestId("save-ips"));
    await waitFor(() => expect(active().split.ips).toEqual(["203.0.113.0/24"]));
    expect(active().split.domains).toEqual([{ Suffix: "ir" }, { Exact: "localhost" }]);
    expect(screen.getByTestId("unsaved-domains")).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByTestId("unsaved-ips")).not.toBeInTheDocument());
    openTab(t("split_tab_domains"));
    expect(box("split-domains")!.value).toBe("suffix:draft.example");
  });

  it("applies a geo preset without discarding or saving typed text", async () => {
    await openPage();
    fireEvent.click(screen.getByTestId("node-rules-ips"));
    openText("ips");
    type("split-ips", "203.0.113.7");
    openTab(t("split_tab_geo"));
    fireEvent.click(screen.getByText(t("split_preset_bypass_lan")));
    await waitFor(() => expect(active().split.ips).toContain("172.16.0.0/12"));
    expect(active().split.ips).not.toContain("203.0.113.7");
    openTab(t("split_tab_ips"));
    expect(box("split-ips")!.value.split("\n")).toEqual(
      expect.arrayContaining(["203.0.113.7", "172.16.0.0/12"])
    );
  });

  it("refills the editors after switching profile", async () => {
    mockBackend.routing.routing[1].split.ips = ["198.51.100.1"];
    await openPage();
    fireEvent.keyDown(screen.getByTestId("profile-select"), { key: "Enter" });
    fireEvent.keyDown(await screen.findByRole("option", { name: "Full Tunnel" }), { key: "Enter" });
    fireEvent.click(await screen.findByTestId("node-rules-ips"));
    openText("ips");
    expect(box("split-ips")!.value).toBe("198.51.100.1");
  });

  it("states the actual route of automatic and fixed groups in both modes", async () => {
    await openPage();
    const outcome = () => screen.getByTestId("rules-outcome-domains");
    expect(outcome()).toHaveTextContent(t("split_route_direct") + t("split_auto_opposite"));

    active().split.rule_groups = { ips: { enabled: true, target: "Proxy" } };
    fireEvent.click(screen.getByTestId("toggle-my-system"));
    await waitFor(() => expect(outcome()).toHaveTextContent(t("split_route_vpn") + t("split_auto_opposite")));
  });

  it.each([
    ["Exclude", "Proxy", "split_route_vpn", "split_always_vpn"],
    ["Exclude", null, "split_route_direct", "split_auto_opposite"],
    ["Include", "Direct", "split_route_direct", "split_always_direct"],
    ["Include", null, "split_route_vpn", "split_auto_opposite"],
  ] as const)("labels a %s group pinned to %s", async (mode, target, badge, wording) => {
    active().split.mode = mode;
    if (target) active().split.rule_groups = { ips: { enabled: true, target } };
    await openPage();
    expect(screen.getByTestId("rules-outcome-ips")).toHaveTextContent(t(badge) + t(wording));
  });

  const field = (testId: string) => screen.getByTestId(testId) as HTMLTextAreaElement;
  const enter = (testId: string, value: string, extra: object = {}) => {
    fireEvent.change(field(testId), { target: { value } });
    fireEvent.keyDown(field(testId), { key: "Enter", ...extra });
  };
  const openDialog = async () => {
    openMenu("add-rule");
    fireEvent.click(await screen.findByTestId("menu-add-rules"));
    await screen.findByTestId("add-dialog");
  };

  it("adds valid entries from the toolbar dialog and keeps the invalid ones", async () => {
    await openPage();
    await openDialog();
    const text = "new.example, 172.20.0.0/14, 10.0.0.0/8\nlocalhost 999.1.1.1\nhttps://u:p@New.Example/x";
    fireEvent.change(field("add-dialog"), { target: { value: text } });
    const preview = screen.getByTestId("add-dialog-preview");
    expect(preview).toHaveTextContent("Website: new.example and its subdomains");
    expect(preview).toHaveTextContent("IP range: 172.20.0.0/14");
    expect(preview).toHaveTextContent("10.0.0.0/8 (already in the list)");
    expect(preview).toHaveTextContent("999.1.1.1: " + t("split_err_ip"));
    expect(preview).toHaveTextContent("localhost (already in the list)");
    expect(preview).toHaveTextContent("Websites will go: DIRECT");

    // Shift+Enter is left to the browser; plain Enter only moves to Add while something is wrong.
    fireEvent.keyDown(field("add-dialog"), { key: "Enter", shiftKey: true });
    fireEvent.keyDown(field("add-dialog"), { key: "Enter" });
    expect(screen.getByTestId("add-dialog-submit")).toHaveFocus();
    expect(active().split.ips).toEqual(["192.168.0.0/16", "10.0.0.0/8"]);

    fireEvent.click(screen.getByTestId("add-dialog-submit"));
    await waitFor(() => expect(active().split.ips).toEqual(["192.168.0.0/16", "10.0.0.0/8", "172.20.0.0/14"]));
    expect(active().split.domains).toEqual([{ Suffix: "ir" }, { Exact: "localhost" }, { Suffix: "new.example" }]);
    expect(field("add-dialog").value).toBe("999.1.1.1");
  });

  it("closes the dialog after a clean add, honouring the subdomain choice", async () => {
    await openPage();
    await openDialog();
    fireEvent.change(field("add-dialog"), { target: { value: "one.example *.two.example" } });
    fireEvent.click(screen.getByTestId("add-dialog-subdomains"));
    fireEvent.keyDown(field("add-dialog"), { key: "Enter" });
    await waitFor(() =>
      expect(active().split.domains.slice(2)).toEqual([{ Exact: "one.example" }, { Suffix: "two.example" }])
    );
    await waitFor(() => expect(screen.queryByTestId("add-dialog")).not.toBeInTheDocument());
  });

  it("says when the target group is off and rules are off", async () => {
    active().split.mode = "Off";
    active().split.rule_groups = { ips: { enabled: false } };
    await openPage();
    await openDialog();
    fireEvent.change(field("add-dialog"), { target: { value: "1.2.3.4" } });
    const preview = screen.getByTestId("add-dialog-preview");
    expect(preview).toHaveTextContent(t("split_add_group_off"));
    expect(preview).toHaveTextContent(t("split_add_mode_off"));
  });

  it("opens a section from the canvas + button and sends entries to the right group", async () => {
    await openPage();
    fireEvent.click(screen.getByTestId("add-rule-domains"));
    await waitFor(() => expect(field("add-domains")).toHaveFocus());
    enter("add-domains", "[2001:db8::1]:443");
    await waitFor(() => expect(active().split.ips).toEqual(["192.168.0.0/16", "10.0.0.0/8", "2001:db8::1"]));
    expect(await screen.findByText("IP entries added to “IP addresses”: 1")).toBeInTheDocument();
    expect(active().split.domains).toHaveLength(2);
  });

  it("removes a row and undoes it in place without touching unsaved text", async () => {
    await openPage();
    fireEvent.click(screen.getByTestId("node-rules-domains"));
    openText("domains");
    type("split-domains", "suffix:ir\nlocalhost\nsuffix:draft.example");
    fireEvent.click(screen.getByRole("button", { name: "Remove ir (With subdomains)" }));
    await waitFor(() => expect(active().split.domains).toEqual([{ Exact: "localhost" }]));
    expect(box("split-domains")!.value).toBe("localhost\nsuffix:draft.example");
    expect(screen.getByTestId("unsaved-domains")).toBeInTheDocument();

    fireEvent.click(await screen.findByRole("button", { name: t("split_undo") }));
    await waitFor(() => expect(active().split.domains).toEqual([{ Suffix: "ir" }, { Exact: "localhost" }]));
    expect(box("split-domains")!.value).toBe("suffix:ir\nlocalhost\nsuffix:draft.example");
  });

  it("appends an added row to unsaved text without saving it", async () => {
    await openPage();
    fireEvent.click(screen.getByTestId("node-rules-ips"));
    openText("ips");
    type("split-ips", "203.0.113.7");
    enter("add-ips", "192.0.2.1");
    await waitFor(() => expect(active().split.ips).toEqual(["192.168.0.0/16", "10.0.0.0/8", "192.0.2.1"]));
    expect(box("split-ips")!.value).toBe("203.0.113.7\n192.0.2.1");
    expect(screen.getByTestId("unsaved-ips")).toBeInTheDocument();
  });

  it("filters and caps a long list", async () => {
    active().split.ips = Array.from({ length: 1200 }, (_, i) => `10.0.${i >> 8}.${i & 255}`);
    await openPage();
    fireEvent.click(screen.getByTestId("node-rules-ips"));
    const rows = () => screen.getByTestId("rows-ips").children.length;
    expect(rows()).toBe(100);
    fireEvent.click(screen.getByText("Show more (1100)"));
    expect(rows()).toBe(200);
    fireEvent.change(screen.getByTestId("rows-ips-filter"), { target: { value: "10.0.4.175" } });
    expect(rows()).toBe(1);
  });

  it("toggles a suggested app from the Add menu", async () => {
    await openPage();
    openMenu("add-app");
    const item = await screen.findByTestId("preset-discord");
    expect(item).toHaveAttribute("aria-checked", "true");
    fireEvent.click(item);
    await waitFor(() => expect(screen.queryByTestId("node-app-discord.exe")).not.toBeInTheDocument());
  });

  it("removes all apps only after confirming", async () => {
    await openPage();
    openMenu("profile-menu");
    fireEvent.click(await screen.findByTestId("menu-remove-all"));
    expect(screen.getByRole("alertdialog")).toHaveTextContent("this profile: 2.");
    fireEvent.click(screen.getByTestId("confirm-cancel"));
    // Focus returns to the menu button once the dialog has closed.
    await waitFor(() => expect(screen.getByTestId("profile-menu")).toHaveFocus());
    expect(screen.getByTestId("node-app-discord.exe")).toBeInTheDocument();

    openMenu("profile-menu");
    fireEvent.click(await screen.findByTestId("menu-remove-all"));
    fireEvent.click(await screen.findByTestId("confirm-ok"));
    await waitFor(() => expect(screen.queryByTestId("node-app-discord.exe")).not.toBeInTheDocument());
    await waitFor(() => expect(active().split.app_routes).toEqual([]));
  });

  it("deletes a profile only after confirming, and offers it only with more than one", async () => {
    await openPage();
    openMenu("profile-menu");
    fireEvent.click(await screen.findByTestId("menu-delete-profile"));
    fireEvent.click(screen.getByTestId("confirm-cancel"));
    // Focus returns to the menu button once the dialog has closed.
    await waitFor(() => expect(screen.getByTestId("profile-menu")).toHaveFocus());
    expect(mockBackend.routing.routing).toHaveLength(2);

    openMenu("profile-menu");
    fireEvent.click(await screen.findByTestId("menu-delete-profile"));
    fireEvent.click(await screen.findByTestId("confirm-ok"));
    await waitFor(() => expect(mockBackend.routing.routing.map((r) => r.id)).toEqual(["all-vpn"]));

    openMenu("profile-menu");
    await screen.findByTestId("menu-new-profile");
    expect(screen.queryByTestId("menu-delete-profile")).not.toBeInTheDocument();
  });

  it("browses for a program from the typing dialog, and cancelling changes nothing", async () => {
    const browse = vi.spyOn(ipc, "browseExeFile").mockResolvedValue(null);
    await openPage();
    openMenu("add-app");
    fireEvent.click(await screen.findByTestId("menu-type-exe"));
    const button = await screen.findByTestId("manual-browse");
    fireEvent.click(button);
    await waitFor(() => expect(browse).toHaveBeenCalledTimes(1));
    expect(screen.getByTestId("manual-browse")).toBeInTheDocument();

    browse.mockResolvedValue("C:\\Apps\\Foo.exe");
    fireEvent.click(button);
    await waitFor(() => expect(screen.queryByTestId("manual-browse")).not.toBeInTheDocument());
    await waitFor(() =>
      expect(active().split.app_routes?.some((r) => "Name" in r.matcher && r.matcher.Name === "Foo.exe")).toBe(true)
    );
    browse.mockRestore();
  });

  it("switches a name rule to the program's full path and back", async () => {
    await openPage();
    const card = () => screen.getByTestId("node-app-discord.exe");
    const discord = () => active().split.app_routes?.find((r) => JSON.stringify(r.matcher).includes("Discord.exe"));
    fireEvent.click(within(card()).getByText("Matches any location"));
    await waitFor(() =>
      expect(discord()?.matcher).toEqual({ Path: "C:\\Users\\User\\AppData\\Local\\Discord\\app-1.0\\Discord.exe" })
    );
    fireEvent.click(within(card()).getByText("Only this exact location"));
    await waitFor(() => expect(discord()?.matcher).toEqual({ Name: "Discord.exe" }));
  });
});
