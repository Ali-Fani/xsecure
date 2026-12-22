// SPDX-License-Identifier: MIT

import { describe, expect, it, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import en from "@/i18n/en.json";
import fa from "@/i18n/fa.json";
import { I18nProvider, useI18n } from "@/i18n";
import {
  APP_PRESETS,
  normalizeAppRoutes,
  togglePresetRoute,
  withAppRoutes,
} from "@/lib/split-helpers";
import type { SplitTunnel } from "@/lib/ipc-types";
import { mockBackend } from "@/lib/ipc-mock";
import App from "@/App";

describe("i18n EN/FA parity", () => {
  it("contains identical non-empty keys in en.json and fa.json", () => {
    const enKeys = Object.keys(en).sort();
    const faKeys = Object.keys(fa).sort();
    expect(faKeys).toEqual(enKeys);
    for (const k of enKeys) {
      expect((en as Record<string, string>)[k].trim().length).toBeGreaterThan(0);
      expect((fa as Record<string, string>)[k].trim().length).toBeGreaterThan(0);
    }
  });

  it("synchronizes html dir and lang when toggling RTL", async () => {
    function LangButton() {
      const { dir, language, setLanguage } = useI18n();
      return (
        <button onClick={() => setLanguage(language === "en" ? "fa" : "en")}>
          {dir}
        </button>
      );
    }
    render(
      <I18nProvider initialLanguage="en">
        <LangButton />
      </I18nProvider>
    );
    expect(document.documentElement.dir).toBe("ltr");
    expect(document.documentElement.lang).toBe("en");
    fireEvent.click(screen.getByText("ltr"));
    await waitFor(() => {
      expect(document.documentElement.dir).toBe("rtl");
      expect(document.documentElement.lang).toBe("fa");
    });
  });
});

describe("Visual Split Tunneling helpers", () => {
  it("migrates legacy apps into app_routes and toggles presets cleanly", () => {
    const split: SplitTunnel = {
      mode: "Exclude",
      apps: [{ Name: "steam.exe" }],
      ips: [],
      domains: [],
      geoip: [],
      geosite: [],
    };
    const routes = normalizeAppRoutes(split);
    expect(routes).toEqual([{ matcher: { Name: "steam.exe" }, target: "Direct" }]);

    const discord = APP_PRESETS.find((p) => p.id === "discord")!;
    const added = togglePresetRoute(routes, discord);
    expect(added.some((r) => "Name" in r.matcher && r.matcher.Name === "Discord.exe")).toBe(true);

    const projected = withAppRoutes(split, added);
    expect(projected.apps).toEqual([{ Name: "steam.exe" }]);
    expect(projected.app_routes?.length).toBe(2);

    const removed = togglePresetRoute(added, discord);
    expect(removed.length).toBe(1);
  });
});

describe("App integration (mock IPC)", () => {
  beforeEach(async () => {
    mockBackend.failNextSwitchFor = null;
    await mockBackend.disconnect();
    mockBackend.usage.all_time_up_bytes = 5_000_000;
    mockBackend.usage.all_time_down_bytes = 15_000_000;
  });

  it("keeps hero card bound to status.active_profile_id on failed server.switch", async () => {
    await mockBackend.connect("de-fra-01", "tun");
    render(<App />);
    await waitFor(() => {
      expect(screen.getByTestId("hero-server-name")).toHaveTextContent(
        "Frankfurt #1 (VLESS Reality)"
      );
    });

    // Simulate failed switch to nl-ams-02 on Servers page
    mockBackend.failNextSwitchFor = "nl-ams-02";
    fireEvent.click(screen.getByTestId("nav-servers"));
    await waitFor(() => {
      expect(screen.getByTestId("server-card-nl-ams-02")).toBeInTheDocument();
    });
    fireEvent.click(screen.getByTestId("server-card-nl-ams-02"));
    await waitFor(() => {
      expect(mockBackend.status.active_profile_id).toBe("de-fra-01");
    });

    fireEvent.click(screen.getByTestId("nav-home"));
    await waitFor(() => {
      expect(screen.getByTestId("hero-server-name")).toHaveTextContent(
        "Frankfurt #1 (VLESS Reality)"
      );
    });
  });

  it("renders visual split canvas and toggles preset & wire pill", async () => {
    render(<App />);
    fireEvent.click(screen.getByTestId("nav-split"));
    await waitFor(() => {
      expect(screen.getByTestId("split-canvas")).toBeInTheDocument();
    });
    fireEvent.keyDown(screen.getByTestId("add-app"), { key: "Enter" });
    fireEvent.click(await screen.findByTestId("preset-telegram"));
    await waitFor(() => {
      expect(screen.getByTestId("node-app-telegram.exe")).toBeInTheDocument();
    });
    const pill = screen.getByTestId("toggle-app-telegram.exe");
    expect(pill).toHaveTextContent("VPN");
    fireEvent.click(pill);
    await waitFor(() => {
      expect(screen.getByTestId("toggle-app-telegram.exe")).toHaveTextContent("DIRECT");
    });
  });

  it("opens the inspector from a rule group node and runs the toolbar rule tester", async () => {
    render(<App />);
    fireEvent.click(screen.getByTestId("nav-split"));
    await waitFor(() => expect(screen.getByTestId("node-rules-domains")).toBeInTheDocument());
    expect(screen.queryByTestId("split-inspector")).not.toBeInTheDocument();
    fireEvent.click(screen.getByTestId("node-rules-domains"));
    expect(screen.getByTestId("split-inspector")).toBeInTheDocument();

    fireEvent.click(screen.getByTestId("toolbar-test-btn"));
    fireEvent.change(screen.getByTestId("tester-input"), { target: { value: "localhost" } });
    fireEvent.click(screen.getByTestId("tester-run"));
    await waitFor(() => expect(screen.getByTestId("test-result-pill")).toBeInTheDocument());
  });

  it("only offers presets for apps detected on the device", async () => {
    render(<App />);
    fireEvent.click(screen.getByTestId("nav-split"));
    await screen.findByTestId("split-canvas");
    fireEvent.keyDown(screen.getByTestId("add-app"), { key: "Enter" });
    await screen.findByTestId("preset-steam");
    expect(screen.queryByTestId("preset-nonexistent")).not.toBeInTheDocument();
  });

  it("disables an app rule and pins a rule group independently of My System", async () => {
    render(<App />);
    fireEvent.click(screen.getByTestId("nav-split"));
    const toggle = await screen.findByTestId("toggle-enabled-discord.exe");
    expect(toggle).toHaveAttribute("aria-checked", "true");
    fireEvent.click(toggle);
    await waitFor(() =>
      expect(screen.getByTestId("toggle-enabled-discord.exe")).toHaveAttribute("aria-checked", "false")
    );
    const group = screen.getByTestId("toggle-enabled-rules-domains");
    fireEvent.click(group);
    await waitFor(() =>
      expect(screen.getByTestId("toggle-enabled-rules-domains")).toHaveAttribute("aria-checked", "false")
    );
    fireEvent.click(screen.getByTestId("toggle-rules"));
    await waitFor(() => expect(screen.getByTestId("toggle-rules")).toHaveAttribute("aria-checked", "false"));
    expect(screen.getByTestId("toggle-my-system")).toBeDisabled();
  });

  it("renders Statistics page and resets All-Time via confirmation AlertDialog", async () => {
    render(<App />);
    fireEvent.click(screen.getByTestId("nav-stats"));
    await waitFor(() => {
      expect(screen.getByTestId("stats-all-time-total")).toBeInTheDocument();
    });
    expect(screen.getByRole("img", { name: /daily traffic/i })).toBeInTheDocument();

    fireEvent.click(screen.getByTestId("stats-reset-all-trigger"));
    await waitFor(() => {
      expect(screen.getByTestId("stats-reset-all-confirm")).toBeInTheDocument();
    });
    fireEvent.click(screen.getByTestId("stats-reset-all-confirm"));
    await waitFor(() => {
      expect(screen.getByTestId("stats-all-time-total")).toHaveTextContent("0 B");
    });
  });
});
