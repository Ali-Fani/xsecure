// SPDX-License-Identifier: MIT

import { describe, expect, it, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { I18nProvider } from "@/i18n";
import { ServerDetailModal } from "@/components/servers/ServerDetailModal";
import { blankVariant, fromInput, tidy, writePath } from "@/components/servers/profile-fields";
import { ipc } from "@/lib/ipc";

describe("server settings fields", () => {
  it("turns inputs into the types the service expects", () => {
    expect(fromInput({ key: "sni", type: "text" }, "")).toBeNull();
    expect(fromInput({ key: "uuid", type: "secret", required: true }, "")).toBe("");
    expect(fromInput({ key: "mtu", type: "number" }, "1280")).toBe(1280);
    expect(tidy({ alpn: ["h2", " ", "h3 "] })).toEqual({ alpn: ["h2", "h3"] });
    expect(writePath({ awg: { jc: 1 } }, "awg.jmin", 2)).toEqual({ awg: { jc: 1, jmin: 2 } });
    expect(blankVariant("transport", "Tcp")).toBe("Tcp");
    expect(blankVariant("transport", "Ws")).toEqual({ Ws: { path: "", host: null } });
  });
});

describe("server details dialog", () => {
  it("is read-only with the password hidden until edited, then saves", async () => {
    vi.spyOn(ipc, "getProfile").mockResolvedValue({
      managed: false,
      profile: {
        name: "Node",
        server: "a.example.com",
        port: 443,
        protocol: { Trojan: { password: "s3cret", security: "None", transport: "Tcp", mux: false } },
      },
    });
    const update = vi.spyOn(ipc, "updateProfile").mockResolvedValue("p1");
    const onClose = vi.fn();
    render(
      <I18nProvider>
        <ServerDetailModal profileId="p1" profiles={[]} onClose={onClose} onSaved={vi.fn()} />
      </I18nProvider>
    );

    const server = await screen.findByLabelText("Server");
    expect(server).toHaveAttribute("readonly");
    expect(screen.getByLabelText("Password")).toHaveAttribute("type", "password");

    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    expect(update).not.toHaveBeenCalled();
    fireEvent.change(server, { target: { value: "b.example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(update).toHaveBeenCalledWith(
      "p1",
      expect.objectContaining({ server: "b.example.com" }),
      false
    );
  });
});
