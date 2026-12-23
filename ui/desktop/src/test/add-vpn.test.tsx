// SPDX-License-Identifier: MIT

import { needsOvpnAuth, withOvpnAuth } from "@/lib/ovpn-auth";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { toast } from "sonner";
import { I18nProvider, en } from "@/i18n";
import { AddVpnTab } from "@/components/servers/AddVpnTab";
import { ipc } from "@/lib/ipc";
import { buildIkeV2Link, formatIkeV2Host } from "@/lib/ikev2-link";

function renderTab(opts?: {
  onImportText?: (text: string) => Promise<boolean>;
  onCustomAdded?: (id: string) => Promise<void> | void;
}) {
  const onImportText = vi.fn(opts?.onImportText ?? (async () => true));
  const onCustomAdded = vi.fn(opts?.onCustomAdded ?? (() => {}));
  const view = render(
    <I18nProvider initialLanguage="en">
      <AddVpnTab
        onImportText={onImportText}
        onCustomAdded={onCustomAdded}
        onPasteClipboard={async () => null}
      />
    </I18nProvider>
  );
  return { onImportText, onCustomAdded, ...view };
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const type = (label: string, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } });

describe("IKEv2 link builder", () => {
  it("percent-encodes credentials and name, and omits a blank port", () => {
    expect(
      buildIkeV2Link({
        host: "vpn.example.com",
        username: "corp\\a@b",
        password: "p:@/?#% 1",
        auth: "eap-mschapv2",
        name: "Work #1",
      })
    ).toBe(
      "ikev2://corp%5Ca%40b:p%3A%40%2F%3F%23%25%201@vpn.example.com?auth=eap-mschapv2#Work%20%231"
    );
  });

  it("brackets IPv6 and rejects hosts the backend would misread", () => {
    expect(formatIkeV2Host("2001:db8::1")).toBe("[2001:db8::1]");
    expect(formatIkeV2Host("[2001:db8::1]")).toBe("[2001:db8::1]");
    for (const bad of ["", "vpn.example.com:500", "a b", "a@b", "a/b", "a?b", "a#b", "-x", "bücher.example"]) {
      expect(formatIkeV2Host(bad)).toBeNull();
    }
  });
});

describe("Add VPN tab", () => {
  it("imports an IKEv2 link only once the inputs are valid", async () => {
    const { onImportText } = renderTab();
    fireEvent.click(screen.getByTestId("addvpn-tile-ikev2"));
    const submit = screen.getByTestId("addvpn-submit");

    type("Host", "vpn.example.com");
    fireEvent.click(submit); // no credentials
    type("Username", "alice");
    type("Password", "s3cret!");
    expect(onImportText).not.toHaveBeenCalled();

    type("Host", "vpn.example.com");
    fireEvent.click(submit);
    await waitFor(() =>
      expect(onImportText).toHaveBeenCalledWith(
        "ikev2://alice:s3cret!@vpn.example.com?auth=eap-mschapv2"
      )
    );
    await waitFor(() => expect(screen.getByLabelText("Password")).toHaveValue(""));
  });

  it("accepts and imports a whole .ovpn file unchanged", async () => {
    const { onImportText, container } = renderTab();
    const input = container.querySelector<HTMLInputElement>('input[type="file"]')!;
    expect(input.accept.split(",")).toContain(".ovpn");

    const content = "client\ndev tun\nremote vpn.example.com 1194\n<ca>\nMIIB\n</ca>\n";
    const file = new File([content], "work.ovpn");
    // jsdom's File has no text().
    Object.defineProperty(file, "text", { value: async () => content });
    fireEvent.change(input, { target: { files: [file] } });
    await waitFor(() => expect(onImportText).toHaveBeenCalledWith(content));
  });

  it("renders tiles in exact order with WireGuard selected and hides Psiphon and reservations", () => {
    const { container } = renderTab();
    const tileIds = Array.from(container.querySelectorAll<HTMLButtonElement>('[data-testid^="addvpn-tile-"]')).map(
      (btn) => btn.dataset.testid
    );
    expect(tileIds).toEqual([
      "addvpn-tile-wireguard",
      "addvpn-tile-tor",
      "addvpn-tile-openconnect",
      "addvpn-tile-ikev2",
      "addvpn-tile-links",
    ]);
    expect(screen.getByTestId("addvpn-tile-wireguard")).toHaveAttribute("aria-pressed", "true");
    for (const hidden of ["psiphon", "warp", "vpngate", "aether", "dnstt"]) {
      expect(screen.queryByTestId(`addvpn-tile-${hidden}`)).not.toBeInTheDocument();
    }
  });

  it("preserves per-provider drafts and shared name when switching away and back", () => {
    const { container } = renderTab();

    fireEvent.click(screen.getByTestId("addvpn-tile-tor"));
    fireEvent.change(screen.getByPlaceholderText(en.tor_name_placeholder), { target: { value: "Shared Label" } });
    fireEvent.click(screen.getByRole("switch"));
    fireEvent.change(screen.getByPlaceholderText(en.tor_bridges_placeholder), {
      target: { value: "obfs4 1.2.3.4:443" },
    });

    fireEvent.click(screen.getByTestId("addvpn-tile-openconnect"));
    expect(screen.getByPlaceholderText(en.oc_name_placeholder)).toHaveValue("Shared Label");
    fireEvent.change(screen.getByPlaceholderText(en.oc_host_placeholder), { target: { value: "vpn.corp.test" } });
    fireEvent.change(screen.getByDisplayValue("443"), { target: { value: "8443" } });
    fireEvent.change(container.querySelector<HTMLInputElement>('input[type="password"]')!, {
      target: { value: "oc-secret" },
    });

    fireEvent.click(screen.getByTestId("addvpn-tile-ikev2"));
    expect(screen.getByPlaceholderText(en.ikev2_name_placeholder)).toHaveValue("Shared Label");
    type("Host", "ike.corp.test");
    type("Username", "alice");
    type("Password", "ike-secret");

    fireEvent.click(screen.getByTestId("addvpn-tile-tor"));
    expect(screen.getByRole("switch")).toHaveAttribute("aria-checked", "true");
    expect(screen.getByPlaceholderText(en.tor_bridges_placeholder)).toHaveValue("obfs4 1.2.3.4:443");

    fireEvent.click(screen.getByTestId("addvpn-tile-openconnect"));
    expect(screen.getByPlaceholderText(en.oc_host_placeholder)).toHaveValue("vpn.corp.test");
    expect(screen.getByDisplayValue("8443")).toBeInTheDocument();
    expect(container.querySelector<HTMLInputElement>('input[type="password"]')!).toHaveValue("oc-secret");

    fireEvent.click(screen.getByTestId("addvpn-tile-ikev2"));
    expect(screen.getByLabelText("Host")).toHaveValue("ike.corp.test");
    expect(screen.getByLabelText("Username")).toHaveValue("alice");
    expect(screen.getByLabelText("Password")).toHaveValue("ike-secret");
  });

  it("submits Tor bridges with exact payload and reports validation errors without IPC", async () => {
    const addCustom = vi.spyOn(ipc, "addCustomProfile").mockResolvedValue("tor-1");
    const errToast = vi.spyOn(toast, "error").mockImplementation(() => "");
    const okToast = vi.spyOn(toast, "success").mockImplementation(() => "");
    const { onCustomAdded } = renderTab();

    fireEvent.click(screen.getByTestId("addvpn-tile-tor"));
    fireEvent.click(screen.getByRole("switch"));
    fireEvent.click(screen.getByTestId("addvpn-submit"));
    expect(errToast).toHaveBeenCalledWith(en.tor_err_no_bridges);
    expect(addCustom).not.toHaveBeenCalled();

    fireEvent.change(screen.getByPlaceholderText(en.tor_name_placeholder), { target: { value: 'bad"name' } });
    fireEvent.click(screen.getByTestId("addvpn-submit"));
    expect(errToast).toHaveBeenCalledWith(en.tor_err_bad_name);
    expect(addCustom).not.toHaveBeenCalled();

    fireEvent.change(screen.getByPlaceholderText(en.tor_name_placeholder), { target: { value: "  Tor Node  " } });
    fireEvent.change(screen.getByPlaceholderText(en.tor_bridges_placeholder), {
      target: { value: " obfs4 1.1.1.1:443 \r\n\r\n obfs4 2.2.2.2:443 " },
    });
    fireEvent.click(screen.getByTestId("addvpn-submit"));

    await waitFor(() => expect(onCustomAdded).toHaveBeenCalledWith("tor-1"));
    expect(addCustom).toHaveBeenCalledTimes(1);
    expect(addCustom).toHaveBeenCalledWith({
      kind: "tor",
      name: "Tor Node",
      use_bridges: true,
      bridges: ["obfs4 1.1.1.1:443", "obfs4 2.2.2.2:443"],
    });
    expect(screen.getByPlaceholderText(en.tor_name_placeholder)).toHaveValue("");
    expect(screen.getByPlaceholderText(en.tor_bridges_placeholder)).toHaveValue("");
    expect(okToast).not.toHaveBeenCalled();
  });

  it("clears shared name, Tor bridge text and OpenConnect password across drafts before awaiting onCustomAdded", async () => {
    const addCustom = vi.spyOn(ipc, "addCustomProfile").mockResolvedValue("oc-1");
    let releaseAdded = () => {};
    const addedGate = new Promise<void>((resolve) => {
      releaseAdded = resolve;
    });
    const { container, onCustomAdded } = renderTab({ onCustomAdded: () => addedGate });

    // Populate Tor bridges first, then switch to OpenConnect.
    fireEvent.click(screen.getByTestId("addvpn-tile-tor"));
    fireEvent.click(screen.getByRole("switch"));
    fireEvent.change(screen.getByPlaceholderText(en.tor_bridges_placeholder), {
      target: { value: "obfs4 9.9.9.9:443" },
    });

    fireEvent.click(screen.getByTestId("addvpn-tile-openconnect"));
    fireEvent.change(screen.getByPlaceholderText(en.oc_name_placeholder), { target: { value: "Work OC" } });
    fireEvent.change(screen.getByPlaceholderText(en.oc_host_placeholder), { target: { value: " vpn.corp.test " } });
    fireEvent.change(screen.getByPlaceholderText(en.oc_user_placeholder), { target: { value: " alice " } });
    fireEvent.change(container.querySelector<HTMLInputElement>('input[type="password"]')!, {
      target: { value: " keep spaces " },
    });
    fireEvent.change(screen.getByPlaceholderText(en.oc_authgroup_placeholder), { target: { value: " staff " } });
    fireEvent.change(screen.getByPlaceholderText(en.oc_servercert_placeholder), {
      target: { value: " pin-sha256:xyz " },
    });

    fireEvent.click(screen.getByTestId("addvpn-submit"));

    await waitFor(() => expect(onCustomAdded).toHaveBeenCalledWith("oc-1"));
    expect(addCustom).toHaveBeenCalledWith({
      kind: "openconnect",
      name: "Work OC",
      host: "vpn.corp.test",
      port: 443,
      protocol: "anyconnect",
      username: "alice",
      password: " keep spaces ",
      authgroup: "staff",
      servercert: "pin-sha256:xyz",
    });

    // Cleared BEFORE onCustomAdded resolves.
    expect(screen.getByPlaceholderText(en.oc_name_placeholder)).toHaveValue("");
    expect(container.querySelector<HTMLInputElement>('input[type="password"]')!).toHaveValue("");
    expect(screen.getByPlaceholderText(en.oc_host_placeholder)).toHaveValue(" vpn.corp.test ");

    releaseAdded();
    await waitFor(() => expect(screen.getByTestId("addvpn-submit")).not.toBeDisabled());

    fireEvent.click(screen.getByTestId("addvpn-tile-tor"));
    expect(screen.getByRole("switch")).toHaveAttribute("aria-checked", "true");
    expect(screen.getByPlaceholderText(en.tor_bridges_placeholder)).toHaveValue("");
  });

  it("keeps name and IKEv2 password when onImportText returns false", async () => {
    const addCustom = vi.spyOn(ipc, "addCustomProfile");
    const { onImportText } = renderTab({ onImportText: async () => false });

    fireEvent.click(screen.getByTestId("addvpn-tile-ikev2"));
    fireEvent.change(screen.getByPlaceholderText(en.ikev2_name_placeholder), { target: { value: "Dup IKE" } });
    type("Host", "vpn.example.com");
    type("Username", "alice");
    type("Password", "s3cret!");

    fireEvent.click(screen.getByTestId("addvpn-submit"));
    await waitFor(() => expect(onImportText).toHaveBeenCalledTimes(1));
    expect(addCustom).not.toHaveBeenCalled();
    expect(screen.getByPlaceholderText(en.ikev2_name_placeholder)).toHaveValue("Dup IKE");
    expect(screen.getByLabelText("Password")).toHaveValue("s3cret!");
    expect(screen.getByTestId("addvpn-submit")).not.toBeDisabled();
  });

  it("blocks duplicate submissions while a request is pending", async () => {
    let resolveCustom!: (id: string) => void;
    const addCustom = vi.spyOn(ipc, "addCustomProfile").mockImplementation(
      () => new Promise<string>((resolve) => (resolveCustom = resolve))
    );
    const { onCustomAdded } = renderTab();

    fireEvent.click(screen.getByTestId("addvpn-tile-tor"));
    const submit = screen.getByTestId("addvpn-submit");
    fireEvent.click(submit);
    expect(submit).toBeDisabled();
    fireEvent.click(submit);
    expect(addCustom).toHaveBeenCalledTimes(1);

    resolveCustom("tor-slow");
    await waitFor(() => expect(onCustomAdded).toHaveBeenCalledWith("tor-slow"));
    await waitFor(() => expect(submit).not.toBeDisabled());
  });

  it("recovers busy state and keeps drafts when IPC or link import rejects", async () => {
    const errToast = vi.spyOn(toast, "error").mockImplementation(() => "");
    const addCustom = vi
      .spyOn(ipc, "addCustomProfile")
      .mockRejectedValueOnce(new Error("service offline"))
      .mockResolvedValueOnce("oc-retry");
    const { container, onCustomAdded } = renderTab();

    fireEvent.click(screen.getByTestId("addvpn-tile-openconnect"));
    fireEvent.change(screen.getByPlaceholderText(en.oc_name_placeholder), { target: { value: "Retry OC" } });
    fireEvent.change(screen.getByPlaceholderText(en.oc_host_placeholder), { target: { value: "vpn.example.com" } });
    fireEvent.change(container.querySelector<HTMLInputElement>('input[type="password"]')!, {
      target: { value: "pw123" },
    });

    const submit = screen.getByTestId("addvpn-submit");
    fireEvent.click(submit);
    await waitFor(() => expect(errToast).toHaveBeenCalledWith("Error: service offline"));
    expect(submit).not.toBeDisabled();
    expect(onCustomAdded).not.toHaveBeenCalled();
    expect(screen.getByPlaceholderText(en.oc_name_placeholder)).toHaveValue("Retry OC");
    expect(container.querySelector<HTMLInputElement>('input[type="password"]')!).toHaveValue("pw123");

    fireEvent.click(submit);
    await waitFor(() => expect(onCustomAdded).toHaveBeenCalledWith("oc-retry"));
    expect(addCustom).toHaveBeenCalledTimes(2);
    expect(screen.getByPlaceholderText(en.oc_name_placeholder)).toHaveValue("");
    expect(container.querySelector<HTMLInputElement>('input[type="password"]')!).toHaveValue("");
  });
});

describe("ovpn credentials", () => {
  it("asks only when the file requests credentials it does not carry", () => {
    const conf = "client\nremote vpn.example.com 1194\nauth-user-pass\n";
    expect(needsOvpnAuth(conf)).toBe(true);
    expect(needsOvpnAuth(withOvpnAuth(conf, "alice", "pw"))).toBe(false);
    expect(needsOvpnAuth("client\n# auth-user-pass\n")).toBe(false);
  });
});
