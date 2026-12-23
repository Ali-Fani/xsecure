// SPDX-License-Identifier: MIT

import { needsOvpnAuth, withOvpnAuth } from "@/lib/ovpn-auth";
import { describe, expect, it, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { I18nProvider } from "@/i18n";
import { AddVpnTab } from "@/components/servers/AddVpnTab";
import { buildIkeV2Link, formatIkeV2Host } from "@/lib/ikev2-link";

function renderTab() {
  const onImportText = vi.fn(async () => true);
  const view = render(
    <I18nProvider initialLanguage="en">
      <AddVpnTab onImportText={onImportText} onCustomAdded={vi.fn()} onPasteClipboard={async () => null} />
    </I18nProvider>
  );
  return { onImportText, ...view };
}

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
});

describe("ovpn credentials", () => {
  it("asks only when the file requests credentials it does not carry", () => {
    const conf = "client\nremote vpn.example.com 1194\nauth-user-pass\n";
    expect(needsOvpnAuth(conf)).toBe(true);
    expect(needsOvpnAuth(withOvpnAuth(conf, "alice", "pw"))).toBe(false);
    expect(needsOvpnAuth("client\n# auth-user-pass\n")).toBe(false);
  });
});
