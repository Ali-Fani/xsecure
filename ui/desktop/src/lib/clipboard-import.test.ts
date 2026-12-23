// SPDX-License-Identifier: MIT

import { describe, expect, it } from "vitest";
import { classifyClipboardText } from "./clipboard-import";

describe("classifyClipboardText", () => {
  it("detects empty and whitespace-only text", () => {
    expect(classifyClipboardText("")).toEqual({ kind: "empty" });
    expect(classifyClipboardText("  \n\t ")).toEqual({ kind: "empty" });
    expect(classifyClipboardText(null)).toEqual({ kind: "empty" });
  });

  it("detects a single share link", () => {
    expect(classifyClipboardText("vless://uuid@example.com:443?type=ws#x").kind).toBe("profiles");
    expect(classifyClipboardText("hy2://pw@example.com:443").kind).toBe("profiles");
    expect(classifyClipboardText("tor://direct#Tor").kind).toBe("profiles");
  });

  it("detects multiple share links", () => {
    const text = "vmess://abc\r\ntrojan://pw@example.com:443#a\n\nss://xyz";
    expect(classifyClipboardText(text).kind).toBe("profiles");
  });

  it("recognizes an exported OpenVPN link for clipboard import", () => {
    const text = "openvpn:///eyJuYW1lIjoiV29yayJ9";
    expect(classifyClipboardText(text)).toEqual({ kind: "profiles", text });
  });

  it("detects base64 link lists", () => {
    const b64 = btoa("vless://uuid@example.com:443#a\ntrojan://pw@example.com:443#b");
    expect(classifyClipboardText(b64).kind).toBe("profiles");
  });

  it("does not treat arbitrary base64 as profiles", () => {
    expect(classifyClipboardText(btoa("hello world, nothing to see here")).kind).toBe(
      "unrecognized"
    );
  });

  it("detects WireGuard / AmneziaWG configs", () => {
    const conf = "[Interface]\nPrivateKey = abc\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = def";
    expect(classifyClipboardText(conf).kind).toBe("profiles");
  });

  it("detects a single https subscription URL", () => {
    const res = classifyClipboardText("  https://sub.example.com/api/v1/abc?token=1  ");
    expect(res).toEqual({
      kind: "subscription_url",
      url: "https://sub.example.com/api/v1/abc?token=1",
      suggestedName: "sub.example.com",
    });
  });

  it("does not treat http or multi-line URLs as subscriptions", () => {
    expect(classifyClipboardText("http://example.com/sub").kind).toBe("unrecognized");
    expect(classifyClipboardText("https://a.example.com\nhttps://b.example.com").kind).toBe(
      "unrecognized"
    );
  });

  it("flags unrecognized text", () => {
    expect(classifyClipboardText("just some notes").kind).toBe("unrecognized");
  });
});
