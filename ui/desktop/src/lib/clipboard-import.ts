// SPDX-License-Identifier: MIT

// Classifies raw clipboard text. Clipboard contents are sensitive (credentials, UUIDs,
// subscription URLs): never log them or include them in error strings.

export type ClipboardClassification =
  | { kind: "empty" }
  | { kind: "subscription_url"; url: string; suggestedName: string }
  | { kind: "profiles"; text: string }
  | { kind: "unrecognized" };

const SHARE_LINK_RE =
  /^\s*(vless|vmess|trojan|ss|hysteria2|hy2|tuic|naive|wg|awg|openconnect|tor|psiphon):\/\//im;
const INTERFACE_RE = /^\s*\[Interface\]\s*$/im;
const BASE64_RE = /^[A-Za-z0-9+/_-]{16,}={0,2}$/;

function looksLikeProfileText(text: string): boolean {
  return SHARE_LINK_RE.test(text) || INTERFACE_RE.test(text);
}

function decodeBase64(token: string): string | null {
  try {
    const std = token.replace(/-/g, "+").replace(/_/g, "/");
    const padded = std + "=".repeat((4 - (std.length % 4)) % 4);
    const bin = atob(padded);
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  } catch {
    return null;
  }
}

export function hostFromUrl(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return "";
  }
}

export function classifyClipboardText(raw: string | null | undefined): ClipboardClassification {
  const text = (raw ?? "").trim();
  if (!text) return { kind: "empty" };

  const isSingleLine = !/[\r\n]/.test(text);
  if (isSingleLine && /^https:\/\/\S+$/i.test(text) && !looksLikeProfileText(text)) {
    const host = hostFromUrl(text);
    if (host) return { kind: "subscription_url", url: text, suggestedName: host };
  }

  if (looksLikeProfileText(text)) return { kind: "profiles", text };

  // Base64-encoded link list (commonly a whole subscription body pasted as one blob).
  const compact = text.replace(/\s+/g, "");
  if (BASE64_RE.test(compact)) {
    const decoded = decodeBase64(compact);
    if (decoded && looksLikeProfileText(decoded)) return { kind: "profiles", text };
  }

  return { kind: "unrecognized" };
}
