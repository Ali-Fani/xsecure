// SPDX-License-Identifier: MIT

// Builds the `ikev2://` share link accepted by the backend importer:
// ikev2://user:password@host[:port]?auth=...#name
// The link carries credentials: never log it.

/** Auth methods the Windows dialer can use (it only supplies a username and password). */
export const IKEV2_AUTH_METHODS = [{ value: "eap-mschapv2", label: "EAP-MSCHAPv2" }] as const;

export type IkeV2AuthMethod = (typeof IKEV2_AUTH_METHODS)[number]["value"];

export interface IkeV2LinkParams {
  host: string;
  port?: number;
  username: string;
  password: string;
  auth: IkeV2AuthMethod;
  name?: string;
}

/**
 * Returns the host as it must appear in the link (IPv6 bracketed), or null if invalid.
 * Non-ASCII names are rejected: the backend does not IDNA-convert hosts of `ikev2://` links.
 */
export function formatIkeV2Host(raw: string): string | null {
  const host = raw.trim();
  const bare = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  if (bare.includes(":")) {
    // At least two colons, so that "host:port" typed into the server field is rejected.
    return /^[0-9A-Fa-f.]*:[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*$/.test(bare) ? `[${bare}]` : null;
  }
  return /^(?!-)[A-Za-z0-9._-]+$/.test(host) ? host : null;
}

export function buildIkeV2Link({ host, port, username, password, auth, name }: IkeV2LinkParams): string {
  const authority = formatIkeV2Host(host);
  if (!authority) throw new Error("invalid IKEv2 host");
  const userInfo = `${encodeURIComponent(username)}:${encodeURIComponent(password)}`;
  const portPart = port === undefined ? "" : `:${port}`;
  const fragment = name ? `#${encodeURIComponent(name)}` : "";
  return `ikev2://${userInfo}@${authority}${portPart}?auth=${auth}${fragment}`;
}
