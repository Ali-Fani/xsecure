// SPDX-License-Identifier: MIT

// `.ovpn` files often say `auth-user-pass` and leave the credentials to the client. The backend
// reads them from an inline <auth-user-pass> block, so we ask and append one. Never log the result.

/** True when the text is an OpenVPN config that asks for credentials it does not carry. */
export function needsOvpnAuth(text: string): boolean {
  return /^[ \t]*auth-user-pass\b/im.test(text) && !/^[ \t]*<auth-user-pass>/im.test(text);
}

export function withOvpnAuth(text: string, username: string, password: string): string {
  return `${text.trimEnd()}\n<auth-user-pass>\n${username}\n${password}\n</auth-user-pass>\n`;
}
