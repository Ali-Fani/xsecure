// SPDX-License-Identifier: MIT

// Which settings each protocol has, and how to edit them. Settings not listed here are kept
// untouched when a server is saved. Keys match the service's JSON (crates/xsecure-core/src/profile.rs).

export type FieldType =
  | "text"
  | "secret"
  | "multiline"
  | "secretMultiline"
  | "number"
  | "bool"
  | "list"
  | "numbers"
  | "select"
  | "security"
  | "transport";

export interface Field {
  /** Key inside the protocol object; dots reach into nested objects (`awg.jc`). */
  key: string;
  type: FieldType;
  /** Always a string: blank stays "" instead of becoming null. */
  required?: boolean;
  options?: string[];
}

const text = (key: string, required = false): Field => ({ key, type: "text", required });
const secret = (key: string, required = false): Field => ({ key, type: "secret", required });
const num = (key: string): Field => ({ key, type: "number" });
const bool = (key: string): Field => ({ key, type: "bool" });
const list = (key: string): Field => ({ key, type: "list" });
const security: Field = { key: "security", type: "security" };
const transport: Field = { key: "transport", type: "transport" };
const login = [text("username"), secret("password")];
const wireguard = [
  secret("private_key", true),
  text("peer_public_key", true),
  secret("pre_shared_key"),
  list("local_addresses"),
  num("mtu"),
];

export const PROTOCOL_FIELDS: Record<string, Field[]> = {
  Vless: [secret("uuid", true), text("flow"), secret("encryption"), security, transport, bool("mux")],
  Vmess: [secret("uuid", true), num("alter_id"), text("cipher", true), security, transport, bool("mux")],
  Trojan: [secret("password", true), security, transport, bool("mux")],
  Shadowsocks: [text("method", true), secret("password", true), text("plugin"), text("plugin_opts"), bool("mux")],
  Hysteria2: [secret("password", true), text("sni"), bool("insecure"), secret("obfs_password")],
  Hysteria: [secret("auth"), num("up_mbps"), num("down_mbps"), text("obfs"), text("sni"), list("alpn"), bool("insecure")],
  Tuic: [secret("uuid", true), secret("password", true), text("congestion_control"), list("alpn"), text("sni"), bool("insecure")],
  WireGuard: [...wireguard, { key: "reserved", type: "numbers" }],
  Ssh: [text("user", true), secret("password"), { key: "private_key", type: "secretMultiline" }],
  AnyTls: [secret("password", true), security],
  ShadowTls: [num("version"), secret("password"), security],
  Naive: [...login, bool("quic"), text("sni"), bool("insecure")],
  Socks: login,
  Http: [...login, { key: "tls", type: "security" }],
  Tor: [list("bridges"), text("transport")],
  Psiphon: [text("region"), text("sponsor_id"), text("propagation_channel_id")],
  AmneziaWg: [
    ...wireguard,
    ...["jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"].map((k) => num(`awg.${k}`)),
    list("awg.dns"),
  ],
  OpenConnect: [
    {
      key: "protocol",
      type: "select",
      options: ["any_connect", "global_protect", "fortinet", "pulse", "nc", "f5", "array"],
    },
    ...login,
    text("authgroup"),
    text("servercert"),
  ],
  OpenVpn: [
    { key: "proto", type: "select", options: ["udp", "tcp"] },
    ...login,
    { key: "ovpn_config", type: "secretMultiline", required: true },
  ],
  IkeV2: login,
};

/** Variants of `security` / `transport`: a bare string, or `{ Name: { …fields } }`. */
export const VARIANTS: Record<"security" | "transport", Record<string, Field[]>> = {
  security: {
    None: [],
    Tls: [text("sni"), list("alpn"), text("fingerprint"), bool("insecure")],
    Reality: [text("sni"), text("public_key", true), text("short_id"), text("fingerprint")],
  },
  transport: {
    Tcp: [],
    Ws: [text("path", true), text("host")],
    Grpc: [text("service_name", true)],
    H2: [text("path", true), text("host")],
    HttpUpgrade: [text("path", true), text("host")],
    Quic: [],
    Xhttp: [text("path", true), text("host"), text("mode")],
  },
};

type Obj = Record<string, unknown>;

export function readPath(obj: Obj, key: string): unknown {
  return key.split(".").reduce<unknown>((o, k) => (o as Obj | undefined)?.[k], obj);
}

export function writePath(obj: Obj, key: string, value: unknown): Obj {
  const [head, ...rest] = key.split(".");
  return { ...obj, [head]: rest.length ? writePath((obj[head] as Obj) ?? {}, rest.join("."), value) : value };
}

export function variantName(value: unknown): string {
  return typeof value === "string" ? value : Object.keys((value as Obj) ?? {})[0] ?? "None";
}

/** A fresh variant with every setting blank, ready to be filled in. */
export function blankVariant(kind: "security" | "transport", name: string): unknown {
  const fields = VARIANTS[kind][name] ?? [];
  if (fields.length === 0) return name;
  return { [name]: Object.fromEntries(fields.map((f) => [f.key, fromInput(f, "")])) };
}

export function toInput(value: unknown): string {
  if (Array.isArray(value)) return value.join("\n");
  return value === null || value === undefined ? "" : String(value);
}

/**
 * Typed value for what is in an input. Lists keep their blank lines while being typed and are
 * trimmed by `tidy` on save.
 */
export function fromInput(field: Field, input: string): unknown {
  switch (field.type) {
    case "number":
      return input.trim() === "" ? null : Number(input);
    case "list":
      return input === "" ? [] : input.split("\n");
    case "numbers":
      return input.trim() === "" ? null : input.split(/[\s,]+/).filter(Boolean).map(Number);
    default:
      return input === "" && !field.required ? null : input;
  }
}

/** Drops blank list lines before saving. */
export function tidy(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((v) => (typeof v === "string" ? v.trim() : v)).filter((v) => v !== "");
  }
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value as Obj).map(([k, v]) => [k, tidy(v)]));
  }
  return value;
}
