// SPDX-License-Identifier: MIT

import { Shield } from "lucide-react";
import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { I18nProvider, en, fa } from "@/i18n";
import baseEn from "@/i18n/en.json";
import baseFa from "@/i18n/fa.json";
import { PROTOCOL_FIELDS, mergeProtocolFields } from "@/components/servers/profile-fields";
import { SETTINGS_TABS, mergeSettingsTabs } from "@/pages/settings/registry";
import {
  ADD_FORMS,
  PROVIDERS,
  collectProviders,
  visibleAddForms,
  type FormProps,
  type ProviderUi,
} from "@/providers";
import { secret, text } from "@/providers/fields";
import { mergeStrings, providerStrings } from "@/providers/strings";

const byId = (id: ProviderUi["id"]) => {
  const found = PROVIDERS.find((p) => p.id === id);
  if (!found) throw new Error(`Missing provider: ${id}`);
  return found;
};

describe("provider registry", () => {
  it("registers built-in providers and reserves future providers", () => {
    expect(PROVIDERS.map((p) => p.id)).toEqual([
      "tor",
      "psiphon",
      "openconnect",
      "ikev2",
      "warp",
      "vpngate",
      "aether",
      "dnstt",
    ]);

    expect(ADD_FORMS.map((f) => f.id)).toEqual(["tor", "openconnect", "ikev2"]);

    const psiphon = byId("psiphon");
    expect(psiphon.addServer?.visible).toBe(false);
    expect(psiphon.profileFields?.Psiphon).toBeDefined();

    expect(byId("vpngate").settingsTab?.group).toBe("protocols");
    expect(byId("warp").addServer).toBeUndefined();
    expect(byId("warp").settingsTab?.group).toBe("protocols");

    for (const id of ["aether", "dnstt"] as const) {
      const reserved = byId(id);
      expect(reserved.addServer).toBeUndefined();
      expect(reserved.settingsTab).toBeUndefined();
      expect(reserved.profileFields).toBeUndefined();
    }
  });

  it("rejects duplicate provider IDs", () => {
    expect(() => collectProviders([{ id: "warp" }, { id: "warp" }])).toThrow(/Duplicate provider id: warp/);
  });

  it("preserves all editor protocol fields, order, options and secret flags", () => {
    expect(Object.keys(PROTOCOL_FIELDS).sort()).toEqual(
      [
        "AmneziaWg",
        "AnyTls",
        "Http",
        "Hysteria",
        "Hysteria2",
        "IkeV2",
        "Naive",
        "OpenConnect",
        "OpenVpn",
        "Psiphon",
        "ShadowTls",
        "Shadowsocks",
        "Socks",
        "Ssh",
        "Tor",
        "Trojan",
        "Tuic",
        "Vless",
        "Vmess",
        "WireGuard",
      ].sort()
    );

    expect(PROTOCOL_FIELDS.Tor).toEqual([
      { key: "bridges", type: "list" },
      { key: "transport", type: "text", required: false },
    ]);
    expect(PROTOCOL_FIELDS.Psiphon).toEqual([
      { key: "region", type: "text", required: false },
      { key: "sponsor_id", type: "text", required: false },
      { key: "propagation_channel_id", type: "text", required: false },
    ]);
    expect(PROTOCOL_FIELDS.OpenConnect).toEqual([
      {
        key: "protocol",
        type: "select",
        options: ["any_connect", "global_protect", "fortinet", "pulse", "nc", "f5", "array"],
      },
      { key: "username", type: "text", required: false },
      { key: "password", type: "secret", required: false },
      { key: "authgroup", type: "text", required: false },
      { key: "servercert", type: "text", required: false },
    ]);
    expect(PROTOCOL_FIELDS.IkeV2).toEqual([
      { key: "username", type: "text", required: false },
      { key: "password", type: "secret", required: false },
    ]);

    // Base protocols keep secret flags intact too.
    expect(PROTOCOL_FIELDS.Vless[0]).toEqual({ key: "uuid", type: "secret", required: true });
    expect(PROTOCOL_FIELDS.OpenVpn[3]).toEqual({
      key: "ovpn_config",
      type: "secretMultiline",
      required: true,
    });
  });

  it("rejects duplicate protocol serde keys across base and providers", () => {
    const seen = new Set<string>();
    for (const provider of PROVIDERS) {
      for (const key of Object.keys(provider.profileFields ?? {})) {
        expect(seen.has(key)).toBe(false);
        seen.add(key);
      }
    }

    expect(() =>
      mergeProtocolFields({ Vless: [secret("uuid", true)] }, [{ profileFields: { Vless: [text("x")] } }])
    ).toThrow(/Duplicate protocol field definition: Vless/);

    expect(() =>
      mergeProtocolFields({}, [
        { profileFields: { CustomProto: [text("a")] } },
        { profileFields: { CustomProto: [text("b")] } },
      ])
    ).toThrow(/Duplicate protocol field definition: CustomProto/);
  });

  it("keeps core Settings tabs in order and rejects duplicate tab IDs", () => {
    expect(SETTINGS_TABS.map((tab) => tab.id)).toEqual([
      "general",
      "appearance",
      "connection",
      "chaining",
      "system",
      "warp",
      "vpngate",
    ]);
    expect(SETTINGS_TABS.filter((tab) => tab.group === "protocols").map((tab) => tab.id)).toEqual(["warp", "vpngate"]);

    const Dummy = () => null;
    expect(() =>
      mergeSettingsTabs(SETTINGS_TABS, [
        {
          settingsTab: {
            id: "general",
            group: "protocols",
            labelKey: "settings_tab_general",
            icon: Shield,
            component: Dummy,
          },
        },
      ])
    ).toThrow(/Duplicate settings tab id: general/);

    expect(() =>
      mergeSettingsTabs(SETTINGS_TABS, [
        {
          settingsTab: {
            id: "warp",
            group: "protocols",
            labelKey: "settings_group_protocols",
            icon: Shield,
            component: Dummy,
          },
        },
        {
          settingsTab: {
            id: "warp",
            group: "protocols",
            labelKey: "settings_group_protocols",
            icon: Shield,
            component: Dummy,
          },
        },
      ])
    ).toThrow(/Duplicate settings tab id: warp/);
  });

  it("merges EN/FA strings purely and rejects duplicate or mismatched locale keys", () => {
    expect(Object.keys(en).sort()).toEqual(Object.keys(fa).sort());
    expect({ en, fa }).toEqual(mergeStrings({ en: baseEn, fa: baseFa }, providerStrings));

    const base = { en: { a: "A" }, fa: { a: "آ" } };
    const merged = mergeStrings(base, [{ en: { b: "B" }, fa: { b: "ب" } }] as const);
    expect(merged).toEqual({ en: { a: "A", b: "B" }, fa: { a: "آ", b: "ب" } });
    // Pure: base was not mutated.
    expect(base).toEqual({ en: { a: "A" }, fa: { a: "آ" } });

    expect(() => mergeStrings(base, [{ en: { a: "dup" }, fa: { a: "تکراری" } }])).toThrow(
      /Duplicate translation key: a/
    );
    expect(() =>
      mergeStrings(base, [
        { en: { b: "B1" }, fa: { b: "ب1" } },
        { en: { b: "B2" }, fa: { b: "ب2" } },
      ])
    ).toThrow(/Duplicate translation key: b/);
    expect(() => mergeStrings(base, [{ en: { b: "B", c: "C" }, fa: { b: "ب" } }])).toThrow(
      /Unequal locale key sets/
    );
    expect(() => mergeStrings(base, [{ en: { b: "B" }, fa: { b: "ب", c: "ج" } }])).toThrow(
      /Unequal locale key sets/
    );
    expect(() => mergeStrings({ en: { a: "A", extra: "E" }, fa: { a: "آ" } }, [])).toThrow(
      /Unequal locale key sets/
    );
  });

  it("supports a synthetic provider contribution without mutating production registrations", () => {
    function SyntheticFields({ draft, patch }: FormProps) {
      return (
        <input
          aria-label="Synthetic endpoint"
          value={String(draft.endpoint ?? "")}
          onChange={(e) => patch({ endpoint: e.target.value })}
        />
      );
    }
    const SyntheticTab = () => <div>synthetic-tab</div>;

    const synthetic: ProviderUi = {
      id: "warp",
      addServer: {
        visible: true,
        labelKey: "tor_kind_tor",
        descKey: "addvpn_tor_desc",
        nameKey: "tor_name_placeholder",
        icon: Shield,
        initial: { endpoint: "162.159.192.1:2408" },
        Fields: SyntheticFields,
        prepare: (draft, trimmedName) =>
          String(draft.endpoint ?? "").trim()
            ? { link: `wg://synthetic@${String(draft.endpoint).trim()}#${trimmedName}` }
            : { error: "oc_err_bad_host" },
      },
      settingsTab: {
        id: "synthetic-warp",
        group: "protocols",
        labelKey: "settings_group_protocols",
        icon: Shield,
        component: SyntheticTab,
      },
      profileFields: {
        SyntheticWarp: [secret("private_key", true), text("endpoint")],
      },
    };

    const forms = visibleAddForms([synthetic]);
    expect(forms.map((f) => f.id)).toEqual(["warp"]);
    expect(forms[0].prepare({ endpoint: "162.159.192.1:2408" }, "Edge")).toEqual({
      link: "wg://synthetic@162.159.192.1:2408#Edge",
    });
    expect(forms[0].prepare({ endpoint: "   " }, "")).toEqual({ error: "oc_err_bad_host" });

    const patch = vi.fn();
    const Fields = forms[0].Fields;
    render(
      <I18nProvider initialLanguage="en">
        <Fields draft={forms[0].initial} patch={patch} />
      </I18nProvider>
    );
    const input = screen.getByLabelText("Synthetic endpoint");
    expect(input).toHaveValue("162.159.192.1:2408");
    fireEvent.change(input, { target: { value: "engage.cloudflareclient.com:2408" } });
    expect(patch).toHaveBeenCalledWith({ endpoint: "engage.cloudflareclient.com:2408" });

    const mergedFields = mergeProtocolFields(PROTOCOL_FIELDS, [synthetic]);
    expect(mergedFields.SyntheticWarp).toEqual([
      { key: "private_key", type: "secret", required: true },
      { key: "endpoint", type: "text", required: false },
    ]);

    const mergedTabs = mergeSettingsTabs(SETTINGS_TABS, [synthetic]);
    expect(mergedTabs.map((t) => t.id)).toEqual([
      "general",
      "appearance",
      "connection",
      "chaining",
      "system",
      "warp",
      "vpngate",
      "synthetic-warp",
    ]);

    const mergedStrings = mergeStrings({ en, fa }, [
      {
        en: { synthetic_warp_label: "WARP" },
        fa: { synthetic_warp_label: "وارپ" },
      },
    ] as const);
    expect(mergedStrings.en.synthetic_warp_label).toBe("WARP");
    expect(mergedStrings.fa.synthetic_warp_label).toBe("وارپ");

    // Production exports remain unchanged.
    expect(ADD_FORMS.map((f) => f.id)).toEqual(["tor", "openconnect", "ikev2"]);
    expect("SyntheticWarp" in PROTOCOL_FIELDS).toBe(false);
    expect(SETTINGS_TABS.map((t) => t.id)).toEqual([
      "general",
      "appearance",
      "connection",
      "chaining",
      "system",
      "warp",
      "vpngate",
    ]);
    expect("synthetic_warp_label" in en).toBe(false);
  });
});

describe("provider prepare functions", () => {
  it("validates and prepares Tor profiles across direct and bridge modes", () => {
    const tor = byId("tor").addServer!;

    expect(tor.prepare(tor.initial, 'bad"name')).toEqual({ error: "tor_err_bad_name" });
    expect(tor.prepare(tor.initial, "bad\nname")).toEqual({ error: "tor_err_bad_name" });

    // Direct mode ignores disabled bridge text, even if malformed.
    expect(tor.prepare({ useBridges: false, bridges: 'bad"bridge' }, "")).toEqual({
      custom: {
        kind: "tor",
        name: undefined,
        use_bridges: false,
        bridges: [],
      },
    });
    expect(tor.prepare({ useBridges: false, bridges: "" }, "Direct Tor")).toEqual({
      custom: {
        kind: "tor",
        name: "Direct Tor",
        use_bridges: false,
        bridges: [],
      },
    });

    // Bridges enabled requires non-empty valid lines.
    expect(tor.prepare({ useBridges: true, bridges: "  \r\n \n " }, "")).toEqual({
      error: "tor_err_no_bridges",
    });
    expect(tor.prepare({ useBridges: true, bridges: 'obfs4 "bad"' }, "")).toEqual({
      error: "tor_err_bad_bridge",
    });
    expect(tor.prepare({ useBridges: true, bridges: "obfs4 bad\\slash" }, "")).toEqual({
      error: "tor_err_bad_bridge",
    });

    expect(
      tor.prepare(
        {
          useBridges: true,
          bridges: "  obfs4 1.2.3.4:443 cert=abc  \r\n\r\n  snowflake 2.3.4.5:443  \n",
        },
        "Tor Bridge"
      )
    ).toEqual({
      custom: {
        kind: "tor",
        name: "Tor Bridge",
        use_bridges: true,
        bridges: ["obfs4 1.2.3.4:443 cert=abc", "snowflake 2.3.4.5:443"],
      },
    });
  });

  it("validates and prepares hidden Psiphon profiles", () => {
    const psiphon = byId("psiphon").addServer!;

    expect(psiphon.prepare(psiphon.initial, 'bad"name')).toEqual({ error: "tor_err_bad_name" });
    expect(psiphon.prepare({ region: "USA" }, "")).toEqual({ error: "psiphon_err_region" });
    expect(psiphon.prepare({ region: "1A" }, "")).toEqual({ error: "psiphon_err_region" });
    expect(psiphon.prepare({ region: "D" }, "")).toEqual({ error: "psiphon_err_region" });

    expect(psiphon.prepare({ region: "" }, "")).toEqual({
      custom: { kind: "psiphon", name: undefined, region: undefined },
    });
    expect(psiphon.prepare({ region: "  auto  " }, "Auto Psi")).toEqual({
      custom: { kind: "psiphon", name: "Auto Psi", region: undefined },
    });
    expect(psiphon.prepare({ region: " de " }, "German Psi")).toEqual({
      custom: { kind: "psiphon", name: "German Psi", region: "DE" },
    });
  });

  it("validates and prepares OpenConnect profiles preserving untrimmed passwords", () => {
    const oc = byId("openconnect").addServer!;

    expect(oc.prepare({ ...oc.initial, host: "vpn.example.com" }, "bad\\name")).toEqual({
      error: "tor_err_bad_name",
    });

    for (const badHost of ["", "   ", "vpn example.com", "vpn/path", "user@vpn", 'a"b', "a'b", "-vpn.example.com"]) {
      expect(oc.prepare({ ...oc.initial, host: badHost }, "")).toEqual({ error: "oc_err_bad_host" });
    }

    for (const badPort of ["", "0", "65536", "-1", "443.5", "abc"]) {
      expect(oc.prepare({ ...oc.initial, host: "vpn.example.com", port: badPort }, "")).toEqual({
        error: "oc_err_bad_port",
      });
    }

    expect(oc.prepare({ ...oc.initial, host: "  vpn.example.com  " }, "")).toEqual({
      custom: {
        kind: "openconnect",
        name: undefined,
        host: "vpn.example.com",
        port: 443,
        protocol: "anyconnect",
        username: undefined,
        password: undefined,
        authgroup: undefined,
        servercert: undefined,
      },
    });

    expect(
      oc.prepare(
        {
          host: " vpn.corp.test ",
          port: "8443",
          protocol: "gp",
          username: "  alice  ",
          password: "  p@ss word  ",
          authgroup: "  staff  ",
          servercert: "  pin-sha256:abc  ",
        },
        "Work OC"
      )
    ).toEqual({
      custom: {
        kind: "openconnect",
        name: "Work OC",
        host: "vpn.corp.test",
        port: 8443,
        protocol: "gp",
        username: "alice",
        password: "  p@ss word  ",
        authgroup: "staff",
        servercert: "pin-sha256:abc",
      },
    });
  });

  it("validates and prepares IKEv2 links with existing encoding and auth", () => {
    const ike = byId("ikev2").addServer!;

    expect(
      ike.prepare({ ...ike.initial, host: "vpn.example.com", username: "a", password: "b" }, 'bad"name')
    ).toEqual({ error: "tor_err_bad_name" });

    for (const badHost of ["", "vpn.example.com:500", "-bad", "bücher.example"]) {
      expect(
        ike.prepare({ ...ike.initial, host: badHost, username: "alice", password: "pw" }, "")
      ).toEqual({ error: "oc_err_bad_host" });
    }

    expect(ike.prepare({ ...ike.initial, host: "vpn.example.com", username: "  ", password: "pw" }, "")).toEqual({
      error: "ikev2_err_credentials",
    });
    expect(ike.prepare({ ...ike.initial, host: "vpn.example.com", username: "alice", password: "" }, "")).toEqual({
      error: "ikev2_err_credentials",
    });

    expect(
      ike.prepare(
        {
          host: "2001:db8::1",
          auth: "eap-mschapv2",
          username: " corp\\alice ",
          password: " p@ss#1 ",
        },
        "Work #1"
      )
    ).toEqual({
      link: "ikev2://corp%5Calice:%20p%40ss%231%20@[2001:db8::1]?auth=eap-mschapv2#Work%20%231",
    });
  });
});
