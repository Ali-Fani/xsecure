// SPDX-License-Identifier: MIT

import { Network } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useI18n } from "@/i18n";
import { login, text } from "../fields";
import type { Draft, FormProps, ProviderUi, Submission } from "../types";

const HAS_CONTROL = /[\u0000-\u001f\u007f"\\]/;

function OpenConnectFields({ draft, patch }: FormProps) {
  const { t } = useI18n();
  const host = String(draft.host ?? "");
  const port = String(draft.port ?? "443");
  const protocol = String(draft.protocol ?? "anyconnect");
  const username = String(draft.username ?? "");
  const password = String(draft.password ?? "");
  const authgroup = String(draft.authgroup ?? "");
  const servercert = String(draft.servercert ?? "");

  return (
    <div className="grid gap-3 sm:grid-cols-2">
      <div className="space-y-1.5 sm:col-span-2">
        <Label>{t("oc_host_label")}</Label>
        <Input
          value={host}
          onChange={(e) => patch({ host: e.target.value })}
          placeholder={t("oc_host_placeholder")}
        />
      </div>
      <div className="space-y-1.5">
        <Label>{t("oc_port_label")}</Label>
        <Input value={port} onChange={(e) => patch({ port: e.target.value })} />
      </div>
      <div className="space-y-1.5">
        <Label>{t("oc_protocol_label")}</Label>
        <Select value={protocol} onValueChange={(v) => patch({ protocol: v })}>
          <SelectTrigger>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="anyconnect">AnyConnect</SelectItem>
            <SelectItem value="gp">GlobalProtect</SelectItem>
            <SelectItem value="fortinet">Fortinet</SelectItem>
            <SelectItem value="pulse">Pulse</SelectItem>
            <SelectItem value="nc">Juniper NC</SelectItem>
            <SelectItem value="f5">F5</SelectItem>
            <SelectItem value="array">Array</SelectItem>
          </SelectContent>
        </Select>
      </div>
      <div className="space-y-1.5">
        <Label>{t("oc_user_label")}</Label>
        <Input
          value={username}
          onChange={(e) => patch({ username: e.target.value })}
          placeholder={t("oc_user_placeholder")}
        />
      </div>
      <div className="space-y-1.5">
        <Label>{t("oc_pass_label")}</Label>
        <Input type="password" value={password} onChange={(e) => patch({ password: e.target.value })} />
      </div>
      <div className="space-y-1.5">
        <Label>{t("oc_authgroup_label")}</Label>
        <Input
          value={authgroup}
          onChange={(e) => patch({ authgroup: e.target.value })}
          placeholder={t("oc_authgroup_placeholder")}
        />
      </div>
      <div className="space-y-1.5">
        <Label>{t("oc_servercert_label")}</Label>
        <Input
          value={servercert}
          onChange={(e) => patch({ servercert: e.target.value })}
          placeholder={t("oc_servercert_placeholder")}
        />
      </div>
    </div>
  );
}

function prepare(draft: Draft, trimmedName: string): Submission {
  if (trimmedName && HAS_CONTROL.test(trimmedName)) {
    return { error: "tor_err_bad_name" };
  }
  const host = String(draft.host ?? "").trim();
  const port = Number(String(draft.port ?? ""));
  if (!host || /[\s"'/@]/.test(host) || host.startsWith("-")) {
    return { error: "oc_err_bad_host" };
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { error: "oc_err_bad_port" };
  }
  const password = String(draft.password ?? "");
  return {
    custom: {
      kind: "openconnect",
      name: trimmedName || undefined,
      host,
      port,
      protocol: String(draft.protocol ?? "anyconnect"),
      username: String(draft.username ?? "").trim() || undefined,
      password: password || undefined,
      authgroup: String(draft.authgroup ?? "").trim() || undefined,
      servercert: String(draft.servercert ?? "").trim() || undefined,
    },
  };
}

const openconnect: ProviderUi = {
  id: "openconnect",
  addServer: {
    visible: true,
    labelKey: "tor_kind_openconnect",
    descKey: "addvpn_oc_desc",
    nameKey: "oc_name_placeholder",
    icon: Network,
    initial: {
      host: "",
      port: "443",
      protocol: "anyconnect",
      username: "",
      password: "",
      authgroup: "",
      servercert: "",
    },
    Fields: OpenConnectFields,
    prepare,
  },
  profileFields: {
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
  },
};

export default openconnect;
