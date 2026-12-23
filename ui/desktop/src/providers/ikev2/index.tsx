// SPDX-License-Identifier: MIT

import { Lock } from "lucide-react";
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
import {
  IKEV2_AUTH_METHODS,
  buildIkeV2Link,
  formatIkeV2Host,
  type IkeV2AuthMethod,
} from "@/lib/ikev2-link";
import { login } from "../fields";
import type { Draft, FormProps, ProviderUi, Submission } from "../types";

const HAS_CONTROL = /[\u0000-\u001f\u007f"\\]/;

function IkeV2Fields({ draft, patch }: FormProps) {
  const { t } = useI18n();
  const host = String(draft.host ?? "");
  const username = String(draft.username ?? "");
  const password = String(draft.password ?? "");
  const auth = String(draft.auth ?? "eap-mschapv2") as IkeV2AuthMethod;

  return (
    <div className="grid gap-3 sm:grid-cols-2">
      <div className="space-y-1.5">
        <Label htmlFor="ikev2-host">{t("oc_host_label")}</Label>
        <Input
          id="ikev2-host"
          value={host}
          onChange={(e) => patch({ host: e.target.value })}
          placeholder={t("oc_host_placeholder")}
        />
      </div>
      <div className="space-y-1.5">
        <Label htmlFor="ikev2-user">{t("ikev2_user_label")}</Label>
        <Input id="ikev2-user" value={username} onChange={(e) => patch({ username: e.target.value })} />
      </div>
      <div className="space-y-1.5">
        <Label htmlFor="ikev2-pass">{t("ikev2_pass_label")}</Label>
        <Input
          id="ikev2-pass"
          type="password"
          value={password}
          onChange={(e) => patch({ password: e.target.value })}
        />
      </div>
      <div className="space-y-1.5">
        <Label>{t("ikev2_auth_label")}</Label>
        <Select value={auth} onValueChange={(v) => patch({ auth: v })}>
          <SelectTrigger data-testid="ikev2-auth">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {IKEV2_AUTH_METHODS.map((m) => (
              <SelectItem key={m.value} value={m.value}>
                {m.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      <p className="text-xs text-muted-foreground sm:col-span-2">{t("ikev2_hint")}</p>
    </div>
  );
}

function prepare(draft: Draft, trimmedName: string): Submission {
  if (trimmedName && HAS_CONTROL.test(trimmedName)) {
    return { error: "tor_err_bad_name" };
  }
  const host = String(draft.host ?? "");
  const username = String(draft.username ?? "").trim();
  const password = String(draft.password ?? "");
  const auth = String(draft.auth ?? "eap-mschapv2") as IkeV2AuthMethod;
  if (!formatIkeV2Host(host)) {
    return { error: "oc_err_bad_host" };
  }
  if (!username || !password) {
    return { error: "ikev2_err_credentials" };
  }
  return {
    link: buildIkeV2Link({
      host,
      username,
      password,
      auth,
      name: trimmedName || undefined,
    }),
  };
}

const ikev2: ProviderUi = {
  id: "ikev2",
  addServer: {
    visible: true,
    labelKey: "engine_ikev2",
    descKey: "addvpn_ikev2_desc",
    nameKey: "ikev2_name_placeholder",
    icon: Lock,
    initial: {
      host: "",
      auth: "eap-mschapv2",
      username: "",
      password: "",
    },
    Fields: IkeV2Fields,
    prepare,
  },
  profileFields: {
    IkeV2: login,
  },
};

export default ikev2;
