// SPDX-License-Identifier: MIT

import { Waves } from "lucide-react";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { useI18n } from "@/i18n";
import { list, text } from "../fields";
import type { Draft, FormProps, ProviderUi, Submission } from "../types";

const HAS_CONTROL = /[\u0000-\u001f\u007f"\\]/;

function TorFields({ draft, patch }: FormProps) {
  const { t } = useI18n();
  const useBridges = Boolean(draft.useBridges);
  const bridges = String(draft.bridges ?? "");

  return (
    <>
      <div className="flex items-center justify-between rounded-lg border px-3 py-2">
        <Label>{t("tor_mode_bridges")}</Label>
        <Switch checked={useBridges} onCheckedChange={(checked) => patch({ useBridges: checked })} />
      </div>
      {useBridges && (
        <div className="space-y-1.5">
          <Label>{t("tor_bridges_label")}</Label>
          <Textarea
            value={bridges}
            onChange={(e) => patch({ bridges: e.target.value })}
            placeholder={t("tor_bridges_placeholder")}
            className="font-mono text-xs"
          />
        </div>
      )}
    </>
  );
}

function prepare(draft: Draft, trimmedName: string): Submission {
  if (trimmedName && HAS_CONTROL.test(trimmedName)) {
    return { error: "tor_err_bad_name" };
  }
  const useBridges = Boolean(draft.useBridges);
  const lines = String(draft.bridges ?? "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (useBridges && lines.length === 0) {
    return { error: "tor_err_no_bridges" };
  }
  if (useBridges && lines.some((l) => HAS_CONTROL.test(l))) {
    return { error: "tor_err_bad_bridge" };
  }
  return {
    custom: {
      kind: "tor",
      name: trimmedName || undefined,
      use_bridges: useBridges,
      bridges: useBridges ? lines : [],
    },
  };
}

const tor: ProviderUi = {
  id: "tor",
  addServer: {
    visible: true,
    labelKey: "tor_kind_tor",
    descKey: "addvpn_tor_desc",
    nameKey: "tor_name_placeholder",
    icon: Waves,
    initial: {
      useBridges: false,
      bridges: "",
    },
    Fields: TorFields,
    prepare,
  },
  profileFields: {
    Tor: [list("bridges"), text("transport")],
  },
};

export default tor;
