// SPDX-License-Identifier: MIT

import { ShieldCheck } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useI18n } from "@/i18n";
import { text } from "../fields";
import type { Draft, FormProps, ProviderUi, Submission } from "../types";

const HAS_CONTROL = /[\u0000-\u001f\u007f"\\]/;

function PsiphonFields({ draft, patch }: FormProps) {
  const { t } = useI18n();
  const region = String(draft.region ?? "");

  return (
    <div className="space-y-1.5">
      <Label>{t("psiphon_region_label")}</Label>
      <Input
        value={region}
        onChange={(e) => patch({ region: e.target.value })}
        placeholder={t("psiphon_region_placeholder")}
      />
    </div>
  );
}

function prepare(draft: Draft, trimmedName: string): Submission {
  if (trimmedName && HAS_CONTROL.test(trimmedName)) {
    return { error: "tor_err_bad_name" };
  }
  const reg = String(draft.region ?? "").trim().toUpperCase();
  if (reg && reg !== "AUTO" && !/^[A-Z]{2}$/.test(reg)) {
    return { error: "psiphon_err_region" };
  }
  return {
    custom: {
      kind: "psiphon",
      name: trimmedName || undefined,
      region: reg === "AUTO" || !reg ? undefined : reg,
    },
  };
}

const psiphon: ProviderUi = {
  id: "psiphon",
  // Psiphon is hidden until there is a network file to ship (Psiphon Inc. credentials or our own server).
  addServer: {
    visible: false,
    labelKey: "tor_kind_psiphon",
    descKey: "addvpn_psiphon_desc",
    nameKey: "psiphon_name_placeholder",
    icon: ShieldCheck,
    initial: {
      region: "",
    },
    Fields: PsiphonFields,
    prepare,
  },
  profileFields: {
    Psiphon: [text("region"), text("sponsor_id"), text("propagation_channel_id")],
  },
};

export default psiphon;
