// SPDX-License-Identifier: MIT

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { EntryPicker } from "@/components/EntryPicker";
import { useI18n } from "@/i18n";

/** The entry server every connection goes through, and what that means for UDP. */
export function ChainingTab() {
  const { t } = useI18n();

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{t("path_entry_server")}</CardTitle>
        <CardDescription>{t("path_choose_entry_desc")}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="max-w-sm">
          <EntryPicker />
        </div>
        <p className="text-xs text-muted-foreground" data-testid="chaining-udp-note">
          {t("settings_chaining_udp_note")}
        </p>
      </CardContent>
    </Card>
  );
}
