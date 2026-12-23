// SPDX-License-Identifier: MIT

import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useApp } from "@/state/app-state";
import { useI18n } from "@/i18n";

/** Language and theme. */
export function AppearanceTab() {
  const { t } = useI18n();
  const { uiSettings, updateUiSettings } = useApp();

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{t("settings_appearance")}</CardTitle>
      </CardHeader>
      <CardContent className="grid gap-4 sm:grid-cols-2">
        <div className="space-y-1.5">
          <Label>{t("settings_language")}</Label>
          <Select
            value={uiSettings.language}
            onValueChange={(val) =>
              void updateUiSettings({ language: val as "en" | "fa" })
            }
          >
            <SelectTrigger data-testid="settings-language-select">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="en">English (LTR)</SelectItem>
              <SelectItem value="fa">فارسی (RTL)</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="space-y-1.5">
          <Label>{t("theme_label")}</Label>
          <Select
            value={uiSettings.theme}
            onValueChange={(val) =>
              void updateUiSettings({ theme: val as "system" | "dark" | "light" })
            }
          >
            <SelectTrigger>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="system">{t("theme_system")}</SelectItem>
              <SelectItem value="dark">{t("theme_dark")}</SelectItem>
              <SelectItem value="light">{t("theme_light")}</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </CardContent>
    </Card>
  );
}
