// SPDX-License-Identifier: MIT

import { useState } from "react";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useI18n } from "@/i18n";
import { SETTINGS_GROUPS, SETTINGS_TABS } from "@/pages/settings/registry";
import { recallSettingsTab, rememberSettingsTab } from "@/pages/settings/tab-memory";

/** Grouped side list of tabs. Up, Down, Home and End move between them. */
export function SettingsPage() {
  const { t } = useI18n();
  const [tab, setTab] = useState(() => {
    const saved = recallSettingsTab();
    return SETTINGS_TABS.some((x) => x.id === saved) ? saved! : SETTINGS_TABS[0].id;
  });

  return (
    <Tabs
      orientation="vertical"
      value={tab}
      onValueChange={(id) => {
        setTab(id);
        rememberSettingsTab(id);
      }}
      className="flex items-start gap-6"
    >
      <TabsList
        aria-label={t("nav_settings")}
        className="sticky top-0 flex h-auto w-44 shrink-0 flex-col items-stretch justify-start gap-1 bg-transparent p-0"
      >
        {SETTINGS_GROUPS.map((group) => {
          const tabs = SETTINGS_TABS.filter((x) => x.group === group.id);
          if (tabs.length === 0) return null;
          return (
            <div key={group.id} role="presentation" className="flex flex-col gap-1 pb-3">
              <p role="presentation" className="px-3 pb-1 text-xs font-semibold text-muted-foreground">
                {t(group.labelKey)}
              </p>
              {tabs.map(({ id, labelKey, icon: Icon }) => (
                <TabsTrigger
                  key={id}
                  value={id}
                  data-testid={`settings-tab-${id}`}
                  className="w-full justify-start gap-2.5 py-2 text-start data-[state=active]:bg-primary/15 data-[state=active]:text-primary data-[state=active]:shadow-none hover:bg-accent"
                >
                  <Icon aria-hidden className="h-4 w-4 shrink-0" />
                  <span className="truncate">{t(labelKey)}</span>
                </TabsTrigger>
              ))}
            </div>
          );
        })}
      </TabsList>
      {SETTINGS_TABS.map(({ id, component: Panel }) => (
        <TabsContent key={id} value={id} className="mt-0 min-w-0 max-w-3xl flex-1 space-y-5">
          <Panel />
        </TabsContent>
      ))}
    </Tabs>
  );
}
