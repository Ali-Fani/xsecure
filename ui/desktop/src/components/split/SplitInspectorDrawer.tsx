// SPDX-License-Identifier: MIT

import { X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useI18n } from "@/i18n";
import type { RouteMatchResult } from "@/lib/ipc";
import type { InspectorSection } from "./context";

export interface SplitInspectorDrawerProps {
  open: boolean;
  section: InspectorSection;
  onSectionChange: (s: InspectorSection) => void;
  onClose: () => void;
  domainsText: string;
  ipsText: string;
  geoipText: string;
  geositeText: string;
  onDomainsText: (v: string) => void;
  onIpsText: (v: string) => void;
  onGeoipText: (v: string) => void;
  onGeositeText: (v: string) => void;
  onSaveDomainsIps: () => void;
  onSaveGeo: () => void;
  onPreset: (p: "bypass_lan" | "iran" | "browsers") => void;
  testHost: string;
  onTestHost: (v: string) => void;
  onTest: () => void;
  testResult: RouteMatchResult | null;
}

export function SplitInspectorDrawer(p: SplitInspectorDrawerProps) {
  const { t, isRtl } = useI18n();
  if (!p.open) return null;
  return (
    <aside
      data-testid="split-inspector"
      dir={isRtl ? "rtl" : "ltr"}
      className="flex w-96 max-w-[45%] shrink-0 flex-col overflow-y-auto border-s bg-card/80 p-4"
    >
      <div className="mb-3 flex items-center justify-between">
        <h2 className="text-sm font-semibold">{t("split_inspector_title")}</h2>
        <Button variant="ghost" size="icon" aria-label={t("btn_close")} onClick={p.onClose}>
          <X className="h-4 w-4" />
        </Button>
      </div>
      <Tabs value={p.section} onValueChange={(v) => p.onSectionChange(v as InspectorSection)}>
        <TabsList>
          <TabsTrigger value="domains">{t("split_tab_domains")}</TabsTrigger>
          <TabsTrigger value="geo">{t("split_tab_geo")}</TabsTrigger>
          <TabsTrigger value="tester">{t("split_tab_tester")}</TabsTrigger>
        </TabsList>

        <TabsContent value="domains" className="space-y-3">
          <div className="space-y-1.5">
            <Label>{t("split_domains_label")}</Label>
            <Textarea
              rows={7}
              value={p.domainsText}
              onChange={(e) => p.onDomainsText(e.target.value)}
              placeholder={"suffix:example.com\nexact:localhost\nkeyword:ads"}
              className="font-mono text-xs"
            />
            <p className="text-xs text-muted-foreground">{t("split_domains_hint")}</p>
          </div>
          <div className="space-y-1.5">
            <Label>{t("split_ips_label")}</Label>
            <Textarea
              rows={6}
              value={p.ipsText}
              onChange={(e) => p.onIpsText(e.target.value)}
              placeholder={"192.168.0.0/16\n10.0.0.0/8"}
              className="font-mono text-xs"
            />
          </div>
          <div className="flex justify-end">
            <Button onClick={p.onSaveDomainsIps}>{t("btn_save_activate")}</Button>
          </div>
        </TabsContent>

        <TabsContent value="geo" className="space-y-3">
          <p className="text-xs text-muted-foreground">{t("split_geo_desc")}</p>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="outline" onClick={() => p.onPreset("bypass_lan")}>
              {t("split_preset_bypass_lan")}
            </Button>
            <Button size="sm" variant="outline" onClick={() => p.onPreset("iran")}>
              {t("split_preset_iran")}
            </Button>
            <Button size="sm" variant="outline" onClick={() => p.onPreset("browsers")}>
              {t("split_preset_browsers")}
            </Button>
          </div>
          <div className="space-y-1.5">
            <Label>{t("split_geoip_label")}</Label>
            <Textarea
              rows={5}
              value={p.geoipText}
              onChange={(e) => p.onGeoipText(e.target.value)}
              placeholder={"private\nir"}
              className="font-mono text-xs"
            />
          </div>
          <div className="space-y-1.5">
            <Label>{t("split_geosite_label")}</Label>
            <Textarea
              rows={5}
              value={p.geositeText}
              onChange={(e) => p.onGeositeText(e.target.value)}
              placeholder={"ir\ncategory-ads-all"}
              className="font-mono text-xs"
            />
          </div>
          <div className="flex justify-end">
            <Button onClick={p.onSaveGeo}>{t("btn_save_activate")}</Button>
          </div>
        </TabsContent>

        <TabsContent value="tester" className="space-y-3">
          <p className="text-xs text-muted-foreground">{t("split_tester_desc")}</p>
          <div className="flex gap-2">
            <Input
              value={p.testHost}
              onChange={(e) => p.onTestHost(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && p.onTest()}
              placeholder={t("split_tester_placeholder")}
              className="font-mono"
            />
            <Button onClick={p.onTest}>{t("split_tester_btn")}</Button>
          </div>
          {p.testResult && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border bg-muted/30 p-3">
              <div className="space-y-0.5">
                <p className="text-xs text-muted-foreground">{t("split_tester_outbound")}</p>
                <Badge variant={p.testResult.outbound === "proxy" ? "vpn" : "direct"}>
                  {p.testResult.outbound.toUpperCase()}
                </Badge>
              </div>
              <div className="space-y-0.5 text-end">
                <p className="text-xs text-muted-foreground">{t("split_tester_matched_rule")}</p>
                <p className="font-mono text-xs">{p.testResult.rule ?? t("split_tester_no_rule")}</p>
              </div>
            </div>
          )}
        </TabsContent>
      </Tabs>
    </aside>
  );
}
