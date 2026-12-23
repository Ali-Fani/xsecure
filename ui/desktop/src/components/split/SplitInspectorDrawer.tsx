// SPDX-License-Identifier: MIT

import { useState } from "react";
import { ChevronDown, FolderPlus, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useI18n } from "@/i18n";
import type { RouteMatchResult, SplitTunnel } from "@/lib/ipc";
import { formatTemplate } from "@/lib/format";
import { findGroup, groupsOf, MAX_GROUPS, rulesAt, type RuleLoc } from "@/lib/groups";
import type { RuleValue } from "@/lib/rule-parser";
import { GroupPanel, type GroupPanelProps } from "./GroupPanel";
import { RuleAddField, RuleList, domainRow, ipRow, moveTargets } from "./RuleEditor";
import { PathSummary } from "@/components/PathSummary";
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
  onSaveDomains: () => void;
  onSaveIps: () => void;
  onSaveGeo: () => void;
  onPreset: (p: "bypass_lan" | "iran" | "browsers") => void;
  testHost: string;
  onTestHost: (v: string) => void;
  onTest: () => void;
  testResult: RouteMatchResult | null;
  /** Sections whose editor holds text that has not been saved yet. */
  unsaved: Partial<Record<InspectorSection, boolean>>;
  /** Saved rules; the rows and the add field work on these. */
  split: SplitTunnel;
  onAddRules: (rules: RuleValue[], moves: RuleValue[], from: RuleSection) => void;
  profileId: string;
  onNewGroup: () => void;
  groupActions: Pick<GroupPanelProps, "onUpdate" | "onDelete" | "onAdd" | "onRemoveRule" | "onMoveRule">;
  onRemoveRule: (from: RuleSection, index: number) => void;
  /** Section whose add field should take focus. */
  focusAdd: RuleSection | `group:${string}` | null;
  onAddFocused: () => void;
}

export type RuleSection = "domains" | "ips";

const TABS: Array<[InspectorSection, string]> = [
  ["domains", "split_tab_domains"],
  ["ips", "split_tab_ips"],
  ["geo", "split_tab_geo"],
  ["tester", "split_tab_tester"],
];

export function SplitInspectorDrawer(p: SplitInspectorDrawerProps) {
  const { t, isRtl } = useI18n();
  const [textOpen, setTextOpen] = useState<Record<RuleSection, boolean>>({ domains: false, ips: false });
  if (!p.open) return null;
  const groups = groupsOf(p.split);
  const group = p.section.startsWith("group:") ? findGroup(p.split, p.section.slice(6)) : undefined;
  // A group of another profile, or a deleted one, falls back to the first tab.
  const section: InspectorSection = p.section.startsWith("group:") && !group ? "domains" : p.section;
  const moveFrom = (kind: RuleSection) => ({
    targets: moveTargets(p.split, null, t),
    onMove: (index: number, to: RuleLoc) => {
      const offset = kind === "ips" ? p.split.domains.length : 0;
      p.groupActions.onMoveRule(null, rulesAt(p.split, null)[offset + index], to);
    },
  });

  const addField = (section: RuleSection, label: string, placeholder: string) => (
    <RuleAddField
      split={p.split}
      onAdd={(rules, moves) => p.onAddRules(rules, moves, section)}
      label={t(label)}
      testId={`add-${section}`}
      rows={1}
      placeholder={placeholder}
      focusRequested={p.focusAdd === section}
      onFocused={p.onAddFocused}
    />
  );
  const textToggle = (section: RuleSection) => (
    <Button
      variant="ghost"
      size="sm"
      className="px-2"
      data-testid={`edit-text-${section}`}
      aria-expanded={textOpen[section]}
      onClick={() => setTextOpen((v) => ({ ...v, [section]: !v[section] }))}
    >
      <ChevronDown className={textOpen[section] ? "" : "ltr:-rotate-90 rtl:rotate-90"} />
      {t("split_edit_text")}
      {p.unsaved[section] && <span className="text-xs text-warning">({t("split_unsaved")})</span>}
    </Button>
  );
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
      <PathSummary className="mb-3 rounded-lg border p-2.5" testId="inspector-path" />
      <div className="mb-3 flex items-center gap-2">
        {groups.length > 0 && (
          <Select value={group?.id ?? ""} onValueChange={(id) => p.onSectionChange(`group:${id}`)}>
            <SelectTrigger
              data-testid="group-picker"
              aria-label={t("split_groups_picker")}
              className={`h-8 min-w-0 flex-1 text-xs ${group ? "border-primary" : ""}`}
            >
              <SelectValue placeholder={formatTemplate(t("split_groups_placeholder"), groups.length)} />
            </SelectTrigger>
            <SelectContent className="max-w-80">
              {groups.map((g) => (
                <SelectItem key={g.id} value={g.id}>
                  <span dir="auto" title={g.name} className="block truncate">
                    {g.name}
                  </span>
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        )}
        <Button
          variant="outline"
          size="sm"
          data-testid="inspector-new-group"
          className="shrink-0"
          disabled={groups.length >= MAX_GROUPS}
          title={groups.length >= MAX_GROUPS ? t("split_group_limit") : undefined}
          onClick={p.onNewGroup}
        >
          <FolderPlus />
          {t("split_group_new")}
        </Button>
      </div>
      <Tabs
        value={section}
        onValueChange={(v) => p.onSectionChange(v as InspectorSection)}
        className="shrink-0"
      >
        <TabsList className="grid h-auto w-full grid-cols-2">
          {TABS.map(([value, label]) => (
            <TabsTrigger key={value} value={value} className="min-w-0 whitespace-normal px-1.5 text-xs">
              {t(label)}
              {p.unsaved[value] && (
                <span
                  role="img"
                  data-testid={`unsaved-${value}`}
                  aria-label={t("split_unsaved")}
                  title={t("split_unsaved")}
                  className="h-1.5 w-1.5 shrink-0 rounded-full bg-warning"
                />
              )}
            </TabsTrigger>
          ))}
        </TabsList>

        <TabsContent value="domains" className="space-y-3">
          {addField("domains", "split_add_domain_label", "example.com")}
          <RuleList
            testId="rows-domains"
            rows={p.split.domains.map(domainRow)}
            move={moveFrom("domains")}
            onRemove={(i) => p.onRemoveRule("domains", i)}
          />
          {textToggle("domains")}
          {textOpen.domains && (
            <>
              <div className="space-y-1.5">
                <Label htmlFor="split-domains">{t("split_domains_label")}</Label>
                <Textarea
                  id="split-domains"
                  dir="ltr"
                  rows={10}
                  value={p.domainsText}
                  onChange={(e) => p.onDomainsText(e.target.value)}
                  placeholder={"suffix:example.com\nexact:localhost\nkeyword:ads"}
                  className="font-mono text-xs"
                />
                <p className="text-xs text-muted-foreground">{t("split_domains_hint")}</p>
              </div>
              <div className="flex justify-end">
                <Button data-testid="save-domains" onClick={p.onSaveDomains}>
                  {t("btn_save_activate")}
                </Button>
              </div>
            </>
          )}
        </TabsContent>

        <TabsContent value="ips" className="space-y-3">
          {addField("ips", "split_add_ip_label", "10.0.0.0/8")}
          <RuleList
            testId="rows-ips"
            rows={p.split.ips.map(ipRow)}
            onRemove={(i) => p.onRemoveRule("ips", i)}
            move={moveFrom("ips")}
          />
          {textToggle("ips")}
          {textOpen.ips && (
            <>
              <div className="space-y-1.5">
                <Label htmlFor="split-ips">{t("split_ips_label")}</Label>
                <Textarea
                  id="split-ips"
                  dir="ltr"
                  rows={10}
                  value={p.ipsText}
                  onChange={(e) => p.onIpsText(e.target.value)}
                  placeholder={"192.168.0.0/16\n10.0.0.0/8"}
                  className="font-mono text-xs"
                />
              </div>
              <div className="flex justify-end">
                <Button data-testid="save-ips" onClick={p.onSaveIps}>
                  {t("btn_save_activate")}
                </Button>
              </div>
            </>
          )}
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
            <Button data-testid="save-geo" onClick={p.onSaveGeo}>{t("btn_save_activate")}</Button>
          </div>
        </TabsContent>

        <TabsContent value="tester" className="space-y-3">
          <p className="text-xs text-muted-foreground">{t("split_tester_desc")}</p>
          <div className="flex gap-2">
            <Input
              autoFocus
              data-testid="tester-input"
              aria-label={t("split_tester_title")}
              value={p.testHost}
              onChange={(e) => p.onTestHost(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && p.onTest()}
              placeholder={t("split_tester_placeholder")}
              className="font-mono"
            />
            <Button data-testid="tester-run" onClick={p.onTest}>{t("split_tester_btn")}</Button>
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
                {p.testResult.group && (
                  <p data-testid="tester-group" className="text-xs">
                    {t("split_tester_group")} <bdi className="font-semibold">{p.testResult.group}</bdi>
                  </p>
                )}
              </div>
            </div>
          )}
        </TabsContent>
      </Tabs>
      {group && (
        <GroupPanel
          key={`${p.profileId}:${group.id}`}
          split={p.split}
          group={group}
          {...p.groupActions}
          focusAdd={p.focusAdd === `group:${group.id}`}
          onAddFocused={p.onAddFocused}
        />
      )}
    </aside>
  );
}
