// SPDX-License-Identifier: MIT

import { useEffect, useState } from "react";
import { Trash2 } from "lucide-react";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { useI18n } from "@/i18n";
import { formatTemplate } from "@/lib/format";
import { groupNameError, groupRuleCount, isNameTaken, rulesAt, type RuleLoc } from "@/lib/groups";
import type { NamedGroup, SplitTunnel } from "@/lib/ipc-types";
import type { RuleValue } from "@/lib/rule-parser";
import { RuleAddField, RuleList, domainRow, ipRow, moveTargets } from "./RuleEditor";
import { TargetChoice } from "./TargetChoice";

export interface GroupPanelProps {
  split: SplitTunnel;
  group: NamedGroup;
  onUpdate: (id: string, patch: Partial<NamedGroup>) => void;
  onDelete: (id: string) => void;
  onAdd: (dest: RuleLoc, adds: RuleValue[], moves: RuleValue[]) => void;
  onRemoveRule: (id: string, index: number) => void;
  onMoveRule: (from: RuleLoc, rule: RuleValue, to: RuleLoc) => void;
  focusAdd: boolean;
  onAddFocused: () => void;
}

export function GroupPanel(p: GroupPanelProps) {
  const { t } = useI18n();
  const g = p.group;
  const [name, setName] = useState(g.name);
  const [confirm, setConfirm] = useState(false);
  useEffect(() => setName(g.name), [g.name]);
  const error = groupNameError(name);
  const rename = () => {
    if (error) return;
    setName(name.trim());
    if (name.trim() !== g.name) p.onUpdate(g.id, { name: name.trim() });
  };
  const enabled = g.enabled !== false;
  const rules = rulesAt(p.split, g.id);

  return (
    <div data-testid="group-panel" className="mt-4 space-y-3">
      <div className="space-y-1.5">
        <Label htmlFor="group-name">{t("split_group_name")}</Label>
        <Input
          id="group-name"
          data-testid="group-name"
          dir="auto"
          value={name}
          aria-invalid={!!error}
          aria-describedby="group-name-note"
          onChange={(e) => setName(e.target.value)}
          onBlur={rename}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.nativeEvent.isComposing) rename();
            else if (e.key === "Escape") setName(g.name);
          }}
        />
        <p id="group-name-note" role="status" className="text-xs empty:hidden">
          {error ? (
            <span className="text-destructive">{t(error)}</span>
          ) : (
            isNameTaken(p.split, name, g.id) && (
              <span className="text-warning">{t("split_group_name_taken")}</span>
            )
          )}
        </p>
      </div>
      <TargetChoice value={g.target} onChange={(target) => p.onUpdate(g.id, { target })} testId="group-target" />
      <div className="flex items-center justify-between gap-3">
        <Label htmlFor="group-enabled">{t("split_group_enabled")}</Label>
        <Switch
          id="group-enabled"
          data-testid="group-enabled"
          checked={enabled}
          onCheckedChange={(on) => p.onUpdate(g.id, { enabled: on })}
        />
      </div>
      {!enabled && <p className="text-xs text-warning">{t("split_add_group_off")}</p>}
      <RuleAddField
        split={p.split}
        dest={g}
        onAdd={(adds, moves) => p.onAdd(g.id, adds, moves)}
        label={t("split_group_add_label")}
        testId="add-group"
        rows={1}
        placeholder="example.com"
        focusRequested={p.focusAdd}
        onFocused={p.onAddFocused}
        footer={<p className="text-xs text-muted-foreground">{t("split_overlap_hint")}</p>}
      />
      <RuleList
        testId="rows-group"
        rows={rules.map((r) => (r.kind === "ip" ? ipRow(r.ip) : domainRow(r.domain)))}
        onRemove={(i) => p.onRemoveRule(g.id, i)}
        move={{ targets: moveTargets(p.split, g.id, t), onMove: (i, to) => p.onMoveRule(g.id, rules[i], to) }}
      />
      <Button
        variant="ghost"
        size="sm"
        data-testid="group-delete"
        className="text-destructive hover:text-destructive"
        onClick={() => (groupRuleCount(g) ? setConfirm(true) : p.onDelete(g.id))}
      >
        <Trash2 />
        {t("split_group_delete")}
      </Button>
      <AlertDialog open={confirm} onOpenChange={setConfirm}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("split_group_delete_title")}</AlertDialogTitle>
            <AlertDialogDescription>
              {formatTemplate(t("split_group_delete_confirm"), g.name, groupRuleCount(g))}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("btn_cancel")}</AlertDialogCancel>
            <AlertDialogAction data-testid="group-delete-ok" onClick={() => p.onDelete(g.id)}>
              {t("split_group_delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
