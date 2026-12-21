// SPDX-License-Identifier: MIT

import { useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useI18n } from "@/i18n";
import { groupNameError, isNameTaken, newGroupId } from "@/lib/groups";
import type { NamedGroup, RouteTarget, SplitTunnel } from "@/lib/ipc-types";
import type { RuleValue } from "@/lib/rule-parser";
import { followedTarget } from "@/lib/split-helpers";
import { RuleAddField } from "./RuleEditor";
import { TargetChoice } from "./TargetChoice";

export interface NewGroupDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  split: SplitTunnel;
  onCreate: (group: NamedGroup, moves: RuleValue[]) => void;
  onCloseAutoFocus?: (e: Event) => void;
}

export function NewGroupDialog(p: NewGroupDialogProps) {
  const { t } = useI18n();
  return (
    <Dialog open={p.open} onOpenChange={p.onOpenChange}>
      <DialogContent
        className="max-h-[92vh] max-w-lg overflow-y-auto"
        data-testid="new-group-dialog"
        onCloseAutoFocus={p.onCloseAutoFocus}
      >
        <DialogHeader>
          <DialogTitle>{t("split_group_new_title")}</DialogTitle>
          <DialogDescription>{t("split_group_new_desc")}</DialogDescription>
        </DialogHeader>
        {/* Mounted only while open, so every visit starts empty. */}
        <Form {...p} />
      </DialogContent>
    </Dialog>
  );
}

function Form(p: NewGroupDialogProps) {
  const { t } = useI18n();
  const [name, setName] = useState("");
  const [tried, setTried] = useState(false);
  const [target, setTarget] = useState<RouteTarget>(() => followedTarget(p.split.mode));
  const [blocked, setBlocked] = useState(false);
  const nameRef = useRef<HTMLInputElement>(null);
  const submitRef = useRef<() => void>(() => {});
  const error = tried ? groupNameError(name) : null;
  const draft: NamedGroup = { id: "", name: name.trim(), target, domains: [], ips: [] };

  const create = (adds: RuleValue[], moves: RuleValue[]) => {
    if (groupNameError(name)) {
      setTried(true);
      nameRef.current?.focus();
      return false;
    }
    p.onCreate(
      {
        ...draft,
        id: newGroupId(p.split),
        domains: adds.flatMap((r) => (r.kind === "domain" ? [r.domain] : [])),
        ips: adds.flatMap((r) => (r.kind === "ip" ? [r.ip] : [])),
      },
      moves
    );
    p.onOpenChange(false);
    return true;
  };

  return (
    <div className="space-y-3">
      <div className="space-y-1.5">
        <Label htmlFor="new-group-name">{t("split_group_name")}</Label>
        <Input
          id="new-group-name"
          ref={nameRef}
          data-testid="new-group-name"
          autoFocus
          dir="auto"
          value={name}
          placeholder={t("split_group_name_placeholder")}
          aria-invalid={!!error}
          aria-describedby="new-group-name-note"
          onChange={(e) => setName(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.nativeEvent.isComposing) submitRef.current();
          }}
        />
        <p id="new-group-name-note" role="status" className="text-xs">
          {error ? (
            <span className="text-destructive">{t(error)}</span>
          ) : (
            isNameTaken(p.split, name) && <span className="text-warning">{t("split_group_name_taken")}</span>
          )}
        </p>
      </div>
      <TargetChoice value={target} onChange={setTarget} testId="new-group-target" />
      <div className="space-y-1.5">
        <p className="text-sm font-medium">{t("split_group_new_rules")}</p>
        <RuleAddField
          split={p.split}
          dest={draft}
          onAdd={create}
          label={t("split_group_new_rules")}
          testId="new-group-rules"
          rows={3}
          placeholder={"example.com\n10.0.0.0/8"}
          submitRef={submitRef}
          onBlockedChange={setBlocked}
          footer={<p className="text-xs text-muted-foreground">{t("split_overlap_hint")}</p>}
        />
      </div>
      <DialogFooter>
        <Button variant="outline" onClick={() => p.onOpenChange(false)}>
          {t("btn_cancel")}
        </Button>
        <Button data-testid="new-group-create" disabled={blocked} onClick={() => submitRef.current()}>
          {t("split_group_create")}
        </Button>
      </DialogFooter>
    </div>
  );
}
