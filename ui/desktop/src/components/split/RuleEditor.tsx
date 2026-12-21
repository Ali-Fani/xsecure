// SPDX-License-Identifier: MIT

import { Fragment, useEffect, useMemo, useRef, useState, type MutableRefObject, type ReactNode } from "react";
import { CornerUpRight, Plus, X } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { useI18n } from "@/i18n";
import { formatTemplate } from "@/lib/format";
import { findGroup, groupsOf, locate, ruleKey, type RuleLoc } from "@/lib/groups";
import type { DomainMatch, NamedGroup, SplitTunnel } from "@/lib/ipc-types";
import { parseRules, planRules, type PlannedEntry, type RuleValue } from "@/lib/rule-parser";
import { effectiveGroupTarget, groupConfig } from "@/lib/split-helpers";

const PREVIEW_CAP = 50;
const FILTER_ABOVE = 10;
const PAGE = 100;

/** A translated sentence whose `{0}` is a host or address that must stay left-to-right. */
function Sentence({ template, value }: { template: string; value: string }) {
  const [before, after = ""] = template.split("{0}");
  return (
    <>
      {before}
      <bdi dir="ltr" className="font-mono">
        {value}
      </bdi>
      {after}
    </>
  );
}

function describe(rule: RuleValue): [string, string] {
  if (rule.kind === "ip") {
    return [rule.ip.includes("/") ? "split_add_is_range" : "split_add_is_ip", rule.ip];
  }
  const d = rule.domain;
  if ("Suffix" in d) return ["split_add_is_suffix", d.Suffix];
  if ("Exact" in d) return ["split_add_is_exact", d.Exact];
  if ("Keyword" in d) return ["split_add_is_keyword", d.Keyword];
  return ["split_add_is_regex", d.Regex];
}

export interface RuleAddFieldProps {
  split: SplitTunnel;
  /** Named group receiving the entries (it may not exist yet). Omitted = the standard lists. */
  dest?: NamedGroup;
  /**
   * Adds the rules; duplicates are already filtered out. `moves` are entries saved elsewhere that
   * the user chose to move here. Return false to keep the typed text.
   */
  onAdd: (rules: RuleValue[], moves: RuleValue[]) => void | boolean;
  /** Set to drive submitting from outside; the built-in button is then hidden. */
  submitRef?: MutableRefObject<() => void>;
  /** With `submitRef`: true while entries with errors would be lost. */
  onBlockedChange?: (blocked: boolean) => void;
  /** Called after an add that left nothing to fix. */
  onDone?: () => void;
  label: string;
  testId: string;
  rows: number;
  placeholder: string;
  /** Set to move focus here once; `onFocused` then clears the request. */
  focusRequested?: boolean;
  onFocused?: () => void;
  footer?: ReactNode;
}

export function RuleAddField(p: RuleAddFieldProps) {
  const { t } = useI18n();
  const [text, setText] = useState("");
  const [subdomains, setSubdomains] = useState(true);
  const inputRef = useRef<HTMLTextAreaElement>(null);
  const addRef = useRef<HTMLButtonElement>(null);
  const { focusRequested, onFocused } = p;

  useEffect(() => {
    if (!focusRequested) return;
    inputRef.current?.focus();
    onFocused?.();
  }, [focusRequested, onFocused]);

  const parsed = useMemo(() => parseRules(text, subdomains), [text, subdomains]);
  const dest: RuleLoc = p.dest ? p.dest.id : null;
  const plan = useMemo(() => planRules(parsed, p.dest ?? p.split), [parsed, p.split, p.dest]);
  const [moving, setMoving] = useState<Set<string>>(new Set());
  const invalid = plan.filter((e) => e.error);
  const duplicates = plan.filter((e) => e.duplicate);
  const others = new Map<PlannedEntry, RuleLoc[]>();
  for (const e of plan) {
    if (!e.rule || e.duplicate) continue;
    const found = locate(p.split, e.rule, dest);
    if (found.length) others.set(e, found);
  }
  const fresh = plan.filter((e) => e.rule && !e.duplicate && !others.has(e));
  const moves = [...others.keys()].filter((e) => moving.has(ruleKey(e.rule!)));
  const total = fresh.length + moves.length;
  // Problems first, so the preview cap never hides them.
  const shown = [...invalid, ...others.keys(), ...duplicates, ...fresh].slice(0, PREVIEW_CAP);
  const adding = [...fresh, ...moves];
  const kinds = (["domains", "ips"] as const).filter((key) =>
    adding.some((e) => (e.rule!.kind === "ip" ? "ips" : "domains") === key)
  );

  const submit = () => {
    // From outside, an empty field is a valid choice, but bad entries are not dropped silently.
    if (p.submitRef ? invalid.length > 0 : !total) return;
    const done = p.onAdd(
      fresh.map((e) => e.rule!),
      moves.map((e) => e.rule!)
    );
    if (done === false) return;
    setMoving(new Set());
    setText(invalid.map((e) => e.raw).join("\n"));
    if (!invalid.length) p.onDone?.();
    else inputRef.current?.focus();
  };
  if (p.submitRef) p.submitRef.current = submit;
  const blocked = invalid.length > 0;
  const { onBlockedChange } = p;
  useEffect(() => onBlockedChange?.(blocked), [blocked, onBlockedChange]);

  const toggleMove = (rule: RuleValue) =>
    setMoving((prev) => {
      const next = new Set(prev);
      if (!next.delete(ruleKey(rule))) next.add(ruleKey(rule));
      return next;
    });

  const row = (e: PlannedEntry, i: number) => {
    if (e.error) {
      return (
        <li key={i} className="text-destructive">
          <bdi dir="ltr" className="break-all font-mono">
            {e.raw}
          </bdi>
          {": "}
          {t(e.error)}
        </li>
      );
    }
    const [key, value] = describe(e.rule!);
    const elsewhere = others.get(e);
    if (elsewhere) {
      const where = findGroup(p.split, elsewhere[0])?.name ?? t("split_standard_lists");
      const move = moving.has(ruleKey(e.rule!));
      return (
        <li key={i} className={`break-all ${move ? "" : "text-muted-foreground"}`}>
          <Sentence template={t(key)} value={value} />{" "}
          <span>
            ({formatTemplate(t(move ? "split_add_moving" : "split_add_elsewhere"), where)})
          </span>{" "}
          <button
            type="button"
            data-testid={`${p.testId}-move`}
            aria-pressed={move}
            aria-label={`${t(move ? "split_add_keep" : "split_add_move_here")}: ${value}`}
            onClick={() => toggleMove(e.rule!)}
            className="cursor-pointer break-normal rounded font-medium text-primary underline-offset-2 hover:underline"
          >
            {t(move ? "split_add_keep" : "split_add_move_here")}
          </button>
        </li>
      );
    }
    return (
      <li key={i} className={`break-all ${e.duplicate ? "text-muted-foreground" : ""}`}>
        <Sentence template={t(key)} value={value} />
        {e.duplicate && ` (${t("split_add_duplicate")})`}
      </li>
    );
  };

  return (
    <div className="space-y-2">
      <div className="flex items-start gap-2">
        <Textarea
          ref={inputRef}
          data-testid={p.testId}
          aria-label={p.label}
          dir="ltr"
          rows={p.rows}
          value={text}
          placeholder={p.placeholder}
          spellCheck={false}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => {
            if (e.key !== "Enter" || e.shiftKey || e.nativeEvent.isComposing) return;
            e.preventDefault();
            // With bad entries present, adding the rest is confirmed on the button.
            if (invalid.length && total && !p.submitRef) addRef.current?.focus();
            else submit();
          }}
          className="min-h-9 min-w-0 flex-1 resize-y py-1.5 font-mono text-xs leading-5"
        />
        {!p.submitRef && (
          <Button
            ref={addRef}
            size="sm"
            className="h-9"
            data-testid={`${p.testId}-submit`}
            disabled={!total}
            onClick={submit}
          >
            <Plus />
            {t("btn_add")}
            {total > 1 && ` (${total})`}
          </Button>
        )}
      </div>

      {p.footer}

      {plan.some((e) => e.plainHost) && (
        <label className="flex cursor-pointer items-center gap-2 text-xs">
          <Checkbox
            data-testid={`${p.testId}-subdomains`}
            checked={subdomains}
            onCheckedChange={(v) => setSubdomains(v === true)}
          />
          {t("split_add_subdomains")}
        </label>
      )}

      {plan.length > 0 && (
        <div data-testid={`${p.testId}-preview`} aria-live="polite" className="space-y-1.5 text-xs">
          <ul className="max-h-36 space-y-0.5 overflow-y-auto rounded-lg border bg-muted/30 px-2.5 py-1.5">
            {shown.map(row)}
            {plan.length > shown.length && (
              <li className="text-muted-foreground">
                {formatTemplate(t("split_add_more"), plan.length - shown.length)}
              </li>
            )}
          </ul>
          {invalid.length > 0 && (
            <p className="text-destructive">
              {formatTemplate(t(p.submitRef ? "split_group_fix_first" : "split_add_invalid_note"), invalid.length)}
            </p>
          )}
          {p.dest && kinds.length > 0 && (
            <p className="text-muted-foreground">
              {formatTemplate(
                t("split_add_dest_group"),
                t(p.dest.target === "Proxy" ? "split_route_vpn" : "split_route_direct")
              )}
              {p.dest.enabled === false && (
                <span className="block text-warning">{t("split_add_group_off")}</span>
              )}
            </p>
          )}
          {(p.dest ? [] : kinds).map((key) => (
            <p key={key} className="text-muted-foreground">
              {formatTemplate(
                t(key === "ips" ? "split_add_dest_ips" : "split_add_dest_domains"),
                t(effectiveGroupTarget(p.split, key) === "Proxy" ? "split_route_vpn" : "split_route_direct")
              )}
              {!groupConfig(p.split, key).enabled && (
                <span className="block text-warning">{t("split_add_group_off")}</span>
              )}
            </p>
          ))}
          {kinds.length > 0 && p.split.mode === "Off" && (
            <p className="text-warning">{t("split_add_mode_off")}</p>
          )}
        </div>
      )}
    </div>
  );
}

export type RuleRow = { value: string; tag: string };

export function domainRow(d: DomainMatch): RuleRow {
  if ("Exact" in d) return { value: d.Exact, tag: "split_type_exact" };
  if ("Suffix" in d) return { value: d.Suffix, tag: "split_type_suffix" };
  if ("Keyword" in d) return { value: d.Keyword, tag: "split_type_keyword" };
  return { value: d.Regex, tag: "split_type_regex" };
}

export const ipRow = (ip: string): RuleRow => ({
  value: ip,
  tag: ip.includes("/") ? "split_type_range" : "split_type_ip",
});

/** Where a row of `from` can go: the standard lists and every other group. */
export function moveTargets(split: SplitTunnel, from: RuleLoc, t: (key: string) => string) {
  return [
    ...(from === null ? [] : [{ id: null as RuleLoc, name: t("split_standard_lists") }]),
    ...groupsOf(split)
      .filter((g) => g.id !== from)
      .map((g) => ({ id: g.id as RuleLoc, name: g.name })),
  ];
}

/** Saved rules, one removable row each. */
export function RuleList({
  rows,
  onRemove,
  testId,
  move,
}: {
  rows: RuleRow[];
  onRemove: (index: number) => void;
  testId: string;
  /** Offers "Move to…" on every row when there is somewhere to go. */
  move?: { targets: Array<{ id: RuleLoc; name: string }>; onMove: (index: number, to: RuleLoc) => void };
}) {
  const { t } = useI18n();
  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState(PAGE);
  const filterable = rows.length > FILTER_ABOVE;
  const q = filterable ? query.trim().toLowerCase() : "";
  const matches = rows
    .map((row, index) => ({ ...row, index }))
    .filter((row) => !q || row.value.toLowerCase().includes(q));
  return (
    <div className="space-y-1.5">
      {filterable && (
        <Input
          data-testid={`${testId}-filter`}
          aria-label={t("split_rules_filter")}
          placeholder={t("split_rules_filter")}
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setLimit(PAGE);
          }}
          className="h-8 text-xs"
        />
      )}
      {matches.length === 0 ? (
        <p className="py-2 text-center text-xs text-muted-foreground">
          {t(rows.length ? "split_rules_no_match" : "split_group_empty")}
        </p>
      ) : (
        <ul data-testid={testId} className="max-h-64 divide-y overflow-y-auto rounded-lg border">
          {matches.slice(0, limit).map((row) => (
            <Fragment key={`${row.index}:${row.tag}:${row.value}`}>
              <li className="flex items-center gap-2 py-1 ps-2.5 pe-1">
                {/* The tag drops below a long name instead of splitting it. */}
                <div className="flex min-w-0 flex-1 flex-wrap items-center justify-between gap-x-2 gap-y-0.5">
                  <span className="min-w-0 break-all text-start">
                    <bdi dir="ltr" className="font-mono text-xs">
                      {row.value}
                    </bdi>
                  </span>
                  <Badge variant="secondary" className="shrink-0 px-1.5 text-[10px]">
                    {t(row.tag)}
                  </Badge>
                </div>
                {!!move?.targets.length && (
                  <DropdownMenu modal={false}>
                    <DropdownMenuTrigger asChild>
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-7 w-7 shrink-0"
                        title={t("split_rule_move")}
                        aria-label={formatTemplate(t("split_rule_move_aria"), row.value, t(row.tag))}
                      >
                        <CornerUpRight className="h-3.5 w-3.5 rtl:-scale-x-100" />
                      </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="end" className="max-w-64">
                      <DropdownMenuLabel>{t("split_rule_move")}</DropdownMenuLabel>
                      {move.targets.map((target) => (
                        <DropdownMenuItem key={target.id ?? ""} onSelect={() => move.onMove(row.index, target.id)}>
                          <span dir="auto" className="min-w-0 truncate" title={target.name}>
                            {target.name}
                          </span>
                        </DropdownMenuItem>
                      ))}
                    </DropdownMenuContent>
                  </DropdownMenu>
                )}
                <Button
                  variant="ghost"
                  size="icon"
                  className="h-7 w-7 shrink-0"
                  aria-label={formatTemplate(t("split_rule_remove"), row.value, t(row.tag))}
                  onClick={() => onRemove(row.index)}
                >
                  <X className="h-3.5 w-3.5" />
                </Button>
              </li>
            </Fragment>
          ))}
        </ul>
      )}
      {matches.length > limit && (
        <Button variant="ghost" size="sm" className="w-full" onClick={() => setLimit((n) => n + PAGE)}>
          {formatTemplate(t("split_rules_show_more"), matches.length - limit)}
        </Button>
      )}
    </div>
  );
}
