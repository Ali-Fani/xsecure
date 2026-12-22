// SPDX-License-Identifier: MIT

import { toast } from "sonner";
import { useI18n } from "@/i18n";
import { formatTemplate } from "@/lib/format";
import {
  addAt,
  findGroup,
  groupRuleCount,
  groupsOf,
  patchGroup,
  putBack,
  rulesAt,
  takeFrom,
  withNamedGroups,
  locate,
  ruleKey,
  MAX_GROUPS,
  type RuleLoc,
  type TakenRule,
} from "@/lib/groups";
import type { NamedGroup, RoutingProfile, SplitTunnel } from "@/lib/ipc-types";
import { domainKey, ipKey, type RuleValue } from "@/lib/rule-parser";
import {
  appendLines,
  formatDomainMatch,
  insertLines,
  parseDomainLine,
  parseListText,
  removeLines,
} from "@/lib/split-helpers";

type SetText = (fn: (v: string) => string) => void;

export interface NamedGroupsDeps {
  draftRef: { readonly current: RoutingProfile };
  saveNow: (fn: (s: SplitTunnel) => SplitTunnel) => void;
  domainsText: string;
  ipsText: string;
  setDomainsText: SetText;
  setIpsText: SetText;
  /** Undo toasts that are dismissed when another profile is loaded. */
  toastsRef: { current: Array<string | number> };
}

const lineKey = (line: string) => {
  const d = parseDomainLine(line);
  return d ? domainKey(d) : "";
};

export function useNamedGroups(d: NamedGroupsDeps) {
  const { t } = useI18n();
  const split = () => d.draftRef.current.split;

  const locName = (loc: RuleLoc) => findGroup(split(), loc)?.name ?? t("split_standard_lists");
  const label = (r: RuleValue) => (r.kind === "ip" ? r.ip : (Object.values(r.domain)[0] as string));

  const undoToast = (message: string, undo: () => void) => {
    const id = d.draftRef.current.id;
    d.toastsRef.current.push(
      toast(message, {
        action: {
          label: t("split_undo"),
          onClick: () => {
            if (d.draftRef.current.id === id) undo();
          },
        },
      })
    );
  };

  // The standard lists also live in the text editors; typed but unsaved lines must survive.
  const appendToEditors = (rules: RuleValue[]) => {
    const domains = rules.flatMap((r) => (r.kind === "domain" ? [r.domain] : []));
    const ips = rules.flatMap((r) => (r.kind === "ip" ? [r.ip] : []));
    d.setDomainsText((v) => {
      const have = new Set(parseListText(v).map(lineKey));
      return appendLines(v, domains.filter((x) => !have.has(domainKey(x))).map(formatDomainMatch));
    });
    d.setIpsText((v) => {
      const have = new Set(parseListText(v).map(ipKey));
      return appendLines(v, ips.filter((ip) => !have.has(ipKey(ip))));
    });
  };

  /** Drops the entries' lines and returns how to put them back where they were. */
  const dropFromEditors = (rules: RuleValue[]) => {
    const restore: Array<() => void> = [];
    for (const [kind, text, setText, keyOfLine] of [
      ["domain", d.domainsText, d.setDomainsText, lineKey],
      ["ip", d.ipsText, d.setIpsText, (l: string) => ipKey(l)],
    ] as const) {
      const keys = new Set(
        rules.filter((r) => r.kind === kind).map((r) => (r.kind === "ip" ? ipKey(r.ip) : ruleKey(r)))
      );
      if (!keys.size) continue;
      const lines = text.split(/\r?\n/).filter((l) => l.trim());
      const match = (l: string) => keys.has(keyOfLine(l));
      const { removed } = removeLines(text, match);
      const after = lines.slice(lines.findIndex((l) => match(l.trim())) + 1).find((l) => !match(l.trim()));
      setText((v) => removeLines(v, match).text);
      restore.push(() => setText((v) => insertLines(v, removed, (l) => l === after?.trim())));
    }
    return () => restore.forEach((fn) => fn());
  };

  /**
   * Adds to `dest`; `moves` are also taken out of wherever else they are.
   * `from` moves them out of that one location only.
   */
  const apply = (
    dest: RuleLoc,
    adds: RuleValue[],
    moves: RuleValue[],
    from?: RuleLoc,
    base: SplitTunnel = split()
  ) => {
    let next = base;
    const taken: TakenRule[] = [];
    for (const rule of moves) {
      for (const loc of from === undefined ? locate(next, rule, dest) : [from]) {
        const res = takeFrom(next, loc, [rule]);
        next = res.split;
        taken.push(...res.taken);
      }
    }
    const res = addAt(next, dest, [...adds, ...moves]);
    next = res.split;
    d.saveNow(() => next);
    const restoreLines = dropFromEditors(taken.filter((x) => x.loc === null).map((x) => x.rule));
    if (dest === null) appendToEditors(res.added);
    return {
      added: res.added,
      moved: taken.length > 0,
      undo: () => {
        d.saveNow((s) => putBack(takeFrom(s, dest, res.added).split, taken));
        if (dest === null) dropFromEditors(res.added)();
        restoreLines();
      },
    };
  };

  /** Add field submit: `moves` were marked "Move here instead". */
  const addRules = (dest: RuleLoc, adds: RuleValue[], moves: RuleValue[], from?: "domains" | "ips") => {
    const res = apply(dest, adds, moves);
    if (res.moved) {
      undoToast(formatTemplate(t("split_rules_moved"), moves.length, locName(dest)), res.undo);
      return;
    }
    const ips = res.added.filter((r) => r.kind === "ip").length;
    const domains = res.added.length - ips;
    if (dest !== null) toast.success(formatTemplate(t("split_added_to_group"), res.added.length, locName(dest)));
    else if (from === "domains" && ips) toast.info(formatTemplate(t("split_added_to_ips"), ips));
    else if (from === "ips" && domains) toast.info(formatTemplate(t("split_added_to_domains"), domains));
    else if (!from) toast.success(formatTemplate(t("split_added_toast"), res.added.length));
  };

  const moveRule = (from: RuleLoc, rule: RuleValue, to: RuleLoc) => {
    const res = apply(to, [], [rule], from);
    if (res.moved) undoToast(formatTemplate(t("split_rule_moved"), label(rule), locName(to)), res.undo);
  };

  const removeFromGroup = (id: string, index: number) => {
    const rule = rulesAt(split(), id)[index];
    if (!rule) return;
    const { taken } = takeFrom(split(), id, [rule]);
    d.saveNow((s) => takeFrom(s, id, [rule]).split);
    undoToast(formatTemplate(t("split_rule_removed"), label(rule)), () =>
      d.saveNow((s) => putBack(takeFrom(s, id, [rule]).split, taken))
    );
  };

  const create = (group: NamedGroup, moves: RuleValue[]) => {
    if (groupsOf(split()).length >= MAX_GROUPS) return;
    const empty = { ...group, domains: [], ips: [] };
    // One save: the group and its rules must never reach the service as two racing writes.
    const base = withNamedGroups(split(), [...groupsOf(split()), empty]);
    const res = apply(group.id, rulesAtGroup(group), moves, undefined, base);
    if (res.moved) undoToast(formatTemplate(t("split_rules_moved"), moves.length, group.name), res.undo);
  };

  const update = (id: string, patch: Partial<NamedGroup>) => d.saveNow((s) => patchGroup(s, id, patch));

  const remove = (id: string) => {
    const index = groupsOf(split()).findIndex((g) => g.id === id);
    const group = groupsOf(split())[index];
    if (!group) return;
    d.saveNow((s) => withNamedGroups(s, groupsOf(s).filter((g) => g.id !== id)));
    const message = groupRuleCount(group) ? "split_group_deleted_rules" : "split_group_deleted";
    undoToast(formatTemplate(t(message), group.name, groupRuleCount(group)), () => {
      if (findGroup(split(), id)) return;
      d.saveNow((s) => {
        const groups = [...groupsOf(s)];
        groups.splice(Math.min(index, groups.length), 0, group);
        return withNamedGroups(s, groups);
      });
    });
  };

  return { addRules, moveRule, removeFromGroup, create, update, remove };
}

const rulesAtGroup = (g: NamedGroup): RuleValue[] => [
  ...g.domains.map((domain): RuleValue => ({ kind: "domain", domain })),
  ...g.ips.map((ip): RuleValue => ({ kind: "ip", ip })),
];
