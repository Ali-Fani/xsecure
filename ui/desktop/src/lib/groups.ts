// SPDX-License-Identifier: MIT

/** Named rule groups: pure edits on a SplitTunnel. A `null` location is the standard lists. */

import type { NamedGroup, SplitTunnel } from "./ipc-types";
import { domainKey, ipKey, type RuleValue } from "./rule-parser";

export const MAX_GROUPS = 50;
export const MAX_GROUP_NAME = 64;

export type RuleLoc = string | null;

export interface TakenRule {
  loc: RuleLoc;
  index: number;
  rule: RuleValue;
}

export const groupsOf = (split: SplitTunnel): NamedGroup[] => split.groups ?? [];

export const findGroup = (split: SplitTunnel, id: RuleLoc): NamedGroup | undefined =>
  id === null ? undefined : groupsOf(split).find((g) => g.id === id);

export const groupRuleCount = (g: NamedGroup) => g.domains.length + g.ips.length;

export const ruleKey = (r: RuleValue) => (r.kind === "ip" ? `ip:${ipKey(r.ip)}` : domainKey(r.domain));

/** Translation key of what is wrong with a group name, or null. */
export function groupNameError(name: string): string | null {
  const trimmed = name.trim();
  if (!trimmed) return "split_group_name_required";
  if ([...trimmed].length > MAX_GROUP_NAME) return "split_group_name_long";
  return /\p{Cc}/u.test(trimmed) ? "split_group_name_chars" : null;
}

export const isNameTaken = (split: SplitTunnel, name: string, exceptId?: string) => {
  const wanted = name.trim().toLocaleLowerCase();
  return groupsOf(split).some((g) => g.id !== exceptId && g.name.trim().toLocaleLowerCase() === wanted);
};

export function newGroupId(split: SplitTunnel): string {
  const used = new Set(groupsOf(split).map((g) => g.id));
  let id = "";
  do id = `grp-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
  while (used.has(id));
  return id;
}

/** `groups` is left out of the wire form when there are none. */
export function withNamedGroups(split: SplitTunnel, groups: NamedGroup[]): SplitTunnel {
  const out = { ...split };
  if (groups.length) out.groups = groups;
  else delete out.groups;
  return out;
}

export function patchGroup(split: SplitTunnel, id: string, patch: Partial<NamedGroup>): SplitTunnel {
  return withNamedGroups(
    split,
    groupsOf(split).map((g) => (g.id === id ? { ...g, ...patch } : g))
  );
}

/** The rules of one location, in row order: names first, then addresses. */
export function rulesAt(split: SplitTunnel, loc: RuleLoc): RuleValue[] {
  const lists = loc === null ? split : findGroup(split, loc);
  if (!lists) return [];
  return [
    ...lists.domains.map((domain): RuleValue => ({ kind: "domain", domain })),
    ...lists.ips.map((ip): RuleValue => ({ kind: "ip", ip })),
  ];
}

/** Every location except `except` that already holds this entry. */
export function locate(split: SplitTunnel, rule: RuleValue, except?: RuleLoc): RuleLoc[] {
  const key = ruleKey(rule);
  return [null, ...groupsOf(split).map((g) => g.id)].filter(
    (loc) => loc !== except && rulesAt(split, loc).some((r) => ruleKey(r) === key)
  );
}

type Lists = Pick<SplitTunnel, "domains" | "ips">;

function editLists(split: SplitTunnel, loc: RuleLoc, fn: (l: Lists) => Lists): SplitTunnel {
  if (loc === null) return { ...split, ...fn({ domains: split.domains, ips: split.ips }) };
  const g = findGroup(split, loc);
  return g ? patchGroup(split, loc, fn({ domains: g.domains, ips: g.ips })) : split;
}

/** Appends the entries the location does not have yet. */
export function addAt(
  split: SplitTunnel,
  loc: RuleLoc,
  rules: RuleValue[]
): { split: SplitTunnel; added: RuleValue[] } {
  if (loc !== null && !findGroup(split, loc)) return { split, added: [] };
  const have = new Set(rulesAt(split, loc).map(ruleKey));
  const added = rules.filter((r) => !have.has(ruleKey(r)) && !!have.add(ruleKey(r)));
  if (!added.length) return { split, added };
  return {
    added,
    split: editLists(split, loc, (l) => ({
      domains: [...l.domains, ...added.flatMap((r) => (r.kind === "domain" ? [r.domain] : []))],
      ips: [...l.ips, ...added.flatMap((r) => (r.kind === "ip" ? [r.ip] : []))],
    })),
  };
}

/** Removes every copy of the entries from the given location, remembering where each one was. */
export function takeFrom(
  split: SplitTunnel,
  loc: RuleLoc,
  rules: RuleValue[]
): { split: SplitTunnel; taken: TakenRule[] } {
  const wanted = new Set(rules.map(ruleKey));
  const taken: TakenRule[] = [];
  const next = editLists(split, loc, (l) => ({
    domains: l.domains.filter((domain, index) => {
      if (!wanted.has(domainKey(domain))) return true;
      taken.push({ loc, index, rule: { kind: "domain", domain } });
      return false;
    }),
    ips: l.ips.filter((ip, index) => {
      if (!wanted.has(`ip:${ipKey(ip)}`)) return true;
      taken.push({ loc, index, rule: { kind: "ip", ip } });
      return false;
    }),
  }));
  return { split: taken.length ? next : split, taken };
}

/** Undo of `takeFrom`. Entries of a group that is gone by now are left out. */
export function putBack(split: SplitTunnel, taken: TakenRule[]): SplitTunnel {
  return taken.reduce(
    (s, { loc, index, rule }) =>
      editLists(s, loc, (l) => {
        const domains = [...l.domains];
        const ips = [...l.ips];
        if (rule.kind === "ip") ips.splice(Math.min(index, ips.length), 0, rule.ip);
        else domains.splice(Math.min(index, domains.length), 0, rule.domain);
        return { domains, ips };
      }),
    split
  );
}
