// SPDX-License-Identifier: MIT

import { warpStrings } from "./warp/strings";
import { vpnGateStrings } from "./vpngate/strings";

export type StringMap = Readonly<Record<string, string>>;

export interface LocalePair<
  En extends StringMap = StringMap,
  Fa extends StringMap = StringMap,
> {
  readonly en: En;
  readonly fa: Fa;
}

type UnionToIntersection<U> = (U extends unknown ? (k: U) => void : never) extends (
  k: infer I
) => void
  ? I
  : never;

type MergedLocale<
  Base extends StringMap,
  Parts extends readonly LocalePair[],
  Locale extends "en" | "fa",
> = [Parts[number]] extends [never]
  ? Base
  : Base & UnionToIntersection<Parts[number][Locale]>;

function assertEqualLocaleKeys(pair: LocalePair, label: string): void {
  const enKeys = Object.keys(pair.en);
  const faKeys = Object.keys(pair.fa);
  const missingInFa = enKeys.filter((k) => !Object.hasOwn(pair.fa, k));
  const missingInEn = faKeys.filter((k) => !Object.hasOwn(pair.en, k));
  if (missingInFa.length > 0 || missingInEn.length > 0) {
    const details = [
      missingInFa.length > 0 ? `missing in fa: ${missingInFa.join(", ")}` : "",
      missingInEn.length > 0 ? `missing in en: ${missingInEn.join(", ")}` : "",
    ]
      .filter(Boolean)
      .join("; ");
    throw new Error(`Unequal locale key sets in ${label} (${details})`);
  }
}

export function mergeStrings<
  BaseEn extends StringMap,
  BaseFa extends StringMap,
  Parts extends readonly LocalePair[],
>(
  base: LocalePair<BaseEn, BaseFa>,
  parts: Parts
): {
  en: MergedLocale<BaseEn, Parts, "en">;
  fa: MergedLocale<BaseFa, Parts, "fa">;
} {
  assertEqualLocaleKeys(base, "base");

  const en: Record<string, string> = { ...base.en };
  const fa: Record<string, string> = { ...base.fa };

  parts.forEach((part, index) => {
    assertEqualLocaleKeys(part, `providerStrings[${index}]`);
    for (const key of Object.keys(part.en)) {
      if (Object.hasOwn(en, key) || Object.hasOwn(fa, key)) {
        throw new Error(`Duplicate translation key: ${key}`);
      }
      en[key] = part.en[key];
      fa[key] = part.fa[key];
    }
  });

  return {
    en: en as MergedLocale<BaseEn, Parts, "en">,
    fa: fa as MergedLocale<BaseFa, Parts, "fa">,
  };
}

/** Namespaced EN/FA string bundles contributed by providers. */
export const providerStrings = [warpStrings, vpnGateStrings] as const satisfies readonly LocalePair[];
