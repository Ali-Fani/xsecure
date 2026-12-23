// SPDX-License-Identifier: MIT

import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { DirectionProvider } from "@radix-ui/react-direction";
import { mergeStrings, providerStrings } from "@/providers/strings";
import baseEn from "./en.json";
import baseFa from "./fa.json";

const { en, fa } = mergeStrings({ en: baseEn, fa: baseFa }, providerStrings);

export type Language = "en" | "fa";
export type TranslationKey = keyof typeof en;

const dictionaries: Record<Language, Record<string, string>> = { en, fa };

interface I18nContextValue {
  language: Language;
  isRtl: boolean;
  dir: "ltr" | "rtl";
  setLanguage: (lang: Language) => void;
  t: (key: string) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

const STORAGE_KEY = "xsecure.language";

export function I18nProvider({
  children,
  initialLanguage,
}: {
  children: React.ReactNode;
  initialLanguage?: Language;
}) {
  const [language, setLanguageState] = useState<Language>(() => {
    if (initialLanguage) return initialLanguage;
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved === "fa" || saved === "en") return saved;
    } catch {
      // Ignore storage errors in restricted environments.
    }
    return "en";
  });

  const isRtl = language === "fa";
  const dir: "ltr" | "rtl" = isRtl ? "rtl" : "ltr";

  useEffect(() => {
    document.documentElement.dir = dir;
    document.documentElement.lang = language;
  }, [dir, language]);

  const setLanguage = useCallback((lang: Language) => {
    setLanguageState(lang);
    try {
      window.localStorage.setItem(STORAGE_KEY, lang);
    } catch {
      // Ignore storage errors.
    }
  }, []);

  const t = useCallback(
    (key: string): string => {
      const dict = dictionaries[language];
      if (key in dict) return dict[key];
      if (key in en) return (en as Record<string, string>)[key];
      return key;
    },
    [language]
  );

  const value = useMemo<I18nContextValue>(
    () => ({ language, isRtl, dir, setLanguage, t }),
    [language, isRtl, dir, setLanguage, t]
  );

  return (
    <I18nContext.Provider value={value}>
      <DirectionProvider dir={dir}>{children}</DirectionProvider>
    </I18nContext.Provider>
  );
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error("useI18n must be used within I18nProvider");
  return ctx;
}

export { en, fa };
