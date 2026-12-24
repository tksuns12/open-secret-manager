// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { hasNativeBridge } from "./bridge";
import type { MessageKey } from "./locales/ko";

export type Locale = "en" | "ko";
export type LocalePreference = "auto" | Locale;
type MessageCatalog = Record<MessageKey, string>;

export const LOCALE_STORAGE_KEY = "osm.locale";

let koMessages: MessageCatalog | null = null;
let koLoadPromise: Promise<MessageCatalog> | null = null;

/** Dynamically loads a non-English locale catalog chunk on demand. */
export function loadLocale(locale: Locale): Promise<void> {
  if (locale === "en" || koMessages !== null) return Promise.resolve();
  if (!koLoadPromise) {
    koLoadPromise = import("./locales/ko")
      .then((mod) => {
        koMessages = mod.KO_MESSAGES;
        return mod.KO_MESSAGES;
      })
      .catch((error) => {
        koLoadPromise = null;
        throw error;
      });
  }
  return koLoadPromise.then(() => undefined);
}

export function normalizeLocaleTag(tag: string | null | undefined): Locale | null {
  if (!tag) return null;
  const lowered = tag.trim().toLowerCase();
  if (lowered === "ko" || lowered.startsWith("ko-") || lowered.startsWith("ko_")) return "ko";
  if (lowered === "en" || lowered.startsWith("en-") || lowered.startsWith("en_")) return "en";
  return null;
}

export function parseLocalePreference(raw: string | null | undefined): LocalePreference {
  if (raw === "en" || raw === "ko" || raw === "auto") return raw;
  return "auto";
}

export function resolveLocale(options: {
  preference: LocalePreference;
  nativeBridge: boolean;
  navigatorLanguages?: readonly string[];
  search?: string;
}): Locale {
  if (options.preference === "en" || options.preference === "ko") return options.preference;
  if (options.search) {
    try {
      const fromQuery = normalizeLocaleTag(new URLSearchParams(options.search).get("lang"));
      if (fromQuery) return fromQuery;
    } catch {
      // Ignore malformed query strings.
    }
  }
  // In non-Tauri preview mode without an explicit user choice or ?lang= override,
  // stay in English so browser preview and automated tests are deterministic on any host OS.
  if (!options.nativeBridge) return "en";
  for (const tag of options.navigatorLanguages ?? []) {
    const matched = normalizeLocaleTag(tag);
    if (matched) return matched;
  }
  return "en";
}

export function translate(locale: Locale, key: MessageKey, vars?: Record<string, string | number>): string {
  const template: string = locale === "ko" && koMessages ? koMessages[key] : key;
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (_, name: string) => (name in vars ? String(vars[name]) : `{${name}}`));
}

function readStoredPreference(): LocalePreference {
  try {
    return parseLocalePreference(window.localStorage.getItem(LOCALE_STORAGE_KEY));
  } catch {
    return "auto";
  }
}

function currentLanguages(): readonly string[] {
  if (typeof navigator === "undefined") return [];
  if (Array.isArray(navigator.languages) && navigator.languages.length > 0) return navigator.languages;
  return navigator.language ? [navigator.language] : [];
}

function computeInitialLocale(preference: LocalePreference): Locale {
  return resolveLocale({
    preference,
    nativeBridge: hasNativeBridge(),
    navigatorLanguages: currentLanguages(),
    search: typeof window !== "undefined" ? window.location.search : "",
  });
}

let activeLocale: Locale = typeof window !== "undefined" ? computeInitialLocale(readStoredPreference()) : "en";
if (typeof document !== "undefined") {
  document.documentElement.lang = activeLocale;
}

export function ensureInitialLocaleLoaded(): Promise<void> {
  return loadLocale(activeLocale);
}

export function getActiveLocale(): Locale {
  return activeLocale;
}

export function setActiveLocale(locale: Locale): void {
  activeLocale = locale;
}

export function tStatic(key: MessageKey, vars?: Record<string, string | number>): string {
  return translate(activeLocale, key, vars);
}

export type I18nValue = {
  locale: Locale;
  preference: LocalePreference;
  setPreference: (next: LocalePreference) => void;
  t: (key: MessageKey, vars?: Record<string, string | number>) => string;
};

const I18nContext = createContext<I18nValue>({
  locale: "en",
  preference: "auto",
  setPreference: () => {},
  t: (key, vars) => translate("en", key, vars),
});

export function I18nProvider({ children }: { children: ReactNode }) {
  const [preference, setPreferenceState] = useState<LocalePreference>(() => readStoredPreference());
  const [catalogRevision, setCatalogRevision] = useState(() => (koMessages ? 1 : 0));
  const locale = useMemo(() => computeInitialLocale(preference), [preference]);

  // Synchronously keep helper functions aligned with the current render.
  setActiveLocale(locale);

  useEffect(() => {
    document.documentElement.lang = locale;
    if (locale === "ko" && koMessages === null) {
      let active = true;
      void loadLocale("ko")
        .then(() => {
          if (active) setCatalogRevision((n) => n + 1);
        })
        .catch(() => {});
      return () => { active = false; };
    }
    return undefined;
  }, [locale]);

  const setPreference = (next: LocalePreference) => {
    const resolved = computeInitialLocale(next);
    setActiveLocale(resolved);
    if (typeof document !== "undefined") {
      document.documentElement.lang = resolved;
    }
    setPreferenceState(next);
    if (resolved === "ko" && koMessages === null) {
      void loadLocale("ko")
        .then(() => {
          setCatalogRevision((n) => n + 1);
        })
        .catch(() => {});
    }
    try {
      if (next === "auto") window.localStorage.removeItem(LOCALE_STORAGE_KEY);
      else window.localStorage.setItem(LOCALE_STORAGE_KEY, next);
    } catch {
      // Ignore storage quota or private-mode restrictions.
    }
  };

  const value = useMemo<I18nValue>(() => ({
    locale,
    preference,
    setPreference,
    t: (key, vars) => translate(locale, key, vars),
  }), [locale, preference, catalogRevision]);

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nValue {
  return useContext(I18nContext);
}
