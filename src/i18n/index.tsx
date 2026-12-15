import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import { de } from './de';
import { en, type Messages } from './en';

export type { Messages } from './en';

export const LANG_STORAGE_KEY = 'lockprism.lang';

/**
 * To add a new language, create `<code>.ts` satisfying `Messages` and register it here.
 */
const LOCALES = {
  de,
  en,
} as const satisfies Record<string, Messages>;

export type Locale = keyof typeof LOCALES;

export interface LocaleOption {
  readonly code: Locale;
  readonly label: string;
  readonly nativeName: string;
}

export const SUPPORTED_LOCALES: readonly LocaleOption[] = [
  { code: 'de', label: 'DE', nativeName: 'Deutsch' },
  { code: 'en', label: 'EN', nativeName: 'English' },
];

function isLocale(value: string | null | undefined): value is Locale {
  return Boolean(value && Object.prototype.hasOwnProperty.call(LOCALES, value));
}

function detectInitialLocale(): Locale {
  if (typeof window !== 'undefined') {
    try {
      const stored = window.localStorage.getItem(LANG_STORAGE_KEY);
      if (isLocale(stored)) return stored;
    } catch {
      // Ignore storage access restrictions
    }
  }

  if (typeof navigator !== 'undefined' && typeof navigator.language === 'string') {
    const base = navigator.language.toLowerCase().split('-')[0];
    if (isLocale(base)) return base;
  }

  return 'en';
}

export interface I18nContextValue {
  locale: Locale;
  t: Messages;
  setLocale: (next: Locale) => void;
}

const I18nContext = createContext<I18nContextValue>({
  locale: 'en',
  t: en,
  setLocale: () => {},
});

export function I18nProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(detectInitialLocale);

  const setLocale = useCallback((next: Locale) => {
    setLocaleState(next);
    if (typeof window !== 'undefined') {
      try {
        window.localStorage.setItem(LANG_STORAGE_KEY, next);
      } catch {
        // Ignore storage access restrictions
      }
    }
  }, []);

  useEffect(() => {
    if (typeof document !== 'undefined') {
      document.documentElement.lang = locale;
      document.title = LOCALES[locale].meta.documentTitle;
    }
  }, [locale]);

  const value = useMemo<I18nContextValue>(
    () => ({
      locale,
      t: LOCALES[locale],
      setLocale,
    }),
    [locale, setLocale],
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useT(): I18nContextValue {
  return useContext(I18nContext);
}
