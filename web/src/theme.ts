import { useCallback, useEffect, useState } from 'react';

export type ThemePreference = 'system' | 'light' | 'dark';
export type ResolvedTheme = 'light' | 'dark';

export const THEME_STORAGE_KEY = 'ipso-theme';

type ThemeListener = (preference: ThemePreference) => void;

const listeners = new Set<ThemeListener>();

function isThemePreference(value: unknown): value is ThemePreference {
  return value === 'system' || value === 'light' || value === 'dark';
}

export function getSystemDarkQuery(): MediaQueryList | null {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return null;
  }
  return window.matchMedia('(prefers-color-scheme: dark)');
}

export function readThemePreference(): ThemePreference {
  try {
    if (typeof window === 'undefined' || !window.localStorage) return 'system';
    const stored = window.localStorage.getItem(THEME_STORAGE_KEY);
    return isThemePreference(stored) ? stored : 'system';
  } catch {
    return 'system';
  }
}

export function resolveTheme(preference: ThemePreference, systemDark: boolean): ResolvedTheme {
  if (preference === 'light' || preference === 'dark') return preference;
  return systemDark ? 'dark' : 'light';
}

export function applyThemePreference(
  preference: ThemePreference,
  root: HTMLElement | null = typeof document !== 'undefined' ? document.documentElement : null,
  query: MediaQueryList | null = getSystemDarkQuery(),
): ResolvedTheme {
  const resolved = resolveTheme(preference, Boolean(query?.matches));
  if (root) {
    root.dataset.theme = resolved;
  }
  return resolved;
}

export function setThemePreference(
  preference: ThemePreference,
  root: HTMLElement | null = typeof document !== 'undefined' ? document.documentElement : null,
  query: MediaQueryList | null = getSystemDarkQuery(),
): ResolvedTheme {
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      if (preference === 'system') {
        window.localStorage.removeItem(THEME_STORAGE_KEY);
      } else {
        window.localStorage.setItem(THEME_STORAGE_KEY, preference);
      }
    }
  } catch {
    // Ignore storage failures in restricted browsing contexts.
  }
  const resolved = applyThemePreference(preference, root, query);
  listeners.forEach((listener) => listener(preference));
  return resolved;
}

export function subscribeTheme(listener: ThemeListener): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/**
 * The brand has a light and a dark theme, switched by data-theme (the kit's tokens).
 * When the stored preference is "system" (the default), the app follows the system preference
 * and updates whenever the OS color scheme changes. Returns a cleanup function that stops following.
 */
export function followSystemTheme(root: HTMLElement, query: MediaQueryList): () => void {
  const apply = () => {
    applyThemePreference(readThemePreference(), root, query);
  };
  apply();
  query.addEventListener('change', apply);
  const unsubscribe = subscribeTheme(() => {
    apply();
  });
  return () => {
    query.removeEventListener('change', apply);
    unsubscribe();
  };
}

/** React hook for reading and changing the 3-way theme preference (System / Light / Dark). */
export function useTheme(): {
  preference: ThemePreference;
  resolved: ResolvedTheme;
  setPreference: (next: ThemePreference) => void;
} {
  const [preference, setPrefState] = useState<ThemePreference>(() => readThemePreference());
  const [systemDark, setSystemDark] = useState<boolean>(() => Boolean(getSystemDarkQuery()?.matches));

  useEffect(() => {
    const unsubscribe = subscribeTheme((next) => {
      setPrefState(next);
    });
    const query = getSystemDarkQuery();
    if (!query) return unsubscribe;
    const onMediaChange = () => {
      setSystemDark(query.matches);
      applyThemePreference(readThemePreference(), document.documentElement, query);
    };
    query.addEventListener('change', onMediaChange);
    return () => {
      unsubscribe();
      query.removeEventListener('change', onMediaChange);
    };
  }, []);

  const setPreference = useCallback((next: ThemePreference) => {
    setPrefState(next);
    setThemePreference(next);
  }, []);

  return {
    preference,
    resolved: resolveTheme(preference, systemDark),
    setPreference,
  };
}
