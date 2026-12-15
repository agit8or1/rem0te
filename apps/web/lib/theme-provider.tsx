'use client';
import { createContext, useContext, useEffect, useState } from 'react';
import { useBrowserValue } from '@/lib/client-hooks';

type Theme = 'light' | 'dark' | 'system';
interface ThemeContextValue {
  theme: Theme;
  setTheme: (t: Theme) => void;
  resolvedTheme: 'light' | 'dark';
}

const ThemeContext = createContext<ThemeContextValue>({
  theme: 'system',
  setTheme: () => {},
  resolvedTheme: 'light',
});

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  // The stored choice is read from the browser after hydration, and a choice
  // made here overrides it (0.198.2).
  const stored = useBrowserValue<Theme | null>(() => {
    const s = localStorage.getItem('theme');
    return s === 'light' || s === 'dark' || s === 'system' ? s : null;
  }, null);
  const [chosen, setThemeState] = useState<Theme | null>(null);
  const theme: Theme = chosen ?? stored ?? 'system';
  const [resolvedTheme, setResolvedTheme] = useState<'light' | 'dark'>('light');

  useEffect(() => {
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const apply = () => {
      const system = mq.matches ? 'dark' : 'light';
      const resolved = theme === 'system' ? system : theme;
      setResolvedTheme(resolved);
      document.documentElement.classList.toggle('dark', resolved === 'dark');
    };
    apply();
    mq.addEventListener('change', apply);
    return () => mq.removeEventListener('change', apply);
  }, [theme]);

  function setTheme(t: Theme) {
    setThemeState(t);
    localStorage.setItem('theme', t);
  }

  return (
    <ThemeContext.Provider value={{ theme, setTheme, resolvedTheme }}>
      {children}
    </ThemeContext.Provider>
  );
}

export const useTheme = () => useContext(ThemeContext);
