import { signal } from '@angular/core';

export type Theme = 'system' | 'light' | 'dark';

/** The saved choice. appearance.js applies it before the first paint. */
export const theme = signal((document.documentElement.dataset['theme'] ?? 'system') as Theme);

export function setTheme(value: Theme): void {
  theme.set(value);
  document.documentElement.dataset['theme'] = value;
  try { localStorage.setItem('netwatch-theme', value); } catch { /* Private browsing: keep it for this page. */ }
}

export const isDark = () => theme() === 'dark'
  || (theme() === 'system' && matchMedia('(prefers-color-scheme: dark)').matches);
