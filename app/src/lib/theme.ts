import { createStore } from './store';

export type ThemeChoice = 'system' | 'light' | 'dark';

const STORAGE_KEY = 'skynet.theme';

function readChoice(): ThemeChoice {
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored === 'light' || stored === 'dark') return stored;
  } catch {
    // 读不了本地存储就跟随系统。
  }
  return 'system';
}

const systemDark = window.matchMedia('(prefers-color-scheme: dark)');

export const themeStore = createStore<ThemeChoice>(readChoice());

function apply(): void {
  const choice = themeStore.get();
  const dark = choice === 'system' ? systemDark.matches : choice === 'dark';
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
}

export function setTheme(choice: ThemeChoice): void {
  themeStore.set(choice);
  try {
    if (choice === 'system') localStorage.removeItem(STORAGE_KEY);
    else localStorage.setItem(STORAGE_KEY, choice);
  } catch {
    // 存不下来也不影响这次的显示。
  }
}

themeStore.subscribe(apply);
systemDark.addEventListener('change', apply);
apply();
