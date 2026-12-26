import { getCurrentWindow } from '@tauri-apps/api/window'

export type Theme = 'system' | 'light' | 'dark'

export const THEMES: Theme[] = ['system', 'light', 'dark']

// Applies the interface appearance (Réglages): `data-theme` on the root
// element, which `index.css` reads over `prefers-color-scheme` -- absent for
// "system" -- and the native window's own (title bar, menus) to match.
export function applyTheme(theme: string) {
  const root = document.documentElement
  if (theme === 'light' || theme === 'dark') {
    root.dataset.theme = theme
    void getCurrentWindow().setTheme(theme).catch(() => undefined)
  } else {
    delete root.dataset.theme
    void getCurrentWindow().setTheme(null).catch(() => undefined)
  }
}
