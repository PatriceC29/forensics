import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { getSettings } from './api/tauri'
import i18n from './i18n'
import { rememberModalSizes } from './utils/modalSizes'
import { applyTheme } from './utils/theme'
import './index.css'
import App from './App.tsx'

// `index.css` keys the macOS-only rules on it.
if (/Mac/i.test(navigator.platform)) document.documentElement.dataset.platform = 'mac'

// Waits for the persisted language and appearance (Réglages) before the
// first render, to avoid a flash of the wrong language or theme on the root
// shell -- getSettings() already falls back to AppSettings::default() ("fr",
// "system") if settings.json is missing/corrupt, so no separate error
// handling is needed here.
void getSettings()
  .then((settings) => {
    applyTheme(settings.theme)
    return i18n.changeLanguage(settings.language)
  })
  .catch(() => undefined)
  .finally(() => {
    rememberModalSizes()
    createRoot(document.getElementById('root')!).render(
      <StrictMode>
        <App />
      </StrictMode>,
    )
  })
