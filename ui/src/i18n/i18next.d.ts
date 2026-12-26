import 'i18next'
import type fr from './locales/fr.json'

// Compile-time-checked t('...') keys, derived from fr.json's own shape
// (the source of truth) -- a typo'd key otherwise silently renders the
// raw key string with no error. Hand-maintained, matching this repo's
// "hand-mirrored, not generated" DTO convention (CLAUDE.md).
declare module 'i18next' {
  interface CustomTypeOptions {
    defaultNS: 'translation'
    resources: {
      translation: typeof fr
    }
  }
}
