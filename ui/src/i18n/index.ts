import i18n from 'i18next'
import { initReactI18next } from 'react-i18next'
import en from './locales/en.json'
import fr from './locales/fr.json'

// For data-driven label lookups (a plain array of {key, labelKey} mapped
// over in JSX, e.g. CASE_FIELDS) where the key isn't a literal at the call
// site -- t()'s own compile-time key checking only accepts a literal, not a
// plain `string`. Derived directly from fr.json's shape (a plain recursive
// walk) rather than from t()'s own overloaded signature, which resolves to
// an unusable union of every overload's first parameter if extracted via
// Parameters<...> -- this is simpler and exactly matches what the catalog
// actually contains.
// Array-valued leaves (format.units) are excluded entirely -- t()'s
// string-returning overload never accepts them (only the raw i18next
// instance with { returnObjects: true } does, see format.ts).
type DotPaths<T, Prefix extends string = ''> = T extends readonly unknown[]
  ? never
  : T extends object
    ? { [K in keyof T & string]: DotPaths<T[K], `${Prefix}${Prefix extends '' ? '' : '.'}${K}`> }[keyof T &
        string]
    : Prefix

export type TranslationKey = DotPaths<typeof fr>

// Language comes exclusively from AppSettings.language (Réglages), never
// from OS/browser locale -- no language-detector plugin. Both catalogs are
// tiny and always ship together, so no lazy-load backend either. See
// main.tsx for how the persisted language is applied before first render.
void i18n.use(initReactI18next).init({
  resources: {
    fr: { translation: fr },
    en: { translation: en },
  },
  lng: 'fr',
  fallbackLng: 'fr',
  interpolation: { escapeValue: false },
})

export default i18n
