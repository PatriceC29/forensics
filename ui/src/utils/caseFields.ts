import type { TranslationKey } from '../i18n'

// Shared between SettingsModal (default values) and CreateCaseModal (actual
// values, pre-filled from those defaults) — the case's own storage
// (case_field, a key/value table) is deliberately untyped because §6.1 of
// the cahier des charges leaves the precise field list open ("reste à
// définir"). This list is a provisional starting point, not a fixed set —
// adding/removing an entry here needs no backend change at all.
//
// `defaultable` marks a field as reusable across cases (examiner, service
// enquêteur) -- a per-case identifier like the case number or a free-text
// description is never the same from one case to the next, so it has no
// business being offered as a Réglages default (SettingsModal filters on
// this; CreateCaseModal ignores it and shows every field).
//
// `labelKey` is a translation key, not the label itself -- this is plain
// data, not a component, so call sites (which already use useTranslation())
// resolve it via t(labelKey) rather than this file importing i18next.
export const CASE_FIELDS: { key: string; labelKey: TranslationKey; defaultable: boolean }[] = [
  { key: 'caseNumber', labelKey: 'caseFields.caseNumber', defaultable: false },
  { key: 'examiner', labelKey: 'caseFields.examiner', defaultable: true },
  { key: 'investigatingService', labelKey: 'caseFields.investigatingService', defaultable: true },
  { key: 'description', labelKey: 'caseFields.description', defaultable: false },
]
