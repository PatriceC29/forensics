// File-type identification (`FsEntry.fileType`, "Traitements" > "Identification
// des types de fichiers") -- `category` is an open-ended code from this
// project's own catalog (`typeid/assets/file_type_*.tsv`), not a closed TS
// union, so it can't go through `useTranslation`'s statically-typed `t()`
// directly (same reason `fsProperties.ts` falls back to `i18n.exists` for
// its own dynamic property keys). A category this build's catalogs don't
// have a translation for yet shows its raw code instead of a blank string.
import i18n from '../i18n'
import type { TranslationKey } from '../i18n'

export function fileTypeCategoryLabel(category: string): string {
  const key = `fileTypeCategory.${category}`
  // `exists` takes a plain string: the typed union of every key (4 000 and
  // more) is past what TypeScript can compare.
  return i18n.exists(key) ? String(i18n.t(key as TranslationKey)) : category
}
