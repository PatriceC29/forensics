import type { Tag } from '../types/bindings'

// The fixed palette a tag's colour is picked from (§6.5). Kept small and
// preset rather than a free colour picker so chips stay legible and the
// case's marks read as a consistent set. Values are what land in
// `tag.color`; labels are for the swatch's `title`/aria.
export const TAG_COLORS: { value: string; label: string }[] = [
  { value: '#d1242f', label: 'Rouge' },
  { value: '#ff7a00', label: 'Orange' },
  { value: '#ffc800', label: 'Jaune' },
  { value: '#1a7f37', label: 'Vert' },
  { value: '#3192aa', label: 'Turquoise' },
  { value: '#0969da', label: 'Bleu' },
  { value: '#8250df', label: 'Violet' },
  { value: '#656d76', label: 'Gris' },
]

export const DEFAULT_TAG_COLOR = TAG_COLORS[0].value

// Stable reference for "no tags" — a fresh `[]` from a zustand selector
// would re-render the subscriber on every unrelated store change.
export const NO_TAGS: Tag[] = []

// What `TagPickerModal`/`SourceNotesModal` mark up (§6.1/§6.5, extended to
// individual files at §9) — a case source (`id` = its case-DB row id, as
// held in the store's `sourceTags`) or a file/directory inside a mounted
// volume (`id` = a `file_ref` row id, resolved on first use via
// `resolveFileRef`). Both modals branch their backend calls on `kind`
// rather than existing as separate components, since everything else
// (the checklist, the new-tag form, the notes thread) is identical either
// way.
export type TagTarget = { kind: 'source'; id: number } | { kind: 'file'; id: number }

// What `TagPickerModal` alone also accepts: several files/directories
// tagged in one go (a multi-selection in the file browser). Notes stay
// single-target, so `SourceNotesModal` keeps `TagTarget`.
export type TagPickerTarget =
  | TagTarget
  | { kind: 'files'; ids: number[] }
  // Rows a treatment derived: Windows artefact rows (`windows_artifact` ids),
  // mail messages (`mail_message` ids).
  | { kind: 'artifacts'; ids: number[] }
  | { kind: 'mail'; ids: number[] }
  // Instant messages (`messenger_message` ids).
  | { kind: 'messenger'; ids: number[] }
  // Search results: a raw search's hits, an advanced search's items.
  | { kind: 'rawHits'; ids: number[] }
  | { kind: 'textHits'; ids: number[] }
  // Rows of several kinds in one go (the Timeline's events), one group each.
  | { kind: 'mixed'; groups: { kind: ItemKind; ids: number[] }[] }

// What a tagged row is: a file-table row, an artefact row, a mail or instant
// message, a search result.
export type ItemKind = 'file' | 'artifact' | 'mail' | 'messenger' | 'rawHit' | 'textHit'

export function tagGroups(target: TagPickerTarget): { kind: ItemKind; ids: number[] }[] {
  switch (target.kind) {
    case 'source':
      return []
    case 'mixed':
      return target.groups
    case 'file':
      return [{ kind: 'file', ids: [target.id] }]
    case 'files':
      return [{ kind: 'file', ids: target.ids }]
    case 'artifacts':
      return [{ kind: 'artifact', ids: target.ids }]
    case 'rawHits':
      return [{ kind: 'rawHit', ids: target.ids }]
    case 'textHits':
      return [{ kind: 'textHit', ids: target.ids }]
    default:
      return [{ kind: target.kind, ids: target.ids }]
  }
}
