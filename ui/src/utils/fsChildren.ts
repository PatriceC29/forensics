import type { TFunction } from 'i18next'
import i18n from '../i18n'
import type { FsChildInfo } from '../types/bindings'
import { kindOfCategory, type FsIconKind } from './fsIcons'

// What a file contains besides its own data (`FsEntry.children`) -- a
// resource fork, alternate data streams, an archive's entries -- shown as a
// gray "(N)" after its name ("(?)" while the count isn't known yet, e.g. an
// archive recognized but not opened) and explained in a tooltip.
export function childrenCount(c: FsChildInfo): string {
  return c.count == null ? '(?)' : `(${c.count.toLocaleString(i18n.language)})`
}

export function childrenTitle(t: TFunction, c: FsChildInfo): string {
  return t(`filesystemBrowser.children.${c.kind}`, { count: c.count ?? 0, context: c.count == null ? 'unknown' : undefined })
}

// What a file's row icon shows: its type's icon (a picture, a video, a sound,
// a spreadsheet...) -- the archive's for an archive or a file of unknown type
// that opens as one (a compression bag, whatever it holds) -- and, for a file that carries embedded files (a
// document's pictures, a PDF's attachments, a photo's thumbnails), its own
// type's icon with a paperclip over the corner: never the archive's, which
// means something else (the chevron and the gray count still say there is
// more inside).
export function fileIcon(
  c: FsChildInfo | null,
  category: string | null,
): { kind: FsIconKind; embedded: boolean } {
  const own = kindOfCategory(category)
  // A document, spreadsheet or presentation (OpenDocument, Office...) is a
  // ZIP inside but a document to the examiner: its own icon, not the bag's.
  if (c?.kind === 'archive') {
    return { kind: own === 'file' ? 'archive' : own, embedded: false }
  }
  return { kind: own, embedded: c?.kind === 'embedded' }
}
