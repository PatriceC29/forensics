// Which icon a file list row gets (`components/icons/FsIcon.tsx` draws it).

export type FsIconKind =
  | 'folder'
  | 'virtual'
  | 'file'
  | 'document'
  | 'spreadsheet'
  | 'presentation'
  | 'image'
  | 'video'
  | 'audio'
  | 'archive'
  | 'database'
  | 'executable'
  | 'email'
  | 'code'
  | 'diskimage'
  | 'system'
  | 'case'
  | 'host'
  | 'harddisk'
  | 'volume'
  | 'snapshot'
  | 'phone'
  | 'vmSnapshot'
  | 'lock'
  | 'warning'
  | 'tag'
  | 'dormant'
  | 'note'
  | 'search'
  | 'mailAccount'
  | 'mailFeed'
  | 'mailInbox'
  | 'mailSent'
  | 'mailOutbox'
  | 'mailDrafts'
  | 'mailTrash'
  | 'mailJunk'
  | 'mailTemplates'
  | 'mailArchives'
  | 'profile'
  | 'network'
  | 'clock'
  | 'battery'
  | 'gear'

// A file type's category (`typeid`) -> the icon.
const CATEGORY_KIND: Record<string, FsIconKind> = {
  images: 'image',
  video: 'video',
  audio: 'audio',
  archives: 'archive',
  documents: 'document',
  ebook: 'document',
  spreadsheets: 'spreadsheet',
  presentations: 'presentation',
  database: 'database',
  executable: 'executable',
  email: 'email',
  text: 'code',
  source_code: 'code',
  web: 'code',
  disk_image: 'diskimage',
  windows_system: 'system',
  macos_system: 'system',
  registry: 'system',
}

export function kindOfCategory(category: string | null | undefined): FsIconKind {
  return (category && CATEGORY_KIND[category]) || 'file'
}
