import type {
  ArtifactFile,
  MessengerChat,
  MessengerFile,
  MessengerMessage,
  MessengerScope,
  MessengerSummary,
} from '../types/bindings'
import type { FsIconKind } from './fsIcons'

// The applications the phone's own treatment writes (its node is "Téléphone",
// not "Messageries"): what the operating system keeps rather than an application.
export const PHONE_APPS = new Set(['ios_messages', 'android_messages'])

// Whether two parts of the "Messageries" node are the same one.
export function sameMessengerScope(a: MessengerScope | undefined, b: MessengerScope): boolean {
  if (!a || a.kind !== b.kind) return false
  if (a.kind === 'all') return b.kind === 'all' && !!a.phone === !!b.phone
  if (a.kind === 'chat') return b.kind === 'chat' && a.id === b.id
  if (a.kind === 'files') return b.kind === 'files' && a.app === b.app
  return b.kind !== 'chat' && b.kind !== 'all' && b.kind !== 'files' && a.account === b.account
}

// A conversation is listed with the application's conversations, except the
// "status" of a contact (their stories), which carries the contact's name and
// would pass for a second copy of their conversation.
export function isStatusChat(chat: Pick<MessengerChat, 'kind'>): boolean {
  return chat.kind === 'status'
}

// What tells conversations of one name apart: a direct conversation's number,
// else nothing (a group is told by its name and its people).
export function chatNumber(chat: Pick<MessengerChat, 'key' | 'kind'>): string | null {
  if (chat.kind !== 'direct') return null
  // The iPhone's Messages: `iMessage;-;+33612345678` (or `SMS;-;…`, `RCS;-;…`).
  const phone = /^[A-Za-z]+;-;(.+)$/.exec(chat.key)
  if (phone) return phone[1]
  const at = chat.key.indexOf('@')
  const id = at < 0 ? chat.key : chat.key.slice(0, at)
  return chat.key.endsWith('@s.whatsapp.net') && /^\d+$/.test(id) ? `+${id}` : null
}

// The icon of a conversation, by its kind.
export function messengerChatIcon(kind: string): FsIconKind {
  switch (kind) {
    case 'group':
      return 'network'
    case 'status':
      return 'clock'
    case 'broadcast':
      return 'mailFeed'
    default:
      return 'profile'
  }
}

// The file of the volume, as the browser opens it.
export function toArtifactFile(file: MessengerFile): ArtifactFile {
  return {
    fileId: file.fileId,
    sourceId: file.sourceId,
    sourceDisplayName: '',
    path: file.path,
    address: file.address,
    sizeBytes: file.size,
    tags: [],
    noteCount: 0,
  }
}

// How an account is named when an application has several: where its store
// is -- the user's folder it lives under (a volume can hold several copies of
// the same database: the current one, and older ones left by a migration) --
// and, when the copies come from different sources, the source.
export function accountLabel(
  account: Pick<MessengerSummary, 'sourceName' | 'databases'>,
  withSource: boolean,
): string {
  const store = account.databases[0]?.path ?? ''
  const library = store.indexOf('/Library/')
  const home = library >= 0 ? store.slice(0, library) : store.replace(/\/[^/]*$/, '')
  const where = home || account.sourceName
  return withSource ? `${account.sourceName} — ${where}` : where
}

// Whether the accounts of an application come from different sources.
export function differentSources(accounts: Pick<MessengerSummary, 'sourceId'>[]): boolean {
  return new Set(accounts.map((a) => a.sourceId)).size > 1
}

// The kinds a conversation draws as a picture.
export const VISUAL = new Set(['image', 'video', 'gif', 'sticker'])

// The file a message's picture is made from: its file, else the miniature the
// application kept.
export function pictureFileId(m: MessengerMessage): number | null {
  // The miniature the case kept is drawn instead: nothing to decode.
  if (!VISUAL.has(m.kind) || m.thumbDataUrl) return null
  return m.file?.fileId ?? m.thumb?.fileId ?? null
}
