import type { FsIconKind } from './fsIcons'

// The icon of a mail account, by its kind (`mail.kind` of the account:
// `imap`, `pop3`, `none` = the local folders, `rss`...).
export function mailAccountIcon(kind: string): FsIconKind {
  switch (kind) {
    case 'none':
      return 'host'
    case 'rss':
    case 'nntp':
      return 'mailFeed'
    default:
      return 'mailAccount'
  }
}

// The icon of a folder, by the role its name gives it (`special` of the
// folder: `inbox`, `sent`, `trash`... as Thunderbird draws them).
export function mailFolderIcon(special: string | null): FsIconKind {
  switch (special) {
    case 'inbox':
      return 'mailInbox'
    case 'sent':
      return 'mailSent'
    case 'outbox':
      return 'mailOutbox'
    case 'drafts':
      return 'mailDrafts'
    case 'trash':
      return 'mailTrash'
    case 'junk':
      return 'mailJunk'
    case 'templates':
      return 'mailTemplates'
    case 'archives':
      return 'mailArchives'
    default:
      return 'folder'
  }
}
