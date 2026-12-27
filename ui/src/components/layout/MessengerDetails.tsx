import { useQuery } from '@tanstack/react-query'
import { useState, type ReactNode } from 'react'
import type { TFunction } from 'i18next'
import { useTranslation } from 'react-i18next'
import i18n from '../../i18n'
import {
  getMessengerChats,
  getMessengerContactChats,
  getMessengerMembers,
  getMessengerPictures,
  listMessengerMessageTags,
} from '../../api/tauri'
import type {
  ArtifactFile,
  MessengerAppFile,
  MessengerCallRow,
  MessengerChat,
  MessengerContact,
  MessengerFile,
  MessengerMediaRow,
  MessengerScope,
} from '../../types/bindings'
import { formatBytes } from '../../utils/format'
import { useCaseDate } from '../../utils/fsTime'
import { chatNumber, toArtifactFile } from '../../utils/messengerScope'
import { useCaseVolume } from '../../utils/openCaseFile'
import { openMessengerMessage } from '../../utils/openMessengerMessage'
import { TagChips } from './TagChips'
import { TagPickerModal } from './TagPickerModal'
import { Avatar } from './MessengerAvatar'
import { useAccountSource, useClock } from './useClock'
import { messageKindKey } from '../../utils/messengerKinds'

// The bottom half of a list of the "Messageries" node: the item picked above,
// field by field, with what can be done with it.

// What the bottom half says while nothing is picked.
export function NothingPicked() {
  const { t } = useTranslation()
  return <div className="tab-content-empty">{t('messenger.detail.select')}</div>
}

// Label / value rows; a row with no value is left out.
export function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <table className="messenger-facts-table">
      <tbody>
        {rows
          .filter(([, value]) => value !== null && value !== undefined && value !== '')
          .map(([label, value]) => (
            <tr key={label}>
              <th scope="row">{label}</th>
              <td>{value}</td>
            </tr>
          ))}
      </tbody>
    </table>
  )
}

// The picture of a file of the volume, in a frame of one size whatever comes.
function Picture({ file }: { file: MessengerFile }) {
  const { t } = useTranslation()
  const volume = useCaseVolume(file)
  const { data, isPending } = useQuery({
    queryKey: ['messenger', 'picture', file.fileId, volume],
    queryFn: () => getMessengerPictures([file.fileId]),
    enabled: volume !== undefined,
    staleTime: Infinity,
  })
  const picture = data?.[0]
  return (
    <div className="messenger-picture messenger-picture--still messenger-picture--detail">
      {picture?.state === 'ok' && picture.dataUrl ? (
        <img src={picture.dataUrl} alt="" />
      ) : (
        <span className="messenger-hint">
          {isPending ? t('common.loading') : t('messenger.detail.noPicture')}
        </span>
      )}
    </div>
  )
}

function Layout({ picture, children }: { picture?: ReactNode; children: ReactNode }) {
  return (
    <div className="messenger-detail-body">
      {picture}
      <div className="messenger-detail-fields">{children}</div>
    </div>
  )
}

function chatKindText(t: TFunction, kind: string): string {
  return kind.startsWith('other:')
    ? t('messenger.chatKind.other', { code: kind.slice(6) })
    : t(`messenger.chatKind.${kind}` as 'messenger.chatKind.direct')
}

export function ChatDetails({
  chat,
  onScope,
}: {
  chat: MessengerChat
  onScope: (s: MessengerScope) => void
}) {
  const { t } = useTranslation()
  const { data: members } = useQuery({
    queryKey: ['messenger', 'members', chat.id],
    queryFn: () => getMessengerMembers(chat.id),
    enabled: chat.kind === 'group',
  })
  const flags = [
    chat.archived && t('messenger.archived'),
    chat.hidden && t('messenger.hidden'),
    chat.removed && t('messenger.removed'),
  ].filter(Boolean)
  return (
    <Layout
      picture={
        chat.picture ? (
          <Avatar
            refs={[
              { accountId: chat.accountId, owner: 'chat', key: chat.key },
              { accountId: chat.accountId, owner: 'contact', key: chat.key },
            ]}
          />
        ) : undefined
      }
    >
      <Facts
        rows={[
          [t('messenger.chatsList.columns.name'), chat.name],
          [t('messenger.chatsList.columns.number'), chatNumber(chat) ?? chat.key],
          [t('messenger.chatsList.columns.kind'), chatKindText(t, chat.kind)],
          [t('messenger.account.source'), chat.sourceName],
          [t('messenger.chatsList.columns.messages'), chat.messages.toLocaleString(i18n.language)],
          [t('messenger.chatsList.columns.last'), chat.lastMessage && `${chat.lastMessage} UTC`],
          [t('messenger.chatsList.columns.created'), chat.created && `${chat.created} UTC`],
          [t('messenger.detail.creator'), chat.creator],
          [t('messenger.detail.unread'), chat.unread > 0 ? String(chat.unread) : ''],
          [t('messenger.chatsList.columns.flags'), flags.join(', ')],
        ]}
      />
      <p>
        <button type="button" onClick={() => onScope({ kind: 'chat', id: chat.id })}>
          {t('messenger.detail.openChat')}
        </button>
      </p>
      {members && members.length > 0 && (
        <>
          <h4>{t('messenger.detail.members', { count: members.length })}</h4>
          <ul className="messenger-members messenger-members--detail">
            {members.map((m) => (
              <li key={m.identifier} className={m.active ? undefined : 'messenger-member--left'}>
                {m.name ?? m.identifier}
                {m.name && <span className="messenger-member-id"> {m.identifier}</span>}
                {m.admin && <span className="messenger-badge">{t('messenger.admin')}</span>}
                {!m.active && <span className="messenger-badge">{t('messenger.left')}</span>}
              </li>
            ))}
          </ul>
        </>
      )}
    </Layout>
  )
}

export function ContactDetails({
  contact,
  onScope,
}: {
  contact: MessengerContact
  onScope: (s: MessengerScope) => void
}) {
  const { t } = useTranslation()
  const { data: chatIds } = useQuery({
    queryKey: ['messenger', 'contactChats', contact.id],
    queryFn: () => getMessengerContactChats(contact.id),
  })
  const { data: chats } = useQuery({ queryKey: ['messenger', 'chats'], queryFn: getMessengerChats })
  const its = (chatIds ?? [])
    .map((id) => chats?.find((c) => c.id === id))
    .filter((c): c is MessengerChat => c !== undefined)
  const phone = [contact.phone, contact.phoneLabel && `(${contact.phoneLabel})`]
    .filter(Boolean)
    .join(' ')
  return (
    <Layout
      picture={
        contact.picture ? (
          <Avatar
            refs={[{ accountId: contact.accountId, owner: 'contact', key: contact.identifier }]}
          />
        ) : undefined
      }
    >
      <Facts
        rows={[
          [t('messenger.contactsList.columns.name'), contact.name],
          [t('messenger.contactsList.columns.pushName'), contact.pushName],
          [t('messenger.contactsList.columns.phone'), phone],
          [t('messenger.contactsList.columns.identifier'), contact.identifier],
          [t('messenger.contactsList.columns.lid'), contact.lid],
          [t('messenger.contactsList.columns.about'), contact.about],
          [
            t('messenger.contactsList.columns.aboutDate'),
            contact.aboutDate && `${contact.aboutDate} UTC`,
          ],
          [
            t('messenger.contactsList.columns.lastSeen'),
            contact.lastSeen && `${contact.lastSeen} UTC`,
          ],
          [
            t('messenger.contactsList.columns.origin'),
            contact.addressBook
              ? t('messenger.contactsList.addressBook')
              : t('messenger.contactsList.met'),
          ],
        ]}
      />
      <h4>{t('messenger.detail.contactChats', { count: its.length })}</h4>
      <ul className="messenger-members messenger-members--detail">
        {its.map((c) => (
          <li key={c.id}>
            <button
              type="button"
              className="messenger-link"
              onClick={() => onScope({ kind: 'chat', id: c.id })}
            >
              {c.name ?? chatNumber(c) ?? c.key}
            </button>{' '}
            <span className="messenger-member-id">
              {chatKindText(t, c.kind)} · {c.messages.toLocaleString(i18n.language)}
            </span>
          </li>
        ))}
      </ul>
    </Layout>
  )
}

export function MediaDetails({
  row,
  onScope,
  onFileOpen,
}: {
  row: MessengerMediaRow
  onScope: (s: MessengerScope) => void
  onFileOpen: (f: ArtifactFile) => void
}) {
  const { t } = useTranslation()
  const clock = useClock()
  const source = useAccountSource(row.accountId)
  const file = row.file
  const size = file?.size ?? row.size
  // The media's message is what a tag marks.
  const [tagging, setTagging] = useState(false)
  const { data: tagsById } = useQuery({
    queryKey: ['messenger', 'message', 'tags', row.messageId],
    queryFn: () => listMessengerMessageTags([row.messageId]),
  })
  return (
    <Layout picture={file ? <Picture file={file} /> : undefined}>
      <Facts
        rows={[
          [
            t('messenger.mediaList.columns.sent'),
            row.sent && clock.date(source, row.fromMe ? row.sent : null, `${row.sent} UTC`, null, true),
          ],
          [
            t('messenger.mediaList.columns.kind'),
            t(`messenger.messageKind.${messageKindKey(row.kind).key}` as 'messenger.messageKind.text', {
              code: messageKindKey(row.kind).code,
            }),
          ],
          [t('messenger.mediaList.columns.chat'), row.chatName],
          [
            t('messenger.mediaList.columns.sender'),
            row.fromMe ? t('messenger.me') : row.senderName,
          ],
          [t('messenger.detail.caption'), row.title],
          [t('messenger.mediaList.columns.path'), file?.path ?? row.path],
          [t('messenger.mediaList.columns.size'), size != null ? formatBytes(size) : ''],
          [
            t('messenger.mediaList.columns.presence'),
            file ? t('messenger.mediaList.present') : t('messenger.mediaList.absent'),
          ],
          [
            t('messenger.messagePane.tags'),
            <TagChips key="tags" tags={tagsById?.[row.messageId] ?? []} />,
          ],
        ]}
      />
      <p className="messenger-detail-actions">
        <button
          type="button"
          disabled={!file}
          onClick={() => file && onFileOpen(toArtifactFile(file))}
          title={file ? undefined : t('messenger.mediaList.cannotOpen')}
        >
          {t('messenger.showInBrowser')}
        </button>
        <button type="button" onClick={() => onScope({ kind: 'chat', id: row.chatId })}>
          {t('messenger.mediaList.showChat')}
        </button>
        <button type="button" onClick={() => setTagging(true)}>
          {t('messenger.tag')}
        </button>
      </p>
      {tagging && (
        <TagPickerModal
          target={{ kind: 'messenger', ids: [row.messageId] }}
          targetName={row.title ?? row.kind}
          onClose={() => setTagging(false)}
        />
      )}
    </Layout>
  )
}

// A call of the application's log, which is a message of its conversation.
export function CallDetails({ row, account }: { row: MessengerCallRow; account: number }) {
  const { t } = useTranslation()
  const clock = useClock()
  const source = useAccountSource(account)
  const [tagging, setTagging] = useState(false)
  const { data: tagsById } = useQuery({
    queryKey: ['messenger', 'message', 'tags', row.messageId],
    queryFn: () => listMessengerMessageTags([row.messageId]),
  })
  return (
    <Layout>
      <Facts
        rows={[
          [
            t('messenger.callsList.columns.sent'),
            row.sent && clock.date(source, row.fromMe ? row.sent : null, `${row.sent} UTC`, null, true),
          ],
          [t('messenger.callsList.columns.chat'), row.chatName],
          [
            t('messenger.chatsList.columns.number'),
            chatNumber({ key: row.chatKey, kind: 'direct' }) ?? row.chatKey,
          ],
          [t('messenger.callsList.columns.who'), row.fromMe ? t('messenger.me') : row.senderName],
          [t('messenger.callsList.columns.call'), row.text],
          [
            t('messenger.messagePane.tags'),
            <TagChips key="tags" tags={tagsById?.[row.messageId] ?? []} />,
          ],
        ]}
      />
      <p className="messenger-detail-actions">
        <button type="button" onClick={() => void openMessengerMessage(row.messageId)}>
          {t('messenger.messagePane.goTo')}
        </button>
        <button type="button" onClick={() => setTagging(true)}>
          {t('messenger.tag')}
        </button>
      </p>
      {tagging && (
        <TagPickerModal
          target={{ kind: 'messenger', ids: [row.messageId] }}
          targetName={row.text ?? row.chatName ?? row.chatKey}
          onClose={() => setTagging(false)}
        />
      )}
    </Layout>
  )
}

// What can be drawn of an application's file: a picture (a media, a miniature,
// what the notification extension kept).
const DRAWABLE = new Set(['media', 'thumbnail', 'notification', 'other'])

export function AppFileDetails({
  row,
  onFileOpen,
}: {
  row: MessengerAppFile
  onFileOpen: (f: ArtifactFile) => void
}) {
  const { t } = useTranslation()
  const shown = useCaseDate()
  const clock = useClock()
  const date = (ts: string | null) =>
    clock.date(row.file.sourceId, row.timeBasis === 'local' ? null : ts, shown(ts, row.timeBasis), null, true)
  return (
    <Layout picture={DRAWABLE.has(row.category) ? <Picture file={row.file} /> : undefined}>
      <Facts
        rows={[
          [
            t('messenger.appFiles.columns.category'),
            t(`messenger.appFiles.categories.${row.category}`),
          ],
          [t('messenger.appFiles.columns.path'), row.file.path],
          [
            t('messenger.appFiles.columns.size'),
            row.file.size != null ? formatBytes(row.file.size) : '',
          ],
          [t('messenger.appFiles.columns.modified'), date(row.modified)],
          [t('messenger.appFiles.columns.created'), date(row.created)],
          [t('messenger.appFiles.columns.accessed'), date(row.accessed)],
        ]}
      />
      <p className="messenger-detail-actions">
        <button type="button" onClick={() => onFileOpen(toArtifactFile(row.file))}>
          {t('messenger.showInBrowser')}
        </button>
      </p>
    </Layout>
  )
}
