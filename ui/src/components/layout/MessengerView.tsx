import { useQueries, useQuery } from '@tanstack/react-query'
import { Fragment, useEffect, useLayoutEffect, useRef, useState, type MouseEvent } from 'react'
import type { TFunction } from 'i18next'
import { useTranslation } from 'react-i18next'
import i18n from '../../i18n'
import {
  getMessengerChats,
  getMessengerMembers,
  getMessengerMessages,
  getMessengerPictures,
} from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import { AttachmentModal } from './AttachmentModal'
import { ContextMenu } from './ContextMenu'
import { TagChips } from './TagChips'
import { TagPickerModal } from './TagPickerModal'
import { useTimelineStore } from '../../store/useTimelineStore'
import type {
  ArtifactFile,
  MessengerChat,
  MessengerMessage,
  MessengerPicture,
  MessengerScope,
} from '../../types/bindings'
import { formatBytes, formatDuration } from '../../utils/format'
import { chatNumber, pictureFile, VISUAL } from '../../utils/messengerScope'
import { useCaseVolume } from '../../utils/openCaseFile'
import { AccountView } from './MessengerAccountView'
import {
  AppFilesList,
  ChatsList,
  ContactsList,
  CallsList,
  MediaList,
  MessengerOverview,
} from './MessengerLists'
import { Avatar } from './MessengerAvatar'
import { useClock } from './useClock'
import { messageKindKey } from '../../utils/messengerKinds'

// Messages fetched at a time, from the newest back.
const PAGE = 300
// Pictures asked of the backend at a time (it makes at most this many a call).
const PICTURES_PER_CALL = 48

interface MessengerViewProps {
  // The part of the "Messageries" node shown.
  scope: MessengerScope
  onArtifactFileOpen: (f: ArtifactFile) => void
}

// The "Messageries" node: its overview, an application's overview, one of
// its lists (conversations, statuses, contacts, files) or one conversation.
export function MessengerView({ scope, onArtifactFileOpen }: MessengerViewProps) {
  const setView = useAppStore((s) => s.setActiveArtifactView)
  const go = (scope: MessengerScope) => setView({ kind: 'messenger', scope })
  switch (scope.kind) {
    case 'all':
      return (
        <MessengerOverview
          account={null}
          phone={scope.phone}
          onScope={go}
          onFileOpen={onArtifactFileOpen}
        />
      )
    case 'account':
      return (
        <MessengerOverview account={scope.account} onScope={go} onFileOpen={onArtifactFileOpen} />
      )
    case 'info':
      return <AccountView account={scope.account} onFileOpen={onArtifactFileOpen} />
    case 'chats':
      return <ChatsList account={scope.account} statuses={false} onScope={go} />
    case 'statuses':
      return <ChatsList account={scope.account} statuses onScope={go} />
    case 'contacts':
      return <ContactsList account={scope.account} onScope={go} />
    case 'media':
      // Keyed: what is picked, or searched, in an account is not in another one.
      return (
        <MediaList
          key={scope.account}
          account={scope.account}
          onScope={go}
          onFileOpen={onArtifactFileOpen}
        />
      )
    case 'calls':
      return <CallsList key={scope.account} account={scope.account} />
    case 'files':
      return <AppFilesList app={scope.app} onFileOpen={onArtifactFileOpen} />
    case 'chat':
      return <ChatById id={scope.id} onArtifactFileOpen={onArtifactFileOpen} />
  }
}

function ChatById({
  id,
  onArtifactFileOpen,
}: {
  id: number
  onArtifactFileOpen: (f: ArtifactFile) => void
}) {
  const { t } = useTranslation()
  const { data: chats } = useQuery({
    queryKey: ['messenger', 'chats'],
    queryFn: getMessengerChats,
  })
  const chat = chats?.find((c) => c.id === id) ?? null
  if (!chat) return <div className="tab-content-empty">{t('messenger.chooseAConversation')}</div>
  // Keyed by the conversation: its own scroll position and pages.
  return <Conversation key={chat.id} chat={chat} onArtifactFileOpen={onArtifactFileOpen} />
}

function Conversation({
  chat,
  onArtifactFileOpen,
}: {
  chat: MessengerChat
  onArtifactFileOpen: (f: ArtifactFile) => void
}) {
  const { t } = useTranslation()
  const total = chat.messages
  const [pageCount, setPageCount] = useState(1)
  const [showMembers, setShowMembers] = useState(false)
  // The message the context menu is on, and the one being tagged.
  const [menu, setMenu] = useState<{ x: number; y: number; message: MessengerMessage } | null>(null)
  const [tagging, setTagging] = useState<MessengerMessage | null>(null)
  // The message whose attachment is shown.
  const [shown, setShown] = useState<MessengerMessage | null>(null)
  // A message to land on (opened from the tags view): the page that holds it
  // is loaded, the view goes to it, and it is marked for a moment.
  const pending = useAppStore((s) => s.pendingMessengerSelection)
  const setPending = useAppStore((s) => s.setPendingMessengerSelection)
  const [landing, setLanding] = useState<number | null>(null)
  const [highlight, setHighlight] = useState<number | null>(null)
  useEffect(() => {
    if (!pending || pending.chatId !== chat.id) return
    // Pages count from the newest: those between it and the message, and its own.
    const needed = Math.floor((chat.messages - 1 - pending.position) / PAGE) + 1
    setPageCount((n) => Math.max(n, needed))
    setLanding(pending.messageId)
    setPending(null)
  }, [pending, chat.id, chat.messages, setPending])
  // Page `k` (0: the newest) is [start, start + size).
  const pageOf = (k: number) => {
    const end = Math.max(0, total - PAGE * k)
    const start = Math.max(0, end - PAGE)
    return { start, size: end - start }
  }
  const pages = useQueries({
    queries: Array.from({ length: pageCount }, (_, k) => {
      const { start, size } = pageOf(k)
      return {
        queryKey: ['messenger', 'messages', chat.id, start, size],
        queryFn: () => getMessengerMessages(chat.id, start, size),
        enabled: size > 0,
        staleTime: Infinity,
      }
    }),
  })
  // The pictures of each page's messages, a few calls a page (a page's
  // messages never change, so neither do these calls' keys), once their volume is
  // open: asked before, they would come back as "nothing to draw", and stay so.
  const drawn = pages.map((p) =>
    (p.data?.messages ?? []).map(pictureFile).filter((f) => f !== null),
  )
  const volume = useCaseVolume(drawn.flat()[0])
  const pictureCalls = drawn.flatMap((files, k) => {
    const ids = [...new Set(files.map((f) => f.fileId))]
    return Array.from({ length: Math.ceil(ids.length / PICTURES_PER_CALL) }, (_, c) => ({
      start: pageOf(k).start,
      part: c,
      ids: ids.slice(c * PICTURES_PER_CALL, (c + 1) * PICTURES_PER_CALL),
    }))
  })
  const pictureResults = useQueries({
    queries: pictureCalls.map((call) => ({
      queryKey: ['messenger', 'pictures', chat.id, call.start, call.part, volume],
      queryFn: () => getMessengerPictures(call.ids),
      enabled: volume !== undefined,
      staleTime: Infinity,
    })),
  })
  const pictures = new Map<number, MessengerPicture>()
  for (const r of pictureResults) for (const p of r.data ?? []) pictures.set(p.fileId, p)

  const { data: members } = useQuery({
    queryKey: ['messenger', 'members', chat.id],
    queryFn: () => getMessengerMembers(chat.id),
    enabled: showMembers,
  })
  // Oldest first: the highest page first.
  const messages: MessengerMessage[] = [...pages].reverse().flatMap((p) => p.data?.messages ?? [])
  const hasOlder = pageOf(pageCount).size > 0
  const loading = pages.some((p) => p.isLoading)

  const scroller = useRef<HTMLDivElement | null>(null)
  // The view starts at the newest message; older pages added on top keep what
  // is read where it is.
  const bottomHeight = useRef<number | null>(null)
  const firstPaint = useRef(true)
  useLayoutEffect(() => {
    const el = scroller.current
    if (!el || messages.length === 0) return
    if (firstPaint.current) {
      el.scrollTop = el.scrollHeight
      firstPaint.current = false
    } else if (bottomHeight.current !== null) {
      el.scrollTop += el.scrollHeight - bottomHeight.current
    }
    bottomHeight.current = null
  }, [messages.length])
  useEffect(() => {
    if (landing === null) return
    const target = scroller.current?.querySelector(`[data-message-id="${landing}"]`)
    if (!target) return
    target.scrollIntoView({ block: 'center' })
    setHighlight(landing)
    setLanding(null)
    window.setTimeout(() => setHighlight(null), 3000)
  }, [landing, messages.length])
  const loadOlder = () => {
    bottomHeight.current = scroller.current?.scrollHeight ?? null
    setPageCount((n) => n + 1)
  }

  const number = chatNumber(chat)
  const title = chat.name ?? number ?? chat.key
  let lastDay = ''
  return (
    <div className="messenger-view">
      <div className="messenger-header">
        <div className="messenger-title" title={chat.key}>
          {chat.picture && (
            <Avatar
              size="small"
              refs={[
                { accountId: chat.accountId, owner: 'chat', key: chat.key },
                { accountId: chat.accountId, owner: 'contact', key: chat.key },
              ]}
            />
          )}
          <strong>{title}</strong> <span className="messenger-kind">{kindLabel(t, chat.kind)}</span>
          {number && chat.name && <span className="messenger-member-id"> {number}</span>}
        </div>
        <div className="messenger-facts">
          <span>{t('messenger.messageCount', { count: total, n: total.toLocaleString(i18n.language) })}</span>
          {chat.created && (
            <span>{t('messenger.created', { date: chat.created.slice(0, 16) })}</span>
          )}
          {chat.archived && <span>{t('messenger.archived')}</span>}
          {chat.hidden && <span>{t('messenger.hidden')}</span>}
          {chat.removed && <span>{t('messenger.removed')}</span>}
          {chat.kind === 'group' && (
            <button type="button" onClick={() => setShowMembers((v) => !v)}>
              {showMembers ? t('messenger.hideMembers') : t('messenger.showMembers')}
            </button>
          )}
        </div>
        {showMembers && (
          <ul className="messenger-members">
            {(members ?? []).map((m) => (
              <li key={m.identifier} className={m.active ? undefined : 'messenger-member--left'}>
                {m.name ?? m.identifier}
                {m.name && <span className="messenger-member-id"> {m.identifier}</span>}
                {m.admin && <span className="messenger-badge">{t('messenger.admin')}</span>}
                {!m.active && <span className="messenger-badge">{t('messenger.left')}</span>}
              </li>
            ))}
          </ul>
        )}
      </div>
      <div className="messenger-thread" ref={scroller}>
        {hasOlder && (
          <button type="button" className="messenger-older" onClick={loadOlder} disabled={loading}>
            {t('messenger.older', { n: pageOf(pageCount).size.toLocaleString(i18n.language) })}
          </button>
        )}
        {messages.length === 0 && !loading && (
          <div className="tab-content-empty">{t('messenger.noMessage')}</div>
        )}
        {messages.map((m) => {
          const day = m.sent?.slice(0, 10) ?? ''
          const newDay = day !== lastDay
          lastDay = day
          const pictureId = pictureFile(m)?.fileId ?? null
          return (
            <Fragment key={m.id}>
              {newDay && day && <div className="messenger-day">{day}</div>}
              <Bubble
                message={m}
                sourceId={chat.sourceId}
                group={chat.kind === 'group'}
                picture={pictureId !== null ? pictures.get(pictureId) : undefined}
                onOpen={setShown}
                highlight={highlight === m.id}
                onContextMenu={(e) => {
                  e.preventDefault()
                  setMenu({ x: e.clientX, y: e.clientY, message: m })
                }}
              />
            </Fragment>
          )
        })}
      </div>
      {menu && (
        <ContextMenu
          x={menu.x}
          y={menu.y}
          onClose={() => setMenu(null)}
          items={[
            { label: t('messenger.tag'), onSelect: () => setTagging(menu.message) },
            {
              label: t('timeline.show'),
              onSelect: () =>
                useTimelineStore.getState().setTarget({
                  family: 'messenger',
                  ids: [menu.message.id],
                  name: messageName(menu.message),
                  sourceIds: [chat.sourceId],
                }),
            },
          ]}
        />
      )}
      {tagging && (
        <TagPickerModal
          target={{ kind: 'messenger', ids: [tagging.id] }}
          targetName={messageName(tagging)}
          onClose={() => setTagging(null)}
        />
      )}
      {shown && (
        <AttachmentModal
          message={shown}
          onClose={() => setShown(null)}
          onShowInBrowser={onArtifactFileOpen}
        />
      )}
    </div>
  )
}

// What a message is called when it is tagged: its words, else what it is.
function messageName(m: MessengerMessage): string {
  const words = (m.body ?? m.attTitle ?? '').replace(/\s+/g, ' ').trim()
  return words.length > 80 ? `${words.slice(0, 80)}…` : words || m.kind
}

// A message as the conversation draws it. Also what the tags view shows of a
// message picked there.
export function Bubble({
  message: m,
  sourceId,
  group,
  picture,
  onOpen,
  highlight = false,
  onContextMenu,
}: {
  message: MessengerMessage
  sourceId: number
  group: boolean
  picture: MessengerPicture | undefined
  onOpen: (m: MessengerMessage) => void
  highlight?: boolean
  onContextMenu?: (e: MouseEvent<HTMLDivElement>) => void
}) {
  const { t } = useTranslation()
  const clock = useClock()
  const system = m.kind === 'system'
  const media = hasMedia(m)
  // A media message's words are its caption (the application keeps it in the
  // text, or in the item's title); a message with neither says what it is.
  const caption = m.body ?? (media && m.attTitle ? m.attTitle : null)
  const placeholder = caption || media ? null : kindLabel(t, m.kind, 'message')
  const time = m.sent ? `${m.sent.slice(11, 16)} UTC` : ''
  return (
    <div
      data-message-id={m.id}
      onContextMenu={onContextMenu}
      className={
        'messenger-message' +
        (highlight ? ' messenger-message--landed' : '') +
        (m.fromMe ? ' messenger-message--mine' : '') +
        (system || m.kind === 'call' ? ' messenger-message--system' : '') +
        (m.kind === 'deleted' ? ' messenger-message--deleted' : '')
      }
    >
      {group && !m.fromMe && !system && (
        <div className="messenger-sender" title={m.sender ?? undefined}>
          {m.senderName ?? m.sender ?? t('messenger.unknownSender')}
        </div>
      )}
      {m.forwarded !== null && m.forwarded !== undefined && (
        <div className="messenger-forwarded">
          ↪ {t('messenger.forwarded', { count: m.forwarded })}
        </div>
      )}
      {m.quote && (
        <div className="messenger-quote" title={m.quote}>
          {m.quote}
        </div>
      )}
      <Attachment message={m} picture={picture} onOpen={onOpen} />
      {caption && <div className="messenger-body">{caption}</div>}
      {placeholder && <div className="messenger-body messenger-placeholder">{placeholder}</div>}
      {(['edits', 'receipts'] as const).map(
        (k) =>
          m[k] && (
            <details key={k} className="messenger-notes">
              <summary>{t(`messenger.${k}`, { count: m[k].split('\n').length })}</summary>
              {m[k]}
            </details>
          ),
      )}
      {m.reactions && (
        <div className="messenger-reactions" title={m.reactions}>
          {m.reactions}
        </div>
      )}
      <div className="messenger-meta">
        <TagChips tags={m.tags} /> {m.starred && <span title={t('messenger.starred')}>★ </span>}
        {clock.date(sourceId, m.fromMe ? m.sent : null, time)}
        {m.status !== null && m.fromMe && (
          <span title={t('messenger.statusCode', { code: m.status })}> · {m.status}</span>
        )}
      </div>
    </div>
  )
}

// A place only when the message is one: an image keeps its size where a place
// keeps its coordinates (a case written before that was known still has them).
function isPlace(m: MessengerMessage): boolean {
  return m.kind === 'location' && m.attLatitude !== null && m.attLongitude !== null
}

function isSharedContact(m: MessengerMessage): boolean {
  return m.kind === 'contact' && m.attContact !== null
}

// The kinds that are a file, whatever the store holds of it.
const FILE_KINDS = new Set(['image', 'video', 'audio', 'document', 'gif', 'sticker'])

function hasMedia(m: MessengerMessage): boolean {
  return (
    FILE_KINDS.has(m.kind) ||
    m.attPath !== null ||
    m.file !== null ||
    isPlace(m) ||
    isSharedContact(m)
  )
}

// What a message carries, drawn as the application draws it: the picture of an
// image, a sticker or a video; a card for a recording, a document, a place, a
// contact -- and, when the file is not there, a card that says so and why.
function Attachment(props: {
  message: MessengerMessage
  picture: MessengerPicture | undefined
  onOpen: (m: MessengerMessage) => void
}) {
  const { t } = useTranslation()
  const m = props.message
  // The miniature the store keeps in its own database (a link's preview, a
  // place's map), shown above whatever else the message carries. The case
  // sends it only for a message nothing else draws (`MESSAGE_SELECT`).
  const embedded = m.thumbDataUrl ? (
      <div className="messenger-media">
        <div className="messenger-picture">
          <img src={m.thumbDataUrl} alt={t('messenger.media.preview')} />
        </div>
      </div>
    ) : null
  return (
    <>
      {embedded}
      <AttachmentBody {...props} preview={!!embedded} />
    </>
  )
}

function AttachmentBody({
  message: m,
  picture,
  onOpen,
  preview = false,
}: {
  message: MessengerMessage
  picture: MessengerPicture | undefined
  onOpen: (m: MessengerMessage) => void
  // The kept miniature is drawn above: no picture of the file here (a deleted
  // entry's), and a missing file is said as WhatsApp says it of a preview.
  preview?: boolean
}) {
  const { t } = useTranslation()
  const open = m.file ? () => onOpen(m) : undefined
  const details: string[] = []
  const size = m.file?.size ?? m.attSize
  if (m.attDuration != null) details.push(formatDuration(m.attDuration))
  if (size != null) details.push(formatBytes(size))

  if (m.kind === 'location' && m.attLatitude != null && m.attLongitude != null) {
    return (
      <div className="messenger-card">
        <strong>{t('messenger.media.location')}</strong>
        <span>{`${m.attLatitude.toFixed(5)}, ${m.attLongitude.toFixed(5)}`}</span>
      </div>
    )
  }
  if (isSharedContact(m)) {
    return (
      <div className="messenger-card">
        <strong>{t('messenger.media.contact')}</strong>
        <span>{m.attContact}</span>
      </div>
    )
  }
  if (!FILE_KINDS.has(m.kind) && m.attPath === null && !m.file) return null

  const label = t(
    `messenger.media.names.${FILE_KINDS.has(m.kind) ? m.kind : 'document'}` as 'messenger.media.names.image',
  )
  // A picture: the file's own, else the miniature the application kept. Its
  // frame is the same size before and after the picture arrives, so the thread
  // never shifts under what is being read.
  const drawable = !preview && VISUAL.has(m.kind) && (m.file !== null || m.thumb !== null)
  if (drawable && (picture === undefined || (picture.state === 'ok' && picture.dataUrl))) {
    const preview = !m.file
    return (
      <div className="messenger-media">
        <button
          type="button"
          className="messenger-picture"
          disabled={!open}
          title={open ? t('messenger.openFile') : (m.thumb?.path ?? undefined)}
          onClick={open}
        >
          {picture?.dataUrl ? (
            <img src={picture.dataUrl} alt={label} />
          ) : (
            <span className="messenger-hint">{t('common.loading')}</span>
          )}
          {m.kind === 'video' && <span className="messenger-play">{details[0] ?? '▶'}</span>}
        </button>
        {preview && (
          <div className="messenger-absent" title={m.attPath ?? undefined}>
            {t('messenger.media.previewOnly')}
          </div>
        )}
      </div>
    )
  }
  if (m.file) {
    // The file is there; it just isn't drawn here (a recording, a document, a
    // picture the viewers could not decode).
    return (
      <div className="messenger-card">
        <strong>{m.attTitle && m.kind === 'document' ? m.attTitle : label}</strong>
        {details.length > 0 && <span>{details.join(' · ')}</span>}
        <button type="button" onClick={open} title={m.file.path}>
          {t('messenger.openFile')}
        </button>
      </div>
    )
  }
  // Not there, but its kept miniature is drawn above: said once, under it.
  if (preview) {
    return (
      <div className="messenger-absent" title={m.attPath ?? undefined}>
        {t('messenger.media.previewOnly')}
      </div>
    )
  }
  // Not there: said as WhatsApp says it of a media it no longer holds, and
  // why -- named by the application but not in this acquisition, or never kept.
  return (
    <div className="messenger-card messenger-card--absent">
      <strong>{t('messenger.media.unavailable', { name: label })}</strong>
      {details.length > 0 && <span>{details.join(' · ')}</span>}
      <span className="messenger-absent" title={m.attPath ?? undefined}>
        {m.attPath ? t('messenger.media.reasonAbsent') : t('messenger.media.reasonNever')}
      </span>
    </div>
  )
}

// The label of a conversation's kind, or of a message's when it has no text.
function kindLabel(t: TFunction, kind: string, scope: 'chat' | 'message' = 'chat'): string {
  if (kind.startsWith('other:')) {
    const { key, code } = messageKindKey(kind)
    return scope === 'chat'
      ? t('messenger.chatKind.other', { code })
      : t(`messenger.messageKind.${key}` as 'messenger.messageKind.other', { code })
  }
  return scope === 'chat'
    ? t(`messenger.chatKind.${kind}` as 'messenger.chatKind.direct')
    : t(`messenger.messageKind.${kind}` as 'messenger.messageKind.text')
}
