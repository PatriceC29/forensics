import { useQuery } from '@tanstack/react-query'
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import type { TFunction } from 'i18next'
import { useTranslation } from 'react-i18next'
import i18n from '../../i18n'
import {
  getMessengerAppFiles,
  getMessengerCalls,
  getMessengerChats,
  getMessengerContacts,
  getMessengerMedia,
  getMessengerSummaries,
} from '../../api/tauri'
import type {
  ArtifactFile,
  MessengerChat,
  MessengerAppFile,
  MessengerCallRow,
  MessengerContact,
  MessengerMediaRow,
  MessengerPresence,
  MessengerScope,
  MessengerSummary,
} from '../../types/bindings'
import { formatBytes } from '../../utils/format'
import {
  accountLabel,
  chatNumber,
  differentSources,
  isStatusChat,
  PHONE_APPS,
  toArtifactFile,
} from '../../utils/messengerScope'
import { useCaseDate } from '../../utils/fsTime'
import { openMessengerMessage } from '../../utils/openMessengerMessage'
import {
  AppFileDetails,
  CallDetails,
  ChatDetails,
  ContactDetails,
  MediaDetails,
  NothingPicked,
} from './MessengerDetails'
import { MessengerSplit } from './MessengerSplit'
import { useAccountSource, useClock } from './useClock'
import { useColumnWidths } from './useColumnWidths'
import { messageKindKey } from '../../utils/messengerKinds'

// Rows drawn at most: a list longer than this asks for a narrower search.
const MAX_SHOWN = 1000
// The narrowest a long-text column is made to fit the window (the user can
// still widen it, or scroll).
const MIN_FLEX_COLUMN = 120

interface Column<T> {
  id: string
  width: number
  // Long text: the columns that give way when the window is narrower than the
  // table (a date, a size or a type keeps its width).
  flex?: boolean
  number?: boolean
  text: (r: T) => string
  value?: (r: T) => string | number
  // The source whose clock gave the date it shows, and that date in UTC (`useClock`).
  given?: (r: T) => [number | null, string | null]
}

interface TableProps<T> {
  rows: T[]
  columns: Column<T>[]
  rowKey: (r: T) => string | number
  // The browser-side key of the columns' widths, and the locale key whose
  // `columns.<id>` names them.
  storageKey: string
  labelPrefix: string
  selectedKey: string | number | null
  onSelect: (r: T) => void
  onOpen: (r: T) => void
  isLoading?: boolean
  error?: unknown
  emptyText: string
  // How many rows exist in all, when the list was cut before it got here.
  total?: number
}

// A list of the "Messageries" node: sortable and resizable columns, the
// keyboard moves the selection and Enter opens it, a double click too.
function MessengerTable<T>({
  rows,
  columns,
  rowKey,
  storageKey,
  labelPrefix,
  selectedKey,
  onSelect,
  onOpen,
  isLoading,
  error,
  emptyText,
  total,
}: TableProps<T>) {
  const { t } = useTranslation()
  const clock = useClock()
  const [sort, setSort] = useState<{ id: string; desc: boolean } | null>(null)
  // The columns start at the width that fits the window -- scaled down when
  // their usual widths add up to more -- until the user sets one himself.
  const scroller = useRef<HTMLDivElement | null>(null)
  const [available, setAvailable] = useState(0)
  useEffect(() => {
    const el = scroller.current
    if (!el) return
    const measure = () => setAvailable(el.clientWidth)
    measure()
    const observer = new ResizeObserver(measure)
    observer.observe(el)
    return () => observer.disconnect()
  }, [])
  const fixed = columns.reduce((n, c) => n + (c.flex ? 0 : c.width), 0)
  const flexible = columns.reduce((n, c) => n + (c.flex ? c.width : 0), 0)
  const scale =
    available > 0 && flexible > 0 && fixed + flexible > available
      ? Math.max(available - fixed, 0) / flexible
      : 1
  const { widthOf, sumOf, startResize, tableRef, colRef } = useColumnWidths(
    storageKey,
    Object.fromEntries(
      columns.map((c) => [
        c.id,
        c.flex ? Math.max(MIN_FLEX_COLUMN, Math.floor(c.width * scale)) : c.width,
      ]),
    ),
  )
  const sorted = useMemo(() => {
    const col = sort ? columns.find((c) => c.id === sort.id) : null
    if (!col || !sort) return rows
    return [...rows].sort((a, b) => {
      const x = (col.value ?? col.text)(a)
      const y = (col.value ?? col.text)(b)
      const r =
        typeof x === 'number' && typeof y === 'number'
          ? x - y
          : String(x).localeCompare(String(y), undefined, { numeric: true })
      return sort.desc ? -r : r
    })
  }, [rows, columns, sort])
  const shown = sorted.slice(0, MAX_SHOWN)
  const all = total ?? rows.length
  // The row the keyboard (or another view) selects comes into sight.
  useEffect(() => {
    scroller.current
      ?.querySelector('.directory-browser-row--selected')
      ?.scrollIntoView({ block: 'nearest' })
  }, [selectedKey])

  return (
    <>
      <div
        ref={scroller}
        className="partition-table-scroll"
        tabIndex={0}
        onKeyDown={(e) => {
          if ((e.target as HTMLElement).tagName === 'INPUT' || shown.length === 0) return
          const at = shown.findIndex((r) => rowKey(r) === selectedKey)
          const move: Record<string, number> = {
            ArrowDown: Math.min(shown.length - 1, at + 1),
            ArrowUp: Math.max(0, at < 0 ? 0 : at - 1),
            Home: 0,
            End: shown.length - 1,
          }
          if (e.key === 'Enter' && at >= 0) {
            e.preventDefault()
            onOpen(shown[at])
          } else if (e.key in move) {
            e.preventDefault()
            onSelect(shown[move[e.key]])
          }
        }}
      >
        {isLoading ? (
          <p className="modal-note">{t('common.loading')}</p>
        ) : error ? (
          <div className="modal-error">{t('common.error', { detail: String(error) })}</div>
        ) : shown.length === 0 ? (
          <p className="modal-note">{emptyText}</p>
        ) : (
          <table
            ref={tableRef}
            className="directory-browser-table fs-browser-table"
            style={{ width: sumOf(columns.map((c) => c.id)) }}
          >
            <colgroup>
              {columns.map((c) => (
                <col key={c.id} ref={colRef(c.id)} style={{ width: widthOf(c.id) }} />
              ))}
            </colgroup>
            <thead>
              <tr>
                {columns.map((c) => (
                  <th
                    key={c.id}
                    aria-sort={
                      sort?.id === c.id ? (sort.desc ? 'descending' : 'ascending') : undefined
                    }
                  >
                    <button
                      type="button"
                      className="fs-col-sort"
                      title={t('fsFilter.sortHint')}
                      onClick={() =>
                        setSort((s) =>
                          s?.id !== c.id
                            ? { id: c.id, desc: false }
                            : s.desc
                              ? null
                              : { id: c.id, desc: true },
                        )
                      }
                    >
                      {t(`${labelPrefix}.columns.${c.id}`, c.id)}
                      {sort?.id === c.id && (
                        <span aria-hidden="true">{sort.desc ? ' ▼' : ' ▲'}</span>
                      )}
                    </button>
                    <span
                      className="fs-col-resize"
                      onPointerDown={(e) => startResize(e, c.id)}
                      onClick={(e) => e.stopPropagation()}
                    />
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {shown.map((r) => (
                <tr
                  key={rowKey(r)}
                  className={
                    'directory-browser-row' +
                    (rowKey(r) === selectedKey ? ' directory-browser-row--selected' : '')
                  }
                  onClick={() => onSelect(r)}
                  onDoubleClick={() => onOpen(r)}
                >
                  {columns.map((c) => {
                    const text = c.text(r)
                    return (
                      <td
                        key={c.id}
                        title={text}
                        className={c.number ? 'windows-artifact-number' : undefined}
                      >
                        {c.given ? clock.date(...c.given(r), text) : text}
                      </td>
                    )
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      {all > shown.length && (
        <p className="modal-note messenger-capped">
          {t('messenger.capped', {
            shown: shown.length.toLocaleString(i18n.language),
            total: all.toLocaleString(i18n.language),
          })}
        </p>
      )}
    </>
  )
}

// The bar above a list: how many rows, a search, and what else it offers.
function ListBar({
  count,
  search,
  onSearch,
  children,
}: {
  count: string
  search: string
  onSearch: (s: string) => void
  children?: ReactNode
}) {
  const { t } = useTranslation()
  return (
    <div className="fs-filter-bar windows-artifacts-bar messenger-list-bar">
      <span className="windows-artifacts-count">{count}</span>
      <input
        type="search"
        value={search}
        placeholder={t('messenger.search')}
        onChange={(e) => onSearch(e.target.value)}
        spellCheck={false}
      />
      {children}
    </div>
  )
}

function matchesSearch(search: string, cells: (string | null | undefined)[]): boolean {
  const needle = search.trim().toLowerCase()
  return !needle || cells.some((c) => c?.toLowerCase().includes(needle))
}

function chatKindText(t: TFunction, kind: string): string {
  return kind.startsWith('other:')
    ? t('messenger.chatKind.other', { code: kind.slice(6) })
    : t(`messenger.chatKind.${kind}` as 'messenger.chatKind.direct')
}

// "Conversations" (the app's conversations: people and groups) or "Statuts"
// (the stories of contacts, which carry the contact's name).
export function ChatsList({
  account,
  statuses,
  onScope,
}: {
  account: number
  statuses: boolean
  onScope: (s: MessengerScope) => void
}) {
  const { t } = useTranslation()
  const { data, isLoading, error } = useQuery({
    queryKey: ['messenger', 'chats'],
    queryFn: getMessengerChats,
  })
  const [search, setSearch] = useState('')
  const [picked, setPicked] = useState<number | null>(null)
  const mine = useMemo(
    () => (data ?? []).filter((c) => c.accountId === account && isStatusChat(c) === statuses),
    [data, account, statuses],
  )
  const columns: Column<MessengerChat>[] = useMemo(
    () => [
      { id: 'name', width: 240, flex: true, text: (c) => c.name ?? '' },
      { id: 'number', width: 170, flex: true, text: (c) => chatNumber(c) ?? c.key },
      { id: 'kind', width: 130, text: (c) => chatKindText(t, c.kind) },
      {
        id: 'messages',
        width: 90,
        number: true,
        text: (c) => String(c.messages),
        value: (c) => c.messages,
      },
      { id: 'last', width: 160, text: (c) => c.lastMessage ?? '' },
      { id: 'created', width: 160, text: (c) => c.created ?? '' },
      {
        id: 'flags',
        width: 200,
        flex: true,
        text: (c) =>
          [
            c.archived && t('messenger.archived'),
            c.hidden && t('messenger.hidden'),
            c.removed && t('messenger.removed'),
          ]
            .filter(Boolean)
            .join(', '),
      },
    ],
    [t],
  )
  const rows = mine.filter((c) => matchesSearch(search, [c.name, c.key, chatNumber(c), c.creator]))
  const current = mine.find((c) => c.id === picked) ?? null
  const detail = current ? <ChatDetails chat={current} onScope={onScope} /> : <NothingPicked />
  return (
    <MessengerSplit
      tab={t('messenger.detail.tab')}
      top={
        <div className="filesystem-browser mail-list">
          <ListBar
            count={t('messenger.listCount', { count: rows.length, total: mine.length })}
            search={search}
            onSearch={setSearch}
          />
          {statuses && <p className="modal-note">{t('messenger.statusesNote')}</p>}
          <MessengerTable
            rows={rows}
            columns={columns}
            rowKey={(c) => c.id}
            storageKey="messenger.chatColumnWidths"
            labelPrefix="messenger.chatsList"
            selectedKey={picked}
            onSelect={(c) => setPicked(c.id)}
            onOpen={(c) => onScope({ kind: 'chat', id: c.id })}
            isLoading={isLoading}
            error={error}
            emptyText={t('messenger.noChats')}
          />
        </div>
      }
    >
      {detail}
    </MessengerSplit>
  )
}

export function ContactsList({
  account,
  onScope,
}: {
  account: number
  onScope: (s: MessengerScope) => void
}) {
  const { t } = useTranslation()
  const { data, isLoading, error } = useQuery({
    queryKey: ['messenger', 'contacts'],
    queryFn: getMessengerContacts,
  })
  const [search, setSearch] = useState('')
  const [picked, setPicked] = useState<number | null>(null)
  const mine = useMemo(() => (data ?? []).filter((c) => c.accountId === account), [data, account])
  const columns: Column<MessengerContact>[] = useMemo(
    () => [
      { id: 'name', width: 220, flex: true, text: (c: MessengerContact) => c.name ?? '' },
      { id: 'pushName', width: 200, flex: true, text: (c: MessengerContact) => c.pushName ?? '' },
      { id: 'phone', width: 160, text: (c: MessengerContact) => c.phone ?? '' },
      { id: 'phoneLabel', width: 100, text: (c: MessengerContact) => c.phoneLabel ?? '' },
      { id: 'identifier', width: 260, flex: true, text: (c: MessengerContact) => c.identifier },
      { id: 'lid', width: 220, flex: true, text: (c: MessengerContact) => c.lid ?? '' },
      { id: 'about', width: 260, flex: true, text: (c: MessengerContact) => c.about ?? '' },
      { id: 'aboutDate', width: 160, text: (c: MessengerContact) => c.aboutDate ?? '' },
      { id: 'lastSeen', width: 160, text: (c: MessengerContact) => c.lastSeen ?? '' },
      {
        id: 'origin',
        width: 170,
        text: (c: MessengerContact) =>
          c.addressBook ? t('messenger.contactsList.addressBook') : t('messenger.contactsList.met'),
      },
      {
        id: 'chats',
        width: 110,
        number: true,
        text: (c: MessengerContact) => String(c.chats),
        value: (c: MessengerContact) => c.chats,
      },
    ],
    [t],
  )
  const rows = mine.filter((c) =>
    matchesSearch(search, [c.name, c.pushName, c.phone, c.identifier, c.lid, c.about]),
  )
  const current = mine.find((c) => c.id === picked) ?? null
  const detail = current ? (
    <ContactDetails contact={current} onScope={onScope} />
  ) : (
    <NothingPicked />
  )
  return (
    <MessengerSplit
      tab={t('messenger.detail.tab')}
      top={
        <div className="filesystem-browser mail-list">
          <ListBar
            count={t('messenger.listCount', { count: rows.length, total: mine.length })}
            search={search}
            onSearch={setSearch}
          />
          <MessengerTable
            rows={rows}
            columns={columns}
            rowKey={(c) => c.id}
            storageKey="messenger.contactColumnWidths"
            labelPrefix="messenger.contactsList"
            selectedKey={picked}
            onSelect={(c) => setPicked(c.id)}
            onOpen={(c) => setPicked(c.id)}
            isLoading={isLoading}
            error={error}
            emptyText={t(mine.length === 0 ? 'messenger.noContactsStale' : 'messenger.noContacts')}
          />
        </div>
      }
    >
      {detail}
    </MessengerSplit>
  )
}

const MEDIA_LIMIT = MAX_SHOWN
// Files of an application read at once (a phone's media run to tens of thousands).
const APP_FILES_LIMIT = 50_000

// "Médias": the files messages carry -- those the acquisition has, which
// open, and those the application names that it lacks.
export function MediaList({
  account,
  onScope,
  onFileOpen,
}: {
  account: number
  onScope: (s: MessengerScope) => void
  onFileOpen: (f: ArtifactFile) => void
}) {
  const { t } = useTranslation()
  const [presence, setPresence] = useState<MessengerPresence>('all')
  const [search, setSearch] = useState('')
  const [asked, setAsked] = useState('')
  // The search goes to the case once typing pauses.
  useEffect(() => {
    const timer = setTimeout(() => setAsked(search), 250)
    return () => clearTimeout(timer)
  }, [search])
  const { data, isLoading, error } = useQuery({
    queryKey: ['messenger', 'media', account, presence, asked],
    queryFn: () => getMessengerMedia(account, presence, asked, MEDIA_LIMIT),
    placeholderData: (previous) => previous,
  })
  const [picked, setPicked] = useState<MessengerMediaRow | null>(null)
  const source = useAccountSource(account)
  const columns: Column<MessengerMediaRow>[] = useMemo(
    () => [
      { id: 'sent', width: 190, text: (f) => f.sent ?? '', given: (f) => [source, f.fromMe ? f.sent : null] },
      {
        id: 'kind',
        width: 110,
        text: (f) => {
          const { key, code } = messageKindKey(f.kind)
          return t(`messenger.messageKind.${key}` as 'messenger.messageKind.text', { code })
        },
      },
      { id: 'chat', width: 220, flex: true, text: (f) => f.chatName ?? '' },
      {
        id: 'sender',
        width: 180,
        flex: true,
        text: (f) => (f.fromMe ? t('messenger.me') : (f.senderName ?? '')),
      },
      { id: 'path', width: 420, flex: true, text: (f) => f.file?.path ?? f.path },
      {
        id: 'size',
        width: 90,
        number: true,
        text: (f) => {
          const size = f.file?.size ?? f.size
          return size != null ? formatBytes(size) : ''
        },
        value: (f) => f.file?.size ?? f.size ?? -1,
      },
      {
        id: 'presence',
        width: 190,
        text: (f) => (f.file ? t('messenger.mediaList.present') : t('messenger.mediaList.absent')),
      },
    ],
    [t, source],
  )
  const open = (f: MessengerMediaRow) => {
    if (f.file) onFileOpen(toArtifactFile(f.file))
    else onScope({ kind: 'chat', id: f.chatId })
  }
  const rows = data?.rows ?? []
  const detail = picked ? (
    <MediaDetails row={picked} onScope={onScope} onFileOpen={onFileOpen} />
  ) : (
    <NothingPicked />
  )
  return (
    <MessengerSplit
      tab={t('messenger.detail.tab')}
      top={
        <div className="filesystem-browser mail-list">
          <ListBar
            count={t('messenger.listCount', { count: rows.length, total: data?.total ?? 0 })}
            search={search}
            onSearch={setSearch}
          >
            <select
              value={presence}
              onChange={(e) => setPresence(e.target.value as MessengerPresence)}
              aria-label={t('messenger.mediaList.presenceFilter')}
            >
              <option value="all">{t('messenger.mediaList.all')}</option>
              <option value="present">{t('messenger.mediaList.onlyPresent')}</option>
              <option value="absent">{t('messenger.mediaList.onlyAbsent')}</option>
            </select>
          </ListBar>
          <MessengerTable
            rows={rows}
            columns={columns}
            rowKey={(f) => f.messageId}
            storageKey="messenger.fileColumnWidths"
            labelPrefix="messenger.mediaList"
            selectedKey={picked?.messageId ?? null}
            onSelect={setPicked}
            onOpen={open}
            isLoading={isLoading}
            error={error}
            emptyText={t('messenger.noMedia')}
            total={data?.total}
          />
        </div>
      }
    >
      {detail}
    </MessengerSplit>
  )
}

// "Appels": the calls the application's log holds, newest first; opening one
// opens its conversation on the call.
export function CallsList({ account }: { account: number }) {
  const { t } = useTranslation()
  const [search, setSearch] = useState('')
  const [asked, setAsked] = useState('')
  // The search goes to the case once typing pauses.
  useEffect(() => {
    const timer = setTimeout(() => setAsked(search), 250)
    return () => clearTimeout(timer)
  }, [search])
  const { data, isLoading, error } = useQuery({
    queryKey: ['messenger', 'calls', account, asked],
    queryFn: () => getMessengerCalls(account, asked, MEDIA_LIMIT),
    placeholderData: (previous) => previous,
  })
  const source = useAccountSource(account)
  const columns: Column<MessengerCallRow>[] = useMemo(
    () => [
      { id: 'sent', width: 190, text: (c) => c.sent ?? '', given: (c) => [source, c.fromMe ? c.sent : null] },
      { id: 'chat', width: 260, flex: true, text: (c) => c.chatName ?? c.chatKey },
      {
        id: 'who',
        width: 200,
        flex: true,
        text: (c) => (c.fromMe ? t('messenger.me') : (c.senderName ?? '')),
      },
      { id: 'call', width: 360, flex: true, text: (c) => c.text ?? '' },
    ],
    [t, source],
  )
  const [picked, setPicked] = useState<MessengerCallRow | null>(null)
  const rows = data?.rows ?? []
  return (
    <MessengerSplit
      tab={t('messenger.detail.tab')}
      top={
        <div className="filesystem-browser mail-list">
          <ListBar
            count={t('messenger.listCount', { count: rows.length, total: data?.total ?? 0 })}
            search={search}
            onSearch={setSearch}
          />
          <MessengerTable
            rows={rows}
            columns={columns}
            rowKey={(c) => c.messageId}
            storageKey="messenger.callColumnWidths"
            labelPrefix="messenger.callsList"
            selectedKey={picked?.messageId ?? null}
            onSelect={setPicked}
            onOpen={(c) => void openMessengerMessage(c.messageId)}
            isLoading={isLoading}
            error={error}
            emptyText={t('messenger.noCalls')}
            total={data?.total}
          />
        </div>
      }
    >
      {picked ? <CallDetails row={picked} account={account} /> : <NothingPicked />}
    </MessengerSplit>
  )
}

// An application's overview: what it holds, each line leading to its list,
// and the databases read -- which open in the file browser.
export function MessengerOverview({
  account,
  phone = false,
  onScope,
  onFileOpen,
}: {
  account: number | null
  // With no account: the phone's own applications, else the messengers'.
  phone?: boolean
  onScope: (s: MessengerScope) => void
  onFileOpen: (f: ArtifactFile) => void
}) {
  const { t } = useTranslation()
  const { data, isLoading } = useQuery({
    queryKey: ['messenger', 'summaries'],
    queryFn: getMessengerSummaries,
  })
  const accounts = (data ?? []).filter((s) =>
    account === null ? PHONE_APPS.has(s.app) === phone : s.accountId === account,
  )
  // The accounts of the same application, whatever is shown.
  const siblings = (s: MessengerSummary) => (data ?? []).filter((o) => o.app === s.app)
  if (isLoading) return <p className="modal-note">{t('common.loading')}</p>
  if (accounts.length === 0)
    return <div className="tab-content-empty">{t('messenger.noneYet')}</div>
  return (
    <div className="messenger-overview">
      {accounts.map((s) => {
        const line = (label: string, n: number, scope?: MessengerScope, hint?: string) => (
          <tr key={label}>
            <th scope="row">
              {scope ? (
                <button type="button" className="messenger-link" onClick={() => onScope(scope)}>
                  {label}
                </button>
              ) : (
                label
              )}
            </th>
            <td className="windows-artifact-number">{n.toLocaleString(i18n.language)}</td>
            <td className="messenger-hint">{hint}</td>
          </tr>
        )
        return (
          <section key={s.accountId}>
            <h3>
              <button
                type="button"
                className="messenger-link"
                onClick={() => onScope({ kind: 'account', account: s.accountId })}
              >
                {t(`messenger.apps.${s.app}`, s.app)}
              </button>
              {siblings(s).length > 1 && (
                <span className="messenger-hint" title={s.databases[0]?.path}>
                  {' — '}
                  {accountLabel(s, differentSources(siblings(s)))}
                </span>
              )}
            </h3>
            {siblings(s).some((o) => o !== s && o.sourceId === s.sourceId) && (
              <p className="modal-note">{t('messenger.overview.copies')}</p>
            )}
            <table>
              <tbody>
                {line(t('messenger.nodes.chats'), s.chats, { kind: 'chats', account: s.accountId })}
                {line(
                  t('messenger.nodes.statuses'),
                  s.statuses,
                  { kind: 'statuses', account: s.accountId },
                  t('messenger.statusesNote'),
                )}
                {line(t('messenger.overview.messages'), s.messages)}
                {line(t('messenger.nodes.calls'), s.calls, {
                  kind: 'calls',
                  account: s.accountId,
                })}
                {line(
                  t('messenger.nodes.contacts'),
                  s.contacts,
                  { kind: 'contacts', account: s.accountId },
                  s.contacts === 0 && s.messages > 0 ? t('messenger.noContactsStale') : undefined,
                )}
                {line(t('messenger.overview.filesPresent'), s.filesPresent, {
                  kind: 'media',
                  account: s.accountId,
                })}
                {line(
                  t('messenger.overview.filesAbsent'),
                  s.filesAbsent,
                  { kind: 'media', account: s.accountId },
                  t('messenger.overview.filesAbsentHint'),
                )}
                {line(
                  t('messenger.overview.mediaWithoutFile'),
                  s.mediaWithoutFile,
                  undefined,
                  t('messenger.overview.mediaWithoutFileHint'),
                )}
              </tbody>
            </table>
            <h4>{t('messenger.overview.databases')}</h4>
            <ul>
              {s.databases.map((d) => (
                <li key={d.fileId}>
                  <button
                    type="button"
                    className="messenger-link"
                    title={d.path}
                    onClick={() => onFileOpen(toArtifactFile(d))}
                  >
                    {d.path.split('/').pop()}
                  </button>{' '}
                  <span className="messenger-hint">
                    {d.path}
                    {d.size != null ? ` · ${formatBytes(d.size)}` : ''}
                  </span>
                </li>
              ))}
            </ul>
          </section>
        )
      })}
    </div>
  )
}

// "Fichiers": the application's own files in the volume -- its databases, its
// preferences, its logs, what its notification extension keeps, its media, the
// application itself -- by category, databases first.
export function AppFilesList({
  app,
  onFileOpen,
}: {
  app: string
  onFileOpen: (f: ArtifactFile) => void
}) {
  const { t } = useTranslation()
  const shown = useCaseDate()
  const [category, setCategory] = useState('all')
  const [search, setSearch] = useState('')
  // Read once, filtered here: finding an application's files scans the whole
  // file table of the volume (seconds, holding the case), too much for each
  // keystroke.
  const { data, isLoading, error } = useQuery({
    queryKey: ['messenger', 'appFiles', app],
    queryFn: () => getMessengerAppFiles(app, 'all', '', APP_FILES_LIMIT),
    staleTime: 60_000,
  })
  const [picked, setPicked] = useState<MessengerAppFile | null>(null)
  const searched = useMemo(
    () => (data?.rows ?? []).filter((f) => matchesSearch(search, [f.file.path])),
    [data, search],
  )
  const counts = useMemo(() => {
    const out = new Map<string, number>()
    for (const f of searched) out.set(f.category, (out.get(f.category) ?? 0) + 1)
    return out
  }, [searched])
  const rows = searched.filter((f) => category === 'all' || f.category === category)
  const given = (f: MessengerAppFile, ts: string | null): [number, string | null] => [
    f.file.sourceId,
    f.timeBasis === 'local' ? null : ts,
  ]
  const columns: Column<MessengerAppFile>[] = [
    { id: 'category', width: 160, text: (f) => t(`messenger.appFiles.categories.${f.category}`) },
    { id: 'path', width: 520, flex: true, text: (f) => f.file.path },
    {
      id: 'size',
      width: 100,
      number: true,
      text: (f) => (f.file.size != null ? formatBytes(f.file.size) : ''),
      value: (f) => f.file.size ?? -1,
    },
    {
      id: 'modified',
      width: 190,
      text: (f) => shown(f.modified, f.timeBasis),
      value: (f) => f.modified ?? '',
      given: (f) => given(f, f.modified),
    },
    {
      id: 'created',
      width: 190,
      text: (f) => shown(f.created, f.timeBasis),
      value: (f) => f.created ?? '',
      given: (f) => given(f, f.created),
    },
    {
      id: 'accessed',
      width: 190,
      text: (f) => shown(f.accessed, f.timeBasis),
      value: (f) => f.accessed ?? '',
      given: (f) => given(f, f.accessed),
    },
  ]
  const open = (f: MessengerAppFile) => onFileOpen(toArtifactFile(f.file))
  const known = (data?.counts ?? []).map((c) => c.category)
  const detail = picked ? (
    <AppFileDetails row={picked} onFileOpen={onFileOpen} />
  ) : (
    <NothingPicked />
  )
  return (
    <MessengerSplit
      tab={t('messenger.detail.tab')}
      top={
        <div className="filesystem-browser mail-list">
          <ListBar
            count={t('messenger.listCount', { count: rows.length, total: data?.rows.length ?? 0 })}
            search={search}
            onSearch={setSearch}
          >
            <select
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              aria-label={t('messenger.appFiles.categoryFilter')}
            >
              <option value="all">
                {t('messenger.appFiles.all', { n: searched.length.toLocaleString(i18n.language) })}
              </option>
              {known.map((c) => (
                <option key={c} value={c}>
                  {t(`messenger.appFiles.categories.${c}`)} ({(counts.get(c) ?? 0).toLocaleString(i18n.language)}
                  )
                </option>
              ))}
            </select>
          </ListBar>
          <MessengerTable
            rows={rows}
            columns={columns}
            rowKey={(f) => f.file.fileId}
            storageKey="messenger.appFileColumnWidths"
            labelPrefix="messenger.appFiles"
            selectedKey={picked?.file.fileId ?? null}
            onSelect={setPicked}
            onOpen={open}
            isLoading={isLoading}
            error={error}
            emptyText={t('messenger.appFiles.none')}
          />
          {data && data.total > data.rows.length && (
            <p className="modal-note messenger-capped">
              {t('messenger.capped', {
                shown: data.rows.length.toLocaleString(i18n.language),
                total: data.total.toLocaleString(i18n.language),
              })}
            </p>
          )}
        </div>
      }
    >
      {detail}
    </MessengerSplit>
  )
}
