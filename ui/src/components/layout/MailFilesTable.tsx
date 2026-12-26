import { useQuery } from '@tanstack/react-query'
import { useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getMailFileStats } from '../../api/tauri'
import type { MailFileStat, MailScope } from '../../types/bindings'
import { formatBytes } from '../../utils/format'
import { useColumnWidths } from './useColumnWidths'

interface MailFilesTableProps {
  // A profile or an account.
  scope: MailScope
  selectedId: number | null
  onSelect: (file: MailFileStat) => void
  // Enter on a file, or a double click: shows it in the file browser.
  onOpen: (file: MailFileStat) => void
}

type Column = {
  id: string
  width: number
  number?: boolean
  text: (f: MailFileStat) => string
  value: (f: MailFileStat) => string | number
}

// The files behind a profile or an account -- its mailboxes (mbox) and its
// configuration files and databases -- with what each holds, as the client
// counts it. Picking one shows its statistics below; the messages
// themselves are those of a folder.
export function MailFilesTable({ scope, selectedId, onSelect, onOpen }: MailFilesTableProps) {
  const { t } = useTranslation()
  const { data, isLoading, error } = useQuery({
    queryKey: ['mail', 'fileStats', scope.kind, scope.id],
    queryFn: () => getMailFileStats(scope),
    refetchOnMount: 'always',
  })
  const [search, setSearch] = useState('')
  const [sort, setSort] = useState<{ id: string; desc: boolean } | null>(null)

  const counted = (f: MailFileStat, n: number) => (f.role === 'mailbox' ? String(n) : '')
  const columns: Column[] = useMemo(
    () => [
      { id: 'path', width: 420, text: (f) => f.path, value: (f) => f.path },
      {
        id: 'role',
        width: 150,
        text: (f) => t(`mail.files.role.${f.role}`),
        value: (f) => f.role,
      },
      { id: 'account', width: 160, text: (f) => f.account, value: (f) => f.account },
      { id: 'folder', width: 180, text: (f) => f.folder, value: (f) => f.folder },
      {
        id: 'size',
        width: 90,
        number: true,
        text: (f) => (f.size != null ? formatBytes(f.size) : ''),
        value: (f) => f.size ?? -1,
      },
      {
        id: 'messages',
        width: 90,
        number: true,
        text: (f) => counted(f, f.messages),
        value: (f) => (f.role === 'mailbox' ? f.messages : -1),
      },
      {
        id: 'unread',
        width: 90,
        number: true,
        text: (f) => counted(f, f.unread),
        value: (f) => (f.role === 'mailbox' ? f.unread : -1),
      },
      {
        id: 'deleted',
        width: 100,
        number: true,
        text: (f) => counted(f, f.deleted),
        value: (f) => (f.role === 'mailbox' ? f.deleted : -1),
      },
      { id: 'first', width: 150, text: (f) => f.first ?? '', value: (f) => f.first ?? '' },
      { id: 'last', width: 150, text: (f) => f.last ?? '', value: (f) => f.last ?? '' },
    ],
    [t],
  )
  const { widthOf, sumOf, startResize, tableRef, colRef } = useColumnWidths(
    'mail.fileColumnWidths',
    Object.fromEntries(columns.map((c) => [c.id, c.width])),
  )

  const rows = useMemo(() => {
    const needle = search.trim().toLowerCase()
    let out = (data ?? []).filter(
      (f) => !needle || columns.some((c) => c.text(f).toLowerCase().includes(needle)),
    )
    const col = sort ? columns.find((c) => c.id === sort.id) : null
    if (col && sort) {
      out = [...out].sort((a, b) => {
        const x = col.value(a)
        const y = col.value(b)
        const r =
          typeof x === 'number' && typeof y === 'number'
            ? x - y
            : String(x).localeCompare(String(y), undefined, { numeric: true })
        return sort.desc ? -r : r
      })
    }
    return out
  }, [data, columns, search, sort])
  // The row the keyboard selects comes into sight.
  const scroller = useRef<HTMLDivElement | null>(null)
  useEffect(() => {
    scroller.current
      ?.querySelector('.directory-browser-row--selected')
      ?.scrollIntoView({ block: 'nearest' })
  }, [selectedId])

  return (
    <div className="filesystem-browser mail-list">
      <div className="fs-filter-bar windows-artifacts-bar">
        <span className="windows-artifacts-count">
          {t('mail.files.count', { count: rows.length, total: data?.length ?? 0 })}
        </span>
        <input
          type="search"
          value={search}
          placeholder={t('mail.files.search')}
          onChange={(e) => setSearch(e.target.value)}
          spellCheck={false}
        />
      </div>
      <div
        ref={scroller}
        className="partition-table-scroll"
        tabIndex={0}
        onKeyDown={(e) => {
          if ((e.target as HTMLElement).tagName === 'INPUT' || rows.length === 0) return
          const at = rows.findIndex((f) => f.fileId === selectedId)
          const move: Record<string, number> = {
            ArrowDown: Math.min(rows.length - 1, at + 1),
            ArrowUp: Math.max(0, at < 0 ? 0 : at - 1),
            Home: 0,
            End: rows.length - 1,
          }
          if (e.key === 'Enter' && at >= 0) {
            e.preventDefault()
            onOpen(rows[at])
          } else if (e.key in move) {
            e.preventDefault()
            onSelect(rows[move[e.key]])
          }
        }}
      >
        {isLoading ? (
          <p className="modal-note">{t('common.loading')}</p>
        ) : error ? (
          <div className="modal-error">{t('common.error', { detail: String(error) })}</div>
        ) : rows.length === 0 ? (
          <p className="modal-note">{t('mail.files.none')}</p>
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
                      {t(`mail.files.columns.${c.id}`, c.id)}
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
              {rows.map((f) => (
                <tr
                  key={`${f.fileId}:${f.accountId}`}
                  className={
                    'directory-browser-row' +
                    (f.fileId === selectedId ? ' directory-browser-row--selected' : '')
                  }
                  onClick={() => onSelect(f)}
                  onDoubleClick={() => onOpen(f)}
                >
                  {columns.map((c) => {
                    const text = c.text(f)
                    return (
                      <td
                        key={c.id}
                        title={text}
                        className={c.number ? 'windows-artifact-number' : undefined}
                      >
                        {text}
                      </td>
                    )
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
