import { useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import type { ViewerBlock, ViewerContent, ViewerRun } from '../../types/bindings'
import { formatBytes } from '../../utils/format'
import { formatFsTimestamp } from '../../utils/fsTime'
import { FsIcon } from '../icons/FsIcon'
import { PlistView } from './PlistView'

// Rows of a listing drawn at most (the rest counted).
const MAX_LISTING_ROWS = 5000
// Text colored at most (larger: plain).
const MAX_HIGHLIGHT = 1_000_000
// Cells of a sheet drawn at most (the page stays responsive).
const MAX_SHEET_CELLS = 200_000
const HIDDEN = ' [hidden]'

interface ViewerContentViewProps {
  content: ViewerContent
  page: number
  onPage: (page: number) => void
}

// Structured content the backend decoded (§12): laid out here as text --
// never handed to the web view to interpret.
export function ViewerContentView({ content, page, onPage }: ViewerContentViewProps) {
  const { t } = useTranslation()
  const [wrap, setWrap] = useState(true)
  const [onlyDeleted, setOnlyDeleted] = useState(false)
  switch (content.kind) {
    // Browsed by its own component (`RegistryBrowser`), which needs the file.
    case 'registry':
      return null
    case 'plist':
      return <PlistView content={content} />
    case 'text':
      return (
        <div className="viewer-text">
          <label className="viewer-text-wrap">
            <input type="checkbox" checked={wrap} onChange={(e) => setWrap(e.target.checked)} />{' '}
            {t('viewer.wrap')}
          </label>
          <pre className={wrap ? 'viewer-pre viewer-pre--wrap' : 'viewer-pre'}>
            {content.syntax && content.text.length <= MAX_HIGHLIGHT
              ? highlight(content.text, content.syntax)
              : content.text}
          </pre>
        </div>
      )
    case 'strings':
      return (
        <div className="viewer-text">
          <p className="modal-note">{t('viewer.stringsNote', { count: content.strings.length })}</p>
          <pre className="viewer-pre">
            {content.strings
              .map(
                (s) =>
                  `${s.offset.toString(16).toUpperCase().padStart(8, '0')}  ${s.wide ? 'U' : 'A'}  ${s.text}`,
              )
              .join('\n')}
          </pre>
        </div>
      )
    case 'document':
      return (
        <div className="viewer-document">
          <Properties properties={content.properties} />
          {content.blocks.map((b, i) => (
            <BlockView key={i} block={b} />
          ))}
        </div>
      )
    case 'sheet': {
      const width = content.rows.reduce((w, r) => Math.max(w, r.length), 0)
      // A grid of `width` cells a row: never more than MAX_SHEET_CELLS in the
      // page (one value at IV5000 is 5 000 rows of 256 cells otherwise).
      const rowsShown = Math.min(
        content.rows.length,
        Math.max(1, Math.floor(MAX_SHEET_CELLS / Math.max(width, 1))),
      )
      return (
        <div className="viewer-document">
          <div className="viewer-sheet-tabs" role="tablist">
            {content.sheetNames.map((name, i) => {
              const hidden = name.endsWith(HIDDEN)
              return (
                <button
                  key={i}
                  type="button"
                  role="tab"
                  aria-selected={i === page}
                  className={i === page ? 'active' : ''}
                  onClick={() => onPage(i)}
                >
                  {hidden ? name.slice(0, -HIDDEN.length) : name}
                  {hidden && <span className="viewer-badge">{t('viewer.hiddenSheet')}</span>}
                </button>
              )
            })}
          </div>
          <Properties properties={content.properties} />
          {content.rows.length === 0 ? (
            <p className="modal-note">{t('viewer.emptySheet')}</p>
          ) : (
            <div className="partition-table-scroll viewer-sheet">
              <table>
                <thead>
                  <tr>
                    <th />
                    {Array.from({ length: width }, (_, c) => (
                      <th key={c}>{columnName(c)}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {content.rows.slice(0, rowsShown).map((row, r) => (
                    <tr key={r}>
                      <th>{r + 1}</th>
                      {Array.from({ length: width }, (_, c) => (
                        <td key={c}>{row[c] ?? ''}</td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {content.rows.length > rowsShown && (
            <p className="modal-note">
              {t('viewer.sheetMore', { count: content.rows.length - rowsShown })}
            </p>
          )}
        </div>
      )
    }
    case 'database': {
      const width = content.rows.reduce((w, r) => Math.max(w, r.length), 0)
      const from = content.deletedFrom
      // The rows from `from` on are the recovered ones, bar a closing "…" note.
      const deletedCount =
        from === null ? 0 : content.rows.slice(from).filter((r) => !r[0]?.startsWith('…')).length
      // The first row holds the column names: they are the table's header, not a row of
      // data. With the filter, only the rows that are gone are listed.
      const header = content.rows[0] ?? []
      // Columns the view adds (the rowid, how a row was recovered…), told from the table's.
      const derived = new Set(content.derivedColumns)
      const shown: [number, string[]][] = content.rows
        .map((row, r): [number, string[]] => [r, row])
        .filter(([r]) => r > 0 && (!(onlyDeleted && from !== null) || r >= from!))
      return (
        <div className="viewer-database">
          <ul className="viewer-database-list" role="listbox" aria-label={t('viewer.dbObjects')}>
            {content.objects.map((o, i) => (
              <li key={i} role="option" aria-selected={i === page}>
                <button
                  type="button"
                  className={(i === page ? 'active' : '') + (o.empty ? ' viewer-database-empty' : '')}
                  title={o.empty ? `${o.name} — ${t('viewer.dbEmpty')}` : o.name}
                  onClick={() => onPage(i)}
                >
                  <span className="viewer-database-name">{o.name}</span>
                  {o.kind !== 'table' && (
                    <span className="viewer-badge">{t(`viewer.dbKind.${o.kind}`)}</span>
                  )}
                </button>
              </li>
            ))}
          </ul>
          <div className="viewer-database-content">
            <div className="viewer-database-bar">
              <label
                className="viewer-database-filter"
                title={from === null ? t('viewer.dbNoDeleted') : undefined}
              >
                <input
                  type="checkbox"
                  checked={onlyDeleted && from !== null}
                  disabled={from === null}
                  onChange={(e) => setOnlyDeleted(e.target.checked)}
                />{' '}
                {t('viewer.dbOnlyDeleted', { count: deletedCount })}
              </label>
              {/* What is said of the recovered rows, beside the filter: the line is always
                  there, the table below never moves. */}
              <span className="viewer-database-note" title={content.deletedNote ?? undefined}>
                {content.deletedNote}
              </span>
            </div>
            {content.rows.length === 0 ? (
              <p className="modal-note">{t('viewer.emptySheet')}</p>
            ) : (
              <div className="partition-table-scroll viewer-sheet">
                <table>
                  <thead>
                    <tr>
                      <th />
                      {Array.from({ length: width }, (_, c) => (
                        <th
                          key={c}
                          className={derived.has(c) ? 'viewer-col-derived' : undefined}
                          title={
                            derived.has(c)
                              ? `${header[c] ?? ''} — ${t('viewer.dbDerived')}`
                              : (header[c] ?? undefined)
                          }
                        >
                          {header[c] ?? ''}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {shown.map(([r, row]) => (
                      <tr key={r} className={from !== null && r >= from ? 'viewer-row-deleted' : undefined}>
                        <th>{r}</th>
                        {Array.from({ length: width }, (_, c) => (
                          <td key={c} className={derived.has(c) ? 'viewer-col-derived' : undefined}>
                            {row[c] ?? ''}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {content.objects[page]?.kind === 'view' && (
              <p className="modal-note">{t('viewer.dbViewNote')}</p>
            )}
          </div>
        </div>
      )
    }
    case 'properties':
      return (
        <div className="viewer-document">
          {content.groups.map(([group, items]) => {
            const [kind, n] = group.split(':')
            return (
              <section key={group}>
                <h4 className="viewer-section">
                  {t(`viewer.mediaGroup.${kind}`, kind)}
                  {n ? ` ${n}` : ''}
                </h4>
                <table className="viewer-properties">
                  <tbody>
                    {items.map(([code, value], i) => (
                      <tr key={i}>
                        <th>{t(`viewer.media.${code}`, code)}</th>
                        <td>{value}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </section>
            )
          })}
        </div>
      )
    case 'listing': {
      const shown = content.entries.slice(0, MAX_LISTING_ROWS)
      return (
        <div className="viewer-document">
          <p className="modal-note">{t('viewer.listingNote', { count: content.entries.length })}</p>
          <div className="partition-table-scroll viewer-sheet">
            <table>
              <thead>
                <tr>
                  <th>{t('viewer.listingPath')}</th>
                  <th>{t('viewer.listingSize')}</th>
                  <th>{t('viewer.listingModified')}</th>
                  <th>{t('viewer.listingAttributes')}</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((e, i) => (
                  <tr key={i}>
                    <td>
                      {e.isDir && (
                        <>
                          <FsIcon kind="folder" />{' '}
                        </>
                      )}
                      {e.path}
                    </td>
                    <td className="viewer-number">{e.isDir ? '' : formatBytes(e.size)}</td>
                    <td>{e.modified ? formatFsTimestamp(e.modified, e.timeBasis, null) : ''}</td>
                    <td>{e.attributes.join(', ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {content.entries.length > shown.length && (
            <p className="modal-note">
              {t('viewer.listingMore', { count: content.entries.length - shown.length })}
            </p>
          )}
        </div>
      )
    }
  }
}

function Properties({ properties }: { properties: [string, string][] }) {
  const { t } = useTranslation()
  if (properties.length === 0) return null
  return (
    <table className="viewer-properties">
      <tbody>
        {properties.map(([code, value]) => (
          <tr key={code}>
            <th>{t(`viewer.property.${code}`, code)}</th>
            <td>{value}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

function BlockView({ block }: { block: ViewerBlock }) {
  const { t } = useTranslation()
  switch (block.kind) {
    case 'heading': {
      const level = Math.min(block.level + 1, 6)
      const Tag = `h${level}` as 'h2'
      return (
        <Tag className="viewer-heading">
          <Runs runs={block.runs} />
        </Tag>
      )
    }
    case 'paragraph':
      return (
        <p className="viewer-paragraph">
          <Runs runs={block.runs} />
        </p>
      )
    case 'table':
      return (
        <table className="viewer-table">
          <tbody>
            {block.rows.map((row, r) => (
              <tr key={r}>
                {row.map((cell, c) => (
                  <td key={c}>{cell}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      )
    case 'section':
      return <h4 className="viewer-section">{t(`viewer.section.${block.title}`, block.title)}</h4>
    case 'pageBreak':
      return <hr className="viewer-page-break" />
  }
}

function Runs({ runs }: { runs: ViewerRun[] }) {
  const { t } = useTranslation()
  return (
    <>
      {runs.map((r, i) => {
        const cls = [
          r.bold && 'viewer-bold',
          r.italic && 'viewer-italic',
          r.underline && 'viewer-underline',
          r.deleted && 'viewer-deleted',
          r.inserted && 'viewer-inserted',
        ]
          .filter(Boolean)
          .join(' ')
        const title = r.deleted
          ? t('viewer.deletedText')
          : r.inserted
            ? t('viewer.insertedText')
            : undefined
        return cls ? (
          <span key={i} className={cls} title={title}>
            {r.text}
          </span>
        ) : (
          <span key={i}>{r.text}</span>
        )
      })}
    </>
  )
}

// Spreadsheet column name: 0 -> A, 26 -> AA.
function columnName(c: number): string {
  let s = ''
  let n = c + 1
  while (n > 0) {
    const r = (n - 1) % 26
    s = String.fromCharCode(65 + r) + s
    n = Math.floor((n - 1) / 26)
  }
  return s
}

// JSON or XML colored: the text cut into tokens, each a span (React escapes
// them -- nothing is interpreted).
function highlight(text: string, syntax: 'json' | 'xml'): ReactNode[] {
  const out: ReactNode[] = []
  const re =
    syntax === 'json'
      ? /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g
      : /(<!--[\s\S]*?-->)|(<\/?|<\?|<!)([\w:.-]+)|([\w:.-]+)(=)("[^"]*"|'[^']*')|(\/?>|\?>)/g
  let last = 0
  let key = 0
  for (const m of text.matchAll(re)) {
    const at = m.index ?? 0
    if (at > last) out.push(text.slice(last, at))
    if (syntax === 'json') {
      if (m[1] !== undefined) {
        out.push(
          <span key={key++} className={m[2] !== undefined ? 'syn-key' : 'syn-string'}>
            {m[1]}
          </span>,
        )
        if (m[2]) out.push(m[2])
      } else if (m[3] !== undefined) {
        out.push(
          <span key={key++} className="syn-keyword">
            {m[3]}
          </span>,
        )
      } else {
        out.push(
          <span key={key++} className="syn-number">
            {m[4]}
          </span>,
        )
      }
    } else if (m[1] !== undefined) {
      out.push(
        <span key={key++} className="syn-comment">
          {m[1]}
        </span>,
      )
    } else if (m[3] !== undefined) {
      out.push(m[2])
      out.push(
        <span key={key++} className="syn-key">
          {m[3]}
        </span>,
      )
    } else if (m[4] !== undefined) {
      out.push(
        <span key={key++} className="syn-attr">
          {m[4]}
        </span>,
      )
      out.push('=')
      out.push(
        <span key={key++} className="syn-string">
          {m[6]}
        </span>,
      )
    } else {
      out.push(m[0])
    }
    last = at + m[0].length
  }
  if (last < text.length) out.push(text.slice(last))
  return out
}
