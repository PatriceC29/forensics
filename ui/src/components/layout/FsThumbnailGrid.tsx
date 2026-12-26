import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { getThumbnails } from '../../api/tauri'
import type { FsEntry, Thumbnail } from '../../types/bindings'
import { columnsFor, gridTarget, tileSize, visibleRows } from '../../utils/thumbGrid'

// Miniatures requested together, and requests running at once: the ones in
// sight first, a scroll past them queues nothing (the effect asks again for
// what is in sight when a request ends).
const BATCH = 4
const PARALLEL = 3
// Miniatures kept: a folder of tens of thousands of pictures must not hold
// them all.
const KEEP = 1500

const IS_MAC = /Mac/i.test(navigator.platform)

interface FsThumbnailGridProps {
  sourceId: number
  sourceRowId: number
  // The picture box's side in pixels (`utils/thumbGrid.ts`).
  pic: number
  // The entries to draw, filtered and sorted as the table would show them.
  entries: FsEntry[]
  pathOf: (entry: FsEntry) => string
  keyOf: (entry: FsEntry) => string
  marked: Map<string, FsEntry>
  selected: FsEntry | null
  onSelect: (entry: FsEntry, mode: 'replace' | 'toggle' | 'range') => void
  onActivate: (entry: FsEntry) => void
  onContextMenu: (e: React.MouseEvent, entry: FsEntry) => void
  onSelectAll: () => void
  // The standard icon of an entry with no miniature.
  icon: (entry: FsEntry) => ReactNode
}

// The browser's thumbnail view ("Miniatures"): the entries as tiles, a
// picture over the name, windowed by rows. Selection, opening, the context
// menu and the filters are the table's own (the parent passes them); an entry
// with no miniature -- not a picture, or damaged -- shows its standard icon.
export function FsThumbnailGrid({
  sourceId,
  sourceRowId,
  pic,
  entries,
  pathOf,
  keyOf,
  marked,
  selected,
  onSelect,
  onActivate,
  onContextMenu,
  onSelectAll,
  icon,
}: FsThumbnailGridProps) {
  const { t } = useTranslation()
  const scrollRef = useRef<HTMLDivElement | null>(null)
  const [size, setSize] = useState({ w: 800, h: 600 })
  const [scrollTop, setScrollTop] = useState(0)
  // Miniatures by address; `version` makes a change draw.
  const cache = useRef(new Map<string, Thumbnail>())
  const running = useRef(new Set<string>())
  const active = useRef(0)
  const [version, setVersion] = useState(0)

  useLayoutEffect(() => {
    const el = scrollRef.current
    if (!el) return
    const measure = () => setSize({ w: el.clientWidth, h: el.clientHeight })
    measure()
    const ro = new ResizeObserver(measure)
    ro.observe(el)
    return () => ro.disconnect()
  }, [])

  const { w: TILE_W, h: TILE_H } = tileSize(pic)
  const cols = columnsFor(size.w, TILE_W)
  const rowCount = Math.ceil(entries.length / cols)
  // A filter can shrink the list under the scroll position.
  const top = Math.min(scrollTop, Math.max(0, rowCount * TILE_H - size.h))
  const [first, last] = visibleRows(top, size.h, rowCount, TILE_H)
  const shown = entries.slice(first * cols, last * cols)

  // Asks for the miniatures in sight that are not known yet.
  useEffect(() => {
    const want = shown.filter(
      (e) =>
        !e.isDir &&
        !e.virtualFile &&
        e.address &&
        !cache.current.has(e.address) &&
        !running.current.has(e.address),
    )
    let queue = want
    while (active.current < PARALLEL && queue.length > 0) {
      const batch = queue.slice(0, BATCH)
      queue = queue.slice(BATCH)
      for (const e of batch) running.current.add(e.address)
      active.current++
      const done = (found: Thumbnail[]) => {
        for (const th of found) cache.current.set(th.address, th)
        for (const e of batch) {
          running.current.delete(e.address)
          // Asked and not answered (an error): drawn as an icon, not asked again.
          if (!cache.current.has(e.address)) {
            cache.current.set(e.address, {
              address: e.address,
              state: 'failed',
              width: 0,
              height: 0,
              dataUrl: null,
            })
          }
        }
        while (cache.current.size > KEEP) {
          const oldest = cache.current.keys().next().value
          if (oldest === undefined) break
          cache.current.delete(oldest)
        }
        active.current--
        setVersion((v) => v + 1)
      }
      getThumbnails(
        sourceId,
        sourceRowId,
        batch.map((e) => ({ address: e.address, name: e.name, path: pathOf(e) })),
      ).then(done, () => done([]))
    }
    // `shown`/`pathOf` change every render; what decides is the range and the version.
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [first, last, cols, entries, version, sourceId, sourceRowId])

  // The selection stays in sight (a key move, "Aller à la source").
  useEffect(() => {
    const el = scrollRef.current
    if (!el || !selected) return
    const i = entries.findIndex((e) => keyOf(e) === keyOf(selected))
    if (i < 0) return
    const rowTop = Math.floor(i / cols) * TILE_H
    if (rowTop < el.scrollTop) el.scrollTop = rowTop
    else if (rowTop + TILE_H > el.scrollTop + el.clientHeight) {
      el.scrollTop = rowTop + TILE_H - el.clientHeight
    }
    // A change of selection, or of the tiles' layout (the first measure of the
    // width, a new size), keeps it in sight -- what makes the switch from the
    // table land on the selected file's tile.
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [selected, cols, TILE_H])

  function onKeyDown(e: React.KeyboardEvent<HTMLDivElement>) {
    const tag = (e.target as HTMLElement).tagName
    if (tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA') return
    if (e.key.toLowerCase() === 'a' && (IS_MAC ? e.metaKey : e.ctrlKey)) {
      e.preventDefault()
      onSelectAll()
      return
    }
    if (e.altKey || e.ctrlKey || e.metaKey) return
    const current = selected ? entries.findIndex((x) => keyOf(x) === keyOf(selected)) : -1
    const pageRows = Math.max(1, Math.floor(size.h / TILE_H))
    const target = gridTarget(e.key, current, entries.length, cols, pageRows)
    if (target != null) {
      e.preventDefault()
      onSelect(entries[target], e.shiftKey ? 'range' : 'replace')
      return
    }
    if (e.key === 'Enter' && selected) {
      e.preventDefault()
      onActivate(selected)
    }
  }

  return (
    <div
      ref={scrollRef}
      className="partition-table-scroll fs-browser-scroll fs-thumb-scroll"
      onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
      tabIndex={0}
      onKeyDown={onKeyDown}
      style={{ '--thumb-pic': `${pic}px` } as React.CSSProperties}
    >
      <div className="fs-thumb-space" style={{ height: rowCount * TILE_H }}>
        <div
          className="fs-thumb-grid"
          style={{
            top: first * TILE_H,
            gridTemplateColumns: `repeat(${cols}, ${TILE_W}px)`,
            gridAutoRows: `${TILE_H}px`,
          }}
        >
          {shown.map((entry) => {
            const key = keyOf(entry)
            const th = cache.current.get(entry.address)
            const isMarked = marked.has(key)
            return (
              <div
                key={key}
                className={
                  'fs-thumb' +
                  (isMarked ? ' fs-thumb--selected' : '') +
                  (selected && keyOf(selected) === key ? ' fs-thumb--primary' : '')
                }
                title={entry.name}
                onMouseDown={(e) => {
                  if (e.shiftKey) e.preventDefault()
                }}
                onClick={(e) =>
                  onSelect(
                    entry,
                    e.shiftKey ? 'range' : (IS_MAC ? e.metaKey : e.ctrlKey) ? 'toggle' : 'replace',
                  )
                }
                onDoubleClick={() => onActivate(entry)}
                onContextMenu={(e) => onContextMenu(e, entry)}
              >
                <div className="fs-thumb-pic">
                  {entry.deleted && (
                    <span className="fs-deleted-badge fs-thumb-badge">
                      {t('filesystemBrowser.deleted')}
                    </span>
                  )}
                  {th?.state === 'ok' && th.dataUrl ? (
                    <img src={th.dataUrl} alt="" draggable={false} />
                  ) : (
                    <span
                      className={'fs-thumb-icon' + (th?.state === 'failed' ? ' fs-thumb-icon--failed' : '')}
                      title={th?.state === 'failed' ? t('filesystemBrowser.thumbFailed') : undefined}
                    >
                      {icon(entry)}
                    </span>
                  )}
                </div>
                <div className="fs-thumb-name">{entry.name}</div>
              </div>
            )
          })}
        </div>
      </div>
      {entries.length === 0 && (
        <div className="partition-table-status">{t('filesystemBrowser.emptyDir')}</div>
      )}
    </div>
  )
}
