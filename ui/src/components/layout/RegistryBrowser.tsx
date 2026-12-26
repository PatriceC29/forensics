import { useQuery } from '@tanstack/react-query'
import {
  useEffect,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type PointerEvent as ReactPointerEvent,
} from 'react'
import { useTranslation } from 'react-i18next'
import {
  registryFind,
  registryKeyQuery,
  registryValueQuery,
  type RegistryOrigin,
} from '../../api/tauri'
import type {
  RegistryFindHit,
  RegistryFindResult,
  RegistryKeyInfo,
  RegistryValueDetail,
  ViewerContent,
} from '../../types/bindings'
import { FsIcon } from '../icons/FsIcon'

type RegistryContent = Extract<ViewerContent, { kind: 'registry' }>

const WIDTH_KEY = 'forensics.registry.treeWidth'
const MIN_TREE = 160
const DEFAULT_TREE = 300

function loadWidth(): number {
  try {
    const n = Number(localStorage.getItem(WIDTH_KEY))
    return Number.isFinite(n) && n >= MIN_TREE ? n : DEFAULT_TREE
  } catch {
    return DEFAULT_TREE
  }
}

// `a\b\c` as every path from the root to it: ``, `a`, `a\b`, `a\b\c`.
function prefixesOf(path: string): string[] {
  const out = ['']
  let acc = ''
  for (const part of path.split('\\').filter(Boolean)) {
    acc = acc ? `${acc}\\${part}` : part
    out.push(acc)
  }
  return out
}

interface TreeProps {
  sourceId: number
  origin: RegistryOrigin
  info: RegistryKeyInfo
  depth: number
  ancestorIsLast: boolean[]
  isLast: boolean
  expanded: Set<string>
  selected: string
  onToggle: (path: string) => void
  onSelect: (path: string) => void
}

// One key of the tree: its row, and -- while it is open -- its subkeys, read
// when it is first opened.
function KeyNode(props: TreeProps) {
  const { t } = useTranslation()
  const { sourceId, origin, info, depth, ancestorIsLast, isLast, expanded, selected } = props
  const isOpen = expanded.has(info.path)
  const isSelected = selected === info.path
  const rowRef = useRef<HTMLDivElement | null>(null)
  const kids = useQuery({ ...registryKeyQuery(sourceId, info.path, origin), enabled: isOpen })
  // A search result or a keyboard move can select a key that is off screen.
  useEffect(() => {
    if (isSelected) rowRef.current?.scrollIntoView({ block: 'nearest' })
  }, [isSelected])
  const subkeys = kids.data?.subkeys ?? []
  const hasToggle = info.subkeyCount > 0
  return (
    <div className="device-tree-group">
      <div className="device-row-with-toggle">
        {ancestorIsLast.map((last, i) => (
          <span
            key={i}
            className={'device-tree-guide' + (last ? ' device-tree-guide--blank' : '')}
          />
        ))}
        {depth > 0 && (
          <span className={'device-tree-branch' + (isLast ? ' device-tree-branch--last' : '')} />
        )}
        {hasToggle ? (
          <button
            type="button"
            className="device-row-toggle"
            tabIndex={-1}
            aria-label={isOpen ? t('addedSourcesTree.collapse') : t('addedSourcesTree.expand')}
            onClick={() => props.onToggle(info.path)}
          >
            {isOpen ? '−' : '+'}
          </button>
        ) : (
          <span className="device-row-toggle device-row-toggle--empty" />
        )}
        <div
          ref={rowRef}
          className={'device-row' + (isSelected ? ' device-row--active' : '')}
          data-path={info.path}
          data-depth={depth}
          data-open={isOpen ? '1' : '0'}
          data-expandable={hasToggle ? '1' : '0'}
          onClick={() => props.onSelect(info.path)}
          onDoubleClick={hasToggle ? () => props.onToggle(info.path) : undefined}
        >
          <span className="device-row-kind" aria-hidden="true">
            <FsIcon kind="folder" />
          </span>
          <span className="device-row-name">{info.name}</span>
        </div>
      </div>
      {isOpen &&
        subkeys.map((child, i) => (
          <KeyNode
            key={child.path}
            {...props}
            info={child}
            depth={depth + 1}
            ancestorIsLast={[...ancestorIsLast, isLast]}
            isLast={i === subkeys.length - 1 && !kids.data?.moreSubkeys}
          />
        ))}
      {isOpen && kids.isLoading && (
        <div className="device-row-with-toggle">
          {[...ancestorIsLast, isLast].map((last, i) => (
            <span
              key={i}
              className={'device-tree-guide' + (last ? ' device-tree-guide--blank' : '')}
            />
          ))}
          <span className="device-tree-guide device-tree-guide--blank" />
          <div className="device-list-status">{t('common.loading')}</div>
        </div>
      )}
      {isOpen && !!kids.data?.moreSubkeys && (
        <div className="device-row-with-toggle">
          {[...ancestorIsLast, isLast].map((last, i) => (
            <span
              key={i}
              className={'device-tree-guide' + (last ? ' device-tree-guide--blank' : '')}
            />
          ))}
          <span className="device-tree-guide device-tree-guide--blank" />
          <div className="device-list-status">
            {t('registryView.moreSubkeys', { count: kids.data.moreSubkeys })}
          </div>
        </div>
      )}
    </div>
  )
}

// Offset, bytes in hexadecimal and their ASCII, sixteen to a line -- the
// bytes of a value as a binary editor shows them (read only).
function hexLines(hex: string): string {
  const lines: string[] = []
  const bytes: number[] = []
  for (let i = 0; i + 1 < hex.length; i += 2) bytes.push(parseInt(hex.slice(i, i + 2), 16))
  for (let at = 0; at < bytes.length; at += 16) {
    const row = bytes.slice(at, at + 16)
    const h = row.map((b) => b.toString(16).padStart(2, '0')).join(' ')
    const a = row.map((b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.')).join('')
    lines.push(`${at.toString(16).padStart(8, '0')}  ${h.padEnd(47, ' ')}  ${a}`)
  }
  return lines.join('\n')
}

function ValueDetailPane({ detail }: { detail: RegistryValueDetail }) {
  const { t } = useTranslation()
  return (
    <div className="regview-detail-body">
      <div className="regview-detail-head">
        <strong>{detail.name === '' ? t('registryView.default') : detail.name}</strong>
        {' · '}
        {detail.kind}
        {' · '}
        {t('registryView.bytes', { count: detail.size })}
      </div>
      {detail.readings.length > 0 && (
        <table className="regview-readings">
          <tbody>
            {detail.readings.map(([label, text], i) => (
              <tr key={i}>
                <th>{label}</th>
                <td>{text}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {detail.size > 0 && <pre className="regview-hex">{hexLines(detail.hex)}</pre>}
      {detail.truncated && (
        <p className="modal-note">{t('registryView.truncated', { shown: detail.hex.length / 2 })}</p>
      )}
    </div>
  )
}

// A hive of the file viewer, laid out like Regedit but read only: the tree of
// keys at the left, the values of the selected key at the right, the selected
// value's bytes and readings under them, and a search of key names, value
// names and data.
export function RegistryBrowser({
  sourceId,
  name,
  volume,
  content,
}: {
  sourceId: number
  name: string
  volume?: { sourceId: number; path: string; address: string | null }
  content: RegistryContent
}) {
  const { t } = useTranslation()
  // Where the hive is: its transaction logs are read beside it.
  const origin: RegistryOrigin = {
    name,
    volumeSourceId: volume?.sourceId ?? null,
    volumePath: volume?.path ?? null,
  }
  const [selected, setSelected] = useState('')
  const [expanded, setExpanded] = useState<Set<string>>(new Set(['']))
  // The value selected in the list (`''` is the default value).
  const [valueName, setValueName] = useState<string | null>(null)
  const [treeWidth, setTreeWidth] = useState(loadWidth)
  const [pane, setPane] = useState<'detail' | 'results'>('detail')
  const [needle, setNeedle] = useState('')
  const [inKeys, setInKeys] = useState(true)
  const [inValues, setInValues] = useState(true)
  const [inData, setInData] = useState(true)
  const [finding, setFinding] = useState(false)
  const [found, setFound] = useState<RegistryFindResult | null>(null)
  const [findError, setFindError] = useState<string | null>(null)
  const treeRef = useRef<HTMLDivElement | null>(null)
  // Another hive: back to its root.
  useEffect(() => {
    setSelected('')
    setExpanded(new Set(['']))
    setValueName(null)
    setFound(null)
    setPane('detail')
  }, [sourceId])

  const listing = useQuery(registryKeyQuery(sourceId, selected, origin))
  const detail = useQuery({
    ...registryValueQuery(sourceId, selected, valueName ?? '', origin),
    enabled: valueName !== null,
  })
  const toggle = (path: string) =>
    setExpanded((prev) => {
      const next = new Set(prev)
      if (next.has(path)) next.delete(path)
      else next.add(path)
      return next
    })
  const select = (path: string) => {
    setSelected(path)
    setValueName(null)
  }
  // Opens the way to a key (and a value of it) and selects it.
  const reveal = (path: string, value: string | null) => {
    setExpanded((prev) => new Set([...prev, ...prefixesOf(path).slice(0, -1)]))
    setSelected(path)
    setValueName(value)
    setPane('detail')
  }
  async function runFind() {
    if (needle.trim() === '' || (!inKeys && !inValues && !inData)) return
    setFinding(true)
    setFindError(null)
    try {
      setFound(
        await registryFind(sourceId, selected, needle, inKeys, inValues, inData, origin),
      )
      setPane('results')
    } catch (e) {
      setFindError(String(e))
    } finally {
      setFinding(false)
    }
  }

  // Keys move the selection through the rows the tree shows (Up/Down, Home/End;
  // Right opens a key or enters it, Left closes it or goes to its parent).
  function onTreeKey(e: ReactKeyboardEvent<HTMLDivElement>) {
    if (e.altKey || e.ctrlKey || e.metaKey) return
    const rows = Array.from(treeRef.current?.querySelectorAll<HTMLElement>('.device-row[data-path]') ?? [])
    const at = rows.findIndex((r) => r.dataset.path === selected)
    const go = (i: number) => {
      const row = rows[Math.min(rows.length - 1, Math.max(0, i))]
      if (row) select(row.dataset.path ?? '')
    }
    const row = rows[at]
    switch (e.key) {
      case 'ArrowDown':
        go(at + 1)
        break
      case 'ArrowUp':
        go(at - 1)
        break
      case 'Home':
        go(0)
        break
      case 'End':
        go(rows.length - 1)
        break
      case 'PageDown':
        go(at + 15)
        break
      case 'PageUp':
        go(at - 15)
        break
      case 'ArrowRight':
        if (row?.dataset.expandable === '1') {
          if (row.dataset.open === '0') toggle(selected)
          else go(at + 1)
        }
        break
      case 'ArrowLeft':
        if (row?.dataset.open === '1') {
          toggle(selected)
        } else if (row) {
          const depth = Number(row.dataset.depth)
          for (let i = at - 1; i >= 0; i--) {
            if (Number(rows[i].dataset.depth) < depth) {
              go(i)
              break
            }
          }
        }
        break
      default:
        return
    }
    e.preventDefault()
  }

  // Drag of the bar between the tree and the rest.
  const startDrag = (e: ReactPointerEvent<HTMLDivElement>) => {
    e.preventDefault()
    const startX = e.clientX
    const startW = treeWidth
    const move = (ev: PointerEvent) =>
      setTreeWidth(Math.max(MIN_TREE, Math.min(900, startW + ev.clientX - startX)))
    const up = (ev: PointerEvent) => {
      window.removeEventListener('pointermove', move)
      window.removeEventListener('pointerup', up)
      try {
        localStorage.setItem(
          WIDTH_KEY,
          String(Math.max(MIN_TREE, Math.min(900, startW + ev.clientX - startX))),
        )
      } catch {
        // Not kept.
      }
    }
    window.addEventListener('pointermove', move)
    window.addEventListener('pointerup', up)
  }

  const shownPath = content.root.name + (selected ? `\\${selected}` : '')
  const copyPath = () => {
    try {
      void navigator.clipboard.writeText(shownPath)
    } catch {
      // No clipboard: nothing.
    }
  }
  const key = listing.data?.key
  const hitLabel = (h: RegistryFindHit) => t(`registryView.hit.${h.matched}`)

  return (
    <div className="regview">
      <div className="regview-bar">
        <span className="regview-hive" title={content.hiveName}>
          {content.hiveName || content.root.name}
        </span>
        <span className="regview-meta">
          {t('registryView.lastWritten')} {content.lastWritten ?? '—'} UTC · {t('registryView.version')}{' '}
          {content.version}
        </span>
        {content.dirty && (
          <span className="regview-dirty">
            {content.logsApplied > 0
              ? t('registryView.dirtyApplied', { count: content.logsApplied })
              : t('registryView.dirty')}
          </span>
        )}
      </div>
      <div className="regview-bar regview-find">
        <input
          type="text"
          value={needle}
          placeholder={t('registryView.findPlaceholder')}
          onChange={(e) => setNeedle(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && void runFind()}
        />
        <label>
          <input type="checkbox" checked={inKeys} onChange={(e) => setInKeys(e.target.checked)} />{' '}
          {t('registryView.inKeys')}
        </label>
        <label>
          <input type="checkbox" checked={inValues} onChange={(e) => setInValues(e.target.checked)} />{' '}
          {t('registryView.inValues')}
        </label>
        <label>
          <input type="checkbox" checked={inData} onChange={(e) => setInData(e.target.checked)} />{' '}
          {t('registryView.inData')}
        </label>
        <button
          type="button"
          disabled={finding || needle.trim() === '' || (!inKeys && !inValues && !inData)}
          title={t('registryView.findHint', { path: shownPath })}
          onClick={() => void runFind()}
        >
          {finding ? t('registryView.finding') : t('registryView.find')}
        </button>
        {findError && <span className="regview-dirty">{findError}</span>}
      </div>
      <div className="regview-main">
        <div
          className="regview-tree"
          style={{ width: treeWidth }}
          ref={treeRef}
          tabIndex={0}
          onKeyDown={onTreeKey}
          aria-label={t('registryView.tree')}
        >
          <div className="device-list">
            <KeyNode
              sourceId={sourceId}
              origin={origin}
              info={content.root}
              depth={0}
              ancestorIsLast={[]}
              isLast
              expanded={expanded}
              selected={selected}
              onToggle={toggle}
              onSelect={select}
            />
          </div>
        </div>
        <div
          className="regview-splitter"
          role="separator"
          aria-orientation="vertical"
          onPointerDown={startDrag}
        />
        <div className="regview-right">
          <div className="regview-values partition-table-scroll">
            {listing.isLoading && <p className="modal-note">{t('common.loading')}</p>}
            {listing.data === null && <p className="modal-note">{t('registryView.notFound')}</p>}
            {listing.data && (
              <table className="directory-browser-table regview-table">
                <thead>
                  <tr>
                    <th className="regview-col-name">{t('registryView.name')}</th>
                    <th className="regview-col-type">{t('registryView.type')}</th>
                    <th>{t('registryView.data')}</th>
                  </tr>
                </thead>
                <tbody>
                  {listing.data.values.map((v) => (
                    <tr
                      key={v.name}
                      className={
                        'directory-browser-row' +
                        (valueName === v.name ? ' directory-browser-row--selected' : '')
                      }
                      ref={(el) => {
                        if (el && valueName === v.name) el.scrollIntoView({ block: 'nearest' })
                      }}
                      onClick={() => {
                        setValueName(v.name)
                        setPane('detail')
                      }}
                    >
                      <td className="regview-col-name" title={v.name}>
                        {v.name === '' ? <em>{t('registryView.default')}</em> : v.name}
                      </td>
                      <td className="regview-col-type">{v.kind}</td>
                      <td title={v.preview}>{v.preview}</td>
                    </tr>
                  ))}
                  {listing.data.values.length === 0 && (
                    <tr>
                      <td colSpan={3} className="regview-empty">
                        {t('registryView.noValues')}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            )}
            {!!listing.data?.moreValues && (
              <p className="modal-note">
                {t('registryView.moreValues', { count: listing.data.moreValues })}
              </p>
            )}
          </div>
          <div className="regview-lower">
            <div className="regview-tabs" role="tablist">
              <button
                type="button"
                role="tab"
                aria-selected={pane === 'detail'}
                className={'fs-recursive-toggle' + (pane === 'detail' ? ' fs-recursive-toggle--on' : '')}
                onClick={() => setPane('detail')}
              >
                {t('registryView.detail')}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={pane === 'results'}
                disabled={found === null}
                className={'fs-recursive-toggle' + (pane === 'results' ? ' fs-recursive-toggle--on' : '')}
                onClick={() => setPane('results')}
              >
                {t('registryView.results', { count: found?.hits.length ?? 0 })}
              </button>
            </div>
            <div className="regview-lower-body partition-table-scroll">
              {pane === 'detail' &&
                (detail.data ? (
                  <ValueDetailPane detail={detail.data} />
                ) : (
                  <p className="modal-note">
                    {valueName !== null && detail.isLoading
                      ? t('common.loading')
                      : t('registryView.noSelection')}
                  </p>
                ))}
              {pane === 'results' && found && (
                <>
                  {found.hits.length === 0 && (
                    <p className="modal-note">{t('registryView.noHits')}</p>
                  )}
                  {found.partial && (
                    <p className="modal-note">{t('registryView.partial', { count: found.visited })}</p>
                  )}
                  <table className="directory-browser-table regview-table">
                    <tbody>
                      {found.hits.map((h, i) => (
                        <tr
                          key={i}
                          className="directory-browser-row"
                          onClick={() => reveal(h.path, h.value)}
                        >
                          <td className="regview-col-type">{hitLabel(h)}</td>
                          <td title={h.path}>
                            {content.root.name}
                            {h.path ? `\\${h.path}` : ''}
                          </td>
                          <td>{h.value === null ? '' : h.value === '' ? t('registryView.default') : h.value}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </>
              )}
            </div>
          </div>
        </div>
      </div>
      <div className="regview-status">
        <span className="regview-path" title={shownPath}>
          {shownPath}
        </span>
        <span className="regview-key-meta">
          {key
            ? `${t('registryView.lastWritten')} ${key.lastWritten ?? '—'} UTC · ${t('registryView.subkeys', { count: key.subkeyCount })} · ${t('registryView.values', { count: key.valueCount })}`
            : ''}
        </span>
        <button type="button" onClick={copyPath}>
          {t('registryView.copyPath')}
        </button>
      </div>
    </div>
  )
}
