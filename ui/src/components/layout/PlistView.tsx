import { useMemo, useState } from 'react'
import type { TFunction } from 'i18next'
import { useTranslation } from 'react-i18next'
import type { PlistNode, ViewerContent } from '../../types/bindings'
import { formatBytes } from '../../utils/format'

type PlistContent = Extract<ViewerContent, { kind: 'plist' }>

// Levels opened at first, and rows opened by "expand all" at most.
const OPEN_LEVELS = 2
const MAX_OPEN_ALL = 4000

// A property list as a tree: keys, typed values decoded (dates, notes on
// numbers), data opened in place (a nested list, an archive, a bookmark).
export function PlistView({ content }: { content: PlistContent }) {
  const { t } = useTranslation()
  const [filter, setFilter] = useState('')
  const [interpret, setInterpret] = useState(true)
  // Paths of the nodes opened or closed by hand; the rest follows the depth.
  const [opened, setOpened] = useState<Map<string, boolean>>(new Map())
  const query = filter.trim().toLowerCase()
  const matches = useMemo(() => (query ? findMatches(content.root, query) : null), [content.root, query])

  const openAll = () => {
    const next = new Map<string, boolean>()
    let budget = MAX_OPEN_ALL
    const walk = (n: PlistNode, path: string) => {
      if (budget <= 0) return
      for (const [key, child] of children(n)) {
        const p = `${path}/${key}`
        if (hasChildren(child)) {
          next.set(p, true)
          budget -= 1
          walk(child, p)
        }
      }
    }
    walk(content.root, '')
    next.set('', true)
    setOpened(next)
  }

  return (
    <div className="plist-view">
      <div className="plist-bar">
        <span className="plist-format">
          {t(content.format === 'binary' ? 'viewer.plist.binary' : 'viewer.plist.xml')}
          {content.archived ? ` · ${t('viewer.plist.archived')}` : ''}
        </span>
        <button type="button" onClick={openAll}>
          {t('viewer.plist.expandAll')}
        </button>
        <button type="button" onClick={() => setOpened(new Map([['', true]]))}>
          {t('viewer.plist.collapseAll')}
        </button>
        <label>
          <input type="checkbox" checked={interpret} onChange={(e) => setInterpret(e.target.checked)} />{' '}
          {t('viewer.plist.interpret')}
        </label>
        <input
          type="search"
          className="plist-filter"
          value={filter}
          placeholder={t('viewer.plist.filter')}
          onChange={(e) => setFilter(e.target.value)}
        />
        {matches && <span className="plist-count">{t('viewer.plist.matches', { count: matches.size })}</span>}
      </div>
      <div className="plist-tree" role="tree">
        <Row
          name={null}
          node={content.root}
          path=""
          depth={0}
          opened={opened}
          setOpened={setOpened}
          interpret={interpret}
          matches={matches}
        />
      </div>
    </div>
  )
}

// The (key, child) pairs of a node; an array's keys are its indexes.
function children(n: PlistNode): [string, PlistNode][] {
  switch (n.t) {
    case 'dict':
      return n.entries
    case 'array':
      return n.items.map((c, i): [string, PlistNode] => [String(i), c])
    case 'data':
      return n.decoded ? [['⟶', n.decoded]] : []
    default:
      return []
  }
}

function hasChildren(n: PlistNode): boolean {
  return children(n).length > 0
}

// The paths of the nodes a search matches (their key or their value), with
// every node above them, so they are opened and shown.
function findMatches(root: PlistNode, q: string): Set<string> {
  const found = new Set<string>()
  const walk = (n: PlistNode, path: string, key: string | null): boolean => {
    let hit = key != null && key.toLowerCase().includes(q)
    if (!hit) hit = scalarText(n).toLowerCase().includes(q)
    for (const [k, c] of children(n)) {
      if (walk(c, `${path}/${k}`, k)) hit = true
    }
    if (hit) found.add(path)
    return hit
  }
  walk(root, '', null)
  return found
}

function scalarText(n: PlistNode): string {
  switch (n.t) {
    case 'str':
    case 'int':
    case 'real':
    case 'date':
      return n.v + (('note' in n && n.note) || '')
    case 'bool':
      return String(n.v)
    case 'data':
      return (n.text ?? '') + (n.what ?? '')
    case 'uid':
      return String(n.v)
    default:
      return ''
  }
}

interface RowProps {
  name: string | null
  node: PlistNode
  path: string
  depth: number
  opened: Map<string, boolean>
  setOpened: (m: Map<string, boolean>) => void
  interpret: boolean
  matches: Set<string> | null
}

function Row({ name, node, path, depth, opened, setOpened, interpret, matches }: RowProps) {
  const { t } = useTranslation()
  const kids = children(node)
  const expandable = kids.length > 0
  const manual = opened.get(path)
  const open = matches ? matches.has(path) && (manual ?? true) : (manual ?? depth < OPEN_LEVELS)
  const toggle = () => {
    const next = new Map(opened)
    next.set(path, !open)
    setOpened(next)
  }
  return (
    <>
      <div className="plist-row" style={{ paddingLeft: depth * 16 }} role="treeitem" aria-expanded={expandable ? open : undefined}>
        <span className="plist-twisty" onClick={expandable ? toggle : undefined}>
          {expandable ? (open ? '▾' : '▸') : ''}
        </span>
        {name != null && <span className="plist-key">{name}</span>}
        <Value node={node} interpret={interpret} t={t} />
      </div>
      {open &&
        kids.map(([k, c]) => {
          const p = `${path}/${k}`
          if (matches && !matches.has(p)) return null
          return (
            <Row
              key={k}
              name={k}
              node={c}
              path={p}
              depth={depth + 1}
              opened={opened}
              setOpened={setOpened}
              interpret={interpret}
              matches={matches}
            />
          )
        })}
    </>
  )
}

function Value({
  node,
  interpret,
  t,
}: {
  node: PlistNode
  interpret: boolean
  t: TFunction
}) {
  switch (node.t) {
    case 'dict':
      return (
        <span className="plist-type">
          {node.class ? `${node.class} ` : ''}
          {`{${node.entries.length}}`}
        </span>
      )
    case 'array':
      return (
        <span className="plist-type">
          {node.class ? `${node.class} ` : ''}
          {`[${node.items.length}]`}
        </span>
      )
    case 'str':
      return (
        <span>
          <span className="plist-string">{node.v}</span>
          {interpret && node.note && <span className="plist-note"> ({node.note})</span>}
        </span>
      )
    case 'int':
    case 'real':
      return (
        <span>
          <span className="plist-number">{node.v}</span>
          {interpret && node.note && <span className="plist-note"> ({node.note})</span>}
        </span>
      )
    case 'bool':
      return <span className="plist-keyword">{node.v ? t('viewer.plist.true') : t('viewer.plist.false')}</span>
    case 'date':
      return <span className="plist-date">{node.v}</span>
    case 'uid':
      return <span className="plist-type">UID {node.v}</span>
    case 'null':
      return <span className="plist-note">{node.note ?? t('viewer.plist.null')}</span>
    case 'data':
      return (
        <span>
          <span className="plist-type">
            {t('viewer.plist.data', { size: formatBytes(node.len) })}
            {interpret && node.what ? ` · ${node.what}` : ''}
          </span>{' '}
          {interpret && node.text != null ? (
            <span className="plist-string">{node.text}</span>
          ) : (
            <span className="plist-hex">{node.hex}</span>
          )}
        </span>
      )
  }
}
