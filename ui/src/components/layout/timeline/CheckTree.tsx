import { useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { tickState, toggle } from '../../../utils/timeline'

export interface CheckNode<T> {
  key: string
  label: string
  // What its box stands for: its own and its children's.
  ids: T[]
  // `null`: not known yet (never shown as 0).
  count: number | null
  children?: CheckNode<T>[]
}

interface CheckTreeProps<T> {
  nodes: CheckNode<T>[]
  all: readonly T[]
  ticked: ReadonlySet<T> | null
  onChange: (ticked: Set<T> | null) => void
  // The rows open to begin with.
  openDepth?: number
}

// Boxes in three states over a tree: a parent's ticks or clears everything
// under it; « seul » leaves only that row's ticked.
export function CheckTree<T>({ nodes, all, ticked, onChange, openDepth = 0 }: CheckTreeProps<T>) {
  const { t, i18n } = useTranslation()
  const [toggled, setToggled] = useState<ReadonlySet<string>>(new Set())

  function row(node: CheckNode<T>, depth: number): ReactNode {
    const state = tickState(ticked, node.ids)
    const open = depth < openDepth !== toggled.has(node.key)
    const children = node.children ?? []
    return (
      <li key={node.key}>
        <div className="timeline-check" style={{ paddingLeft: 6 + depth * 14 }}>
          <button
            type="button"
            className="timeline-check-fold"
            style={{ visibility: children.length > 0 ? undefined : 'hidden' }}
            aria-expanded={open}
            aria-label={open ? t('addedSourcesTree.collapse') : t('addedSourcesTree.expand')}
            onClick={() =>
              setToggled((s) => {
                const next = new Set(s)
                if (!next.delete(node.key)) next.add(node.key)
                return next
              })
            }
          >
            {open ? '▾' : '▸'}
          </button>
          <label title={node.label}>
            <input
              type="checkbox"
              checked={state === 'all'}
              ref={(el) => {
                if (el) el.indeterminate = state === 'some'
              }}
              onChange={() => onChange(toggle(all, ticked, node.ids))}
            />
            <span className="timeline-check-name">{node.label}</span>
          </label>
          <button
            type="button"
            className="timeline-check-only"
            title={t('timeline.onlyHint')}
            onClick={() => onChange(new Set(node.ids))}
          >
            {t('timeline.only')}
          </button>
          <span className="timeline-check-count">
            {node.count == null ? '–' : node.count.toLocaleString(i18n.language)}
          </span>
        </div>
        {open && children.length > 0 && <ul>{children.map((c) => row(c, depth + 1))}</ul>}
      </li>
    )
  }
  return <ul className="timeline-checks">{nodes.map((n) => row(n, 0))}</ul>
}
