import { useState, type MouseEvent, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'

// One node of the tree, however it is made: what its row shows, whether it
// is the active selection, what a click does, and what hangs under it.
export interface TreeNodeSpec {
  id: string
  content: ReactNode
  icon?: ReactNode
  // A top-level heading (the same row style as the sources tree's case).
  heading?: boolean
  active?: boolean
  onSelect?: () => void
  children?: TreeNodeSpec[]
  // Shown under the node while it has no children.
  emptyNote?: string
  // A right click on its row.
  onContextMenu?: (e: MouseEvent) => void
}

// A tree drawn like `AddedSourcesTree`'s -- dotted guide and branch lines
// (`device-tree-guide`/`device-tree-branch`, the last child's branch cut
// short), a [+]/[−] toggle on every node that has children (also a double
// click on its row), selection by a click on the row. Collapse state is
// local, ephemeral UI state. Shared by the Artefacts and Recherche tabs.
export function NodeTree({ roots }: { roots: TreeNodeSpec[] }) {
  const { t } = useTranslation()
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set())
  const toggle = (id: string) =>
    setCollapsed((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })

  function renderNode(
    node: TreeNodeSpec,
    depth: number,
    ancestorIsLast: boolean[],
    isLast: boolean,
  ): ReactNode {
    const kids = node.children
    const hasToggle = kids !== undefined
    const isCollapsed = collapsed.has(node.id)
    return (
      <div key={node.id} className="device-tree-group">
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
              aria-label={isCollapsed ? t('addedSourcesTree.expand') : t('addedSourcesTree.collapse')}
              onClick={() => toggle(node.id)}
            >
              {isCollapsed ? '+' : '−'}
            </button>
          ) : (
            <span className="device-row-toggle device-row-toggle--empty" />
          )}
          <div
            className={
              'device-row' +
              (node.heading ? ' device-row--case-root' : '') +
              (node.active ? ' device-row--active' : '')
            }
            onClick={node.onSelect}
            onContextMenu={
              node.onContextMenu
                ? (e) => {
                    e.preventDefault()
                    node.onContextMenu!(e)
                  }
                : undefined
            }
            onDoubleClick={hasToggle ? () => toggle(node.id) : undefined}
          >
            {node.icon && (
              <span className="device-row-kind" aria-hidden="true">
                {node.icon}
              </span>
            )}
            <span className="device-row-name">{node.content}</span>
          </div>
        </div>
        {hasToggle && !isCollapsed && (
          kids.length === 0 ? (
            node.emptyNote && (
              <div className="device-row-with-toggle">
                {[...ancestorIsLast, isLast].map((last, i) => (
                  <span
                    key={i}
                    className={'device-tree-guide' + (last ? ' device-tree-guide--blank' : '')}
                  />
                ))}
                <span className="device-tree-guide device-tree-guide--blank" />
                <div className="device-list-status">{node.emptyNote}</div>
              </div>
            )
          ) : (
            kids.map((child, i) =>
              renderNode(child, depth + 1, [...ancestorIsLast, isLast], i === kids.length - 1),
            )
          )
        )}
      </div>
    )
  }

  return (
    <div className="device-list">
      {roots.map((root, i) => renderNode(root, 0, [], i === roots.length - 1))}
    </div>
  )
}
