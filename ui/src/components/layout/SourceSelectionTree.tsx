import { Fragment, useMemo, useState, type ReactNode } from 'react'
import type { TFunction } from 'i18next'
import { useTranslation } from 'react-i18next'
import { useAppStore } from '../../store/useAppStore'
import {
  groupRootsByHost,
  nodeDisplayName,
  nodeRowId,
  unavailableNodeIds,
  type AddedSourceNode,
} from '../../utils/addedSources'
import { sourceGroupId, splitSourceGroups } from '../../utils/sourceGroups'

interface SourceSelectionTreeProps {
  // Case row id -> file count, for every source the treatment can run on.
  treatable: Map<number, number>
  // Selected case row ids (selectable sources only).
  selected: Set<number>
  onChange: (selected: Set<number>) => void
  // What the third column says of a source's value in `treatable` (its
  // file count by default).
  describe?: (value: number) => string
  // Case row id -> files the treatment already has a result for, shown
  // after the count (they are skipped unless recomputed).
  done?: Map<number, number>
  // The third column's header (the files column's by default).
  valueHeading?: string
}

interface Row {
  key: string
  label: string
  // The case source this row is, if it's a selectable one's own row.
  rowId: number | null
  files: number | null
  // Why this source can't be selected, when it's treatable but can't be.
  blocked: string | null
  children: Row[]
  // A row of snapshots or phone backups (as in the Sources tree): folded
  // until the examiner opens it; its box selects every source under it.
  collapsedByDefault?: boolean
}

// Why a treatable source can't be selected from here, if it can't.
function blockReason(
  node: AddedSourceNode,
  unavailable: Set<string>,
  t: TFunction,
): string | null {
  if (unavailable.has(node.id)) return t('treatmentSources.unavailable')
  if (node.kind === 'device' && !node.sourceInfo) return t('treatmentSources.openFirst')
  return null
}

// The sources a treatment can run on, as a tree table with the same
// hierarchy as the case's Sources tree (host › image/disk › partition/volume
// ...). Only branches holding at least one treatable source are shown --
// their other nodes stay visible for the structure, with no checkbox of
// their own beyond what their descendants make them. Checking a row selects
// every selectable source under it (itself included), unchecking clears
// them; a row with only part of them selected is indeterminate. A treatable
// source that can't be selected (unavailable, not openable) is shown with a
// disabled checkbox and why. Shared by every treatment window.
export function SourceSelectionTree({
  treatable,
  selected,
  onChange,
  describe,
  done,
  valueHeading,
}: SourceSelectionTreeProps) {
  const { t } = useTranslation()
  const addedSources = useAppStore((s) => s.addedSources)
  const hosts = useAppStore((s) => s.hosts)
  const unavailableRowIds = useAppStore((s) => s.unavailableRowIds)
  // The rows whose state is the opposite of their default (open, or folded for
  // the groups of snapshots and backups).
  const [toggled, setToggled] = useState<Set<string>>(new Set())

  const rows = useMemo(() => {
    const unavailable = unavailableNodeIds(addedSources, unavailableRowIds)
    const seen = new Set<number>()
    const build = (node: AddedSourceNode): Row | null => {
      // Snapshots and phone backups, once there are several, sit under a row
      // each, like in the Sources tree.
      const { plain, groups } = splitSourceGroups(node.children)
      const children = plain.map(build).filter((r): r is Row => r !== null)
      for (const group of groups) {
        const rows = group.nodes.map(build).filter((r): r is Row => r !== null)
        if (rows.length === 0) continue
        children.push({
          key: sourceGroupId(node.id, group.kind),
          label: t(
            group.kind === 'snapshots'
              ? 'addedSourcesTree.groupSnapshots'
              : 'addedSourcesTree.groupBackups',
            { count: rows.length },
          ),
          rowId: null,
          files: null,
          blocked: null,
          children: rows,
          collapsedByDefault: true,
        })
      }
      const rowId = nodeRowId(node)
      const files = rowId != null ? treatable.get(rowId) : undefined
      if (files === undefined && children.length === 0) return null
      if (rowId != null && files !== undefined) seen.add(rowId)
      return {
        key: node.id,
        label: nodeDisplayName(node),
        rowId: files !== undefined ? rowId : null,
        files: files ?? null,
        blocked: files !== undefined ? blockReason(node, unavailable, t) : null,
        children,
      }
    }
    const out: Row[] = []
    for (const group of groupRootsByHost(addedSources, hosts)) {
      const children = group.roots.map(build).filter((r): r is Row => r !== null)
      if (children.length > 0) {
        out.push({
          key: `host-${group.hostId}`,
          label: group.hostName,
          rowId: null,
          files: null,
          blocked: null,
          children,
        })
      }
    }
    // Treatable in the case but absent from the tree (shouldn't happen):
    // listed, not selectable, so nothing silently disappears.
    const orphans = [...treatable.entries()].filter(([id]) => !seen.has(id))
    if (orphans.length > 0) {
      out.push({
        key: 'not-in-tree',
        label: t('treatmentSources.notInTreeGroup'),
        rowId: null,
        files: null,
        blocked: null,
        children: orphans.map(([id, files]) => ({
          key: `row-${id}`,
          label: `#${id}`,
          rowId: id,
          files,
          blocked: t('treatmentSources.notInTree'),
          children: [],
        })),
      })
    }
    return out
  }, [addedSources, hosts, unavailableRowIds, treatable, t])

  // Every selectable source at or under `row`.
  const selectableUnder = (row: Row): number[] => [
    ...(row.rowId != null && !row.blocked ? [row.rowId] : []),
    ...row.children.flatMap(selectableUnder),
  ]
  const allSelectable = rows.flatMap(selectableUnder)

  function toggle(ids: number[], checked: boolean) {
    const next = new Set(selected)
    for (const id of ids) {
      if (checked) next.delete(id)
      else next.add(id)
    }
    onChange(next)
  }

  function renderRow(row: Row, depth: number): ReactNode {
    const ids = selectableUnder(row)
    const count = ids.filter((id) => selected.has(id)).length
    const checked = ids.length > 0 && count === ids.length
    const indeterminate = count > 0 && count < ids.length
    const isCollapsed = (row.collapsedByDefault ?? false) !== toggled.has(row.key)
    return (
      <Fragment key={row.key}>
        <tr
          className={
            [
              depth === 0 && 'source-selection-row--host',
              depth === 1 && 'source-selection-row--master',
              row.blocked && 'source-selection-row--blocked',
            ]
              .filter(Boolean)
              .join(' ') || undefined
          }
        >
          <td className="source-selection-check">
            <input
              type="checkbox"
              checked={checked}
              ref={(el) => {
                if (el) el.indeterminate = indeterminate
              }}
              disabled={ids.length === 0}
              aria-label={row.label}
              onChange={() => toggle(ids, checked)}
            />
          </td>
          <td>
            <span className="source-selection-name" style={{ paddingLeft: depth * 16 }}>
              {row.children.length > 0 ? (
                <button
                  type="button"
                  className="source-selection-toggle"
                  aria-label={isCollapsed ? t('addedSourcesTree.expand') : t('addedSourcesTree.collapse')}
                  onClick={() =>
                    setToggled((c) => {
                      const next = new Set(c)
                      if (next.has(row.key)) next.delete(row.key)
                      else next.add(row.key)
                      return next
                    })
                  }
                >
                  {isCollapsed ? '▸' : '▾'}
                </button>
              ) : (
                <span className="source-selection-toggle" />
              )}
              {row.label}
            </span>
          </td>
          <td className="source-selection-files">
            {row.files == null
              ? ''
              : describe
                ? describe(row.files)
                : row.files < 0
                ? t('treatmentSources.toInventory')
                : t('treatmentSources.files', { count: row.files }) +
                  (row.rowId != null && done?.get(row.rowId)
                    ? ` · ${t('treatmentSources.done', { count: done.get(row.rowId) })}`
                    : '')}
          </td>
          <td className="source-selection-state">{row.blocked ?? ''}</td>
        </tr>
        {!isCollapsed && row.children.map((child) => renderRow(child, depth + 1))}
      </Fragment>
    )
  }

  const allCount = allSelectable.filter((id) => selected.has(id)).length
  const allChecked = allSelectable.length > 0 && allCount === allSelectable.length
  return (
    <div className="partition-table-scroll source-selection">
      <table className="source-selection-table">
        <thead>
          <tr>
            <th className="source-selection-check">
              <input
                type="checkbox"
                checked={allChecked}
                ref={(el) => {
                  if (el) el.indeterminate = allCount > 0 && !allChecked
                }}
                disabled={allSelectable.length === 0}
                aria-label={t('treatmentSources.selectAll')}
                title={t('treatmentSources.selectAll')}
                onChange={() => toggle(allSelectable, allChecked)}
              />
            </th>
            <th>{t('treatmentSources.sourceColumn')}</th>
            <th>{valueHeading ?? t('treatmentSources.filesColumn')}</th>
            <th>{t('treatmentSources.stateColumn')}</th>
          </tr>
        </thead>
        <tbody>{rows.map((row) => renderRow(row, 0))}</tbody>
      </table>
    </div>
  )
}
