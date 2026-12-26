import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import i18n from '../../i18n'
import {
  cancelJob,
  deleteRawSearch,
  deleteTextSearch,
  listRawSearches,
  listTextSearches,
} from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import type { RawSearch, TextSearch } from '../../types/bindings'
import { groupRawSearches, rawSearchLabel } from '../../utils/rawSearch'
import { FsIcon } from '../icons/FsIcon'
import { ConfirmDeleteModal } from './ConfirmDeleteModal'
import { ContextMenu } from './ContextMenu'
import { NodeTree, type TreeNodeSpec } from './NodeTree'

interface SearchTreePanelProps {
  onRawSelected: (searchId: number) => void
  onTextSelected: (searchId: number, termId: number) => void
}

// The "Recherche" tab: the case's raw searches ("Recherche simple"), the
// latest first, each with its hit count (or its progress while it runs) --
// kept until deleted (right click, confirmed) -- then the advanced searches,
// each with its terms.
export function SearchTreePanel({ onRawSelected, onTextSelected }: SearchTreePanelProps) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const currentCase = useAppStore((s) => s.currentCase)
  const view = useAppStore((s) => s.activeSearchView)
  const progress = useAppStore((s) => s.rawSearchProgress)
  // An advanced search being written: the newest one still "running".
  const textRunning = useAppStore(
    (s) => s.treatmentJob?.kind === 'textSearch' && !s.treatmentJob.finished,
  )
  const [menu, setMenu] = useState<{
    x: number
    y: number
    raw?: RawSearch
    text?: TextSearch
  } | null>(null)
  // The search awaiting delete confirmation.
  const [pendingDelete, setPendingDelete] = useState<{ raw?: RawSearch; text?: TextSearch } | null>(
    null,
  )
  const { data: textSearches } = useQuery({
    queryKey: ['textSearches'],
    queryFn: listTextSearches,
    enabled: currentCase != null,
    refetchOnMount: 'always',
  })
  const { data: searches } = useQuery({
    queryKey: ['rawSearches'],
    queryFn: listRawSearches,
    enabled: currentCase != null,
    refetchOnMount: 'always',
  })

  const count = (s: RawSearch) => {
    const running = progress[s.id]
    if (running) {
      const pct = running.total > 0 ? Math.floor((running.done * 100) / running.total) : 0
      return running.phase === 'files'
        ? t('searchTree.placing')
        : t('searchTree.running', { pct, hits: running.hits.toLocaleString(i18n.language) })
    }
    switch (s.state) {
      case 'capped':
        return `(${s.hits}+)`
      case 'cancelled':
        return t('searchTree.cancelled', { count: s.hits })
      case 'failed':
        return t('searchTree.failed')
      case 'running':
        return t('searchTree.interrupted')
      default:
        return `(${s.hits})`
    }
  }

  const roots: TreeNodeSpec[] = [
    {
      id: 'raw',
      heading: true,
      icon: <FsIcon kind="search" />,
      content: t('searchTree.raw'),
      emptyNote: t('searchTree.noRaw'),
      // One node per term once it was searched more than once, its searches below.
      children: groupRawSearches(searches ?? []).map((group): TreeNodeSpec => {
        const node = (s: RawSearch, label: React.ReactNode): TreeNodeSpec => ({
          id: `raw:${s.id}`,
          content: (
            <span title={s.sources}>
              {label} <span className="fs-children-count">{count(s)}</span>
            </span>
          ),
          active: view?.kind === 'raw' && view.searchId === s.id,
          onSelect: () => onRawSelected(s.id),
          // Stopped while it runs, deleted once it has ended.
          onContextMenu: (e) => setMenu({ x: e.clientX, y: e.clientY, raw: s }),
        })
        if (group.length === 1) return node(group[0], rawSearchLabel(group[0]))
        const newest = group[0]
        return {
          id: `rawterm:${newest.kind}:${newest.query.toLowerCase()}`,
          content: (
            <>
              {rawSearchLabel(newest)}{' '}
              <span className="fs-children-count">
                {t('searchTree.searchCount', { count: group.length })}
              </span>
            </>
          ),
          onSelect: () => onRawSelected(newest.id),
          children: group.map((s) => node(s, `${s.createdOn.slice(0, 16)} — ${s.sources}`)),
        }
      }),
    },
    {
      id: 'text',
      heading: true,
      icon: <FsIcon kind="search" />,
      content: t('searchTree.text'),
      emptyNote: t('searchTree.noText'),
      children: (textSearches ?? []).map((s, i) => {
        const live = textRunning && i === 0 && s.state === 'running'
        return {
          id: `text:${s.id}`,
          content: (
            <span title={s.sources}>
              {s.terms.map((term) => `« ${term.term} »`).join(', ')}{' '}
              <span className="fs-children-count">
                {live
                  ? t('searchTree.inProgress')
                  : s.state === 'running'
                    ? t('searchTree.interrupted')
                    : s.state === 'cancelled'
                      ? t('searchTree.cancelledShort')
                      : s.state === 'failed'
                        ? t('searchTree.failed')
                        : ''}
              </span>
            </span>
          ),
          onSelect: () => s.terms[0] && onTextSelected(s.id, s.terms[0].id),
          // Deleted once it has ended (it is written while it runs).
          onContextMenu: live
            ? undefined
            : (e) => setMenu({ x: e.clientX, y: e.clientY, text: s }),
          children: s.terms.map((term) => ({
            id: `term:${term.id}`,
            content: (
              <>
                {term.term} <span className="fs-children-count">({term.items})</span>
              </>
            ),
            active: view?.kind === 'text' && view.termId === term.id,
            onSelect: () => onTextSelected(s.id, term.id),
            // The whole search goes: a term is not deleted on its own.
            onContextMenu: live
              ? undefined
              : (e) => setMenu({ x: e.clientX, y: e.clientY, text: s }),
          })),
        }
      }),
    },
  ]

  return (
    <>
      <NodeTree roots={roots} />
      {menu && (
        <ContextMenu
          x={menu.x}
          y={menu.y}
          onClose={() => setMenu(null)}
          items={
            menu.raw && progress[menu.raw.id]
              ? [
                  {
                    label: t('searchTree.stop'),
                    onSelect: () => void cancelJob(progress[menu.raw!.id].jobId).catch(() => {}),
                  },
                ]
              : [
                  {
                    label: t('searchTree.delete'),
                    danger: true,
                    onSelect: () => setPendingDelete({ raw: menu.raw, text: menu.text }),
                  },
                ]
          }
        />
      )}
      {pendingDelete && (
        <ConfirmDeleteModal
          heading={t('searchTree.deleteHeading')}
          message={t('searchTree.deleteMessage', {
            name: pendingDelete.raw
              ? rawSearchLabel(pendingDelete.raw)
              : pendingDelete.text!.terms.map((term) => `« ${term.term} »`).join(', '),
          })}
          warning={t('searchTree.deleteWarning')}
          confirmLabel={t('searchTree.deleteConfirm')}
          onCancel={() => setPendingDelete(null)}
          onConfirm={async () => {
            const { raw, text } = pendingDelete
            // A failure is shown in the window (`ConfirmDeleteModal`).
            await (raw ? deleteRawSearch(raw.id) : deleteTextSearch(text!.id))
            setPendingDelete(null)
            const { activeSearchView, setActiveSearchView } = useAppStore.getState()
            if (
              activeSearchView?.searchId === (raw ?? text)!.id &&
              activeSearchView.kind === (raw ? 'raw' : 'text')
            ) {
              setActiveSearchView(null)
            }
            await queryClient.invalidateQueries({ queryKey: [raw ? 'rawSearches' : 'textSearches'] })
            // Its tagged results leave the tag view.
            await queryClient.invalidateQueries({ queryKey: ['taggedItems'] })
          }}
        />
      )}
    </>
  )
}
