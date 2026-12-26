import { Fragment, useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { listCarvingTypes, type CarvingType } from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import { carvableSizes } from '../../utils/addedSources'
import { formatBytes } from '../../utils/format'
import { fileTypeCategoryLabel } from '../../utils/fileType'
import { SourceSelectionTree } from './SourceSelectionTree'

export interface CarvingRun {
  // Case row ids of the volumes, in the order they are run.
  rowIds: number[]
  // The kinds of file looked for; null: all of them.
  types: string[] | null
}

interface CarvingModalProps {
  // The case row of the source selected in the tree, ticked at the start.
  initialRowId: number | null
  onStart: (run: CarvingRun) => void
  onClose: () => void
}

// "Récupérer des fichiers (carving)…": which disks, partitions and volumes to
// run on (the tree every treatment window shows) and which types of files to
// look for. "Lancer" closes it: the progress is `CarvingProgressModal`'s.
export function CarvingModal({ initialRowId, onStart, onClose }: CarvingModalProps) {
  const { t } = useTranslation()
  const addedSources = useAppStore((s) => s.addedSources)
  const sizes = useMemo(() => carvableSizes(addedSources), [addedSources])
  const [selected, setSelected] = useState<Set<number>>(
    () => new Set(initialRowId != null && sizes.has(initialRowId) ? [initialRowId] : []),
  )
  const { data, error } = useQuery({
    queryKey: ['carvingTypes'],
    queryFn: listCarvingTypes,
    staleTime: Infinity,
  })
  const types = useMemo(() => data ?? [], [data])
  // Every type, until the examiner unticks some; the categories are the file
  // browser's, folded at first.
  const [unticked, setUnticked] = useState<Set<string>>(new Set())
  const [expanded, setExpanded] = useState<Set<string>>(new Set())
  const groups = useMemo(() => {
    const by = new Map<string, CarvingType[]>()
    for (const type of types) by.set(type.category, [...(by.get(type.category) ?? []), type])
    return [...by.entries()]
      .map(([category, list]) => ({
        category,
        label: fileTypeCategoryLabel(category),
        list: [...list].sort((a, b) => a.label.localeCompare(b.label, undefined, { sensitivity: 'base' })),
      }))
      .sort((a, b) => a.label.localeCompare(b.label, undefined, { sensitivity: 'base' }))
  }, [types])
  const ticked = types.filter((x) => !unticked.has(x.kind))
  const set = (kinds: string[], on: boolean) =>
    setUnticked((prev) => {
      const next = new Set(prev)
      for (const k of kinds) {
        if (on) next.delete(k)
        else next.add(k)
      }
      return next
    })
  const box = (kinds: string[], label: string) => {
    const n = kinds.filter((k) => !unticked.has(k)).length
    return (
      <input
        type="checkbox"
        aria-label={label}
        checked={n === kinds.length}
        ref={(el) => {
          if (el) el.indeterminate = n > 0 && n < kinds.length
        }}
        onChange={() => set(kinds, n < kinds.length)}
      />
    )
  }

  return (
    <div className="modal-backdrop">
      <div
        className="modal modal--wide modal--grow"
        data-size-key="CarvingModal"
        role="dialog"
        aria-modal="true"
      >
        <h3>{t('carving.title')}</h3>
        <p className="modal-note">{t('carving.intro')}</p>
        <fieldset className="treatment-hash-choice carving-types">
          <legend>{t('carving.formats')}</legend>
          <div className="fs-filter-tree">
            <label className="fs-filter-tree-all">
              {box(
                types.map((x) => x.kind),
                t('treatmentSources.selectAll'),
              )}{' '}
              {t('treatmentSources.selectAll')}
            </label>
            {groups.map((g) => {
              const open = expanded.has(g.category)
              return (
                <Fragment key={g.category}>
                  <label className="fs-filter-tree-row">
                    <button
                      type="button"
                      className="fs-filter-tree-toggle"
                      aria-label={open ? t('addedSourcesTree.collapse') : t('addedSourcesTree.expand')}
                      onClick={(e) => {
                        e.preventDefault()
                        setExpanded((prev) => {
                          const next = new Set(prev)
                          if (!next.delete(g.category)) next.add(g.category)
                          return next
                        })
                      }}
                    >
                      {open ? '▾' : '▸'}
                    </button>
                    {box(
                      g.list.map((x) => x.kind),
                      g.label,
                    )}{' '}
                    <strong>{g.label}</strong>
                    <span className="fs-filter-tree-count"> ({g.list.length})</span>
                  </label>
                  {open &&
                    g.list.map((x) => (
                      <label
                        key={x.kind}
                        className="fs-filter-tree-row fs-filter-tree-row--child"
                        title={x.extensions}
                      >
                        <span className="fs-filter-tree-toggle" />
                        {box([x.kind], x.label)} {x.label}
                      </label>
                    ))}
                </Fragment>
              )
            })}
          </div>
        </fieldset>
        <p className="modal-note">{t('carving.volumesNote')}</p>
        <SourceSelectionTree
          treatable={sizes}
          selected={selected}
          onChange={setSelected}
          describe={(size) => formatBytes(size)}
          valueHeading={t('common.size')}
        />
        {error && <div className="modal-error">{t('common.error', { detail: String(error) })}</div>}
        <div className="modal-actions">
          <button type="button" onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button
            type="button"
            className="modal-action-primary"
            disabled={selected.size === 0 || ticked.length === 0}
            onClick={() =>
              onStart({
                rowIds: [...selected],
                // Every type ticked is "all": a type added later is looked for too.
                types: ticked.length === types.length ? null : ticked.map((x) => x.kind),
              })
            }
          >
            {t('carving.start')}
          </button>
        </div>
      </div>
    </div>
  )
}
