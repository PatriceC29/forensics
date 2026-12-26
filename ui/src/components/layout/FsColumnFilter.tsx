import { Fragment, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { ColumnFilter, FilterKind, TextCombine, TextMode } from '../../utils/fsColumns'
import { useDismissable } from '../../utils/useDismissable'

interface FsColumnFilterProps {
  kind: FilterKind
  filter: ColumnFilter | undefined
  // A set column's values present in the listing (`''`: empty cell); a
  // tree's are grouped (a file type under its category).
  options: FilterOption[]
  // Where to open: under the header's filter button (fixed: never clipped
  // by the list's own scrolling).
  at: { left: number; top: number }
  onChange: (filter: ColumnFilter | null) => void
  onClose: () => void
  // The column cannot be inverted (the tags): NOT is greyed.
  noNot?: boolean
}

export interface FilterOption {
  value: string
  label: string
  group?: { key: string; label: string }
  // Entries of the folder with this value.
  count?: number
}

const UNITS = [
  { label: 'o', factor: 1 },
  { label: 'Ko', factor: 1024 },
  { label: 'Mo', factor: 1024 ** 2 },
  { label: 'Go', factor: 1024 ** 3 },
]

// The file browser's per-column filter, shaped by the column's kind: text
// (contains, `*`/`?` wildcards), size (min/max), dates (from/to, as shown),
// a list of the values present (checkboxes), notes (with/without). Applied
// as it's edited.
export function FsColumnFilter({
  kind,
  filter,
  options,
  at,
  onChange,
  onClose,
  noNot,
}: FsColumnFilterProps) {
  const { t } = useTranslation()
  const ref = useRef<HTMLDivElement | null>(null)
  useDismissable(ref, onClose)
  const [unit, setUnit] = useState(1024)
  // "NOT": kept apart so it survives edits of the filter itself.
  const [not, setNot] = useState(filter?.not === true)
  const emit = (f: ColumnFilter | null) => onChange(f && { ...f, not })
  // A tree's expanded groups (collapsed at first: the categories alone).
  const [expanded, setExpanded] = useState<Set<string>>(new Set())
  // A text filter's several terms: any (OR) or all (AND), kept apart too.
  const [combine, setCombine] = useState<TextCombine>(
    filter?.kind === 'text' ? (filter.combine ?? 'any') : 'any',
  )
  // A text filter's comparison, kept apart like `not`.
  const [mode, setMode] = useState<TextMode>(
    filter?.kind === 'text' ? (filter.mode ?? 'contains') : 'contains',
  )

  // Tri-state checkbox over `values`, like the treatment windows' source
  // trees: checked when all are shown, indeterminate when some are. A filter
  // hides what is unchecked (an exclusion: a value met later shows); unchecking
  // *everything* starts a filter that shows only what is checked (an
  // inclusion: a value met later, in another folder or the recursive view,
  // stays hidden until it is checked). `everything`: this is the "all" box.
  function groupCheckbox(
    values: string[],
    filter: ColumnFilter | undefined,
    label: string,
    everything = false,
  ) {
    const set = filter?.kind === 'set' ? filter : undefined
    const included = set?.included
    const excluded = set?.excluded ?? []
    const isShown = (v: string) => (included ? included.includes(v) : !excluded.includes(v))
    const shown = values.filter(isShown).length
    const all = values.length > 0 && shown === values.length
    return (
      <input
        type="checkbox"
        checked={all}
        ref={(el) => {
          if (el) el.indeterminate = shown > 0 && !all
        }}
        aria-label={label}
        onChange={() => {
          if (included) {
            // Checking the "all" box lifts the filter; any other box edits the list.
            if (!all && everything) return emit(null)
            const next = all
              ? included.filter((v) => !values.includes(v))
              : [...new Set([...included, ...values])]
            return emit({ kind: 'set', excluded: [], included: next })
          }
          if (all && everything) return emit({ kind: 'set', excluded: [], included: [] })
          const next = all
            ? [...new Set([...excluded, ...values])]
            : excluded.filter((v) => !values.includes(v))
          emit(next.length === 0 ? null : { kind: 'set', excluded: next })
        }}
      />
    )
  }

  const body = (() => {
    switch (kind) {
      case 'text': {
        const text = filter?.kind === 'text' ? filter.text : ''
        return (
          <>
            <select
              value={mode}
              aria-label={t('fsFilter.modeLabel')}
              onChange={(e) => {
                const next = e.target.value as TextMode
                setMode(next)
                if (text) emit({ kind: 'text', text, mode: next, combine })
              }}
            >
              <option value="contains">{t('fsFilter.modeContains')}</option>
              <option value="starts">{t('fsFilter.modeStarts')}</option>
              <option value="exact">{t('fsFilter.modeExact')}</option>
            </select>
            <textarea
              autoFocus
              rows={3}
              value={text}
              placeholder={t('fsFilter.textPlaceholder')}
              onChange={(e) =>
                emit(e.target.value ? { kind: 'text', text: e.target.value, mode, combine } : null)
              }
              onKeyDown={(e) => e.key === 'Enter' && (e.metaKey || e.ctrlKey) && onClose()}
            />
            {text.split('\n').filter((l) => l.trim() !== '').length > 1 && (
              <select
                value={combine}
                aria-label={t('fsFilter.combineLabel')}
                onChange={(e) => {
                  const next = e.target.value as TextCombine
                  setCombine(next)
                  emit({ kind: 'text', text, mode, combine: next })
                }}
              >
                <option value="any">{t('fsFilter.combineAny')}</option>
                <option value="all">{t('fsFilter.combineAll')}</option>
              </select>
            )}
            <p className="modal-note">{t('fsFilter.textHint')}</p>
          </>
        )
      }
      case 'size': {
        const f = filter?.kind === 'size' ? filter : { kind: 'size' as const, min: null, max: null }
        const shown = (v: number | null) => (v == null ? '' : String(v / unit))
        const set = (key: 'min' | 'max', raw: string) => {
          const n = raw.trim() === '' ? null : Number(raw) * unit
          const next = { ...f, [key]: n != null && Number.isFinite(n) ? n : null }
          emit(next.min == null && next.max == null ? null : next)
        }
        return (
          <div className="fs-filter-range">
            <label>
              {t('fsFilter.min')}
              <input type="number" min={0} autoFocus value={shown(f.min)} onChange={(e) => set('min', e.target.value)} />
            </label>
            <label>
              {t('fsFilter.max')}
              <input type="number" min={0} value={shown(f.max)} onChange={(e) => set('max', e.target.value)} />
            </label>
            <select value={unit} onChange={(e) => setUnit(Number(e.target.value))}>
              {UNITS.map((u) => (
                <option key={u.label} value={u.factor}>
                  {u.label}
                </option>
              ))}
            </select>
          </div>
        )
      }
      case 'number': {
        const f = filter?.kind === 'number' ? filter : { kind: 'number' as const, min: null, max: null }
        const set = (key: 'min' | 'max', raw: string) => {
          const n = raw.trim() === '' ? null : Number(raw)
          const next = { ...f, [key]: n != null && Number.isFinite(n) ? n : null }
          emit(next.min == null && next.max == null ? null : next)
        }
        return (
          <>
            <div className="fs-filter-range">
              <label>
                {t('fsFilter.min')}
                <input type="number" autoFocus value={f.min ?? ''} onChange={(e) => set('min', e.target.value)} />
              </label>
              <label>
                {t('fsFilter.max')}
                <input type="number" value={f.max ?? ''} onChange={(e) => set('max', e.target.value)} />
              </label>
            </div>
            <p className="modal-note">{t('fsFilter.numberHint')}</p>
          </>
        )
      }
      case 'date': {
        const f = filter?.kind === 'date' ? filter : { kind: 'date' as const, from: '', to: '' }
        const set = (key: 'from' | 'to', v: string) => {
          const next = { ...f, [key]: v.replace('T', ' ') }
          emit(next.from === '' && next.to === '' ? null : next)
        }
        return (
          <>
            <div className="fs-filter-range">
              <label>
                {t('fsFilter.from')}
                <input
                  type="datetime-local"
                  autoFocus
                  value={f.from.replace(' ', 'T')}
                  onChange={(e) => set('from', e.target.value)}
                />
              </label>
              <label>
                {t('fsFilter.to')}
                <input
                  type="datetime-local"
                  value={f.to.replace(' ', 'T')}
                  onChange={(e) => set('to', e.target.value)}
                />
              </label>
            </div>
            <p className="modal-note">{t('fsFilter.dateHint')}</p>
          </>
        )
      }
      case 'set': {
        // A table: one checkbox per value present, how many entries of the
        // folder have it, a tri-state checkbox over all of them.
        return options.length === 0 ? (
          <p className="modal-note">{t('fsFilter.noValues')}</p>
        ) : (
          <div className="partition-table-scroll fs-filter-table">
            <table>
              <thead>
                <tr>
                  <th>
                    {groupCheckbox(
                      options.map((o) => o.value),
                      filter,
                      t('treatmentSources.selectAll'),
                      true,
                    )}
                  </th>
                  <th>{t('fsFilter.valueColumn')}</th>
                  <th>{t('fsFilter.countColumn')}</th>
                </tr>
              </thead>
              <tbody>
                {options.map((o) => (
                  <tr key={o.value} className={o.count === 0 ? 'fs-filter-row--absent' : undefined}>
                    <td>{groupCheckbox([o.value], filter, o.label)}</td>
                    <td>{o.value === '' ? <em>{t('fsFilter.empty')}</em> : o.label}</td>
                    <td className="fs-filter-count">{o.count ?? ''}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      }
      case 'tree': {
        if (options.length === 0) return <p className="modal-note">{t('fsFilter.noValues')}</p>
        const groups = new Map<string, { label: string; options: FilterOption[] }>()
        const loose: FilterOption[] = []
        for (const o of options) {
          if (!o.group) {
            loose.push(o)
            continue
          }
          const g = groups.get(o.group.key) ?? { label: o.group.label, options: [] }
          g.options.push(o)
          groups.set(o.group.key, g)
        }
        const byLabel = (a: { label: string }, b: { label: string }) =>
          a.label.localeCompare(b.label, undefined, { numeric: true, sensitivity: 'base' })
        const optionLabel = (o: FilterOption) =>
          o.label === '' ? <em>{t('fsFilter.empty')}</em> : o.label
        return (
          <div className="fs-filter-set fs-filter-tree">
            <label className="fs-filter-tree-all">
              {groupCheckbox(
                options.map((o) => o.value),
                filter,
                t('treatmentSources.selectAll'),
                true,
              )}{' '}
              {t('treatmentSources.selectAll')}
            </label>
            {loose.map((o) => (
              <label key={o.value} className="fs-filter-tree-row">
                <span className="fs-filter-tree-toggle" />
                {groupCheckbox([o.value], filter, o.label)} {optionLabel(o)}
              </label>
            ))}
            {[...groups.entries()]
              .sort((a, b) => byLabel(a[1], b[1]))
              .map(([key, g]) => {
                const open = expanded.has(key)
                return (
                  <Fragment key={key}>
                    <label className="fs-filter-tree-row">
                      <button
                        type="button"
                        className="fs-filter-tree-toggle"
                        aria-label={
                          open ? t('addedSourcesTree.collapse') : t('addedSourcesTree.expand')
                        }
                        onClick={(e) => {
                          e.preventDefault()
                          setExpanded((prev) => {
                            const next = new Set(prev)
                            if (!next.delete(key)) next.add(key)
                            return next
                          })
                        }}
                      >
                        {open ? '▾' : '▸'}
                      </button>
                      {groupCheckbox(
                        g.options.map((o) => o.value),
                        filter,
                        g.label,
                      )}{' '}
                      <strong>{g.label}</strong>
                      <span className="fs-filter-tree-count"> ({g.options.length})</span>
                    </label>
                    {open &&
                      [...g.options].sort(byLabel).map((o) => (
                        <label
                          key={o.value}
                          className="fs-filter-tree-row fs-filter-tree-row--child"
                        >
                          <span className="fs-filter-tree-toggle" />
                          {groupCheckbox([o.value], filter, o.label)} {optionLabel(o)}
                        </label>
                      ))}
                  </Fragment>
                )
              })}
          </div>
        )
      }
      case 'notes': {
        const value = filter?.kind === 'notes' ? (filter.has ? 'with' : 'without') : 'all'
        return (
          <div className="fs-filter-set">
            {(['all', 'with', 'without'] as const).map((v) => (
              <label key={v}>
                <input
                  type="radio"
                  name="fs-filter-notes"
                  checked={value === v}
                  onChange={() => emit(v === 'all' ? null : { kind: 'notes', has: v === 'with' })}
                />{' '}
                {t(`fsFilter.notes_${v}`)}
              </label>
            ))}
          </div>
        )
      }
    }
  })()

  return (
    <div ref={ref} className="fs-filter" style={{ left: at.left, top: at.top }} role="dialog">
      {body}
      <label className="fs-filter-not" title={noNot ? t('fsFilter.notUnavailable') : t('fsFilter.notHint')}>
        <input
          type="checkbox"
          disabled={noNot}
          checked={not && !noNot}
          onChange={(e) => {
            setNot(e.target.checked)
            if (filter) onChange({ ...filter, not: e.target.checked })
          }}
        />{' '}
        {t('fsFilter.not')}
      </label>
      <div className="fs-filter-footer">
        <button
          type="button"
          onClick={() => {
            setNot(false)
            onChange(null)
          }}
        >
          {t('fsFilter.clear')}
        </button>
        <button type="button" onClick={onClose}>
          {t('common.close')}
        </button>
      </div>
    </div>
  )
}
