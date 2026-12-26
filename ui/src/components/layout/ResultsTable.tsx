import { useState, type Key, type MouseEvent, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { isActive, type ColumnFilter } from '../../utils/fsColumns'
import { FsColumnFilter, type FilterOption } from './FsColumnFilter'
import { useColumnWidths } from './useColumnWidths'
import { ROW_H } from './useResultsQuery'

export interface ResultColumn<R> {
  id: string
  label: string
  // How it filters (and that it sorts); `null`: neither.
  filter: 'text' | 'number' | 'date' | 'set' | null
  // Sorts though it does not filter (the Timeline's date).
  sorted?: boolean
  // Filters but does not sort (the tags).
  unsorted?: boolean
  // A `set` column's values.
  options?: FilterOption[]
  // The filter cannot be inverted (the tags).
  noNot?: boolean
  width: number
  cell: (r: R) => ReactNode
  // The tooltip.
  title?: (r: R) => string
  className?: string
}

interface ResultsTableProps<R> {
  columns: ResultColumn<R>[]
  // The rows listed, those drawn (positions in the whole result, from
  // `first`), the row at a position once its page has come.
  count: number
  first: number
  shown: number[]
  rowAt: (i: number) => R | undefined
  rowKey: (r: R) => Key
  rowH: number
  selectedIndex: number | null
  // Rows selected besides that one.
  isSelected?: (i: number) => boolean
  // Where the widths set by hand are kept.
  widthsKey: string
  sort: { id: string; desc: boolean } | null
  onSort: (sort: { id: string; desc: boolean } | null) => void
  filters: Record<string, ColumnFilter | undefined>
  onFilter: (id: string, filter: ColumnFilter | null) => void
  onRowClick: (r: R, i: number, e: MouseEvent) => void
  onRowDoubleClick: (r: R) => void
  onRowContextMenu: (e: MouseEvent, r: R, i: number) => void
}

// A search's results, as the Windows artefact tables: a heading click sorts
// (ascending, descending, none), ▾ filters with the file browser's filters,
// a heading's right edge sets the column's width. Only the rows in view are
// drawn (`useWindowedResults`), the others' height kept by two spacer rows.
export function ResultsTable<R>({
  columns,
  count,
  first,
  shown,
  rowAt,
  rowKey,
  rowH,
  selectedIndex,
  isSelected,
  widthsKey,
  sort,
  onSort,
  filters,
  onFilter,
  onRowClick,
  onRowDoubleClick,
  onRowContextMenu,
}: ResultsTableProps<R>) {
  const { t } = useTranslation()
  const [openFilter, setOpenFilter] = useState<{ id: string; at: { left: number; top: number } } | null>(null)
  const { widthOf, sumOf, startResize, tableRef, colRef } = useColumnWidths(
    widthsKey,
    Object.fromEntries(columns.map((c) => [c.id, c.width])),
  )
  const open = openFilter ? columns.find((c) => c.id === openFilter.id) : undefined

  return (
    <>
      {openFilter && open?.filter && (
        <FsColumnFilter
          key={openFilter.id}
          kind={open.filter}
          noNot={open.noNot}
          filter={filters[openFilter.id]}
          options={open.options ?? []}
          at={openFilter.at}
          onChange={(f) => onFilter(openFilter.id, f)}
          onClose={() => setOpenFilter(null)}
        />
      )}
      <table
        ref={tableRef}
        className="directory-browser-table fs-browser-table"
        style={{ width: sumOf(columns.map((c) => c.id)) }}
      >
        <colgroup>
          {columns.map((c) => (
            <col key={c.id} ref={colRef(c.id)} style={{ width: widthOf(c.id) }} />
          ))}
        </colgroup>
        <thead>
          <tr>
            {columns.map((c) => {
              const f = filters[c.id]
              const filtered = f != null && isActive(f)
              return (
                <th
                  key={c.id}
                  className={filtered ? 'fs-col--filtered' + (f?.not ? ' fs-col--not' : '') : undefined}
                  aria-sort={sort?.id === c.id ? (sort.desc ? 'descending' : 'ascending') : undefined}
                >
                  {c.filter == null && !c.sorted ? (
                    <span className="fs-col-sort">{c.label}</span>
                  ) : (
                    <>
                      {c.unsorted ? (
                        <span className="fs-col-sort">{c.label}</span>
                      ) : (
                      <button
                        type="button"
                        className="fs-col-sort"
                        title={t('fsFilter.sortHint')}
                        onClick={() =>
                          onSort(
                            sort?.id !== c.id
                              ? { id: c.id, desc: false }
                              : sort.desc
                                ? null
                                : { id: c.id, desc: true },
                          )
                        }
                      >
                        {c.label}
                        {sort?.id === c.id && <span aria-hidden="true">{sort.desc ? ' ▼' : ' ▲'}</span>}
                      </button>
                      )}
                      {c.filter != null && (
                      <button
                        type="button"
                        className={'fs-col-filter' + (filtered ? ' fs-col-filter--active' : '')}
                        title={filtered && f?.not ? t('fsFilter.inverted') : t('fsFilter.open')}
                        aria-label={t('fsFilter.open')}
                        onClick={(e) => {
                          const r = e.currentTarget.getBoundingClientRect()
                          setOpenFilter(
                            openFilter?.id === c.id
                              ? null
                              : {
                                  id: c.id,
                                  at: {
                                    left: Math.max(0, Math.min(r.left, window.innerWidth - 370)),
                                    top: r.bottom + 2,
                                  },
                                },
                          )
                        }}
                      >
                        {filtered && f?.not ? '¬▾' : '▾'}
                      </button>
                      )}
                    </>
                  )}
                  <span
                    className="fs-col-resize"
                    onPointerDown={(e) => startResize(e, c.id)}
                    onClick={(e) => e.stopPropagation()}
                  />
                </th>
              )
            })}
          </tr>
        </thead>
        <tbody>
          {first > 0 && (
            <tr aria-hidden="true" style={{ height: first * rowH }}>
              <td colSpan={columns.length} />
            </tr>
          )}
          {shown.map((i) => {
            const r = rowAt(i)
            if (!r) {
              return (
                <tr key={`loading-${i}`} className="directory-browser-row" style={{ height: ROW_H }}>
                  <td colSpan={columns.length} />
                </tr>
              )
            }
            return (
              <tr
                key={rowKey(r)}
                style={{ height: ROW_H }}
                className={'directory-browser-row' + (i === selectedIndex || isSelected?.(i) ? ' directory-browser-row--selected' : '')}
                onClick={(e) => onRowClick(r, i, e)}
                onDoubleClick={() => onRowDoubleClick(r)}
                onContextMenu={(e) => {
                  e.preventDefault()
                  onRowContextMenu(e, r, i)
                }}
              >
                {columns.map((c) => (
                  <td key={c.id} title={c.title?.(r)} className={c.className}>
                    {c.cell(r)}
                  </td>
                ))}
              </tr>
            )
          })}
          {count > first + shown.length && (
            <tr aria-hidden="true" style={{ height: (count - first - shown.length) * rowH }}>
              <td colSpan={columns.length} />
            </tr>
          )}
        </tbody>
      </table>
    </>
  )
}
