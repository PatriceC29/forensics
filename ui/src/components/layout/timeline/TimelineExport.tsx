import { useTranslation } from 'react-i18next'
import { useAppStore } from '../../../store/useAppStore'
import { useTimelineStore } from '../../../store/useTimelineStore'
import type { TimelineQuery, TimelineRow } from '../../../types/bindings'
import { buildLayout, isoDate, loadExportSettings, type ExportSettings } from '../../../utils/exportList'
import * as indexSel from '../../../utils/indexSelection'
import { eventDate, wall } from '../../../utils/timeline'
import { ExportListModal } from '../ExportListModal'
import { useClock } from '../useClock'
import { eventPage, eventTypeLabel, useSourceNames } from './useTimeline'
import { Told } from '../../../utils/told'

const COLUMNS = [
  'date', 'utc', 'raw', 'precision', 'status', 'category', 'type', 'title', 'more', 'source', 'user', 'path',
  'address', 'locator', 'deleted', 'tags', 'kind', 'id',
] as const
type Column = (typeof COLUMNS)[number]
const KEY = 'timeline.exportList'

// What is exported: rows by position in the list of `query`, as it was on
// `revision`.
export interface TimelineExportOf {
  query: TimelineQuery
  desc: boolean
  revision: number
  ranges: indexSel.Ranges
  selection: boolean
}

// The events selected, or all of those listed, with their dates as the case has
// them and as they were placed.
export function TimelineExport({
  of,
  onClose,
  onError,
}: {
  of: TimelineExportOf
  onClose: () => void
  onError: (message: string) => void
}) {
  const { t } = useTranslation()
  const names = useSourceNames()
  const clock = useClock()
  const { query, desc, revision, ranges } = of
  const zone = query.zone
  const allTags = useAppStore((s) => s.allTags)
  const label = (id: string) =>
    ['category', 'type', 'title', 'source', 'user', 'path', 'tags', 'date'].includes(id)
      ? t(`timeline.columns.${id}`, id)
      : ['raw', 'precision', 'more', 'address', 'locator', 'deleted', 'id'].includes(id)
        ? t(`timeline.details.${id}`, id)
        : t(`timeline.export.${id}`, id)
  const yes = t('timeline.details.yes')
  const cells: Record<Column, (r: TimelineRow) => string> = {
    date: (r) => eventDate(r, zone),
    // Of a local time there is none: where it is placed rests on a guess.
    utc: (r) =>
      r.key.local ? '' : isoDate(eventDate(r, null), r.precision === 'day' ? 'local' : 'utc'),
    raw: (r) => r.raw ?? '',
    precision: (r) => (r.precision ? t(`timeline.details.precision_${r.precision}`, r.precision) : ''),
    status: (r) =>
      [
        r.key.local && t('timeline.details.basisLocal'),
        r.fall && t(`timeline.${r.fall}Hint`),
        clock.event(r, zone),
        r.gone && t('timeline.gone'),
      ]
        .filter(Boolean)
        .join(' ; ') || t('timeline.export.exact'),
    category: (r) => t(`timeline.categories.${r.category}`, r.category),
    type: (r) => eventTypeLabel(r.key.eventType, t),
    title: (r) => r.title,
    more: (r) => r.detail ?? '',
    source: (r) => names.get(r.sourceId) ?? `#${r.sourceId}`,
    user: (r) => r.user,
    path: (r) => r.path ?? '',
    address: (r) => r.address ?? '',
    locator: (r) => r.locator ?? '',
    deleted: (r) => (r.deleted ? yes : ''),
    tags: (r) => r.tags.map((tag) => tag.name).join(', '),
    kind: (r) => r.key.eventType,
    id: (r) => r.id,
  }

  // As read when the dialog opened: nothing behind it changes while it is there.
  const { text, tags } = useTimelineStore.getState()
  const count = indexSel.count(ranges)
  const manifest = {
    list: 'timeline',
    exportedOn: new Date().toISOString(),
    scope: of.selection ? 'selection' : 'all',
    events: count,
    indexRevision: revision,
    zone: zone ?? 'UTC',
    order: desc ? 'descending' : 'ascending',
    // The end is the first second left out.
    period: { start: isoDate(wall(query.start, null), 'utc'), endExcluded: isoDate(wall(query.end, null), 'utc') },
    // `null`: all.
    filters: {
      sources: query.sourceIds && query.sourceIds.map((id) => ({ id, name: names.get(id) ?? null })),
      eventTypes: query.eventTypes,
      users: query.users,
      text: text.trim() || null,
      tags: tags.length > 0 ? tags.map((id) => allTags.find((tag) => tag.id === id)?.name ?? `#${id}`) : null,
    },
    localTimes: 'Dates written without a zone have no "utc" value; they are ordered as if in "zone".',
  }
  const source = (n: ExportSettings) => {
    const chosen = COLUMNS.filter((c) => n.columns.includes(c))
    return {
      layout: buildLayout({ columns: chosen, label, title: 'Timeline', manifest }),
      rows: {
        count,
        read: async (offset: number, limit: number) => {
          const rows = await indexSel.readRanges(ranges, offset, limit, async (from, n) => {
            const page = await eventPage(query, desc, from, n, t)
            // Positions of another index: other events.
            if (page.revision !== revision) throw new Told(t('timeline.export.changed'))
            return page.rows
          })
          return { rows: rows.map((r) => chosen.map((c) => cells[c](r))), depths: rows.map(() => 0) }
        },
      },
    }
  }
  return (
    <ExportListModal
      count={count}
      available={COLUMNS}
      label={label}
      source={source}
      storageKey={KEY}
      initial={loadExportSettings(KEY, COLUMNS, COLUMNS)}
      notation={{ dates: false, sizes: false }}
      canIndent={false}
      note={t(of.selection ? 'timeline.export.ofSelection' : 'timeline.export.ofAll', {
        start: wall(query.start, zone),
        end: wall(query.end - 1, zone),
        zone: zone ?? 'UTC',
      })}
      onClose={onClose}
      onError={onError}
    />
  )
}
