import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import {
  closeSource,
  getMailMessageRow,
  getMessengerMessage,
  getTimelineChart,
  getWindowsArtifactRow,
  listArtifactPreviews,
} from '../../../api/tauri'
import { useAppStore } from '../../../store/useAppStore'
import type { ArtifactFile, TimelineOdd, TimelineRow } from '../../../types/bindings'
import { eventDate, wall, type TimeWindow } from '../../../utils/timeline'
import { openCaseFile } from '../../../utils/openCaseFile'
import { ArtifactPreviewPane } from '../ArtifactPreviewPane'
import { FileViewer } from '../FileViewer'
import { FsEntryDetails } from '../FsEntryDetails'
import { MailMessagePane } from '../MailMessagePane'
import { MessengerMessagePane } from '../MessengerMessagePane'
import { PartitionDetails } from '../PartitionDetails'
import { doubtful, useClock } from '../useClock'
import { WindowsArtifactDetails } from '../WindowsArtifactDetails'
import { TimelineChart } from './TimelineChart'
import { CATEGORIES, categoryColor, eventPage, eventTypeLabel, useTimelineState } from './useTimeline'

type Tab = 'event' | 'source' | 'preview' | 'context'

interface TimelineDetailsProps {
  row: TimelineRow | null
  // Why its date is listed apart: it has no place on the axis.
  odd?: TimelineOdd
  zone: string | null
  sourceName: string
  onOpen: (row: TimelineRow) => void
  // Another event, seen around this one.
  onPick: (row: TimelineRow) => void
  onGoTo: (window: TimeWindow) => void
  onTag: () => void
  onFileOpen: (f: ArtifactFile) => void
}

const asFile = (f: {
  fileId: number
  sourceId: number
  path: string
  address: string | null
  size?: number | null
}): ArtifactFile => ({
  fileId: f.fileId,
  sourceId: f.sourceId,
  sourceDisplayName: '',
  path: f.path,
  address: f.address,
  sizeBytes: f.size ?? null,
  tags: [],
  noteCount: 0,
})

// The event picked in the table: its date as the evidence has it and as it is
// placed, then the element it comes from, in that element's own panes.
export function TimelineDetails({
  row,
  odd,
  zone,
  sourceName,
  onOpen,
  onPick,
  onGoTo,
  onTag,
  onFileOpen,
}: TimelineDetailsProps) {
  const { t } = useTranslation()
  const clock = useClock()
  const [picked, setTab] = useState<Tab>('event')
  const previews = row != null && !row.gone && (row.family === 'file' ? !row.isDir : row.family === 'artifact')
  const tab = !row || row.gone || (picked === 'preview' && !previews) || (picked === 'context' && odd) ? 'event' : picked
  const usable = row != null && !row.gone
  return (
    <div className="timeline-details">
      <div className="tab-bar">
        <button type="button" className={tab === 'event' ? 'active' : ''} onClick={() => setTab('event')}>
          {t('timeline.details.event')}
        </button>
        <button
          type="button"
          className={tab === 'source' ? 'active' : ''}
          disabled={!usable}
          onClick={() => setTab('source')}
        >
          {t('timeline.details.element')}
        </button>
        <button
          type="button"
          className={tab === 'preview' ? 'active' : ''}
          disabled={!previews}
          title={usable && !previews ? t('timeline.details.noPreview') : undefined}
          onClick={() => setTab('preview')}
        >
          {t('mainPanel.preview')}
        </button>
        <button
          type="button"
          className={tab === 'context' ? 'active' : ''}
          disabled={!usable || odd != null}
          onClick={() => setTab('context')}
        >
          {t('timeline.details.context')}
        </button>
        <span className="timeline-details-actions">
          <button type="button" disabled={!usable} onClick={() => row && onOpen(row)}>
            {t('timeline.open')}
          </button>
          <button type="button" disabled={!usable} onClick={onTag}>
            {t('timeline.tag')}
          </button>
        </span>
      </div>
      {!row ? (
        <div className="tab-content-empty">{t('timeline.details.select')}</div>
      ) : tab === 'event' ? (
        <div className="tab-content">
          <PartitionDetails fields={fields()} fsInfo={null} />
        </div>
      ) : tab === 'context' ? (
        <Context row={row} zone={zone} onPick={onPick} onGoTo={onGoTo} />
      ) : row.family === 'file' ? (
        <FilePane key={row.key.rowId} row={row} preview={tab === 'preview'} />
      ) : row.family === 'artifact' ? (
        <ArtifactPane id={row.key.rowId} preview={tab === 'preview'} onFileOpen={onFileOpen} />
      ) : row.family === 'mail' ? (
        <MailPane id={row.key.rowId} onFileOpen={onFileOpen} />
      ) : (
        <MessagePane id={row.key.rowId} onFileOpen={onFileOpen} />
      )}
    </div>
  )

  function fields(): [string, ReactNode][] {
    if (!row) return []
    const label = (key: string) => t(`timeline.details.${key}`, key)
    const doubt = odd ? clock.event(row, null, row.raw) : clock.event(row, zone)
    const raw: [string, ReactNode] = [label('raw'), row.raw && doubtful(row.raw, doubt, odd != null)]
    const dates: [string, ReactNode][] = [
      [
        label('date'),
        doubtful(
          eventDate(row, zone) + (row.key.local || row.precision === 'day' ? '' : ` (${zone ?? 'UTC'})`),
          doubt,
          true,
        ),
      ],
      raw,
      [label('basis'), label(row.key.local ? 'basisLocal' : 'basisUtc')],
      // Of a local time: where it is on the axis, and what that rests on.
      [
        label('placed'),
        row.key.local
          ? `${wall(row.utc, null)} UTC, ${t('timeline.details.placedAs', { zone: zone ?? 'UTC' })}`
          : zone
            ? `${wall(row.utc, null)} UTC`
            : null,
      ],
      [label('fall'), row.fall && t(`timeline.${row.fall}Hint`)],
      [label('precision'), row.precision && label(`precision_${row.precision}`)],
    ]
    const all: [string, ReactNode][] = [
      ...(odd ? ([[t('timeline.odd.reason'), t(`timeline.odd.reasons.${odd}`)], raw] as typeof dates) : dates),
      [t('timeline.columns.category'), t(`timeline.categories.${row.category}`, row.category)],
      [t('timeline.columns.type'), eventTypeLabel(row.key.eventType, t)],
      [t('timeline.columns.title'), row.title],
      [label('more'), row.detail],
      [t('timeline.columns.user'), row.user],
      [t('timeline.columns.source'), sourceName],
      [label(row.family === 'file' ? 'path' : 'readIn'), row.path],
      [label('address'), row.address],
      [label('locator'), row.locator],
      [label('deleted'), row.deleted ? label('yes') : null],
      [label('id'), row.id],
    ]
    return all.filter((f) => f[1] != null && f[1] !== '')
  }
}

const categoryOf = (r: TimelineRow) => r.category
const SPANS = [60, 300, 1800, 3600, 86_400]
const MAX_MARKERS = 400

// What the case has around the event, whatever the filters: a lane per category.
function Context({
  row,
  zone,
  onPick,
  onGoTo,
}: {
  row: TimelineRow
  zone: string | null
  onPick: (row: TimelineRow) => void
  onGoTo: (window: TimeWindow) => void
}) {
  const { t, i18n } = useTranslation()
  const { doubts } = useClock()
  const [span, setSpan] = useState(1800)
  const [bars, setBars] = useState(120)
  const [selection, setSelection] = useState<TimeWindow | null>(null)
  const { data: state } = useTimelineState(true)
  const window = { start: row.utc - span, end: row.utc + span + 1 }
  const query = { sourceIds: null, eventTypes: null, users: null, matched: null, zone, ...window }
  const { data: chart, error } = useQuery({
    queryKey: ['timeline', 'context', state?.revision, query, bars],
    queryFn: () => getTimelineChart(query, null, 'category', bars),
    enabled: state != null,
  })
  const single = chart != null && chart.total <= MAX_MARKERS
  const { data: markers } = useQuery({
    queryKey: ['timeline', 'markers', state?.revision, query, i18n.language],
    queryFn: () => eventPage(query, false, 0, MAX_MARKERS, t),
    enabled: single,
  })
  useEffect(() => setSelection(null), [row.key.rowId, row.utc, span])
  const lanes = CATEGORIES.filter((c) => chart?.series.some((s) => s.key === c)).map((c) => ({
    key: c,
    label: t(`timeline.categories.${c}`),
    color: categoryColor(c),
  }))
  if (error) return <Failure error={error} />
  return (
    <div className="timeline-context">
      <div className="fs-filter-bar">
        <span className="timeline-buttons">
          {SPANS.map((s) => (
            <button key={s} type="button" className={span === s ? 'active' : ''} onClick={() => setSpan(s)}>
              ± {t(`timeline.around.spans.${s}`, '')}
            </button>
          ))}
        </span>
        <span className="timeline-context-note">{t('timeline.details.contextNote')}</span>
        <button type="button" onClick={() => onGoTo(selection ?? window)}>
          {t('timeline.details.goTo')}
        </button>
      </div>
      <div className="timeline-context-chart">
        <TimelineChart
          chart={chart}
          mode="lanes"
          lanes={lanes}
          events={single ? (markers?.rows ?? null) : null}
          laneOf={categoryOf}
          window={window}
          selection={selection}
          mark={row.utc}
          doubts={doubts.filter((d) => d.sourceId === row.sourceId)}
          zone={zone}
          onRoom={setBars}
          onSelect={setSelection}
          onZoom={onGoTo}
          onPick={onPick}
        />
      </div>
    </div>
  )
}

function Failure({ error }: { error: unknown }) {
  const { t } = useTranslation()
  return <div className="modal-error">{t('common.error', { detail: String(error) })}</div>
}

// A file's metadata, or its content: its volume is opened for it, only once
// one of the two is asked for.
function FilePane({ row, preview }: { row: TimelineRow; preview: boolean }) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const [opened, setOpened] = useState<Awaited<ReturnType<typeof openCaseFile>> | null>(null)
  const [error, setError] = useState<unknown>(null)
  const { sourceId, path, address } = row
  useEffect(() => {
    let left = false
    let transient: number | null = null
    const { addedSources, markPersistedSourceOpened } = useAppStore.getState()
    openCaseFile(queryClient, addedSources, markPersistedSourceOpened, { sourceId, path: path ?? '', address })
      .then((o) => {
        if (left) return void closeSource(o.preview.sourceId)
        transient = o.preview.sourceId
        setOpened(o)
      })
      .catch((e) => !left && setError(e))
    return () => {
      left = true
      if (transient != null) void closeSource(transient)
    }
  }, [queryClient, sourceId, path, address])
  if (error) return <Failure error={error} />
  if (!opened) return <div className="tab-content-empty">{t('common.loading')}</div>
  const { volume, preview: bytes, entry } = opened
  return (
    <div className="tab-content">
      {preview ? (
        <FileViewer
          sourceId={bytes.sourceId}
          name={row.title}
          offline={entry?.entry.attributes.includes('offline') ?? false}
          volume={{ sourceId: volume.sourceId, path: path ?? '', address }}
        />
      ) : entry ? (
        <FsEntryDetails entry={entry.entry} dir={entry.dir} sourceId={volume.sourceId} />
      ) : (
        <div className="tab-content-empty">{t('timeline.details.notListed')}</div>
      )}
    </div>
  )
}

function ArtifactPane({
  id,
  preview,
  onFileOpen,
}: {
  id: number
  preview: boolean
  onFileOpen: (f: ArtifactFile) => void
}) {
  const { t } = useTranslation()
  const { data: row, error } = useQuery({
    queryKey: ['taggedArtifactRow', id],
    queryFn: () => getWindowsArtifactRow(id),
  })
  const { data: media } = useQuery({
    queryKey: ['artifactPreviews', id],
    queryFn: () => listArtifactPreviews(id),
    enabled: preview,
    staleTime: Infinity,
  })
  if (error) return <Failure error={error} />
  if (row === null) return <div className="tab-content-empty">{t('timeline.gone')}</div>
  if (!row || (preview && !media)) return <div className="tab-content-empty">{t('common.loading')}</div>
  return (
    <div className="tab-content">
      {!preview ? (
        <WindowsArtifactDetails
          row={row}
          onShowInBrowser={() => {
            if (row.originFileId != null && row.originPath != null)
              onFileOpen(
                asFile({
                  fileId: row.originFileId,
                  sourceId: row.sourceId,
                  path: row.originPath,
                  address: row.originAddress,
                }),
              )
          }}
          onShowRecording={(r) => onFileOpen(asFile({ ...r, size: r.sizeBytes }))}
        />
      ) : media && media.length > 0 ? (
        <ArtifactPreviewPane key={id} artifactId={id} media={media} />
      ) : (
        <div className="tab-content-empty">{t('windowsArtifacts.preview.none')}</div>
      )}
    </div>
  )
}

function MailPane({ id, onFileOpen }: { id: number; onFileOpen: (f: ArtifactFile) => void }) {
  const { t } = useTranslation()
  const { data: row, error } = useQuery({
    queryKey: ['taggedMailRow', id],
    queryFn: () => getMailMessageRow(id),
  })
  if (error) return <Failure error={error} />
  if (!row)
    return <div className="tab-content-empty">{t(row === null ? 'timeline.gone' : 'common.loading')}</div>
  return (
    <div className="mail-bottom">
      <MailMessagePane
        key={id}
        row={row}
        info={<p className="modal-note">{[row.account, row.folder].filter(Boolean).join(' — ')}</p>}
        onShowFile={(r) => onFileOpen(asFile({ ...r, path: r.filePath, address: r.fileAddress, size: null }))}
        onShowElement={(e) => onFileOpen(asFile(e))}
      />
    </div>
  )
}

function MessagePane({ id, onFileOpen }: { id: number; onFileOpen: (f: ArtifactFile) => void }) {
  const { t } = useTranslation()
  const { data, error } = useQuery({
    queryKey: ['messenger', 'message', id],
    queryFn: () => getMessengerMessage(id),
  })
  if (error) return <Failure error={error} />
  if (data === undefined) return <div className="tab-content-empty">{t('common.loading')}</div>
  return (
    <div className="mail-bottom">
      <MessengerMessagePane detail={data} onFileOpen={onFileOpen} />
    </div>
  )
}
