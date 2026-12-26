import { useEffect, useState, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { findArtifactRecording, getWindowsArtifactCatalog, previewMemoryMedia } from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import type { ArtifactRecording, WindowsArtifactRow } from '../../types/bindings'
import { findNodeByCaseRowId, nodeDisplayName, type AddedSourceNode } from '../../utils/addedSources'
import { artifactText, artifactTitle, deviceDate } from '../../utils/artifactCells'
import { useClock } from './useClock'

interface WindowsArtifactDetailsProps {
  row: WindowsArtifactRow
  // Reopens the origin file in the file browser (by its entry address).
  onShowInBrowser: () => void
  // Reopens the recording the row names (a voicemail's) in the file browser,
  // where the viewer plays it.
  onShowRecording: (recording: ArtifactRecording) => void
}

// Items of a list shown at most (a Prefetch lists every file it loaded).
const MAX_LIST = 500

const MEDIA_EXTENSIONS: Record<string, string> = {
  JPEG: 'jpg',
  PNG: 'png',
  GIF: 'gif',
  WebP: 'webp',
  BMP: 'bmp',
  WAV: 'wav',
  AVI: 'avi',
  MP4: 'mp4',
  MOV: 'mov',
  M4A: 'm4a',
  '3GP': '3gp',
  PDF: 'pdf',
}

// The picture of a medium a memory image holds (`memory.media`): the viewers draw it
// from the bytes of the file the row points at. The box keeps its size whatever
// happens (rigid layout): a message says when there is none.
function MemoryMediaPreview({ row }: { row: WindowsArtifactRow }) {
  const { t } = useTranslation()
  const [state, setState] = useState<{ url: string | null; done: boolean }>({
    url: null,
    done: false,
  })
  const { id, sourceId, originAddress } = row
  const offset = row.data.file_offset
  const size = row.data.size
  // The viewers go by the name's extension; a medium found in memory has no name.
  const name = MEDIA_EXTENSIONS[String(row.data.format)]
    ? `media.${MEDIA_EXTENSIONS[String(row.data.format)]}`
    : null
  useEffect(() => {
    let url: string | null = null
    let cancelled = false
    setState({ url: null, done: false })
    if (
      originAddress == null ||
      typeof offset !== 'number' ||
      typeof size !== 'number' ||
      name == null
    ) {
      setState({ url: null, done: true })
      return
    }
    previewMemoryMedia(sourceId, originAddress, offset, size, name)
      .then((png) => {
        if (cancelled) return
        if (png) url = URL.createObjectURL(new Blob([png as BlobPart], { type: 'image/png' }))
        setState({ url, done: true })
      })
      .catch(() => !cancelled && setState({ url: null, done: true }))
    return () => {
      cancelled = true
      if (url) URL.revokeObjectURL(url)
    }
  }, [id, sourceId, originAddress, offset, size, name])
  return (
    <div className="wa-media-preview">
      {state.url ? (
        <img src={state.url} alt={String(row.title ?? '')} />
      ) : (
        <span>
          {state.done
            ? t('windowsArtifacts.details.noPicture')
            : t('windowsArtifacts.details.loadingPicture')}
        </span>
      )}
    </div>
  )
}

// The selected result of a "Windows" artefact, laid out by what it is: its
// own properties, the rest (lists, what the reader added), and where it
// came from -- the case source down to the file and the record in it -- with
// a way to reach that file in the file browser.
export function WindowsArtifactDetails({
  row,
  onShowInBrowser,
  onShowRecording,
}: WindowsArtifactDetailsProps) {
  const { t } = useTranslation()
  const clock = useClock()
  const addedSources = useAppStore((s) => s.addedSources)
  const { data: catalog } = useQuery({
    queryKey: ['windowsArtifactCatalog'],
    queryFn: getWindowsArtifactCatalog,
    staleTime: Infinity,
  })
  // The recording a voicemail names, when the volume has it (asked of the case).
  const namesRecording = row.data.recording_path != null && row.kind === 'ios.voicemail'
  const { data: recording } = useQuery({
    queryKey: ['artifactRecording', row.id],
    queryFn: () => findArtifactRecording(row.id),
    enabled: namesRecording,
    staleTime: Infinity,
  })
  const columns = catalog?.find((d) => d.id === row.kind)?.columns ?? []
  const label = (id: string) => t(`windowsArtifacts.columns.${id}`, id)

  const main = columns.filter((c) => c.kind !== 'list' && row.data[c.id] != null && row.data[c.id] !== '')
  const lists = columns.filter((c) => c.kind === 'list' && Array.isArray(row.data[c.id]) && (row.data[c.id] as unknown[]).length > 0)
  const known = new Set(columns.map((c) => c.id))
  const extra = Object.keys(row.data).filter((k) => !known.has(k) && row.data[k] != null && row.data[k] !== '')

  // The source and what it is read through: image > partition > ...
  const chain: string[] = []
  let node: AddedSourceNode | null = findNodeByCaseRowId(addedSources, row.sourceId)
  for (let hops = 0; node && hops < 16; hops++) {
    chain.unshift(nodeDisplayName(node))
    const parent: number | null = node.kind === 'persisted' ? node.source.parentId : null
    node = parent != null ? findNodeByCaseRowId(addedSources, parent) : null
  }
  const source = chain.length > 0 ? chain.join(' › ') : String(row.sourceId)
  const fileName = row.originPath?.split('/').filter(Boolean).pop() ?? null
  const canOpen = row.originFileId != null && row.originAddress != null

  const field = (key: string, name: string, value: ReactNode) => (
    <div className="wa-field" key={key}>
      <dt>{name}</dt>
      <dd>{value}</dd>
    </div>
  )

  return (
    <div className="wa-details">
      <div className="wa-details-head">
        <strong>
          {row.title != null
            ? artifactTitle(row.kind, row.title, t)
            : t(`windowsArtifacts.names.${row.kind}`, row.kind)}
        </strong>
        <div className="wa-details-actions">
          <button
            type="button"
            disabled={!canOpen}
            title={canOpen ? undefined : t('windowsArtifacts.details.noFile')}
            onClick={onShowInBrowser}
          >
            {t('windowsArtifacts.details.showInBrowser')}
          </button>
          <button
            type="button"
            disabled={!recording}
            title={
              recording
                ? t('windowsArtifacts.details.showRecordingHint')
                : t(
                    namesRecording
                      ? 'windowsArtifacts.details.noRecording'
                      : 'windowsArtifacts.details.noRecordingHere',
                  )
            }
            onClick={() => recording && onShowRecording(recording)}
          >
            {t('windowsArtifacts.details.showRecording')}
          </button>
        </div>
      </div>

      {row.kind === 'memory.media' && <MemoryMediaPreview row={row} />}

      <h4>{t('windowsArtifacts.details.main')}</h4>
      <dl>
        {main.map((c) => {
          const text = artifactText(row.kind, c, row.data[c.id], t)
          return field(c.id, label(c.id), clock.date(row.sourceId, deviceDate(row.data, c), text, null, true))
        })}
      </dl>

      {(lists.length > 0 || extra.length > 0) && (
        <>
          <h4>{t('windowsArtifacts.details.more')}</h4>
          <dl>
            {extra.map((k) => field(k, label(k), String(row.data[k])))}
            {lists.map((c) => {
              const items = (row.data[c.id] as unknown[]).map(String)
              return (
                <div className="wa-field" key={c.id}>
                  <dt>
                    {label(c.id)} ({items.length})
                  </dt>
                  <dd>
                    <ul className="wa-list">
                      {items.slice(0, MAX_LIST).map((v, i) => (
                        <li key={i}>{v}</li>
                      ))}
                    </ul>
                    {items.length > MAX_LIST && (
                      <em>{t('windowsArtifacts.details.truncated', { count: items.length - MAX_LIST })}</em>
                    )}
                  </dd>
                </div>
              )
            })}
          </dl>
        </>
      )}

      <h4>{t('windowsArtifacts.details.origin')}</h4>
      <dl>
        {field('source', t('windowsArtifacts.details.source'), source)}
        {fileName && field('file', t('windowsArtifacts.details.file'), fileName)}
        {row.originPath && field('path', t('windowsArtifacts.details.path'), row.originPath)}
        {row.user && field('user', t('windowsArtifacts.details.user'), row.user)}
        {row.originLocator &&
          field('locator', t('windowsArtifacts.details.locator'), row.originLocator)}
      </dl>
      <p className="wa-chain">
        {[
          t('windowsArtifacts.details.chainResult'),
          row.originLocator ? t('windowsArtifacts.details.chainRecord') : null,
          fileName ? t('windowsArtifacts.details.chainFile') : null,
          t('windowsArtifacts.details.chainSource'),
        ]
          .filter(Boolean)
          .join(' → ')}
      </p>
    </div>
  )
}
