import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { closeSource, openFilesystemRawStreams } from '../../api/tauri'
import type { FsEntry, FsRawStream } from '../../types/bindings'
import { formatBytes } from '../../utils/format'
import { entryPath } from '../../utils/fsPath'
import { HexViewer } from '../hexviewer/HexViewer'

interface RawDataViewProps {
  // The volume the entry lives in (a command handle, not the entry's own).
  volumeSourceId: number
  entry: FsEntry
  // The directory the entry is listed in.
  dir: string
}

type State =
  | { kind: 'loading' }
  | { kind: 'error'; message: string }
  | { kind: 'ready'; streams: FsRawStream[] }

// "Données brutes" (§23): the selected file's data **as stored** in the
// filesystem, where the other tabs (Hexadécimal, Texte, ...) show what it
// *reads as* -- decompressed. A compressed file's stored form is several
// streams (its compression-header attribute, its compressed blocks), picked
// through a small selector above the same hex viewer; a file stored as it
// reads (nearly every file, and every folder) has none, and says so instead
// of showing the same bytes twice. Streams are transient sources, closed
// when the selection changes.
export function RawDataView({ volumeSourceId, entry, dir }: RawDataViewProps) {
  const { t } = useTranslation()
  const path = entryPath(dir, entry.name)
  const [state, setState] = useState<State>({ kind: 'loading' })
  const [index, setIndex] = useState(0)

  useEffect(() => {
    let cancelled = false
    let opened: FsRawStream[] = []
    setState({ kind: 'loading' })
    setIndex(0)
    openFilesystemRawStreams(volumeSourceId, path, entry.address || null)
      .then((streams) => {
        opened = streams
        if (cancelled) release(streams)
        else setState({ kind: 'ready', streams })
      })
      .catch((e) => {
        if (!cancelled) setState({ kind: 'error', message: String(e) })
      })
    return () => {
      cancelled = true
      release(opened)
    }
  }, [volumeSourceId, path, entry.address])

  if (state.kind === 'loading') {
    return <div className="tab-content-empty">{t('common.loading')}</div>
  }
  if (state.kind === 'error') {
    return <div className="tab-content-empty">{t('common.error', { detail: state.message })}</div>
  }
  if (state.streams.length === 0) {
    return <div className="tab-content-empty">{t('mainPanel.rawIdentical')}</div>
  }
  const current = state.streams[Math.min(index, state.streams.length - 1)]
  return (
    <div className="raw-data-view">
      <div className="raw-stream-bar" role="tablist" aria-label={t('mainPanel.rawStreams')}>
        {state.streams.map((s, i) => (
          <button
            key={s.source.sourceId}
            type="button"
            role="tab"
            aria-selected={s === current}
            className={s === current ? 'active' : ''}
            onClick={() => setIndex(i)}
          >
            {s.label} <span className="raw-stream-size">({formatBytes(s.source.size)})</span>
          </button>
        ))}
      </div>
      <HexViewer key={current.source.sourceId} sourceId={current.source.sourceId} size={current.source.size} />
    </div>
  )
}

function release(streams: FsRawStream[]) {
  for (const s of streams) void closeSource(s.source.sourceId).catch(() => {})
}
