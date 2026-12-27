import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  cancelJob,
  closeSource,
  onPgpDone,
  onPgpProgress,
  startPgpDecryption,
  startPgpVerification,
  viewFile,
} from '../../api/tauri'
import type { PgpDonePayload, PgpFileResult, ViewerNote } from '../../types/bindings'
import { isPlayableName } from '../../utils/mediaFormats'
import { TEXT_ENCODINGS } from '../../utils/textEncodings'
import { MediaPlayer } from './MediaPlayer'
import { RegistryBrowser } from './RegistryBrowser'
import { ViewerContentView } from './ViewerContentView'

// Zoom levels (1 is the rendering's own pixels).
const ZOOM_STEPS = [0.1, 0.25, 0.33, 0.5, 0.67, 0.75, 1, 1.25, 1.5, 2, 3, 4, 6, 8]

interface FileViewerProps {
  // The file, open as a source (the browser's preview), and its name.
  sourceId: number
  name: string
  // Where the file is, when it is one of a volume: an OpenPGP file can then be
  // decrypted with the keys the volume holds ("Déchiffrer").
  volume?: { sourceId: number; path: string; address: string | null }
  // The file is a cloud placeholder (NTFS "offline" attribute: OneDrive and the
  // like): its content is not on the disk, what is read is zeros.
  offline?: boolean
  // A recording is shown in the player from the start, ready to be played.
  player?: boolean
}

// "Aperçu" of a file: what the application's own viewer makes of it (a
// picture decoded in Rust, whatever the platform), fitted to the panel or
// zoomed (buttons, or Ctrl/Cmd + wheel), with what the reader must know
// (damaged, a preview
// stored in the file, reduced...). Nothing shown for content no viewer
// handles yet.
export function FileViewer({ sourceId, name, volume, offline, player = false }: FileViewerProps) {
  const { t, i18n } = useTranslation()
  // A document's page (from 0); back to the first for another file.
  const [page, setPage] = useState(0)
  const [pageInput, setPageInput] = useState('1')
  // Zoom: `null` fits the picture to the panel.
  const [zoom, setZoom] = useState<number | null>(null)
  // Turn of the picture, in degrees clockwise (0, 90, 180, 270).
  const [rotation, setRotation] = useState(0)
  // Text: the encoding asked for (`null`: the detected one).
  const [encoding, setEncoding] = useState<string | null>(null)
  // The media player is shown in place of the properties and the picture.
  const [playerOpen, setPlayerOpen] = useState(false)
  // An OpenPGP file decrypted for the preview, its content a source of its own.
  const [opened, setOpened] = useState<PgpFileResult | null>(null)
  const [passphrase, setPassphrase] = useState('')
  const [remember, setRemember] = useState(true)
  const [decrypting, setDecrypting] = useState(false)
  const [decryptFailure, setDecryptFailure] = useState<string | null>(null)
  // Bytes of the encrypted file read of its size, while it is being decrypted.
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null)
  const jobRef = useRef<number | null>(null)
  // Another file, or this one left: the decryption under way is stopped.
  useEffect(
    () => () => {
      if (jobRef.current != null) void cancelJob(jobRef.current).catch(() => {})
    },
    [sourceId, name],
  )
  const openedSource = opened?.source?.sourceId ?? null
  // The decrypted content is closed when it is left (another file, or back).
  useEffect(() => {
    if (openedSource == null) return
    return () => void closeSource(openedSource).catch(() => {})
  }, [openedSource])
  useEffect(() => {
    setPage(0)
    setZoom(null)
    setRotation(0)
    setEncoding(null)
    setOpened(null)
    setPassphrase('')
    setDecryptFailure(null)
    setPlayerOpen(player)
  }, [sourceId, name, player])
  // Runs a job of the OpenPGP viewer (`start` gets the token its events carry):
  // the file's progress while it runs, what it came to at its end.
  async function runPgpJob(start: (token: string) => Promise<number>) {
    setDecrypting(true)
    setDecryptFailure(null)
    setProgress({ done: 0, total: 0 })
    const token = crypto.randomUUID()
    let finish!: (d: PgpDonePayload) => void
    const ended = new Promise<PgpDonePayload>((resolve) => (finish = resolve))
    // Listeners first: a short file ends before the job's id is back.
    const unlistenProgress = await onPgpProgress((p) => {
      if (p.token === token) setProgress({ done: p.done, total: p.total })
    })
    const unlistenDone = await onPgpDone((d) => {
      if (d.token === token) finish(d)
    })
    try {
      jobRef.current = await start(token)
      const end = await ended
      if (end.cancelled) {
        setDecryptFailure(t('viewer.pgp.cancelled'))
      } else if (end.error != null) {
        setDecryptFailure(t('common.error', { detail: end.error }))
      } else if (end.result?.state === 'decrypted') {
        setOpened(end.result)
        setPassphrase('')
      } else if (end.result?.state === 'verified' && end.result.signature) {
        const sig = end.result.signature
        setDecryptFailure(
          t(`viewer.pgp.verify.${sig.verdict}`, {
            who: sig.signer ?? sig.keyId ?? '',
            name: end.result.name,
          }),
        )
      } else if (end.result?.state === 'noFile') {
        setDecryptFailure(t('viewer.pgp.verify.noFile', { name: end.result.detail ?? '' }))
      } else if (end.result) {
        setDecryptFailure(
          end.result.state === 'failed'
            ? t('common.error', { detail: end.result.detail ?? '' })
            : t(end.result.state === 'noKey' ? 'viewer.pgp.noKey' : 'viewer.pgp.needPassphrase'),
        )
      }
    } catch (e) {
      setDecryptFailure(t('common.error', { detail: String(e) }))
    } finally {
      unlistenProgress()
      unlistenDone()
      jobRef.current = null
      setProgress(null)
      setDecrypting(false)
    }
  }

  async function decrypt() {
    if (!volume) return
    await runPgpJob((token) =>
      startPgpDecryption(
        volume.sourceId,
        volume.path,
        volume.address,
        passphrase === '' ? null : passphrase,
        remember,
        token,
      ),
    )
  }

  async function verifySignature() {
    if (!volume) return
    await runPgpJob((token) =>
      startPgpVerification(volume.sourceId, volume.path, volume.address, token),
    )
  }
  useEffect(() => setPageInput(String(page + 1)), [page])
  const { data, isLoading, isFetching, error } = useQuery({
    queryKey: ['viewer', sourceId, name, page, encoding],
    queryFn: () =>
      viewFile(
        sourceId,
        name,
        page,
        encoding,
        volume ? { sourceId: volume.sourceId, path: volume.path } : undefined,
      ),
    staleTime: Infinity,
    // A rendering is megabytes: not kept around once off screen.
    gcTime: 0,
    // The previous page stays shown while the next one is drawn.
    placeholderData: keepPreviousData,
  })
  const [url, setUrl] = useState<string | null>(null)
  const imgRef = useRef<HTMLImageElement>(null)
  const canvasRef = useRef<HTMLDivElement>(null)
  // One step in or out from the scale shown (a fitted picture's too).
  const stepZoom = (dir: 1 | -1) => {
    const img = imgRef.current
    const shown = zoom ?? (img && img.naturalWidth > 0 ? img.clientWidth / img.naturalWidth : 1)
    const next =
      dir > 0
        ? (ZOOM_STEPS.find((v) => v > shown + 1e-3) ?? ZOOM_STEPS[ZOOM_STEPS.length - 1])
        : ([...ZOOM_STEPS].reverse().find((v) => v < shown - 1e-3) ?? ZOOM_STEPS[0])
    setZoom(next)
  }
  const stepRef = useRef(stepZoom)
  stepRef.current = stepZoom
  // Ctrl/Cmd + wheel zooms (the plain wheel still scrolls).
  useEffect(() => {
    const el = canvasRef.current
    if (!el) return
    const onWheel = (e: WheelEvent) => {
      if (!(e.ctrlKey || e.metaKey) || e.deltaY === 0) return
      e.preventDefault()
      stepRef.current(e.deltaY < 0 ? 1 : -1)
    }
    el.addEventListener('wheel', onWheel, { passive: false })
    return () => el.removeEventListener('wheel', onWheel)
  }, [url])
  useEffect(() => {
    if (!data || data.content) {
      setUrl(null)
      return
    }
    const blob = new Blob([data.data as BlobPart], { type: data.mimeType })
    if (rotation === 0) {
      const u = URL.createObjectURL(blob)
      setUrl(u)
      return () => URL.revokeObjectURL(u)
    }
    // Turned: the pixels are redrawn on a canvas, so fitting and zooming work
    // on the turned picture as on any other.
    let cancelled = false
    let u: string | null = null
    createImageBitmap(blob)
      .then((bmp) => {
        const swap = rotation % 180 !== 0
        const canvas = document.createElement('canvas')
        canvas.width = swap ? bmp.height : bmp.width
        canvas.height = swap ? bmp.width : bmp.height
        const g = canvas.getContext('2d')
        if (!g) return
        g.translate(canvas.width / 2, canvas.height / 2)
        g.rotate((rotation * Math.PI) / 180)
        g.drawImage(bmp, -bmp.width / 2, -bmp.height / 2)
        bmp.close()
        canvas.toBlob((b) => {
          if (cancelled || !b) return
          u = URL.createObjectURL(b)
          setUrl(u)
        }, 'image/png')
      })
      .catch(() => {})
    return () => {
      cancelled = true
      if (u) URL.revokeObjectURL(u)
    }
  }, [data, rotation])

  if (isLoading) return <div className="tab-content-empty">{t('viewer.loading')}</div>
  if (error) {
    return (
      <div className="tab-content-empty file-viewer-error">
        {t('viewer.failed', { detail: String(error) })}
      </div>
    )
  }
  const offlineNote = offline ? (
    <div className="file-viewer-offline" role="note">
      {t('viewer.offline')}
    </div>
  ) : null
  // A recording the media helper's engine may read, whatever the viewers made of it.
  const playableName = isPlayableName(name)
  if (!data) {
    return (
      <div className="file-viewer">
        {offlineNote}
        {playableName && (
          <div className="file-viewer-bar">
            <button
              type="button"
              className="file-viewer-player-toggle"
              title={playerOpen ? t('player.closeHint') : t('player.openHint')}
              onClick={() => setPlayerOpen((v) => !v)}
            >
              {playerOpen ? t('player.close') : `▶ ${t('player.open')}`}
            </button>
          </div>
        )}
        {playableName && playerOpen ? (
          <div className="file-viewer-content">
            <MediaPlayer key={sourceId} sourceId={sourceId} name={name} />
          </div>
        ) : (
          <div className="tab-content-empty">{t('viewer.none')}</div>
        )}
      </div>
    )
  }

  const n = (v: number) => v.toLocaleString(i18n.language)
  const turned = rotation % 180 !== 0
  const shownWidth = turned ? data.height : data.width
  const shownHeight = turned ? data.width : data.height
  const noteText = (note: ViewerNote) => {
    switch (note.kind) {
      case 'embeddedPreview':
        return t('viewer.note.embeddedPreview', { from: t(`viewer.from.${note.from}`, note.from) })
      case 'oneOfSeveral':
        return t('viewer.note.oneOfSeveral', { count: note.count })
      case 'animated':
        return t('viewer.note.animated', { count: note.count })
      case 'reduced':
        return t('viewer.note.reduced', {
          width: n(data.originalWidth),
          height: n(data.originalHeight),
        })
      default:
        return t(`viewer.note.${note.kind}`)
    }
  }
  const content = data.content
  // What the OpenPGP viewer made of the file: a message to decrypt, a signature
  // to check, or something only listed (keys).
  const pgpFormat =
    data.viewer === 'pgp' && content && 'properties' in content
      ? content.properties.find(([k]) => k === 'Format')?.[1]
      : undefined
  const pgpMode =
    pgpFormat === 'OpenPGP encrypted message'
      ? 'decrypt'
      : pgpFormat === 'OpenPGP detached signature'
        ? 'verify'
        : null
  // A recording (its properties, or the picture the application drew of it): it can be
  // played.
  const isMedia =
    playableName ||
    data.viewer === 'media' ||
    data.notes.some(
      (note) => note.kind === 'embeddedPreview' && (note.from === 'video' || note.from === 'cover'),
    )
  const showPlayer = playerOpen && isMedia
  const warning = data.notes.some(
    (note) => note.kind === 'partial' || note.kind === 'unreadable' || note.kind === 'truncated',
  )

  return (
    <div className="file-viewer">
      {offlineNote}
      <div className="file-viewer-bar">
        {isMedia && (
          <button
            type="button"
            className="file-viewer-player-toggle"
            title={showPlayer ? t('player.closeHint') : t('player.openHint')}
            onClick={() => setPlayerOpen((v) => !v)}
          >
            {showPlayer ? t('player.close') : `▶ ${t('player.open')}`}
          </button>
        )}
        {content?.kind === 'text' && (
          <label className="file-viewer-encoding">
            {t('viewer.encoding')}{' '}
            <select
              value={encoding ?? content.encoding}
              onChange={(e) => setEncoding(e.target.value)}
            >
              {[...new Set([content.encoding, ...TEXT_ENCODINGS])].map((enc) => (
                <option key={enc} value={enc}>
                  {enc}
                  {enc === content.encoding && content.detected ? ` (${t('viewer.detected')})` : ''}
                </option>
              ))}
            </select>
            {content.reformatted && (
              <span className="file-viewer-size">{t('viewer.reformatted')}</span>
            )}
          </label>
        )}
        {!content && (
          <span className="file-viewer-size">
            {n(data.originalWidth)} × {n(data.originalHeight)}
          </span>
        )}
        <span className="file-viewer-zoom" style={content || showPlayer ? { display: 'none' } : undefined}>
          <button
            type="button"
            title={t('viewer.rotateLeft')}
            aria-label={t('viewer.rotateLeft')}
            onClick={() => setRotation((r) => (r + 270) % 360)}
          >
            ↺
          </button>
          <button
            type="button"
            title={t('viewer.rotateRight')}
            aria-label={t('viewer.rotateRight')}
            onClick={() => setRotation((r) => (r + 90) % 360)}
          >
            ↻
          </button>
        </span>
        <span className="file-viewer-zoom" title={t('viewer.zoomHint')}
          style={content || showPlayer ? { display: 'none' } : undefined}
        >
          <button
            type="button"
            title={t('viewer.zoomOut')}
            aria-label={t('viewer.zoomOut')}
            disabled={zoom !== null && zoom <= ZOOM_STEPS[0]}
            onClick={() => stepZoom(-1)}
          >
            −
          </button>
          <span className="file-viewer-zoom-level">
            {zoom === null ? t('viewer.fitted') : `${Math.round(zoom * 100)} %`}
          </span>
          <button
            type="button"
            title={t('viewer.zoomIn')}
            aria-label={t('viewer.zoomIn')}
            disabled={zoom !== null && zoom >= ZOOM_STEPS[ZOOM_STEPS.length - 1]}
            onClick={() => stepZoom(1)}
          >
            +
          </button>
          <button type="button" disabled={zoom === null} onClick={() => setZoom(null)}>
            {t('viewer.fit')}
          </button>
          <button type="button" disabled={zoom === 1} onClick={() => setZoom(1)}>
            {t('viewer.actualSize')}
          </button>
        </span>
        {data.notes.length > 0 && (
          <span className={'file-viewer-notes' + (warning ? ' file-viewer-notes--warning' : '')}>
            {data.notes.map(noteText).join(' · ')}
          </span>
        )}
      </div>
      {pgpMode === 'verify' && volume && (
        <div className="file-viewer-pgp">
          <button type="button" disabled={decrypting} onClick={() => void verifySignature()}>
            {t('viewer.pgp.verifyButton')}
          </button>{' '}
          <button
            type="button"
            disabled={!decrypting}
            onClick={() => jobRef.current != null && void cancelJob(jobRef.current)}
          >
            {t('viewer.pgp.cancel')}
          </button>{' '}
          <span className="file-viewer-pgp-result">
            {progress
              ? t('viewer.pgp.progress', {
                  percent: progress.total > 0 ? Math.floor((progress.done / progress.total) * 100) : 0,
                })
              : (decryptFailure ?? '')}
          </span>
        </div>
      )}
      {pgpMode === 'decrypt' && volume && (
        <div className="file-viewer-pgp">
          {opened?.source ? (
            <>
              <span>
                {t('viewer.pgp.opened', {
                  key: opened.key?.userIds[0] ?? opened.key?.fingerprint ?? t('viewer.pgp.byPassphrase'),
                  name: opened.name,
                })}
              </span>{' '}
              <button type="button" onClick={() => setOpened(null)}>
                {t('viewer.pgp.back')}
              </button>
            </>
          ) : (
            <>
              <button type="button" disabled={decrypting} onClick={() => void decrypt()}>
                {t('viewer.pgp.decrypt')}
              </button>{' '}
              <button
                type="button"
                disabled={!decrypting}
                onClick={() => jobRef.current != null && void cancelJob(jobRef.current)}
              >
                {t('viewer.pgp.cancel')}
              </button>{' '}
              <input
                type="password"
                value={passphrase}
                placeholder={t('viewer.pgp.passphrase')}
                onChange={(e) => setPassphrase(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && void decrypt()}
              />{' '}
              <label title={t('viewer.pgp.rememberHint')}>
                <input
                  type="checkbox"
                  checked={remember}
                  onChange={(e) => setRemember(e.target.checked)}
                />{' '}
                {t('viewer.pgp.remember')}
              </label>{' '}
              <span className="file-viewer-pgp-result">
                {progress
                  ? t('viewer.pgp.progress', {
                      percent: progress.total > 0 ? Math.floor((progress.done / progress.total) * 100) : 0,
                    })
                  : (decryptFailure ?? '')}
              </span>
            </>
          )}
        </div>
      )}
      {showPlayer && (
        <div className="file-viewer-content">
          <MediaPlayer key={sourceId} sourceId={sourceId} name={name} />
        </div>
      )}
      {showPlayer ? null : opened?.source ? (
        <div className="file-viewer-content">
          <FileViewer key={opened.source.sourceId} sourceId={opened.source.sourceId} name={opened.name} />
        </div>
      ) : (
        content && (
          <div
            className={
              'file-viewer-content' + (content.kind === 'registry' ? ' file-viewer-content--registry' : '')
            }
          >
            {content.kind === 'registry' ? (
              <RegistryBrowser sourceId={sourceId} name={name} volume={volume} content={content} />
            ) : (
              <ViewerContentView content={content} page={page} onPage={setPage} />
            )}
          </div>
        )
      )}
      <div className="file-viewer-canvas" ref={canvasRef}
        style={content || showPlayer ? { display: 'none' } : undefined}
      >
        {url && (
          <img
            ref={imgRef}
            src={url}
            alt={name}
            className={zoom === null ? 'file-viewer-image--fit' : 'file-viewer-image--actual'}
            width={shownWidth}
            height={shownHeight}
            style={
              zoom === null
                ? undefined
                : {
                    width: shownWidth * zoom,
                    height: shownHeight * zoom,
                    // Enlarged, each pixel stays sharp (what an examiner
                    // inspects); reduced, smoothed.
                    imageRendering: zoom >= 2 ? 'pixelated' : 'auto',
                  }
            }
          />
        )}
      </div>
      {!showPlayer && data.pages > 1 && content?.kind !== 'sheet' && content?.kind !== 'database' && (
        <div className="file-viewer-pagebar">
          <span className="file-viewer-pages">
            <button
              type="button"
              title={t('viewer.previousPage')}
              aria-label={t('viewer.previousPage')}
              disabled={page <= 0}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
            >
              ‹
            </button>
            <label>
              {t('viewer.page')}{' '}
              <input
                type="text"
                inputMode="numeric"
                className="file-viewer-page-input"
                value={pageInput}
                onChange={(e) => setPageInput(e.target.value)}
                onBlur={() => setPageInput(String(page + 1))}
                onKeyDown={(e) => {
                  if (e.key !== 'Enter') return
                  const v = Number.parseInt(pageInput, 10)
                  if (Number.isFinite(v)) setPage(Math.min(Math.max(v, 1), data.pages) - 1)
                }}
              />{' '}
              {t('viewer.pageOf', { count: data.pages })}
            </label>
            <button
              type="button"
              title={t('viewer.nextPage')}
              aria-label={t('viewer.nextPage')}
              disabled={page >= data.pages - 1}
              onClick={() => setPage((p) => Math.min(data.pages - 1, p + 1))}
            >
              ›
            </button>
            {isFetching && <span className="file-viewer-size">{t('viewer.loading')}</span>}
          </span>
        </div>
      )}
    </div>
  )
}
