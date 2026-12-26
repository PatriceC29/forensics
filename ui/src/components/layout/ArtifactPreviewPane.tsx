import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { closeSource, openArtifactPreview, openFilesystemFile, openFilesystemSlice } from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import type { ArtifactPreview, SourceInfo } from '../../types/bindings'
import { openVolumeByCaseRowId } from '../../utils/addedSources'
import { formatBytes } from '../../utils/format'
import { rowNavigationTarget } from '../../utils/rowNavigation'
import { FileViewer } from './FileViewer'

interface ArtifactPreviewPaneProps {
  artifactId: number
  media: ArtifactPreview[]
}

// An artefact row's "Aperçu": its values worth reading whole (a JSON laid out,
// an XML, a long text) and the files they hold (a site's pictures kept as
// `data:` addresses or base64), then the files of the volume it stands for
// (the body of a cached response, included as an element of its file; a file
// a column names), as a mail's attachments: the list, and the one picked shown
// by the file viewer -- opened as a transient source (a file of the volume
// through its volume, opened first if need be), closed once no longer shown.
export function ArtifactPreviewPane({ artifactId, media }: ArtifactPreviewPaneProps) {
  const { t } = useTranslation()
  const addedSources = useAppStore((s) => s.addedSources)
  const markPersistedSourceOpened = useAppStore((s) => s.markPersistedSourceOpened)
  const [shown, setShown] = useState<{ info: SourceInfo; name: string; index: number } | null>(null)
  const [error, setError] = useState<string | null>(null)
  const current = useRef(shown)
  current.current = shown
  // The last file asked for: an earlier answer is closed, never shown.
  const request = useRef(0)
  const listRef = useRef<HTMLDivElement | null>(null)

  async function view(index: number) {
    setError(null)
    const asked = ++request.current
    try {
      const item = media.find((m) => m.index === index)
      const file = item?.volumeFile
      const opened = file
        ? {
            source: await openVolumeByCaseRowId(addedSources, file.sourceRowId, markPersistedSourceOpened).then(
              (volume) =>
                file.start != null || file.encoding != null
                  ? openFilesystemSlice(volume.sourceId, file.path, file.address, file.start, file.len, file.encoding)
                  : openFilesystemFile(volume.sourceId, file.path, file.address),
            ),
            name: item.name,
          }
        : await openArtifactPreview(artifactId, index)
      if (asked !== request.current) {
        void closeSource(opened.source.sourceId).catch(() => {})
        return
      }
      if (current.current) void closeSource(current.current.info.sourceId).catch(() => {})
      setShown({ info: opened.source, name: opened.name, index })
    } catch (e) {
      if (asked === request.current) setError(String(e))
    }
  }

  // Another row: the first of its files; leaving: the last one closed.
  useEffect(() => {
    if (media.length > 0) void view(0)
    return () => {
      // The latest request and the file shown last: what is to be dropped now.
      // oxlint-disable-next-line react-hooks/exhaustive-deps
      request.current++
      if (current.current) void closeSource(current.current.info.sourceId).catch(() => {})
      current.current = null
      setShown(null)
    }
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [artifactId, media.length])
  useEffect(() => {
    listRef.current
      ?.querySelector('.directory-browser-row--selected')
      ?.scrollIntoView({ block: 'nearest' })
  }, [shown?.index])

  return (
    <div className="mail-attachments">
      <div
        ref={listRef}
        className="mail-attachments-list partition-table partition-table-scroll"
        tabIndex={0}
        onKeyDown={(e) => {
          const target = rowNavigationTarget(e, shown?.index ?? -1, media.length)
          if (target != null) void view(target)
        }}
      >
        <table className="directory-browser-table">
          <thead>
            <tr>
              <th>{t('windowsArtifacts.preview.name')}</th>
              <th>{t('windowsArtifacts.preview.type')}</th>
              <th>{t('windowsArtifacts.preview.size')}</th>
              <th>{t('windowsArtifacts.preview.form')}</th>
            </tr>
          </thead>
          <tbody>
            {media.map((m) => (
              <tr
                key={m.index}
                className={
                  'directory-browser-row' + (shown?.index === m.index ? ' directory-browser-row--selected' : '')
                }
                onClick={() => void view(m.index)}
                title={t('windowsArtifacts.preview.foundIn', { column: t(`windowsArtifacts.columns.${m.column}`, m.column) })}
              >
                <td>{m.name}</td>
                <td>{m.mime}</td>
                <td>{formatBytes(m.size)}</td>
                <td>{t(`windowsArtifacts.preview.forms.${m.form}`, m.form)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="mail-attachments-view">
        {error ? (
          <div className="modal-error">{error}</div>
        ) : shown ? (
          <FileViewer key={shown.info.sourceId} sourceId={shown.info.sourceId} name={shown.name} />
        ) : (
          <p className="modal-note">{t('common.loading')}</p>
        )}
      </div>
    </div>
  )
}
