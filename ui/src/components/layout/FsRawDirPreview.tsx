import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { filesystemDirRawQuery } from '../../api/tauri'
import { formatBytes } from '../../utils/format'
import { FsIcon } from '../icons/FsIcon'

interface FsRawDirPreviewProps {
  sourceId: number
  path: string
  // The directory's own entry address -- which one, among same-named
  // (deleted) directories.
  address: string | null
}

// "Aperçu" tab content for a directory selected in the `FilesystemBrowser`
// and previewed like a plain file (§9): interprets exactly the raw bytes
// shown in the "Hexadécimal" tab back into directory records, unfiltered —
// `.`/`..`, a stray volume-label record, a deleted entry — unlike the
// curated listing the browser itself shows. Works on a deleted directory
// too, recovered best-effort (§24).
export function FsRawDirPreview({ sourceId, path, address }: FsRawDirPreviewProps) {
  const { t } = useTranslation()
  const { data, isLoading, error } = useQuery(filesystemDirRawQuery(sourceId, path, address))

  if (isLoading) {
    return <div className="partition-table-status">{t('filesystemBrowser.loading')}</div>
  }
  if (error) {
    return (
      <div className="partition-table-status partition-table-status--error">
        {t('common.error', { detail: String(error) })}
      </div>
    )
  }

  return (
    <div className="fs-raw-dir-preview">
      <p className="modal-note">{t('filesystemBrowser.rawDirNote')}</p>
      <div className="partition-table-scroll">
        <table>
          <thead>
            <tr>
              <th>{t('partitionTable.name')}</th>
              <th>{t('infoPanel.type')}</th>
              <th>{t('common.size')}</th>
              <th>{t('filesystemBrowser.nodeId')}</th>
              <th>{t('filesystemBrowser.attributes')}</th>
            </tr>
          </thead>
          <tbody>
            {(data ?? []).map((entry, i) => (
              <tr key={`${entry.address}:${i}`}>
                <td>
                  <FsIcon kind={entry.isDir ? 'folder' : 'file'} /> {entry.name || '—'}
                  {entry.deleted && (
                    <span className="fs-deleted-badge">{t('filesystemBrowser.deleted')}</span>
                  )}
                </td>
                <td>
                  {entry.isDir
                    ? t('addedSourcesTree.folderTitle')
                    : t('addedSourcesTree.fileTitle')}
                </td>
                <td>{entry.isDir ? '—' : formatBytes(entry.logicalSize)}</td>
                <td>{entry.nodeId}</td>
                <td>{entry.attributes.join(', ') || '—'}</td>
              </tr>
            ))}
            {data && data.length === 0 && (
              <tr>
                <td colSpan={5} className="partition-table-status">
                  {t('filesystemBrowser.emptyDir')}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}
