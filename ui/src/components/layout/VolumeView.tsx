import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useRef } from 'react'
import { useTranslation } from 'react-i18next'
import i18n from '../../i18n'
import {
  cancelJob,
  filesystemInfoQuery,
  getPartitionTable,
  startVolumeInventory,
  tryVolumePassword,
} from '../../api/tauri'
import { useAppStore, type InventoryState } from '../../store/useAppStore'
import type { FsEntry, SourceInfo } from '../../types/bindings'
import { formatBytes } from '../../utils/format'
import { isLockedVolumeError } from '../../utils/lockedVolume'
import { FilesystemBrowser } from './FilesystemBrowser'
import { IncompleteImageLine } from './IncompleteImageLine'
import { LockedVolumeNotice } from './LockedVolumeNotice'
import { PartitionTable, type PartitionSelection } from './PartitionTable'

interface VolumeViewProps {
  sourceId: number
  // The volume's own case-DB row id — see `FilesystemBrowser`'s own doc
  // comment on why it needs one distinct from `sourceId`.
  sourceRowId: number
  // Controlled: the directory the browser shows (`"/"` = root) and the
  // callback to change it — see `FilesystemBrowser`'s own doc comment.
  path: string
  onNavigate: (path: string) => void
  // The item selected in the browser, for the bottom "Détails" tab.
  onEntrySelected: (sel: { entry: FsEntry; dir: string } | null) => void
  // A file or directory clicked in the browser, to preview in the panel's
  // bottom half; `null` to fall back to the volume itself.
  onFilePreview: (info: SourceInfo | null) => void
  // A row selected in the partition table, for the bottom half.
  onPartitionSelected: (sel: PartitionSelection | null) => void
  // A partition double-clicked in the partition table.
  onSourceSelected: (info: SourceInfo) => void
  onError: (message: string) => void
  // The source's kind, and what to do with a plain file that is neither a
  // volume nor partitioned (see below).
  backendKind?: string
  onPlainFile?: () => void
}

// The main panel's top area for an open source. If the source is a
// recognized filesystem volume (§8 — detection is automatic, not a manual
// treatment), shows a short header + the directory browser (§9). Otherwise
// falls back to the raw partition table (unchanged, including its APFS
// container branch).
export function VolumeView({
  sourceId,
  sourceRowId,
  path,
  onNavigate,
  onEntrySelected,
  onFilePreview,
  onPartitionSelected,
  onSourceSelected,
  onError,
  backendKind,
  onPlainFile,
}: VolumeViewProps) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const { data: fsInfo, isFetched: fsFetched, error: fsError, refetch: refetchFsInfo } = useQuery(
    filesystemInfoQuery(sourceId),
  )
  // A plain file with no filesystem and no partition table has nothing for
  // the partition view to show: it is browsed through the host's own
  // filesystem instead -- the same columns, preview and marks as any volume.
  const plainFile = fsFetched && fsInfo == null && backendKind === 'local_file'
  const { data: table } = useQuery({
    queryKey: ['partitionTable', sourceId],
    queryFn: () => getPartitionTable(sourceId),
    enabled: plainFile,
  })
  // Once per source: the switch it asks for is asynchronous.
  const switched = useRef(false)
  useEffect(() => {
    if (plainFile && table && table.scheme === null && !switched.current) {
      switched.current = true
      onPlainFile?.()
    }
  }, [plainFile, table, onPlainFile])
  const inventory = useAppStore((s) => s.inventories[sourceRowId])

  // First display of a case volume this session: inventory it into the
  // file table (§9) in the background -- a no-op server-side once done,
  // and it resumes an interrupted one. Once per volume per session: a
  // stopped inventory stays stopped until the case is reopened.
  const isFs = fsInfo != null
  useEffect(() => {
    if (!isFs || sourceRowId < 0) return
    const { inventories, setInventory } = useAppStore.getState()
    if (inventories[sourceRowId]) return
    const pending = { jobId: null, found: 0, done: false, cancelled: false, error: null }
    setInventory(sourceRowId, pending)
    startVolumeInventory(sourceId, false)
      .then((jobId) => {
        const current = useAppStore.getState().inventories[sourceRowId]
        if (!current || current.done) return // case switched, or already over
        setInventory(sourceRowId, jobId === null ? { ...current, done: true } : { ...current, jobId })
      })
      .catch((e) => setInventory(sourceRowId, { ...pending, done: true, error: String(e) }))
  }, [isFs, sourceId, sourceRowId])

  // An encrypted volume no secret opens: ask for one here.
  if (!fsInfo && fsError != null && isLockedVolumeError(String(fsError))) {
    return (
      <LockedVolumeNotice
        message={String(fsError)}
        tryPassword={(password, remember) => tryVolumePassword(sourceId, password, remember)}
        onUnlocked={() => {
          void queryClient.invalidateQueries({ queryKey: ['fsDir'] })
          void refetchFsInfo()
        }}
      />
    )
  }

  if (!fsInfo) {
    return (
      <PartitionTable
        sourceId={sourceId}
        onSelect={onPartitionSelected}
        onOpen={onSourceSelected}
        onError={onError}
      />
    )
  }

  return (
    <div className="partition-table">
      <div className="partition-table-scheme">
        {fsInfo.fsType}
        {fsInfo.label ? ` — ${fsInfo.label}` : ''} ·{' '}
        {t('volumeView.usage', {
          used: formatBytes(fsInfo.usedBytes),
          total: formatBytes(fsInfo.totalBytes),
        })}
        {inventory && <InventoryStatus inventory={inventory} />}
      </div>
      <IncompleteImageLine
        text={
          fsInfo.missingBytes > 0
            ? t('volumeView.incomplete', {
                missing: formatBytes(fsInfo.missingBytes),
                total: formatBytes(fsInfo.totalBytes),
                percent: Math.max(
                  1,
                  Math.min(
                    100,
                    Math.round((fsInfo.missingBytes / Math.max(fsInfo.totalBytes, 1)) * 100),
                  ),
                ),
              })
            : null
        }
      />
      <FilesystemBrowser
        sourceId={sourceId}
        sourceRowId={sourceRowId}
        path={path}
        onNavigate={onNavigate}
        onEntrySelected={onEntrySelected}
        onFilePreview={onFilePreview}
        onError={onError}
      />
    </div>
  )
}

function InventoryStatus({ inventory }: { inventory: InventoryState }) {
  const { t } = useTranslation()
  const found = inventory.found.toLocaleString(i18n.language)
  if (inventory.error) {
    return <> · {t('volumeView.inventoryFailed', { detail: inventory.error })}</>
  }
  if (!inventory.done) {
    const { jobId } = inventory
    return (
      <>
        {' '}
        · {t('volumeView.inventoryRunning', { found })}
        {jobId !== null && (
          <button
            type="button"
            className="inventory-cancel"
            title={t('volumeView.cancelInventory')}
            aria-label={t('volumeView.cancelInventory')}
            onClick={() => void cancelJob(jobId)}
          >
            ✕
          </button>
        )}
      </>
    )
  }
  if (inventory.found === 0) return null // done in an earlier session
  return (
    <>
      {' '}
      ·{' '}
      {t(inventory.cancelled ? 'volumeView.inventoryCancelled' : 'volumeView.inventoryDone', {
        found,
      })}
    </>
  )
}
