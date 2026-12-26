import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import type { FsEntry } from '../../types/bindings'
import { formatBytes } from '../../utils/format'
import { childrenCount, childrenTitle } from '../../utils/fsChildren'
import { entryPath } from '../../utils/fsPath'
import { PartitionDetails } from './PartitionDetails'
import { useFsDate } from './useClock'

interface FsEntryDetailsProps {
  entry: FsEntry
  // The directory the entry lives in (POSIX), for the full path.
  dir: string
  // The volume the entry lives on -- its dates' basis (LT / UTC) comes from there.
  sourceId: number | null
}

// The "Détails" tab content for an item selected in the `FilesystemBrowser`
// (§9: "selecting an item shows its metadata"). Filesystem-native fields
// (cluster / node id, cluster count, FAT attributes, deleted flag) that
// `InfoPanel` — built for a `DataSource` — has no place for.
export function FsEntryDetails({ entry, dir, sourceId }: FsEntryDetailsProps) {
  const { t } = useTranslation()
  const { date } = useFsDate(sourceId, true)
  // `entryPath` (not a plain `joinFsPath`) resolves `.`/`..` to what they
  // actually denote -- `dir` itself / its parent -- rather than literally
  // concatenating "/.." onto `dir`.
  const fullPath = entryPath(dir, entry.name)
  const fields: Array<[string, ReactNode]> = [
    [t('filesystemBrowser.name'), entry.name],
    [t('infoPanel.path'), fullPath],
    [
      t('infoPanel.type'),
      entry.isDir ? t('addedSourcesTree.folderTitle') : t('addedSourcesTree.fileTitle'),
    ],
    [t('filesystemBrowser.logicalSize'), entry.isDir ? '—' : formatBytes(entry.logicalSize)],
    [t('filesystemBrowser.physicalSize'), formatBytes(entry.physicalSize)],
    [t('infoPanel.created'), date(entry.created, entry.timeBasis)],
    [t('infoPanel.modified'), date(entry.modified, entry.timeBasis)],
    [t('infoPanel.accessed'), date(entry.accessed, entry.timeBasis)],
    [t('filesystemBrowser.attributes'), entry.attributes.join(', ') || '—'],
    [t('filesystemBrowser.nodeId'), String(entry.nodeId)],
    [t('filesystemBrowser.clustersUsed'), String(entry.clustersUsed)],
    [t('filesystemBrowser.deletedLabel'), entry.deleted ? t('common.ok') : '—'],
  ]
  if (entry.children) {
    fields.push([
      t('filesystemBrowser.childrenLabel'),
      `${childrenTitle(t, entry.children)} ${childrenCount(entry.children)}`,
    ])
  }
  if (entry.recoveryStatus) {
    fields.push([
      t('filesystemBrowser.recoveryStatusLabel'),
      t(`filesystemBrowser.recoveryStatus.${entry.recoveryStatus}`),
    ])
  }
  // The table volumes and partitions use: one look for every "Détails".
  return <PartitionDetails fields={fields} fsInfo={null} />
}
