import { useTranslation } from 'react-i18next'
import { useAppStore } from '../../store/useAppStore'
import type { AddedSourceNode } from '../../utils/addedSources'
import { formatBytes } from '../../utils/format'
import { formatTimestamp } from '../../utils/timezones'
import { PartitionDetails } from './PartitionDetails'

interface FolderDetailsProps {
  node: Extract<AddedSourceNode, { kind: 'persisted' }>
}

// The "Détails"/"Métadonnées" tab content for the active added-folder node
// (§5.1 -- a folder or a subfolder navigated to inside `DirectoryBrowser`),
// mirroring what `FsEntryDetails`/`FsEntryMetadata` already show for an
// entry selected in a real mounted volume's own `FilesystemBrowser`. One
// component reused for both tabs (unlike the live-filesystem pair): there is
// no format-specific "extra" metadata for a plain host folder/file beyond
// these common fields, so the two tabs are honestly identical here rather
// than a fabricated "exhaustive" duplicate. Hexadécimal/Texte/Aperçu stay
// disabled for this node in `MainPanel` -- a host folder has neither raw
// bytes nor a directory-entry table to show, unlike a live filesystem's own
// directory.
export function FolderDetails({ node }: FolderDetailsProps) {
  const { t, i18n } = useTranslation()
  const currentCase = useAppStore((s) => s.currentCase)
  const { source } = node
  const isFolder = source.backendKind === 'folder'
  const timezone = source.displayTimezone ?? currentCase?.displayTimezone ?? null

  const when = (v: Parameters<typeof formatTimestamp>[0]) =>
    formatTimestamp(v, i18n.language, timezone)
  const fields: Array<[string, string]> = [
    [t('filesystemBrowser.name'), source.displayName],
    [t('infoPanel.path'), source.originPath ?? '—'],
    [t('infoPanel.type'), isFolder ? t('addedSourcesTree.folderTitle') : t('addedSourcesTree.fileTitle')],
    [t('common.size'), isFolder || source.sizeBytes == null ? '—' : formatBytes(source.sizeBytes)],
    [t('infoPanel.created'), when(source.createdOn)],
    [t('infoPanel.modified'), when(source.modifiedOn)],
    [t('infoPanel.accessed'), when(source.accessedOn)],
  ]
  return <PartitionDetails fields={fields} fsInfo={null} />
}
