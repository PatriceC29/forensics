import { useTranslation } from 'react-i18next'
import { openFile } from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import type { SourceInfo } from '../../types/bindings'
import { fileKindIcon, fileKindTitle, type AddedSourceNode } from '../../utils/addedSources'
import { formatBytes } from '../../utils/format'
import { FsIcon } from '../icons/FsIcon'

interface DirectoryBrowserProps {
  node: Extract<AddedSourceNode, { kind: 'persisted' }>
  onFolderSelected: (node: Extract<AddedSourceNode, { kind: 'persisted' }>) => void
  onSourceSelected: (info: SourceInfo) => void
  onError: (message: string) => void
}

// The main panel's content once a folder (§5.1) is selected in the tree
// instead of a file -- a folder is never a `DataSource`, so there is no
// hex/text view for it. Lists its *direct* children only, files and
// subfolders alike (unlike the tree to its left, which shows only the
// folder hierarchy) -- an X-Ways-style directory browser, reusing
// `PartitionTable`'s own table styling (`.partition-table*` classes)
// rather than inventing a second table look for the main panel. Folders
// first, then files, both alphabetical -- the conventional file-browser
// default.
export function DirectoryBrowser({
  node,
  onFolderSelected,
  onSourceSelected,
  onError,
}: DirectoryBrowserProps) {
  const { t, i18n } = useTranslation()
  const markPersistedSourceOpened = useAppStore((s) => s.markPersistedSourceOpened)

  const children = node.children
    .filter((c): c is Extract<AddedSourceNode, { kind: 'persisted' }> => c.kind === 'persisted')
    .sort((a, b) => {
      const aIsFolder = a.source.backendKind === 'folder'
      const bIsFolder = b.source.backendKind === 'folder'
      if (aIsFolder !== bIsFolder) return aIsFolder ? -1 : 1
      return a.source.displayName.localeCompare(b.source.displayName, i18n.language)
    })

  // A file discovered by the folder walk is recognized as already-known by
  // `record_source_in_case`'s own `find_id` lookup (same as any other
  // file), so this is exactly `openFile` -- no new backend surface needed.
  async function handleOpenFile(child: Extract<AddedSourceNode, { kind: 'persisted' }>) {
    if (child.sourceInfo) {
      onSourceSelected(child.sourceInfo)
      return
    }
    if (!child.source.originPath) {
      onError(t('addedSourcesTree.noOriginError'))
      return
    }
    try {
      const info = await openFile(child.source.originPath, null, child.source.id)
      markPersistedSourceOpened(child.id, info)
      onSourceSelected(info)
    } catch (e) {
      onError(String(e))
    }
  }

  return (
    <div className="partition-table">
      <div className="partition-table-scheme">{node.source.displayName}</div>
      <div className="partition-table-scroll">
        <table>
          <thead>
            <tr>
              <th>{t('partitionTable.name')}</th>
              <th>{t('infoPanel.type')}</th>
              <th>{t('common.size')}</th>
            </tr>
          </thead>
          <tbody>
            {children.map((child) => {
              const isFolder = child.source.backendKind === 'folder'
              return (
                <tr
                  key={child.id}
                  className="directory-browser-row"
                  onClick={() =>
                    isFolder ? onFolderSelected(child) : void handleOpenFile(child)
                  }
                >
                  <td>
                    <FsIcon kind={fileKindIcon(child.source.backendKind)} />{' '}
                    {child.source.displayName}
                  </td>
                  <td>{fileKindTitle(t, child.source.backendKind)}</td>
                  <td>{isFolder ? '—' : formatBytes(child.source.sizeBytes ?? 0)}</td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </div>
  )
}
