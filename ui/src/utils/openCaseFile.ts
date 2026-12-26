import type { QueryClient } from '@tanstack/react-query'
import { filesystemDirQuery, openFilesystemFile } from '../api/tauri'
import type { FsEntry, SourceInfo } from '../types/bindings'
import { openVolumeOrHostByCaseRowId, type AddedSourceNode } from './addedSources'
import { parentFsPath } from './fsPath'

// A file the case knows (a tag's, an event's), opened for the panes that show
// one: its volume, a transient source on its bytes (to be closed), and its
// entry in its folder.
export async function openCaseFile(
  queryClient: QueryClient,
  addedSources: AddedSourceNode[],
  markOpened: (nodeId: string, info: SourceInfo) => void,
  f: { sourceId: number; path: string; address: string | null },
): Promise<{
  volume: SourceInfo
  preview: SourceInfo
  entry: { entry: FsEntry; dir: string } | null
}> {
  const volume = await openVolumeOrHostByCaseRowId(addedSources, f.sourceId, markOpened, f.address)
  const dir = parentFsPath(f.path)
  const name = f.path.split('/').filter(Boolean).pop() ?? f.path
  const [entries, preview] = await Promise.all([
    // Same cache entry `FilesystemBrowser` fills for this directory.
    queryClient.fetchQuery(filesystemDirQuery(volume.sourceId, dir)),
    openFilesystemFile(volume.sourceId, f.path, f.address),
  ])
  // By address: several entries can share a name (deleted ones especially). A
  // pre-file-table mark with no address yet falls back to the exact name, then
  // FAT's case-insensitive match.
  const entry =
    f.address != null
      ? entries.find((e) => e.address === f.address && e.name !== '.' && e.name !== '..')
      : (entries.find((e) => e.name === name) ??
        entries.find((e) => e.name.toLowerCase() === name.toLowerCase()))
  return { volume, preview, entry: entry ? { entry, dir } : null }
}
