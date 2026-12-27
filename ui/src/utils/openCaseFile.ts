import { useQuery, useQueryClient, type QueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { closeSource, filesystemDirQuery, openFilesystemFile } from '../api/tauri'
import { useAppStore } from '../store/useAppStore'
import type { FsEntry, SourceInfo } from '../types/bindings'
import {
  findNodeByCaseRowId,
  isOnDevice,
  openVolumeOrHostByCaseRowId,
  type AddedSourceNode,
} from './addedSources'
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

// `openCaseFile` for what shows one file as long as it is on screen: its bytes
// are closed when it goes, or when it left before they were open.
export function useCaseFile(sourceId: number, path: string, address: string | null) {
  const queryClient = useQueryClient()
  const [opened, setOpened] = useState<Awaited<ReturnType<typeof openCaseFile>> | null>(null)
  const [error, setError] = useState<unknown>(null)
  useEffect(() => {
    let left = false
    let transient: number | null = null
    const close = (id: number) => void closeSource(id).catch(() => {})
    const { addedSources, markPersistedSourceOpened } = useAppStore.getState()
    openCaseFile(queryClient, addedSources, markPersistedSourceOpened, { sourceId, path, address })
      .then((o) => {
        if (left) return close(o.preview.sourceId)
        transient = o.preview.sourceId
        setOpened(o)
      })
      .catch((e) => !left && setError(e))
    return () => {
      left = true
      if (transient != null) close(transient)
    }
  }, [queryClient, sourceId, path, address])
  return { opened, error }
}

// The volume `file` is read from, opened on demand (without becoming the browser's):
// its runtime id once open, `undefined` until then. `null`: it can't be opened, or is on
// a disk of this computer, whose opening may ask for an administrator's password --
// drawing a picture isn't worth it, the examiner opens it.
export function useCaseVolume(
  file: { sourceId: number; address: string | null } | null | undefined,
): number | null | undefined {
  const roots = useAppStore((s) => s.addedSources)
  const node = file ? findNodeByCaseRowId(roots, file.sourceId) : null
  const info = node?.sourceInfo
  const open = info && !info.locked ? info.sourceId : undefined
  const closedDisk = open === undefined && node !== null && isOnDevice(node, roots)
  const { data, isError } = useQuery({
    queryKey: ['caseVolume', file?.sourceId],
    queryFn: async () => {
      const { addedSources, recordPersistedSourceOpened: record } = useAppStore.getState()
      const { sourceId, address } = file!
      return (await openVolumeOrHostByCaseRowId(addedSources, sourceId, record, address)).sourceId
    },
    enabled: file != null && open === undefined && !closedDisk,
    retry: false,
    staleTime: Infinity,
  })
  return open ?? data ?? (closedDisk || isError ? null : undefined)
}
