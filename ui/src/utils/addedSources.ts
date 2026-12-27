import type { TFunction } from 'i18next'
import {
  openApfsSnapshot,
  openApfsVolume,
  openDevice,
  openFile,
  openImage,
  openIosBackup,
  openVolumeFile,
  openLv,
  openVmSnapshot,
  openHostSource,
  openPartition,
  openVssSnapshot,
} from '../api/tauri'
import i18n from '../i18n'
import { withActivity } from './activity'
import type { FsIconKind } from './fsIcons'
// Read lazily, inside `ensureSourceOpen` only (the store imports this
// module's helpers at load time; nothing here reads the store then).
import { useAppStore } from '../store/useAppStore'
import type {
  CaseSourceSummary,
  DeviceInfo,
  HostSummary,
  PartitionRow,
  SourceInfo,
} from '../types/bindings'
import { Told } from './told'

// Shared by DeviceList (the picker) and AddedSourcesTree (the pinned tree,
// live 'device' nodes and reopened-from-case 'persisted' nodes alike) --
// all three pick the same icon/title from the same three facts (snapshot,
// has children, physical vs. logical).
export function deviceKindIcon(
  isSnapshot: boolean,
  hasChildren: boolean,
  isPhysical: boolean,
): FsIconKind {
  return isSnapshot ? 'snapshot' : hasChildren ? 'folder' : isPhysical ? 'harddisk' : 'volume'
}

export function deviceKindTitle(
  t: TFunction,
  isSnapshot: boolean,
  hasChildren: boolean,
  isPhysical: boolean,
): string {
  if (isSnapshot) return t('addedSourcesTree.snapshotTitle')
  if (hasChildren) return t('addedSourcesTree.containerTitle')
  return isPhysical ? t('addedSourcesTree.physicalDiskTitle') : t('addedSourcesTree.logicalVolumeTitle')
}

// Shared by both `file`-kind (added this session) and `persisted`-kind
// (recovered from the case file, §6.4) tree nodes, so a source shows the
// same icon whether it's freshly added or found again after a case
// reopen — before this helper existed, only the `persisted` branch looked
// at `backendKind` at all, which would have shown a RAW image (§5.3) with
// a device-style icon there but a plain 📄 in the same session it was
// added, an inconsistency caught while wiring up RAW/DD support.
export function fileKindIcon(backendKind: string, deviceKind?: string | null): FsIconKind {
  // A file of a volume added as a source: what the examiner said it is.
  if (backendKind === 'volume_file') {
    if (deviceKind === 'disk' || deviceKind === 'virtual_disk') return 'diskimage'
    if (deviceKind === 'archive') return 'archive'
    if (deviceKind === 'memory') return 'system'
    return 'file'
  }
  // A folder (§5.1) is a pure container, never itself opened.
  if (backendKind === 'folder') return 'folder'
  // A disk image (RAW/DD, E01, DMG, the virtual disk formats) is a disc.
  if (isImageKind(backendKind)) return 'diskimage'
  // A snapshot -- an APFS one, a VSS shadow copy -- is a camera: the state
  // of its volume at one moment; a VM's, its own colour and a screen.
  if (backendKind === 'vm_snapshot') return 'vmSnapshot'
  if (backendKind === 'apfs_snapshot' || backendKind === 'vss_snapshot') return 'snapshot'
  // A phone's backup is a phone, not a slice of a disk.
  if (backendKind === 'ios_backup') return 'phone'
  // A partition, an APFS volume and an LVM logical volume are real
  // volumes: a slice of a disk. The tree's nesting already says which disk.
  if (backendKind === 'partition' || backendKind === 'apfs_volume' || backendKind === 'lv') {
    return 'volume'
  }
  return 'file'
}

// Sources added through "Ajouter une image disque" (§5.3/§5.4): opened by
// `openImage`, their partitions (and a virtual disk's snapshots) detected.
const IMAGE_KINDS = new Set([
  'raw_image',
  'e01_image',
  'dmg_image',
  'vhd_image',
  'vhdx_image',
  'vmdk_image',
  'vdi_image',
  'qcow2_image',
  'aff4_image',
])

export function isImageKind(backendKind: string): boolean {
  return IMAGE_KINDS.has(backendKind)
}

// A virtual machine disk (§5.4): it may have snapshots.
export function isVirtualDiskKind(backendKind: string): boolean {
  return isImageKind(backendKind) && !['raw_image', 'e01_image', 'dmg_image', 'aff4_image'].includes(backendKind)
}

export function fileKindTitle(
  t: TFunction,
  backendKind: string,
  deviceKind?: string | null,
): string {
  if (backendKind === 'volume_file') {
    return t(`addedSourcesTree.volumeFileTitle.${deviceKind ?? 'unknown'}`, {
      defaultValue: t('addedSourcesTree.fileTitle'),
    })
  }
  if (backendKind === 'folder') return t('addedSourcesTree.folderTitle')
  if (backendKind === 'partition') return t('addedSourcesTree.partitionTitle')
  if (backendKind === 'apfs_volume') return t('addedSourcesTree.apfsVolumeTitle')
  if (backendKind === 'apfs_snapshot') return t('addedSourcesTree.apfsSnapshotTitle')
  if (backendKind === 'vss_snapshot') return t('addedSourcesTree.vssSnapshotTitle')
  if (backendKind === 'lv') return t('addedSourcesTree.lvTitle')
  if (backendKind === 'ios_backup') return t('addedSourcesTree.iosBackupTitle')
  if (backendKind === 'raw_image') return t('addedSourcesTree.rawImageTitle')
  if (backendKind === 'e01_image') return t('addedSourcesTree.e01ImageTitle')
  if (backendKind === 'dmg_image') return t('addedSourcesTree.dmgImageTitle')
  if (backendKind === 'vhd_image') return t('addedSourcesTree.vhdImageTitle')
  if (backendKind === 'vhdx_image') return t('addedSourcesTree.vhdxImageTitle')
  if (backendKind === 'vmdk_image') return t('addedSourcesTree.vmdkImageTitle')
  if (backendKind === 'vdi_image') return t('addedSourcesTree.vdiImageTitle')
  if (backendKind === 'qcow2_image') return t('addedSourcesTree.qcow2ImageTitle')
  if (backendKind === 'aff4_image') return t('addedSourcesTree.aff4ImageTitle')
  if (backendKind === 'vm_snapshot') return t('addedSourcesTree.vmSnapshotTitle')
  return t('addedSourcesTree.fileTitle')
}

// The tree label a disk image's partition gets when it's first discovered
// (`AppShell.tsx`): "Partition N - label", the label being the volume's own
// (the filesystem's: what its content calls itself) when it has one, else
// GPT's partition-table name (see `PartitionEntry`'s doc comment for why they
// are separate), or just "Partition N" when neither is set. `number` counts
// the real (not unallocated) rows in table order, 1-based.
export function partitionDisplayName(t: TFunction, row: PartitionRow, number: number): string {
  const title = `${t('addedSourcesTree.partitionTitle')} ${number}`
  const name = row.volumeLabel?.trim() || row.name?.trim()
  return name ? `${title} - ${name}` : title
}

// The partition-table row's child in the Sources tree, if it has one: an
// image's partitions are recorded keyed by their start; a device's children
// carry no offset, so the one whose size is the row's, if exactly one is.
export function partitionChildNode(
  parent: AddedSourceNode | null,
  row: PartitionRow,
): AddedSourceNode | null {
  if (row.isUnallocated || !parent) return null
  const byOffset = parent.children.find(
    (c) => c.kind === 'persisted' && c.source.partitionOffset === row.start,
  )
  if (byOffset) return byOffset
  const bySize = parent.children.filter((c) => {
    if (c.kind === 'device') return !c.device.isSnapshot && c.device.sizeBytes === row.size
    return c.kind === 'persisted' && !c.source.isSnapshot && c.source.sizeBytes === row.size
  })
  return bySize.length === 1 ? bySize[0] : null
}

// A source explicitly added to the left "Sources" panel — either a single
// file (always immediately opened, no lock concept) or a device, pinned
// together with its full descendant subtree (partitions/volumes/snapshots)
// as already known from the unprivileged `listDevices()` call. A device
// node's own `sourceInfo` stays `null` (locked) until the user clicks it
// and confirms the privileged open — pinning a subtree deliberately does
// not open anything by itself, to avoid firing off several elevation
// prompts / unmounts at once for one "add".
//
// A `persisted` node is the reopen-a-case counterpart of a locked device
// node: recovered from the case file's `source` table (§6.4) when a case
// is opened, `sourceInfo` starts `null` (spec decision: sources are never
// auto-reopened) and is filled in once the user clicks it and confirms.
// Nested via `parentId`, mirroring the case's own `parent_source_id` —
// `recordDeviceSubtree` persists a whole disk/volume/snapshot shape when
// it's pinned, not just whatever leaf later gets opened, so this is never
// flatter than the tree the user originally built (§6.4, X-Ways-style).
// A `'file'` node's `children` is always empty for a plain file — only a
// disk image whose partition table was detected at add time gets any
// (`'persisted'`-kind, see `AppShell.tsx`'s `handleAddPathLike`): the same
// `CaseSourceSummary` shape `recordPartitionChildren` returns is reused
// as-is, not a new synthetic node type, since a partition child is
// identical whether it was just discovered this session or recovered from
// a reopened case (`buildPersistedTree` below already renders it either
// way, keyed only by `parentId`).
export type AddedSourceNode =
  | { kind: 'file'; id: string; hostId: number; sourceInfo: SourceInfo; children: AddedSourceNode[] }
  | {
      kind: 'device'
      id: string
      hostId: number
      device: DeviceInfo
      sourceInfo: SourceInfo | null
      // This node's own case row id (`RecordSubtreeResult.rowIds`, keyed
      // by device id) -- known from the moment the subtree is pinned, not
      // only once opened (`sourceInfo.sourceRowId` covers that case), so a
      // never-opened device can still be deleted properly (`deleteSource`)
      // instead of only hidden client-side.
      rowId: number | null
      children: AddedSourceNode[]
    }
  | {
      kind: 'persisted'
      id: string
      hostId: number
      source: CaseSourceSummary
      sourceInfo: SourceInfo | null
      children: AddedSourceNode[]
    }

// A node's own display name regardless of variant -- used by
// `groupRootsByHost` as a fallback host label for a host not yet reflected
// in the frontend's `hosts` list (a source just added this session, before
// the follow-up `listHosts()` refresh resolves).
export function nodeDisplayName(node: AddedSourceNode): string {
  if (node.kind === 'file') return node.sourceInfo.displayName
  if (node.kind === 'device') return node.device.displayName
  return node.source.displayName
}

export interface HostGroup {
  hostId: number
  hostName: string
  roots: AddedSourceNode[]
}

// Groups top-level `roots` by the case host they belong to (§6.4),
// preserving first-seen order for both hosts and the roots within each --
// purely a render-time computation, no new tree-node kind or persisted
// shape. Falls back to the first root's own display name when `hosts`
// doesn't have the id yet (see `nodeDisplayName`).
export function groupRootsByHost(roots: AddedSourceNode[], hosts: HostSummary[]): HostGroup[] {
  const nameById = new Map(hosts.map((h) => [h.id, h.name]))
  const indexByHostId = new Map<number, number>()
  const groups: HostGroup[] = []
  for (const root of roots) {
    let idx = indexByHostId.get(root.hostId)
    if (idx === undefined) {
      idx = groups.length
      indexByHostId.set(root.hostId, idx)
      groups.push({
        hostId: root.hostId,
        hostName: nameById.get(root.hostId) ?? nodeDisplayName(root),
        roots: [],
      })
    }
    groups[idx].roots.push(root)
  }
  // A host created empty (`ManageHostsModal`'s "Créer un hôte…", ahead of
  // moving a source under it) has no root here at all -- appended with no
  // roots so it still gets its own row, instead of being invisible until
  // something is pinned under it.
  for (const h of hosts) {
    if (!indexByHostId.has(h.id)) {
      groups.push({ hostId: h.id, hostName: h.name, roots: [] })
    }
  }
  return groups
}

// Rewrites `rowId`'s own node (found the same way `nodeRowId` matches, see
// there) and its whole subtree to `hostId` -- the in-memory counterpart of
// the backend's `move_source_to_host`, same shape as `reassignHostId` above
// but scoped to one subtree (found by row id) rather than every node
// currently on a given host.
export function moveSubtreeHostId(
  roots: AddedSourceNode[],
  rowId: number,
  hostId: number,
): AddedSourceNode[] {
  function setHost(node: AddedSourceNode): AddedSourceNode {
    return { ...node, hostId, children: node.children.map(setHost) }
  }
  function walk(node: AddedSourceNode): AddedSourceNode {
    if (nodeRowId(node) === rowId) return setHost(node)
    return { ...node, children: node.children.map(walk) }
  }
  return roots.map(walk)
}

// Rewrites every node anywhere in `roots` (not just top-level roots --
// a merge, like the backend's `UPDATE source SET host_id=... WHERE
// host_id=...`, touches every source row regardless of tree position)
// whose `hostId` is `fromId` to `intoId` -- the in-memory counterpart of
// `mergeHosts` (§6.4), applied right after that IPC call succeeds so the
// tree regroups immediately instead of waiting for a case reopen.
export function reassignHostId(
  roots: AddedSourceNode[],
  fromId: number,
  intoId: number,
): AddedSourceNode[] {
  function walk(node: AddedSourceNode): AddedSourceNode {
    const hostId = node.hostId === fromId ? intoId : node.hostId
    return { ...node, hostId, children: node.children.map(walk) }
  }
  return roots.map(walk)
}

// What a relocatable source points at (§6.4, `case::relocation`) -- the
// picker to offer. `null`: read through its parent, follows it.
export type RelocationKind = 'file' | 'image' | 'folder' | 'device'

export function relocationKind(backendKind: string): RelocationKind | null {
  if (isImageKind(backendKind)) return 'image'
  switch (backendKind) {
    case 'local_file':
      return 'file'
    case 'folder':
      return 'folder'
    case 'physical_device':
      return 'device'
    default:
      return null
  }
}

// Whether `node` can't be read: it, or a source it's read through (an
// image's partition, a folder's file), is missing and was left unavailable
// at case open (`unavailableRowIds`, top-most missing rows only).
export function isNodeUnavailable(
  node: AddedSourceNode,
  roots: AddedSourceNode[],
  unavailableRowIds: Set<number>,
): boolean {
  let current: AddedSourceNode | null = node
  for (let hops = 0; current && hops < 64; hops++) {
    const rowId = nodeRowId(current)
    if (rowId != null && unavailableRowIds.has(rowId)) return true
    const parentId: number | null = current.kind === 'persisted' ? current.source.parentId : null
    current = parentId != null ? findNodeByCaseRowId(roots, parentId) : null
  }
  return false
}

// Whether `node` is read from a disk of this computer: it, or a source it's
// read through, is a device.
export function isOnDevice(node: AddedSourceNode, roots: AddedSourceNode[]): boolean {
  let current: AddedSourceNode | null = node
  for (let hops = 0; current && hops < 64; hops++) {
    if (deviceOf(current)) return true
    const parentId: number | null = current.kind === 'persisted' ? current.source.parentId : null
    current = parentId != null ? findNodeByCaseRowId(roots, parentId) : null
  }
  return false
}

// Every tree node that can't be read (see `isNodeUnavailable`), in one pass:
// a node is nested under the source it's read through, so unavailability
// just propagates down -- rather than one whole-tree ancestor search per
// rendered row, which made rendering quadratic in a large case.
export function unavailableNodeIds(
  roots: AddedSourceNode[],
  unavailableRowIds: Set<number>,
): Set<string> {
  const out = new Set<string>()
  if (unavailableRowIds.size === 0) return out
  const walk = (node: AddedSourceNode, inherited: boolean) => {
    const rowId = nodeRowId(node)
    const unavailable = inherited || (rowId != null && unavailableRowIds.has(rowId))
    if (unavailable) out.add(node.id)
    node.children.forEach((c) => walk(c, unavailable))
  }
  roots.forEach((r) => walk(r, false))
  return out
}

// The in-memory counterpart of a successful `relocateSource`: every
// persisted node whose row came back gets its new location (a folder's
// files are rebased with it).
export function applyRelocatedSources(
  roots: AddedSourceNode[],
  rows: CaseSourceSummary[],
): AddedSourceNode[] {
  const byId = new Map(rows.map((r) => [r.id, r]))
  function walk(node: AddedSourceNode): AddedSourceNode {
    const children = node.children.map(walk)
    if (node.kind === 'persisted' && byId.has(node.source.id)) {
      return { ...node, source: byId.get(node.source.id)!, children }
    }
    return { ...node, children }
  }
  return roots.map(walk)
}

// Adds `rows` (sources recorded under the volume with case row `parentRowId`
// since the tree was drawn: its phone backups) as children of that volume's
// node. A row already there keeps its place (and takes its current name), so
// asking twice changes nothing.
export function withPersistedChildren(
  roots: AddedSourceNode[],
  parentRowId: number,
  rows: CaseSourceSummary[],
): AddedSourceNode[] {
  function walk(node: AddedSourceNode): AddedSourceNode {
    const children = node.children.map(walk)
    if (nodeRowId(node) !== parentRowId) return { ...node, children }
    const known = new Set(
      children.flatMap((c) => (c.kind === 'persisted' ? [c.source.id] : [])),
    )
    // A row already there keeps its place but takes the name it has now (a phone
    // backup recorded before its model and date were in it).
    const names = new Map(rows.map((r) => [r.id, r.displayName]))
    const renamed = children.map((c) =>
      c.kind === 'persisted' &&
      names.has(c.source.id) &&
      names.get(c.source.id) !== c.source.displayName
        ? { ...c, source: { ...c.source, displayName: names.get(c.source.id)! } }
        : c,
    )
    const added: AddedSourceNode[] = rows
      .filter((r) => r.parentId === parentRowId && !known.has(r.id))
      .map((source) => ({
        kind: 'persisted' as const,
        id: `persisted-${source.id}`,
        hostId: source.hostId,
        source,
        sourceInfo: null,
        children: [],
      }))
    return { ...node, children: [...renamed, ...added] }
  }
  return roots.map(walk)
}

// Rebuilds the nested tree a case's persisted sources had when they were
// added, from the flat `parentId`-linked list `listCaseSources()` returns.
export function buildPersistedTree(sources: CaseSourceSummary[]): AddedSourceNode[] {
  function childrenOf(parentId: number | null): AddedSourceNode[] {
    return sources
      .filter((s) => s.parentId === parentId)
      .map((s) => ({
        kind: 'persisted' as const,
        id: `persisted-${s.id}`,
        hostId: s.hostId,
        source: s,
        sourceInfo: null,
        children: childrenOf(s.id),
      }))
  }
  return childrenOf(null)
}

// Sets `sourceInfo` on the persisted node `id` once its lazy reopen (direct
// click-to-open, see `AddedSourcesTree.handleReopenPersisted`) succeeds --
// the `persisted`-tree counterpart of
// `markDeviceOpened` below. Descends into `'file'` nodes too (not just
// `'persisted'`) since a freshly-added disk image's own partition children
// are `'persisted'`-kind nested under a `'file'` root (§5.3) -- `'device'`
// is deliberately excluded, a `'persisted'` node never nests under one.
export function markPersistedSourceOpened(
  roots: AddedSourceNode[],
  id: string,
  info: SourceInfo,
): AddedSourceNode[] {
  function walk(node: AddedSourceNode): AddedSourceNode {
    if (node.kind !== 'persisted' && node.kind !== 'file') return node
    if (node.kind === 'persisted' && node.id === id) return { ...node, sourceInfo: info }
    return { ...node, children: node.children.map(walk) }
  }
  return roots.map(walk)
}

export function fileNodeId(info: SourceInfo): string {
  return info.originPath ?? `file-${info.sourceId}`
}

// This node's own case row id, if known -- always known for `'file'`
// (`SourceInfo.sourceRowId`) and `'persisted'` (`source.id`); for
// `'device'`, known once opened (same `sourceRowId`) or, even unopened,
// from `rowId` (`record_device_subtree`'s response, see
// `buildDeviceSubtree`). `null` only for a `'device'` node pinned before
// this field existed in an already-open session -- vanishingly rare, and
// harmless: `deleteSource` just can't be called for it, the tree's own
// client-side removal (`removeSourceNode`) still works.
export function nodeRowId(node: AddedSourceNode): number | null {
  if (node.kind === 'persisted') return node.source.id
  return node.sourceInfo?.sourceRowId ?? (node.kind === 'device' ? node.rowId : null)
}

// The identity to use for a device across time (dedup, absorption,
// open-state tracking) -- prefer the durable `volumeUuid` when the backend
// reports one (macOS volumes/partitions) over the transient `deviceId`,
// which macOS can reassign to the same physical volume across a
// remount (see `DeviceInfo.volumeUuid`'s doc comment in bindings.ts /
// the Rust `DeviceInfo` struct for why). Falls back to `deviceId` for
// whole physical disks and on platforms with no volume-UUID concept.
export function deviceIdentity(device: DeviceInfo): string {
  return device.volumeUuid ?? device.deviceId
}

// Builds the subtree rooted at `root` from the flat `allDevices` list's
// parent/child relationships, carrying forward any already-open state from
// `previouslyOpened` (keyed by stable device identity) for nodes that were
// opened under a prior, now-superseded standalone addition -- see
// `flattenOpenedInfo`. Parent/child matching itself stays keyed by the raw
// `deviceId`/`parentDeviceId` fields -- that's how the backend expresses
// the tree's shape in *this* `listDevices()` snapshot; only the node's own
// identity (used to recognize "the same volume" across separate
// snapshots/add actions) needs to be the stable one.
export function buildDeviceSubtree(
  root: DeviceInfo,
  allDevices: DeviceInfo[],
  previouslyOpened: Map<string, SourceInfo>,
  hostId: number,
  rowIds: Record<string, number>,
): AddedSourceNode {
  const children = allDevices
    .filter((d) => d.parentDeviceId === root.deviceId)
    .map((child) => buildDeviceSubtree(child, allDevices, previouslyOpened, hostId, rowIds))
  return {
    kind: 'device',
    id: deviceIdentity(root),
    hostId,
    device: root,
    sourceInfo: previouslyOpened.get(deviceIdentity(root)) ?? null,
    rowId: rowIds[root.deviceId] ?? null,
    children,
  }
}

// `root` and its full descendant subtree, flattened pre-order (parents
// before children) from the same `allDevices` list `buildDeviceSubtree`
// reads -- what `recordDeviceSubtree` needs to persist the whole pinned
// shape, not just `root` itself.
export function flattenSubtree(root: DeviceInfo, allDevices: DeviceInfo[]): DeviceInfo[] {
  const children = allDevices.filter((d) => d.parentDeviceId === root.deviceId)
  return [root, ...children.flatMap((child) => flattenSubtree(child, allDevices))]
}

// Every device id anywhere in `roots`, at any depth -- used both to grey
// out already-added rows in the picker and to check whether a candidate
// device is already covered by an existing addition. Also matches a
// `'persisted'` node recovered after a case reopen (§6.4) -- not just a
// live `'device'` one -- since a device pinned in an earlier session and
// never reopened this one is just as much "already added" as one that's
// live; missing this case was the reason the same disk could be pinned
// twice across a reopen. `'persisted'`'s own children are still walked
// even though only a `'device'`/`'persisted'` node itself can match here,
// since a `'persisted'` device subtree nests further `'persisted'` nodes
// the same way a live one nests further `'device'` ones.
export function collectCoveredDeviceIds(roots: AddedSourceNode[]): Set<string> {
  const ids = new Set<string>()
  function walk(node: AddedSourceNode) {
    if (node.kind === 'device') {
      ids.add(node.id)
    } else if (node.kind === 'persisted' && node.source.deviceId !== null) {
      ids.add(node.source.volumeUuid ?? node.source.deviceId)
    }
    node.children.forEach(walk)
  }
  roots.forEach(walk)
  return ids
}

// Finds a `'file'` or `'persisted'` node anywhere in `roots` backed by the
// same file-system path -- the file-path counterpart of
// `collectCoveredDeviceIds` above, used to warn instead of silently adding
// a second tree node for a file, folder, or disk image already in the
// case (including one recovered after a case reopen but not yet
// reopened this session, the same gap `collectCoveredDeviceIds` had for
// devices).
export function findNodeByOriginPath(roots: AddedSourceNode[], path: string): AddedSourceNode | null {
  return findNode(
    roots,
    (n) =>
      (n.kind === 'file' && n.sourceInfo.originPath === path) ||
      (n.kind === 'persisted' && n.source.originPath === path),
  )
}

// Flattens `sourceInfo` from every device node across the whole forest
// (not just top-level roots) into a single id -> SourceInfo map. Needed so
// a later addition can absorb open state from *any* number of previously
// separate standalone additions, not just a single top-level match -- e.g.
// a container added alone, then one of its volumes added alone too, then
// finally the physical disk: the disk's new subtree must recover the open
// state from both.
export function flattenOpenedInfo(roots: AddedSourceNode[]): Map<string, SourceInfo> {
  const map = new Map<string, SourceInfo>()
  function walk(node: AddedSourceNode) {
    if (node.kind !== 'device') return
    if (node.sourceInfo) map.set(node.id, node.sourceInfo)
    node.children.forEach(walk)
  }
  roots.forEach(walk)
  return map
}

// Returns the updated roots: any existing top-level entry now covered by
// `newRoot`'s own subtree is removed (the "parent absorbs child" case;
// `newRoot` must already have been built with that child's open state
// carried forward via `flattenOpenedInfo` + `buildDeviceSubtree`), then
// `newRoot` is appended. An exact re-add of an already-covered top-level
// device can't reach this function in practice -- the picker disables
// already-covered rows -- so no special-casing for that is needed here.
export function addOrAbsorb(
  roots: AddedSourceNode[],
  newRoot: AddedSourceNode,
): AddedSourceNode[] {
  const covered = collectCoveredDeviceIds([newRoot])
  const withoutAbsorbed = roots.filter((r) => !(r.kind === 'device' && covered.has(r.id)))
  return [...withoutAbsorbed, newRoot]
}

// Immutable path-rebuild to set a device node's `sourceInfo` once opened
// -- no immutability library in this project's dependencies, and tree
// depth here is shallow enough (physical disk -> APFS container -> volume
// -> snapshot at most) that a plain recursive rebuild is proportionate.
export function markDeviceOpened(
  roots: AddedSourceNode[],
  deviceId: string,
  info: SourceInfo,
): AddedSourceNode[] {
  function walk(node: AddedSourceNode): AddedSourceNode {
    if (node.kind !== 'device') return node
    if (node.id === deviceId) return { ...node, sourceInfo: info }
    return { ...node, children: node.children.map(walk) }
  }
  return roots.map(walk)
}

// Depth-first search over the whole forest, shared by the three
// `findNodeBy*` lookups below -- they differ only in what identity they
// match on, never in how they walk.
function findNode(
  roots: AddedSourceNode[],
  matches: (node: AddedSourceNode) => boolean,
): AddedSourceNode | null {
  for (const node of roots) {
    if (matches(node)) return node
    const found = findNode(node.children, matches)
    if (found) return found
  }
  return null
}

// The node holding `node` as a child.
export function findParentNode(
  roots: AddedSourceNode[],
  node: AddedSourceNode,
): AddedSourceNode | null {
  return findNode(roots, (n) => n.children.includes(node))
}

// What a device-backed node (a live `'device'` one, or a `'persisted'` one
// recovered from the case) says about its device; `null` for any other node.
export function deviceOf(node: AddedSourceNode | null): {
  deviceId: string
  displayName: string
  sizeBytes: number | null
  isSnapshot: boolean
  kind: string | null
} | null {
  if (node?.kind === 'device') {
    const d = node.device
    return {
      deviceId: d.deviceId,
      displayName: d.displayName,
      sizeBytes: d.sizeBytes,
      isSnapshot: d.isSnapshot,
      kind: d.kind,
    }
  }
  const recorded = node?.kind === 'persisted' ? node.source : null
  if (recorded?.deviceId != null) {
    const s = recorded
    return {
      deviceId: recorded.deviceId,
      displayName: s.displayName,
      sizeBytes: s.sizeBytes,
      isSnapshot: s.isSnapshot,
      kind: s.deviceKind,
    }
  }
  return null
}

// Finds the node anywhere in `roots` whose own `sourceInfo` is the active
// source (matched by `sourceId`, the only field guaranteed unique) — a
// locked device node (`sourceInfo: null`) can never match, so this only
// ever finds a file node or an already-opened device node, both valid
// removal targets.
export function findNodeBySourceId(
  roots: AddedSourceNode[],
  sourceId: number,
): AddedSourceNode | null {
  return findNode(roots, (n) => n.sourceInfo?.sourceId === sourceId)
}

// Rewrites the `displayTimezone` (§6.6) on the node whose own `sourceInfo`
// matches `sourceId`, wherever it sits -- unlike `markDeviceOpened`, this
// walks every kind (a `file` node can be the target too, not just
// `device`/`persisted`), since a timezone override applies to any open
// source regardless of how it was added.
export function setSourceInfoTimezone(
  roots: AddedSourceNode[],
  sourceId: number,
  timezone: string | null,
): AddedSourceNode[] {
  function walk(node: AddedSourceNode): AddedSourceNode {
    if (node.sourceInfo?.sourceId === sourceId) {
      return { ...node, sourceInfo: { ...node.sourceInfo, displayTimezone: timezone } }
    }
    return { ...node, children: node.children.map(walk) }
  }
  return roots.map(walk)
}

// Finds the node anywhere in `roots` by its own tree identity -- unlike
// `findNodeBySourceId`, this also matches a locked device node
// (`sourceInfo: null`), e.g. one that failed to open (permission denied,
// I/O error, ...) and so can never become the active source, but still
// needs to be removable from the tree.
export function findNodeById(roots: AddedSourceNode[], id: string): AddedSourceNode | null {
  return findNode(roots, (n) => n.id === id)
}

// Finds a node by its durable case-row identity (`SourceInfo.sourceRowId`
// for a `'file'` node, `CaseSourceSummary.id` for a `'persisted'` one)
// rather than its runtime `sourceId` (reassigned every reopen) or tree
// `id`. Used to resolve a partition child's *parent* image node before
// opening it (`AddedSourcesTree`): `CaseSourceSummary.parentId` is a case
// row id, and the parent may be either a live `'file'` node (image added
// this session) or a `'persisted'` one (recovered after a case reopen).
// The case rows of the phone backups (`ios_backup`) among the added sources:
// what they hold is listed under each backup's own node of the Artefacts tree.
export function backupRowIds(roots: AddedSourceNode[]): number[] {
  const out: number[] = []
  const walk = (nodes: AddedSourceNode[]) => {
    for (const n of nodes) {
      if (n.kind === 'persisted' && n.source.backendKind === 'ios_backup') out.push(n.source.id)
      walk(n.children)
    }
  }
  walk(roots)
  return out
}

export function findNodeByCaseRowId(
  roots: AddedSourceNode[],
  rowId: number,
): AddedSourceNode | null {
  return findNode(roots, (n) => nodeRowId(n) === rowId)
}

// The openings under way (`ensureSourceOpen`), by case and node.
const opening = new Map<string, Promise<SourceInfo>>()

// Opens `node`, first recursively opening whichever not-yet-open ancestors
// it needs -- currently only a partition child (§5.3) has such a
// dependency, since `openPartition` wraps its parent image's already-open
// runtime source rather than opening anything of its own. A free function
// (not a method on `AddedSourcesTree`) so both a direct row click there and
// the Sources-tree navigation restored on a case reopen (§6.x, same
// component's own restore effect) share the exact one path a persisted
// node ever opens through -- `backendKind` in particular must route an
// E01/raw image through `openImage`, never the generic `openFile`, or it
// loses EWF decompression and reopens as an opaque flat file.
export async function ensureSourceOpen(
  node: Extract<AddedSourceNode, { kind: 'persisted' }>,
  roots: AddedSourceNode[],
  markOpened: (nodeId: string, info: SourceInfo) => void,
): Promise<SourceInfo> {
  // Already open: nothing to wait for, nothing to say.
  if (node.sourceInfo && !node.sourceInfo.locked) return node.sourceInfo
  // Being opened (the tree's restored selection, a conversation's pictures): that
  // one is waited for, a second handle would never be closed.
  const key = `${useAppStore.getState().currentCase?.path}|${node.id}`
  const underWay = opening.get(key)
  if (underWay) {
    const info = await underWay
    markOpened(node.id, info)
    return info
  }
  // The first reading of a source on a slow disk lasts: the window says which
  // one is being opened (`ActivityModal`).
  const run = withActivity(
    i18n.t('activity.openSource', { name: node.source.displayName }),
    null,
    () => openSourceNode(node, roots, markOpened),
  )
  opening.set(key, run)
  try {
    return await run
  } finally {
    opening.delete(key)
  }
}

async function openSourceNode(
  node: Extract<AddedSourceNode, { kind: 'persisted' }>,
  roots: AddedSourceNode[],
  markOpened: (nodeId: string, info: SourceInfo) => void,
): Promise<SourceInfo> {
  // A still-`locked` BitLocker partition is deliberately *not* returned
  // from cache: unlike every other source, opening it again is not a
  // no-op -- the backend retries the case's trousseau from scratch
  // (`maybe_unlock_bitlocker`), so a password/recovery key added *after*
  // the first (failed) open gets a real chance without a dedicated
  // "unlock" action -- the existing "click to open"/"Recharger" gesture
  // already means exactly that for this one case.
  if (node.sourceInfo && !node.sourceInfo.locked) return node.sourceInfo
  if (isNodeUnavailable(node, roots, useAppStore.getState().unavailableRowIds)) {
    throw new Told(i18n.t('relocation.unavailableError'))
  }
  const { source } = node
  // A folder added on its own is a volume of this machine, never raw bytes:
  // what a restored navigation or a treatment asks to open (opened again for
  // the same row, `openHostSource` returns the first handle).
  if (source.backendKind === 'folder' && source.parentId == null && source.originPath != null) {
    return openHostSource(source.originPath, source.id)
  }
  let info: SourceInfo
  if (source.partitionOffset != null) {
    const parentNode =
      source.parentId != null ? findNodeByCaseRowId(roots, source.parentId) : null
    if (!parentNode || (parentNode.kind !== 'file' && parentNode.kind !== 'persisted')) {
      throw new Told(i18n.t('addedSourcesTree.noOriginError'))
    }
    const parentInfo =
      parentNode.kind === 'persisted'
        ? await ensureSourceOpen(parentNode, roots, markOpened)
        : parentNode.sourceInfo
    info = await openPartition(
      parentInfo.sourceId,
      source.partitionOffset,
      source.sizeBytes ?? 0,
      source.displayName,
    )
  } else if (source.backendKind === 'vss_snapshot' && source.volumeUuid != null) {
    // Unlike a partition, this needs *two* ancestor hops: the partition
    // node just for its (static, always-known) `partitionOffset` -- it
    // never itself needs opening -- and that partition's own parent image,
    // which does. `openVssSnapshot` mirrors `openPartition`: it takes the
    // *image's* sourceId, not the partition's, since `VssSnapshotSource`
    // does its own offset math against the raw image (see
    // `forensics_core::vss`'s own module doc).
    const partitionNode =
      source.parentId != null ? findNodeByCaseRowId(roots, source.parentId) : null
    if (
      !partitionNode ||
      partitionNode.kind !== 'persisted' ||
      partitionNode.source.partitionOffset == null
    ) {
      throw new Told(i18n.t('addedSourcesTree.noOriginError'))
    }
    const imageParentId = partitionNode.source.parentId
    const imageNode = imageParentId != null ? findNodeByCaseRowId(roots, imageParentId) : null
    if (!imageNode || (imageNode.kind !== 'file' && imageNode.kind !== 'persisted')) {
      throw new Told(i18n.t('addedSourcesTree.noOriginError'))
    }
    const imageInfo =
      imageNode.kind === 'persisted'
        ? await ensureSourceOpen(imageNode, roots, markOpened)
        : imageNode.sourceInfo
    info = await openVssSnapshot(
      imageInfo.sourceId,
      partitionNode.source.partitionOffset,
      source.volumeUuid,
      source.displayName,
    )
  } else if (source.backendKind === 'apfs_volume' && source.volumeUuid != null) {
    // Same two-hop shape as a VSS snapshot above (Phase 6 §24): the
    // container partition just for its static `partitionOffset`, its own
    // parent image for the real open. `openApfsVolume` mirrors
    // `openVssSnapshot` exactly -- it takes the *image's* sourceId, not the
    // partition's, since `ApfsVolumeSource` reads through the raw image via
    // its own container-relative offsets (see `forensics_core::apfs`'s own
    // module doc).
    const partitionNode =
      source.parentId != null ? findNodeByCaseRowId(roots, source.parentId) : null
    if (
      !partitionNode ||
      partitionNode.kind !== 'persisted' ||
      partitionNode.source.partitionOffset == null
    ) {
      throw new Told(i18n.t('addedSourcesTree.noOriginError'))
    }
    const imageParentId = partitionNode.source.parentId
    const imageNode = imageParentId != null ? findNodeByCaseRowId(roots, imageParentId) : null
    if (!imageNode || (imageNode.kind !== 'file' && imageNode.kind !== 'persisted')) {
      throw new Told(i18n.t('addedSourcesTree.noOriginError'))
    }
    const imageInfo =
      imageNode.kind === 'persisted'
        ? await ensureSourceOpen(imageNode, roots, markOpened)
        : imageNode.sourceInfo
    info = await openApfsVolume(
      imageInfo.sourceId,
      partitionNode.source.partitionOffset,
      source.volumeUuid,
      source.displayName,
    )
  } else if (source.backendKind === 'apfs_snapshot' && source.volumeUuid != null) {
    // One nesting level deeper than an APFS volume above: `volumeUuid` here
    // is the snapshot's own transaction id (as text, the dedup key -- see
    // `case::sources::ApfsSnapshotChild`'s own doc comment), not a real
    // UUID; the volume's real UUID has to come from the *volume* node this
    // snapshot nests under. `openApfsSnapshot` still takes the image's
    // sourceId and the partition's own offset, exactly like
    // `openApfsVolume` (a snapshot has no linear byte range either).
    const volumeNode =
      source.parentId != null ? findNodeByCaseRowId(roots, source.parentId) : null
    if (
      !volumeNode ||
      volumeNode.kind !== 'persisted' ||
      volumeNode.source.volumeUuid == null
    ) {
      throw new Told(i18n.t('addedSourcesTree.noOriginError'))
    }
    const partitionNode =
      volumeNode.source.parentId != null
        ? findNodeByCaseRowId(roots, volumeNode.source.parentId)
        : null
    if (
      !partitionNode ||
      partitionNode.kind !== 'persisted' ||
      partitionNode.source.partitionOffset == null
    ) {
      throw new Told(i18n.t('addedSourcesTree.noOriginError'))
    }
    const imageParentId = partitionNode.source.parentId
    const imageNode = imageParentId != null ? findNodeByCaseRowId(roots, imageParentId) : null
    if (!imageNode || (imageNode.kind !== 'file' && imageNode.kind !== 'persisted')) {
      throw new Told(i18n.t('addedSourcesTree.noOriginError'))
    }
    const imageInfo =
      imageNode.kind === 'persisted'
        ? await ensureSourceOpen(imageNode, roots, markOpened)
        : imageNode.sourceInfo
    info = await openApfsSnapshot(
      imageInfo.sourceId,
      partitionNode.source.partitionOffset,
      volumeNode.source.volumeUuid,
      source.volumeUuid,
      source.displayName,
    )
  } else if (source.backendKind === 'lv' && source.volumeUuid != null) {
    // An LV's own parent is *either* a partition typed "Linux LVM" (same
    // two-hop shape as a VSS snapshot above: the partition just for its
    // static offset, its own parent image for the real open) *or*, the
    // common real-world case, the image/device itself directly -- a
    // physical volume with no partition table at all, where `pvOffset` is
    // always 0. `source.parentId` alone tells them apart: a partition node
    // has its own `partitionOffset`, a plain image/file node doesn't.
    const parentNode = source.parentId != null ? findNodeByCaseRowId(roots, source.parentId) : null
    if (!parentNode || (parentNode.kind !== 'file' && parentNode.kind !== 'persisted')) {
      throw new Told(i18n.t('addedSourcesTree.noOriginError'))
    }
    if (parentNode.kind === 'persisted' && parentNode.source.partitionOffset != null) {
      const imageParentId = parentNode.source.parentId
      const imageNode = imageParentId != null ? findNodeByCaseRowId(roots, imageParentId) : null
      if (!imageNode || (imageNode.kind !== 'file' && imageNode.kind !== 'persisted')) {
        throw new Told(i18n.t('addedSourcesTree.noOriginError'))
      }
      const imageInfo =
        imageNode.kind === 'persisted'
          ? await ensureSourceOpen(imageNode, roots, markOpened)
          : imageNode.sourceInfo
      info = await openLv(
        imageInfo.sourceId,
        parentNode.source.partitionOffset,
        source.volumeUuid,
        source.displayName,
      )
    } else {
      const imageInfo =
        parentNode.kind === 'persisted'
          ? await ensureSourceOpen(parentNode, roots, markOpened)
          : parentNode.sourceInfo
      info = await openLv(imageInfo.sourceId, 0, source.volumeUuid, source.displayName)
    }
  } else if (source.backendKind === 'ios_backup' && source.volumeUuid != null) {
    // A phone backup is a folder of the volume it was found in (`volumeUuid`
    // is that folder): the volume is opened first, the backup read through it.
    const parentNode = source.parentId != null ? findNodeByCaseRowId(roots, source.parentId) : null
    if (!parentNode || (parentNode.kind !== 'file' && parentNode.kind !== 'persisted')) {
      throw new Told(i18n.t('addedSourcesTree.noOriginError'))
    }
    const parentInfo =
      parentNode.kind === 'persisted'
        ? await ensureSourceOpen(parentNode, roots, markOpened)
        : parentNode.sourceInfo
    info = await openIosBackup(parentInfo.sourceId, source.volumeUuid, source.id)
  } else if (
    source.backendKind === 'volume_file' &&
    source.volumeUuid != null &&
    source.originPath != null &&
    source.deviceKind != null
  ) {
    // A root of its host, not nested under the volume it was found in: `volumeUuid` is
    // `<the volume's row>|<the file's address there>`, the kind the one the examiner
    // said. The volume is opened first, the file read through it.
    const [volumeRow, ...addressParts] = source.volumeUuid.split('|')
    const volumeNode = findNodeByCaseRowId(roots, Number(volumeRow))
    if (!volumeNode || (volumeNode.kind !== 'file' && volumeNode.kind !== 'persisted')) {
      throw new Told(i18n.t('addedSourcesTree.noOriginError'))
    }
    const volumeInfo =
      volumeNode.kind === 'persisted'
        ? await ensureSourceOpen(volumeNode, roots, markOpened)
        : volumeNode.sourceInfo
    info = await openVolumeFile(
      volumeInfo.sourceId,
      addressParts.join('|'),
      source.originPath,
      source.deviceKind,
      source.id,
    )
  } else if (source.backendKind === 'vm_snapshot' && source.volumeUuid != null) {
    // A virtual machine snapshot (§5.4): read through its image, which is
    // opened first; `volumeUuid` is its key (a path relative to the image,
    // or a QCOW2 snapshot id).
    const imageNode = source.parentId != null ? findNodeByCaseRowId(roots, source.parentId) : null
    if (!imageNode || (imageNode.kind !== 'file' && imageNode.kind !== 'persisted')) {
      throw new Told(i18n.t('addedSourcesTree.noOriginError'))
    }
    const imageInfo =
      imageNode.kind === 'persisted'
        ? await ensureSourceOpen(imageNode, roots, markOpened)
        : imageNode.sourceInfo
    info = await openVmSnapshot(imageInfo.sourceId, source.volumeUuid, source.displayName)
  } else if (source.originPath) {
    info = isImageKind(source.backendKind)
        ? await openImage(source.originPath, null, source.id)
        : await openFile(source.originPath, null, source.id)
  } else if (source.deviceId) {
    info = await openDevice(source.deviceId)
  } else {
    throw new Told(i18n.t('addedSourcesTree.noOriginError'))
  }
  markOpened(node.id, info)
  return info
}

// The volume a tagged/noted file (§9, Artefacts tab) lives on, opened --
// whatever kind of tree node holds it: a `'persisted'` node (every node
// after a case reopen) opens through `ensureSourceOpen`, but a volume
// added this session is still a live `'file'`/`'device'` node, usable as
// is if it's open. Not being in the tree at all means the source was
// removed from the case.
export async function openVolumeByCaseRowId(
  roots: AddedSourceNode[],
  rowId: number,
  markOpened: (nodeId: string, info: SourceInfo) => void,
): Promise<SourceInfo> {
  const node = findNodeByCaseRowId(roots, rowId)
  if (!node) throw new Told(i18n.t('appShell.artifactSourceGoneError'))
  if (node.kind === 'persisted') return ensureSourceOpen(node, roots, markOpened)
  if (node.sourceInfo) return node.sourceInfo
  throw new Told(i18n.t('appShell.artifactSourceNotOpenError'))
}

// `openVolumeByCaseRowId` for a file of the case known by its entry
// `address`: one read through this machine's own filesystem (`host:` --
// a folder added on its own, or a plain file shown in the browser) is
// opened that way (`openHostSource`), anything else as before -- a ZIP or an
// image added as a file stays its own volume.
export async function openVolumeOrHostByCaseRowId(
  roots: AddedSourceNode[],
  rowId: number,
  markOpened: (nodeId: string, info: SourceInfo) => void,
  address?: string | null,
): Promise<SourceInfo> {
  const node = findNodeByCaseRowId(roots, rowId)
  // `hostx:`: the same, for a name only its bytes tell apart (`!`, not text).
  if ((address?.startsWith('host:') || address?.startsWith('hostx:')) && node && isHostSourceNode(node)) {
    return openHostSource(node.source.originPath, rowId)
  }
  return openVolumeByCaseRowId(roots, rowId, markOpened)
}

// A folder, or a plain file, added on its own (nothing above it in the case):
// read through the host's own filesystem (`openHostSource`), never as raw
// bytes -- whether or not it has been inventoried yet.
export function isHostSourceNode(
  node: AddedSourceNode,
): node is Extract<AddedSourceNode, { kind: 'persisted' }> & {
  source: { originPath: string }
} {
  return (
    node.kind === 'persisted' &&
    node.source.parentId == null &&
    node.source.originPath != null &&
    (node.source.backendKind === 'folder' || node.source.backendKind === 'local_file')
  )
}

// The folder added on its own that `node` sits in (itself included), when
// it is one: what a host volume (`openHostSource`) is rooted at. `null` for
// anything not read from this machine's folders.
export function hostFolderRootOf(
  roots: AddedSourceNode[],
  node: AddedSourceNode,
): (Extract<AddedSourceNode, { kind: 'persisted' }> & { source: { originPath: string } }) | null {
  let current: AddedSourceNode = node
  for (let hops = 0; hops < 4096; hops++) {
    if (current.kind !== 'persisted') return null
    const parent: number | null = current.source.parentId
    if (parent == null) break
    const up = findNodeByCaseRowId(roots, parent)
    if (!up) return null
    current = up
  }
  return isHostSourceNode(current) && current.source.backendKind === 'folder' ? current : null
}

// `node`'s folder as a path inside the host volume rooted at `root`.
export function hostPathWithin(
  root: { source: { originPath: string } },
  node: Extract<AddedSourceNode, { kind: 'persisted' }>,
): string {
  const norm = (p: string) => p.replace(/\\/g, '/').replace(/\/+$/, '')
  const base = norm(root.source.originPath)
  const own = norm(node.source.originPath ?? '')
  return own.startsWith(base) ? own.slice(base.length) || '/' : '/'
}

// Every backend sourceId held anywhere in `node`'s own subtree (itself
// included) — every one of these represents an actual open backend
// resource (raw handle, unmounted volume, ...) that must be released via
// `closeSource` when the node is removed, not just dropped from state.
export function collectSourceIds(node: AddedSourceNode): number[] {
  const ids: number[] = []
  function walk(n: AddedSourceNode) {
    if (n.sourceInfo) ids.push(n.sourceInfo.sourceId)
    n.children.forEach(walk)
  }
  walk(node)
  return ids
}

// Removes the node with the given `id` from `roots`, wherever it sits in
// the forest (top-level or nested) — its own children go with it (already
// implicit: they're only reachable through the removed node's `children`
// array, which is dropped as a whole). `id`s are unique across the forest
// (device ids / file ids), so at most one node is ever removed.
export function removeNode(roots: AddedSourceNode[], id: string): AddedSourceNode[] {
  function pruneChildren(node: AddedSourceNode): AddedSourceNode {
    return {
      ...node,
      children: node.children.filter((c) => c.id !== id).map(pruneChildren),
    }
  }
  return roots.filter((r) => r.id !== id).map(pruneChildren)
}

// Anything read as a run of bytes -- a disk, an image, a partition, a shadow
// copy, a logical volume. Not a folder, a lone file, or an APFS volume/snapshot
// (no byte range of their own).
export function isByteRange(node: AddedSourceNode): boolean {
  const kind =
    node.kind === 'persisted'
      ? node.source.backendKind
      : node.kind === 'file'
        ? node.sourceInfo.backendKind
        : 'physical_device'
  return !['folder', 'local_file', 'apfs_volume', 'apfs_snapshot', 'ios_backup'].includes(kind)
}

// What "Récupérer des fichiers (carving)" can be run on: every byte range of
// the case, with its size (what the selection tree shows beside it).
export function carvableSizes(roots: AddedSourceNode[]): Map<number, number> {
  const out = new Map<number, number>()
  const walk = (nodes: AddedSourceNode[]) => {
    for (const node of nodes) {
      const rowId = nodeRowId(node)
      if (rowId != null && isByteRange(node)) {
        out.set(
          rowId,
          node.kind === 'file'
            ? node.sourceInfo.size
            : node.kind === 'device'
              ? node.device.sizeBytes
              : (node.source.sizeBytes ?? 0),
        )
      }
      walk(node.children)
    }
  }
  walk(roots)
  return out
}
