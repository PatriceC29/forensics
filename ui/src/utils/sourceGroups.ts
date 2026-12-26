// A volume with many snapshots (the shadow copies of Windows, an APFS volume's,
// a virtual machine's) or many phone backups lists them all as its children:
// the tree groups each kind under one row of its own ("Snapshots (11)",
// "Sauvegardes mobiles (13)") so what is next to them stays readable. Pure:
// checked by `npm test` (`scripts/check-utils.ts`).
import type { AddedSourceNode } from './addedSources'

export type SourceGroupKind = 'snapshots' | 'backups'

// Fewer than this and the row would only add a level.
export const MIN_GROUPED = 2

const SNAPSHOT_KINDS = new Set(['vss_snapshot', 'apfs_snapshot', 'vm_snapshot'])

export interface SourceGroup {
  kind: SourceGroupKind
  nodes: AddedSourceNode[]
}

// The group a node belongs to, if it is a snapshot or a phone backup.
export function sourceGroupOf(node: AddedSourceNode): SourceGroupKind | null {
  const backendKind =
    node.kind === 'persisted'
      ? node.source.backendKind
      : node.kind === 'file'
        ? node.sourceInfo.backendKind
        : null
  if (backendKind === 'ios_backup') return 'backups'
  if (backendKind !== null && SNAPSHOT_KINDS.has(backendKind)) return 'snapshots'
  if (node.kind === 'persisted' && node.source.isSnapshot) return 'snapshots'
  if (node.kind === 'device' && node.device.isSnapshot) return 'snapshots'
  return null
}

// A node's children: the ones that stay where they are, and the groups of
// snapshots / backups that are at least `MIN_GROUPED` (snapshots first).
export function splitSourceGroups(children: AddedSourceNode[]): {
  plain: AddedSourceNode[]
  groups: SourceGroup[]
} {
  const by: Record<SourceGroupKind, AddedSourceNode[]> = { snapshots: [], backups: [] }
  for (const c of children) {
    const kind = sourceGroupOf(c)
    if (kind) by[kind].push(c)
  }
  const grouped = new Set<AddedSourceNode>()
  const groups: SourceGroup[] = []
  for (const kind of ['snapshots', 'backups'] as const) {
    if (by[kind].length >= MIN_GROUPED) {
      groups.push({ kind, nodes: by[kind] })
      by[kind].forEach((n) => grouped.add(n))
    }
  }
  return { plain: children.filter((c) => !grouped.has(c)), groups }
}

// The key of a group's expand state: its parent's node and its kind.
export function sourceGroupId(parentId: string, kind: SourceGroupKind): string {
  return `group-${kind}-${parentId}`
}

// The groups, anywhere in the tree, that hold a node `isTarget` accepts (the
// active source): opened once when the examiner lands in one, so the selected
// row is never hidden.
export function groupIdsContaining(
  roots: AddedSourceNode[],
  isTarget: (node: AddedSourceNode) => boolean,
): string[] {
  const found: string[] = []
  const holds = (node: AddedSourceNode): boolean => {
    let any = isTarget(node)
    const { plain, groups } = splitSourceGroups(node.children)
    for (const child of plain) any = holds(child) || any
    for (const g of groups) {
      let inside = false
      for (const child of g.nodes) inside = holds(child) || inside
      if (inside) found.push(sourceGroupId(node.id, g.kind))
      any = any || inside
    }
    return any
  }
  for (const root of roots) holds(root)
  return found
}
