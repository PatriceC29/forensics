import type { TFunction } from 'i18next'
import type { PartitionRow } from '../types/bindings'
import { formatBytes } from './format'
import { uuidV1 } from './uuidV1'

// A partition-table row as "Détails" fields: what the table itself says,
// exact. Shared by the table's own selection and a partition selected in the
// Sources tree.
export function partitionFieldRows(
  t: TFunction,
  language: string,
  row: PartitionRow,
): Array<[string, string]> {
  const num = (n: number) => n.toLocaleString(language)
  const v1 = row.identifier ? uuidV1(row.identifier) : null
  return [
    [t('partitionTable.name'), row.name ?? '—'],
    [t('partitionTable.volumeLabel'), row.volumeLabel ?? '—'],
    [
      t('infoPanel.type'),
      row.isUnallocated ? t('partitionTable.unallocated') : (row.partitionType ?? '—'),
    ],
    [t('infoPanel.filesystem'), row.detectedFilesystem ?? '—'],
    [t('partitionTable.identifier'), row.identifier ?? '—'],
    // A time-based identifier: when and by which machine the entry was made.
    [t('partitionTable.identifierCreated'), v1 ? `${v1.created} UTC` : '—'],
    [
      t('partitionTable.identifierNode'),
      v1 ? (v1.randomNode ? t('partitionTable.randomNode', { node: v1.node }) : v1.node) : '—',
    ],
    [t('partitionTable.attributes'), row.attributes ?? '—'],
    [t('partitionTable.start'), num(row.start)],
    [t('partitionTable.end'), num(row.end)],
    [t('common.size'), t('partitionTable.bytes', { size: formatBytes(row.size), exact: num(row.size) })],
  ]
}

// An image's APFS volume as "Détails" fields (`usedBytes`: what the case
// records of it). Shared by the container's table and the volume selected in
// the Sources tree, so both show the same.
export function imageVolumeFieldRows(
  t: TFunction,
  language: string,
  name: string,
  usedBytes: number | null,
): Array<[string, string]> {
  return [
    [t('partitionTable.name'), name],
    [t('infoPanel.filesystem'), 'APFS'],
    [
      t('infoPanel.usedSpace'),
      usedBytes === null
        ? '—'
        : t('partitionTable.bytes', {
            size: formatBytes(usedBytes),
            exact: usedBytes.toLocaleString(language),
          }),
    ],
  ]
}

// A volume of a container on a live device as "Détails" fields: what the
// device join (`listDevices`) knows of it. Shared by the container's table
// and the volume selected in the Sources tree.
export function deviceVolumeFieldRows(
  t: TFunction,
  language: string,
  name: string,
  live: { filesystemName: string | null; usedBytes: number | null; freeBytes: number | null } | undefined,
  sizeBytes: number | null,
): Array<[string, string]> {
  const bytes = (n: number | null | undefined) =>
    n == null
      ? '—'
      : t('partitionTable.bytes', { size: formatBytes(n), exact: n.toLocaleString(language) })
  return [
    [t('partitionTable.name'), name],
    [t('infoPanel.filesystem'), live?.filesystemName ?? '—'],
    [t('common.size'), bytes(sizeBytes)],
    [t('infoPanel.usedSpace'), bytes(live?.usedBytes)],
    [t('infoPanel.freeSpace'), bytes(live?.freeBytes)],
  ]
}

// An LVM logical volume as "Détails" fields. Shared by the table of an LVM
// partition's volumes and the volume selected in the Sources tree.
export function lvFieldRows(
  t: TFunction,
  language: string,
  name: string,
  uuid: string | null,
  sizeBytes: number | null,
): Array<[string, string]> {
  return [
    [t('partitionTable.name'), name],
    [t('partitionTable.uuid'), uuid ?? '—'],
    [
      t('common.size'),
      sizeBytes === null
        ? '—'
        : t('partitionTable.bytes', {
            size: formatBytes(sizeBytes),
            exact: sizeBytes.toLocaleString(language),
          }),
    ],
  ]
}

// A GPT disk's own identifier, what a time-based one says (when and by which
// machine the table was written), and whether the backup table at the disk's end
// is the same as the primary one.
export function gptDiskLine(t: TFunction, id: string, backupMatches: boolean | null): string {
  const v1 = uuidV1(id)
  const parts = [t('partitionTable.diskIdentifier', { id })]
  if (v1) parts.push(t('partitionTable.diskIdentifierV1', { date: v1.created, node: v1.node }))
  parts.push(
    t(
      backupMatches === null
        ? 'partitionTable.backupUnread'
        : backupMatches
          ? 'partitionTable.backupSame'
          : 'partitionTable.backupDiffers',
    ),
  )
  return parts.join(' — ')
}
