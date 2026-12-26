import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import type { FsInfo } from '../../types/bindings'
import { formatBytes } from '../../utils/format'

interface PartitionDetailsProps {
  fields: Array<[string, ReactNode]>
  // The filesystem found on the partition/volume, when there is one.
  fsInfo: FsInfo | null | undefined
}

// "Détails" of a partition or volume selected in the partition table: what
// the table itself says about it (`fields`, exact), plus the space figures of
// the filesystem it holds, if one is recognized and the fields don't already
// give them.
export function PartitionDetails({ fields, fsInfo }: PartitionDetailsProps) {
  const { t, i18n } = useTranslation()
  const bytes = (n: number) =>
    t('partitionTable.bytes', { size: formatBytes(n), exact: n.toLocaleString(i18n.language) })
  const has = (label: string) => fields.some(([l]) => l === label)
  const extra: Array<[string, string]> = []
  if (fsInfo && !has(t('infoPanel.usedSpace'))) {
    extra.push([t('infoPanel.usedSpace'), bytes(fsInfo.usedBytes)])
    extra.push([t('infoPanel.freeSpace'), bytes(fsInfo.freeBytes)])
  }
  return (
    <div className="partition-table">
      <div className="partition-table-scroll">
        <table>
          <thead>
            <tr>
              <th>{t('mainPanel.metadataField')}</th>
              <th>{t('mainPanel.metadataValue')}</th>
            </tr>
          </thead>
          <tbody>
            {[...fields, ...extra].map(([label, value]) => (
              <tr key={label}>
                <td>{label}</td>
                <td>{value}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
