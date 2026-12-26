import { Fragment } from 'react'
import { useTranslation } from 'react-i18next'
import type { FsInfo } from '../../types/bindings'
import { fsPropertyRows } from '../../utils/fsProperties'

interface FsPropertiesProps {
  fsInfo: FsInfo
  timeZone: string | null
}

// "Propriétés…" (§8): the rows the mounted filesystem module itself lists
// (`FsInfo.properties`) -- FAT's BPB geometry, an APFS volume's seal/role,
// an ext superblock's features... never another format's fields. The list
// itself lives in `utils/fsProperties.ts`, shared with `FsPropertiesModal`'s
// "Copier" button.
export function FsProperties({ fsInfo, timeZone }: FsPropertiesProps) {
  const { t, i18n } = useTranslation()
  const rows = fsPropertyRows(fsInfo, t, i18n.language, timeZone)

  return (
    <dl className="info-grid fs-properties">
      {rows.map((row) => (
        <Fragment key={row.label}>
          <dt>{row.label}</dt>
          <dd>{row.value}</dd>
        </Fragment>
      ))}
    </dl>
  )
}
