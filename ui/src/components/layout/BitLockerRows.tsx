import { useTranslation } from 'react-i18next'
import type { BitLockerInfo } from '../../types/bindings'
import { bitlockerRows } from '../../utils/bitlocker'

// The same facts as `<dt>/<dd>` rows of an `info-grid` -- the source's info
// panel and its "Propriétés" dialog both show them.
export function BitLockerRows({ info }: { info: BitLockerInfo }) {
  const { t, i18n } = useTranslation()
  return (
    <>
      {bitlockerRows(info, t, i18n.language).flatMap((row) => [
        <dt key={`${row.label}-l`}>{row.label}</dt>,
        <dd key={`${row.label}-v`} className="info-path">
          {row.value}
        </dd>,
      ])}
    </>
  )
}
