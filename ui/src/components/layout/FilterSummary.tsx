import { useTranslation } from 'react-i18next'
import i18n from '../../i18n'

interface FilterSummaryProps {
  // How many filters are on, and what they leave of the list.
  count: number
  shown: number
  total: number
  onClear: () => void
}

// The line of a table's column filters. Always drawn: the first filter must not push the
// table down. The button comes first, so the figures after it move nothing.
export function FilterSummary({ count, shown, total, onClear }: FilterSummaryProps) {
  const { t } = useTranslation()
  const all = total.toLocaleString(i18n.language)
  const text =
    count > 0
      ? t('fsFilter.active', { count, shown: shown.toLocaleString(i18n.language), total: all })
      : t('fsFilter.none', { count: total, formatted: all })
  return (
    <div className="fs-filter-bar fs-filter-summary">
      <button
        type="button"
        disabled={count === 0}
        title={count === 0 ? t('fsFilter.nothingToClear') : undefined}
        onClick={onClear}
      >
        {t('fsFilter.clearAll')}
      </button>
      <span className={count > 0 ? 'fs-filter-bar-on' : undefined}>{text}</span>
    </div>
  )
}
