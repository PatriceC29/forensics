import { useTranslation } from 'react-i18next'
import { HEX_ENCODINGS, type HexEncoding } from '../../utils/hexEncodings'
import { BYTES_PER_ROW, GROUP_SIZE } from './HexRow'

interface HexHeaderRowProps {
  scrollLeft: number
  encoding: HexEncoding
  onEncoding: (encoding: HexEncoding) => void
}

/// Column header above the hex block (offset 00-1F, X-Ways-style):
/// mirrors `HexRow`'s inner layout exactly (same classes) so its columns
/// line up with the data rows below. Sits outside the vertically-scrolling
/// area so it stays visible while scrolling; its horizontal position is
/// driven by the same plain `scrollLeft` state `HexViewer` uses for the
/// data rows (a `transform`, not a real scroll container of its own).
export function HexHeaderRow({ scrollLeft, encoding, onEncoding }: HexHeaderRowProps) {
  const { t } = useTranslation()
  return (
    <div className="hex-header-row">
      <div className="hex-row" style={{ transform: `translateX(${-scrollLeft}px)` }}>
        <span className="hex-offset hex-offset--header">{t('hexViewer.offset')}</span>
        <span className="hex-bytes">
          {Array.from({ length: BYTES_PER_ROW }).map((_, i) => {
            const endsGroup = i % GROUP_SIZE === GROUP_SIZE - 1 && i !== BYTES_PER_ROW - 1
            return (
              <span
                key={i}
                className={
                  'hex-byte hex-byte--header' + (endsGroup ? ' hex-byte--group-end' : '')
                }
              >
                {i.toString(16).padStart(2, '0').toUpperCase()}
              </span>
            )
          })}
        </span>
        <span className="hex-ascii">
          <select
            className="hex-encoding"
            value={encoding}
            title={t('hexViewer.encoding')}
            aria-label={t('hexViewer.encoding')}
            onChange={(e) => onEncoding(e.target.value as HexEncoding)}
          >
            {HEX_ENCODINGS.map((enc) => (
              <option key={enc} value={enc}>
                {t(`hexViewer.encodings.${enc}`, enc)}
              </option>
            ))}
          </select>
        </span>
      </div>
    </div>
  )
}
