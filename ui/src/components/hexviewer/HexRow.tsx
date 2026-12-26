import { useTranslation } from 'react-i18next'
import { decodeRow, type HexEncoding } from '../../utils/hexEncodings'

const BYTES_PER_ROW = 32
const GROUP_SIZE = 8

interface HighlightRange {
  offset: number
  len: number
}

interface HexRowProps {
  offset: number
  bytes: number[] | null
  highlightRange: HighlightRange | null
  isSectorBoundary: boolean
  // How the text column reads the bytes.
  encoding: HexEncoding
  // `null` while still loading; a message once the read has permanently
  // failed (e.g. a device the OS refuses raw access to even as root) --
  // distinguishing the two matters: spec §21 requires an unreadable
  // region to render as such, not look like an endless loading spinner.
  error: string | null
  // Up to 128 rows can share the same failed page/error -- the message is
  // only printed on the first, the rest just render as a dimmed, tagged
  // blank row (still hoverable for the full message via the tooltip) so
  // scrolling an unreadable region doesn't repeat the same line dozens of
  // times.
  errorIsRegionStart: boolean
}

export function HexRow({
  offset,
  bytes,
  highlightRange,
  isSectorBoundary,
  encoding,
  error,
  errorIsRegionStart,
}: HexRowProps) {
  const { t } = useTranslation()
  const offsetHex = offset.toString(16).padStart(8, '0')
  const rowClassName =
    'hex-row' + (isSectorBoundary ? ' hex-row--sector-boundary' : '')

  if (error) {
    return (
      <div className={rowClassName + ' hex-row--error'} title={error}>
        <span className="hex-offset">{offsetHex}</span>
        {errorIsRegionStart && (
          <span className="hex-row-error-message">
            ⛔ {t('hexViewer.unreadable', { detail: error.replace(/^I\/O error: /, '') })}
          </span>
        )}
      </div>
    )
  }

  if (!bytes) {
    return (
      <div className={rowClassName + ' hex-row--loading'}>
        <span className="hex-offset">{offsetHex}</span>
      </div>
    )
  }

  const isHighlighted = (byteOffset: number) =>
    highlightRange !== null &&
    byteOffset >= highlightRange.offset &&
    byteOffset < highlightRange.offset + highlightRange.len

  return (
    <div className={rowClassName}>
      <span className="hex-offset">{offsetHex}</span>
      <span className="hex-bytes">
        {Array.from({ length: BYTES_PER_ROW }).map((_, i) => {
          const b = bytes[i]
          const highlighted = isHighlighted(offset + i)
          const endsGroup = i % GROUP_SIZE === GROUP_SIZE - 1 && i !== BYTES_PER_ROW - 1
          return (
            <span
              key={i}
              className={
                'hex-byte' +
                (highlighted ? ' hex-byte--highlight' : '') +
                (endsGroup ? ' hex-byte--group-end' : '')
              }
            >
              {b === undefined ? '  ' : b.toString(16).padStart(2, '0')}
            </span>
          )
        })}
      </span>
      <span className="hex-ascii">
        {decodeRow(bytes, encoding, BYTES_PER_ROW).map((ch, i) => {
          const highlighted = isHighlighted(offset + i)
          return (
            <span
              key={i}
              className={'hex-ascii-char' + (highlighted ? ' hex-byte--highlight' : '')}
            >
              {ch}
            </span>
          )
        })}
      </span>
    </div>
  )
}

export { BYTES_PER_ROW, GROUP_SIZE }
