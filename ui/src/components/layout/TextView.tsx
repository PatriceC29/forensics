import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { readWindow } from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'

const TEXT_WINDOW_SIZE = 64 * 1024

interface TextViewProps {
  sourceId: number
}

/// Windowed UTF-8 text view (spec §9.1): decodes the same region currently
/// visible in the hex viewer rather than the whole source, so a large file
/// never needs a full in-memory decode.
export function TextView({ sourceId }: TextViewProps) {
  const { t, i18n } = useTranslation()
  const viewOffset = useAppStore((s) => s.viewOffset)
  const alignedOffset =
    Math.floor(viewOffset / TEXT_WINDOW_SIZE) * TEXT_WINDOW_SIZE

  const { data, isLoading } = useQuery({
    queryKey: ['textWindow', sourceId, alignedOffset],
    queryFn: () => readWindow(sourceId, alignedOffset, TEXT_WINDOW_SIZE),
    staleTime: Infinity,
  })

  if (isLoading || !data) {
    return <div className="text-view text-view--loading">{t('common.loading')}</div>
  }

  const text = new TextDecoder('utf-8', { fatal: false }).decode(
    new Uint8Array(data),
  )

  return (
    <div className="text-view">
      <div className="text-view-header">
        {t('textView.byteRange', {
          start: alignedOffset.toLocaleString(i18n.language),
          end: (alignedOffset + data.length).toLocaleString(i18n.language),
        })}
      </div>
      <pre className="text-view-content">{text}</pre>
    </div>
  )
}
