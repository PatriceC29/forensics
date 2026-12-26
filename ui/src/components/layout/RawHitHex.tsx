import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useAppStore } from '../../store/useAppStore'
import type { RawHit, SourceInfo } from '../../types/bindings'
import { ensureSourceOpen, findNodeByCaseRowId } from '../../utils/addedSources'
import { HexViewer, type HexViewerHandle } from '../hexviewer/HexViewer'
import { Told } from '../../utils/told'

interface RawHitHexProps {
  hit: RawHit | null
  onError: (message: string) => void
}

// The bottom of a raw search's hits (and of the tag view on one): the hex
// view of the source searched, on the hit, marked -- the source opened if
// it isn't. A viewer of its own: the Sources tab's keeps its place and mark.
export function RawHitHex({ hit, onError }: RawHitHexProps) {
  const { t } = useTranslation()
  const [source, setSource] = useState<SourceInfo | null>(null)
  const hexRef = useRef<HexViewerHandle | null>(null)

  useEffect(() => {
    if (!hit) return
    let cancelled = false
    const { addedSources, recordPersistedSourceOpened } = useAppStore.getState()
    const node = findNodeByCaseRowId(addedSources, hit.sourceRowId)
    const opening: Promise<SourceInfo> =
      node?.kind === 'persisted'
        ? ensureSourceOpen(node, addedSources, recordPersistedSourceOpened)
        : node?.sourceInfo
          ? Promise.resolve(node.sourceInfo)
          : Promise.reject(new Told(t('treatmentSources.openFirst')))
    opening
      .then((info) => {
        if (cancelled) return
        setSource((prev) => (prev?.sourceId === info.sourceId ? prev : info))
        // Once the viewer is there (a source just opened mounts it).
        requestAnimationFrame(() => hexRef.current?.scrollToOffset(hit.offset))
      })
      .catch((e) => !cancelled && onError(String(e)))
    return () => {
      cancelled = true
    }
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [hit?.id])

  return (
    <>
      <div className="tab-bar">
        <button className="active">{t('mainPanel.hex')}</button>
      </div>
      <div className="tab-content">
        {source && hit ? (
          <HexViewer
            key={source.sourceId}
            ref={hexRef}
            sourceId={source.sourceId}
            size={source.size}
            highlight={{ offset: hit.offset, len: hit.length }}
            decrypted={hit.decrypted}
          />
        ) : (
          <div className="tab-content-empty">{t('rawSearch.selectHit')}</div>
        )}
      </div>
    </>
  )
}
