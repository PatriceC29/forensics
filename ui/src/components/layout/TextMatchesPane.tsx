import { useQuery } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getTextSearchMatches, getTextSearchMoreMatches } from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import type { TextMatch, TextSearchHit } from '../../types/bindings'
import { ensureSourceOpen, findNodeByCaseRowId } from '../../utils/addedSources'

interface TextMatchesPaneProps {
  hit: TextSearchHit | null
}

// The bottom of an advanced search's term (and of the tag view on one of its
// items): the item's matches with the text around them, one after the other
// (◀ ▶), those past the kept ones read again on demand.
export function TextMatchesPane({ hit }: TextMatchesPaneProps) {
  const { t } = useTranslation()
  const [current, setCurrent] = useState(0)
  // Matches past the kept ones, read again on demand.
  const [extra, setExtra] = useState<TextMatch[]>([])
  const [loadingMore, setLoadingMore] = useState(false)
  const [moreError, setMoreError] = useState<string | null>(null)
  const matchesRef = useRef<HTMLDivElement | null>(null)
  const hitId = hit?.hitId ?? null

  const { data: matches } = useQuery({
    queryKey: ['textSearchMatches', hitId],
    queryFn: () => getTextSearchMatches(hitId!),
    enabled: hitId != null,
  })

  useEffect(() => {
    setCurrent(0)
    setExtra([])
    setMoreError(null)
  }, [hitId])
  useEffect(() => {
    matchesRef.current
      ?.querySelector('.text-match--current')
      ?.scrollIntoView({ block: 'nearest' })
  }, [current, matches])

  const shown = [...(matches ?? []), ...extra]
  const count = shown.length

  // The next page of matches, its item's source opened if it isn't (a file's
  // or a message's text is read again from it); then on to `then`.
  async function loadMore(then?: number) {
    if (!hit || loadingMore) return
    setLoadingMore(true)
    setMoreError(null)
    try {
      if (hit.origin !== 'artifact' && hit.origin !== 'messenger') {
        const { addedSources, recordPersistedSourceOpened } = useAppStore.getState()
        const node = findNodeByCaseRowId(addedSources, hit.sourceId)
        if (node?.kind === 'persisted') {
          await ensureSourceOpen(node, addedSources, recordPersistedSourceOpened)
        }
      }
      const more = await getTextSearchMoreMatches(hit.hitId, count, 200)
      setExtra((prev) => [...prev, ...more])
      if (then != null && more.length > 0) setCurrent(then)
    } catch (e) {
      setMoreError(String(e))
    } finally {
      setLoadingMore(false)
    }
  }
  const next = () => {
    if (current + 1 < count) setCurrent(current + 1)
    else if (hit && count < hit.matches) void loadMore(current + 1)
  }

  return (
    <>
      <div className="tab-bar text-match-bar">
        <button className="active">{t('textSearch.matchesTab')}</button>
        {/* Always drawn (disabled with no match): the bar never changes. */}
        <span className="text-match-nav">
          <button
            type="button"
            disabled={!hit || count === 0 || current === 0}
            onClick={() => setCurrent(current - 1)}
          >
            ◀
          </button>
          <span className="text-match-count">
            {hit && count > 0 ? t('textSearch.matchOf', { at: current + 1, total: hit.matches }) : '—'}
          </span>
          <button
            type="button"
            disabled={!hit || count === 0 || loadingMore || current >= hit.matches - 1}
            onClick={next}
          >
            ▶
          </button>
        </span>
      </div>
      <div className="tab-content">
        {!hit ? (
          <div className="tab-content-empty">{t('textSearch.selectItem')}</div>
        ) : (
          <div className="text-matches" ref={matchesRef}>
            {shown.map((m, i) => (
              <div
                key={m.position}
                className={'text-match' + (i === current ? ' text-match--current' : '')}
                onClick={() => setCurrent(i)}
              >
                {m.before}
                <mark>{m.matched}</mark>
                {m.after}
              </div>
            ))}
            {hit.matches > count && (
              <p className="modal-note">
                {t('textSearch.moreMatches', { shown: count, total: hit.matches })}{' '}
                <button type="button" disabled={loadingMore} onClick={() => void loadMore()}>
                  {loadingMore ? t('common.loading') : t('textSearch.loadMore')}
                </button>
              </p>
            )}
            {moreError && (
              <div className="modal-error">{t('common.error', { detail: moreError })}</div>
            )}
          </div>
        )}
      </div>
    </>
  )
}
