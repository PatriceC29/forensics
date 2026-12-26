import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useAppStore } from '../../../store/useAppStore'
import { useTimelineStore } from '../../../store/useTimelineStore'
import { groupRootsByHost, nodeDisplayName, nodeRowId, type AddedSourceNode } from '../../../utils/addedSources'
import { facetCounts } from '../../../utils/timeline'
import { sourceGroupId, splitSourceGroups } from '../../../utils/sourceGroups'
import { CoverageModal } from './CoverageModal'
import { SavedViews } from './SavedViews'
import { CheckTree, type CheckNode } from './CheckTree'
import { CATEGORIES, eventTypeLabel, useTimeline, useTimelineCounts } from './useTimeline'

const sum = (values: (number | null)[]): number | null =>
  values.some((v) => v == null) ? null : values.reduce<number>((a, b) => a + (b ?? 0), 0)

// The Timeline tab's left panel: which sources, which kinds of events, which
// tags. The figures are those of the period shown.
export function TimelinePanel({ visible }: { visible: boolean }) {
  const { t, i18n } = useTranslation()
  const [coverage, setCoverage] = useState(false)
  const tl = useTimeline(visible)
  const { all, now } = useTimelineCounts(tl)
  const { sources, types, users, tags, text, odd, saved, set, showAll, replace } = useTimelineStore()
  const addedSources = useAppStore((s) => s.addedSources)
  const hosts = useAppStore((s) => s.hosts)
  const allTags = useAppStore((s) => s.allTags)

  const facets = useMemo(() => now && facetCounts(now, sources, types, users), [now, sources, types, users])
  const allSources = useMemo(() => [...new Set(all.map((c) => c.sourceId))], [all])
  const allTypes = useMemo(() => [...new Set(all.map((c) => c.eventType))], [all])

  const sourceNodes = useMemo(() => {
    const known = new Set(allSources)
    const count = (id: number) => (facets ? (facets.bySource.get(id) ?? 0) : null)
    const parent = (key: string, label: string, children: CheckNode<number>[], own: number | null) => ({
      key,
      label,
      ids: [...(own != null ? [own] : []), ...children.flatMap((c) => c.ids)],
      count: sum([own != null ? count(own) : 0, ...children.map((c) => c.count)]),
      children,
    })
    const build = (node: AddedSourceNode): CheckNode<number> | null => {
      const { plain, groups } = splitSourceGroups(node.children)
      const present = (nodes: AddedSourceNode[]) =>
        nodes.map(build).filter((n): n is CheckNode<number> => n != null)
      const children = present(plain)
      for (const group of groups) {
        const under = present(group.nodes)
        if (under.length > 0)
          children.push(
            parent(
              sourceGroupId(node.id, group.kind),
              t(
                group.kind === 'snapshots'
                  ? 'addedSourcesTree.groupSnapshots'
                  : 'addedSourcesTree.groupBackups',
                { count: under.length },
              ),
              under,
              null,
            ),
          )
      }
      const id = nodeRowId(node)
      const own = id != null && known.has(id) ? id : null
      return own == null && children.length === 0
        ? null
        : parent(node.id, nodeDisplayName(node), children, own)
    }
    return groupRootsByHost(addedSources, hosts)
      .map((g) =>
        parent(
          `host-${g.hostId}`,
          g.hostName,
          g.roots.map(build).filter((n): n is CheckNode<number> => n != null),
          null,
        ),
      )
      .filter((n) => n.ids.length > 0)
  }, [addedSources, hosts, allSources, facets, t])

  const typeNodes = useMemo(() => {
    const categoryOf = new Map(all.map((c) => [c.eventType, c.category]))
    return CATEGORIES.map((category): CheckNode<string> => {
      const children = allTypes
        .filter((type) => categoryOf.get(type) === category)
        .map((type) => ({
          key: type,
          label: eventTypeLabel(type, t),
          ids: [type],
          count: facets ? (facets.byType.get(type) ?? 0) : null,
        }))
        .sort((a, b) => a.label.localeCompare(b.label))
      return {
        key: category,
        label: t(`timeline.categories.${category}`),
        ids: children.map((c) => c.ids[0]),
        count: sum(children.map((c) => c.count)),
        children,
      }
    }).filter((n) => n.ids.length > 0)
  }, [all, allTypes, facets, t])

  const allUsers = useMemo(() => [...new Set(all.map((c) => c.user))], [all])
  const userNodes = useMemo(
    () =>
      allUsers
        .map((user): CheckNode<string> => ({
          key: `user-${user}`,
          label: user || t('timeline.noUser'),
          ids: [user],
          count: facets ? (facets.byUser.get(user) ?? 0) : null,
        }))
        // Those no profile gives come last.
        .sort((a, b) => Number(a.ids[0] === '') - Number(b.ids[0] === '') || a.label.localeCompare(b.label)),
    [allUsers, facets, t],
  )

  if (!tl.state?.prepared) {
    return <p className="modal-note timeline-panel-note">{t('timeline.panelEmpty')}</p>
  }
  const oddCount = tl.state.parts.reduce((n, p) => n + p.odd, 0)
  const isWhole =
    odd == null && saved == null && sources == null && types == null && users == null && tags.length === 0 && text === '' && useTimelineStore.getState().window == null
  return (
    <div className="timeline-panel">
      <button
        type="button"
        className={'timeline-global' + (isWhole ? ' timeline-global--active' : '')}
        title={t('timeline.globalHint')}
        onClick={() => replace(showAll)}
      >
        {t('timeline.global')}
      </button>
      <button
        type="button"
        className={'timeline-global timeline-odd' + (odd ? ' timeline-global--active' : '')}
        title={t('timeline.odd.hint')}
        onClick={() => set({ odd: 'all' })}
      >
        {t('timeline.odd.title')}
        <span className="timeline-check-count">{oddCount.toLocaleString(i18n.language)}</span>
      </button>
      <SavedViews revision={tl.revision} />
      <h3>{t('timeline.sources')}</h3>
      <CheckTree
        nodes={sourceNodes}
        all={allSources}
        ticked={sources}
        openDepth={3}
        onChange={(sources) => set({ sources })}
      />
      <h3>{t('timeline.events')}</h3>
      <CheckTree nodes={typeNodes} all={allTypes} ticked={types} onChange={(types) => set({ types })} />
      <h3>{t('timeline.users')}</h3>
      <CheckTree nodes={userNodes} all={allUsers} ticked={users} onChange={(users) => set({ users })} />
      <h3>{t('timeline.tags')}</h3>
      {allTags.length === 0 ? (
        <p className="modal-note timeline-panel-note">{t('timeline.noTags')}</p>
      ) : (
        <ul className="timeline-checks">
          {allTags.map((tag) => (
            <li key={tag.id}>
              <div className="timeline-check timeline-check--tag">
                <label title={tag.name}>
                  <input
                    type="checkbox"
                    checked={tags.includes(tag.id)}
                    onChange={() =>
                      set({
                        tags: tags.includes(tag.id) ? tags.filter((x) => x !== tag.id) : [...tags, tag.id],
                      })
                    }
                  />
                  <span
                    className="tag-chip-dot"
                    style={{ background: tag.color ?? 'var(--border)' }}
                    aria-hidden="true"
                  />
                  <span className="timeline-check-name">{tag.name}</span>
                </label>
              </div>
            </li>
          ))}
        </ul>
      )}
      <button type="button" className="timeline-coverage-open" onClick={() => setCoverage(true)}>
        {t('timeline.coverage.title')}
      </button>
      {coverage && <CoverageModal state={tl.state} onClose={() => setCoverage(false)} />}
    </div>
  )
}
