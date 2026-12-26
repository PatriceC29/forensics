import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { deleteTimelineView, listTimelineViews, saveTimelineView } from '../../../api/tauri'
import { useAppStore } from '../../../store/useAppStore'
import { isModified, useTimelineStore, type TimelineAsk } from '../../../store/useTimelineStore'
import type { TimelineSavedView, TimelineState } from '../../../types/bindings'
import { configOf, shownOf } from '../../../utils/timeline'
import { ConfirmDeleteModal } from '../ConfirmDeleteModal'
import { ContextMenu } from '../ContextMenu'
import { useSourceNames } from './useTimeline'

const VIEWS = ['timeline', 'views']

// Writing one: what the tab shows now, or a name.
function useSave() {
  const queryClient = useQueryClient()
  const changed = () => queryClient.invalidateQueries({ queryKey: VIEWS })
  const now = () => {
    const revision = queryClient.getQueryData<TimelineState>(['timeline', 'state'])?.revision ?? 0
    return JSON.stringify(configOf(useTimelineStore.getState(), revision))
  }
  return {
    create: async (name: string, config = now()) => {
      const saved = await saveTimelineView(null, name, config)
      void changed()
      return saved
    },
    keep: async (view: TimelineSavedView) => {
      const saved = await saveTimelineView(view.id, null, now())
      useTimelineStore.getState().set({ saved })
      void changed()
    },
    rename: async (view: TimelineSavedView, name: string) => {
      const renamed = await saveTimelineView(view.id, name, null)
      const { saved, set } = useTimelineStore.getState()
      if (saved?.id === view.id) set({ saved: renamed })
      void changed()
    },
    remove: async (view: TimelineSavedView) => {
      await deleteTimelineView(view.id)
      const { saved, set } = useTimelineStore.getState()
      if (saved?.id === view.id) set({ saved: null })
      void changed()
    },
  }
}

// The left panel's list of saved chronologies.
export function SavedViews({ revision }: { revision: number }) {
  const { t } = useTranslation()
  const { saved, odd, set, setAsk, replace } = useTimelineStore()
  const modified = useTimelineStore(isModified)
  const { data: views, error } = useQuery({ queryKey: VIEWS, queryFn: listTimelineViews })
  const save = useSave()
  const names = useSourceNames()
  const allTags = useAppStore((s) => s.allTags)
  const [failed, setFailed] = useState<string | null>(null)
  const [menu, setMenu] = useState<{ x: number; y: number; view: TimelineSavedView } | null>(null)
  const run = (p: Promise<unknown>) => {
    setFailed(null)
    p.catch((e) => setFailed(String(e)))
  }

  function open(view: TimelineSavedView) {
    setFailed(null)
    replace(() => {
      const shown = shownOf(view.config)
      if (!shown) return setFailed(t('timeline.saved.unreadable', { name: view.name }))
      const { revision: _, ...config } = shown
      set({ ...config, focus: null, odd: null, saved: view })
    })
  }

  // What it asks for that the case no longer has: still asked for, never
  // replaced by "all".
  const notes = useMemo(() => {
    const config = saved && shownOf(saved.config)
    if (!config) return []
    const sources = [...(config.sources ?? [])].filter((id) => !names.has(id)).length
    const tags = config.tags.filter((id) => !allTags.some((tag) => tag.id === id)).length
    return [
      sources > 0 && t('timeline.saved.missingSources', { count: sources }),
      tags > 0 && t('timeline.saved.missingTags', { count: tags }),
      config.revision !== revision && t('timeline.saved.otherRevision'),
    ].filter((n): n is string => !!n)
  }, [saved, names, allTags, revision, t])

  return (
    <>
      <h3>{t('timeline.saved.title')}</h3>
      <div className="timeline-buttons timeline-saved-actions">
        <button type="button" onClick={() => setAsk({ kind: 'name', view: null })}>
          {t('timeline.saved.new')}
        </button>
        <button
          type="button"
          disabled={!modified}
          title={modified ? undefined : t('timeline.saved.nothingToSave')}
          onClick={() => saved && run(save.keep(saved))}
        >
          {t('timeline.saved.save')}
        </button>
      </div>
      {(error || failed) && (
        <div className="modal-error">{failed ?? t('common.error', { detail: String(error) })}</div>
      )}
      {views?.length === 0 && <p className="modal-note timeline-panel-note">{t('timeline.saved.none')}</p>}
      <ul className="timeline-checks">
        {views?.map((view) => {
          const current = saved?.id === view.id
          const menuAt = (x: number, y: number) => setMenu({ x, y, view })
          return (
            <li key={view.id}>
              <div
                className={'timeline-check timeline-saved' + (current && !odd ? ' timeline-saved--active' : '')}
                onContextMenu={(e) => {
                  e.preventDefault()
                  menuAt(e.clientX, e.clientY)
                }}
              >
                <button
                  type="button"
                  className="timeline-saved-name"
                  title={view.name}
                  aria-current={current}
                  onClick={() => open(view)}
                >
                  {view.name}
                </button>
                <span
                  className="timeline-saved-modified"
                  style={{ visibility: current && modified ? undefined : 'hidden' }}
                >
                  {t('timeline.saved.modified')}
                </span>
                <button
                  type="button"
                  className="timeline-saved-menu"
                  aria-label={t('timeline.saved.actions', { name: view.name })}
                  aria-haspopup="menu"
                  onClick={(e) => {
                    const box = e.currentTarget.getBoundingClientRect()
                    menuAt(box.left, box.bottom)
                  }}
                >
                  ⋮
                </button>
              </div>
            </li>
          )
        })}
      </ul>
      {notes.length > 0 && (
        <p className="modal-note timeline-panel-note" role="status">
          {notes.join(' ')}
        </p>
      )}
      {menu && (
        <ContextMenu
          x={menu.x}
          y={menu.y}
          onClose={() => setMenu(null)}
          items={[
            { label: t('timeline.saved.open'), onSelect: () => open(menu.view) },
            {
              label: t('timeline.saved.rename'),
              separator: true,
              onSelect: () => setAsk({ kind: 'name', view: menu.view }),
            },
            {
              label: t('timeline.saved.duplicate'),
              onSelect: () =>
                run(save.create(t('timeline.saved.copyOf', { name: menu.view.name }), menu.view.config)),
            },
            {
              label: t('timeline.saved.delete'),
              danger: true,
              separator: true,
              onSelect: () => setAsk({ kind: 'delete', view: menu.view }),
            },
          ]}
        />
      )}
    </>
  )
}

// The dialog `ask` stands for, over whichever tab is shown.
export function SavedViewModal({ ask }: { ask: TimelineAsk }) {
  const { t } = useTranslation()
  const { setAsk, set } = useTimelineStore()
  const save = useSave()
  const [name, setName] = useState(ask.kind === 'name' ? (ask.view?.name ?? '') : '')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const close = () => setAsk(null)
  async function run(what: () => Promise<void>) {
    setBusy(true)
    setError(null)
    try {
      await what()
    } catch (e) {
      setError(String(e))
      setBusy(false)
    }
  }

  if (ask.kind === 'delete')
    return (
      <ConfirmDeleteModal
        heading={t('timeline.saved.deleteTitle')}
        message={t('timeline.saved.deleteText', { name: ask.view.name })}
        confirmLabel={t('timeline.saved.delete')}
        onCancel={close}
        onConfirm={async () => {
          await save.remove(ask.view)
          close()
        }}
      />
    )
  const failure = error && <div className="modal-error">{t('common.error', { detail: error })}</div>
  if (ask.kind === 'unsaved')
    return (
      <div className="modal-backdrop">
        <div className="modal" data-size-key="TimelineUnsavedModal" role="dialog" aria-modal="true">
          <h3>{t('timeline.saved.unsavedTitle')}</h3>
          <p>{t('timeline.saved.unsavedText', { name: ask.view.name })}</p>
          {failure}
          <div className="modal-actions">
            <button type="button" disabled={busy} onClick={close}>
              {t('common.cancel')}
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                close()
                ask.go()
              }}
            >
              {t('timeline.saved.discard')}
            </button>
            <button
              type="button"
              className="modal-action-primary"
              disabled={busy}
              onClick={() =>
                void run(async () => {
                  await save.keep(ask.view)
                  close()
                  ask.go()
                })
              }
            >
              {t('timeline.saved.save')}
            </button>
          </div>
        </div>
      </div>
    )
  return (
    <div className="modal-backdrop">
      <form
        className="modal"
        data-size-key="TimelineNameModal"
        role="dialog"
        aria-modal="true"
        onSubmit={(e) => {
          e.preventDefault()
          void run(async () => {
            if (ask.view) await save.rename(ask.view, name)
            else set({ saved: await save.create(name) })
            close()
          })
        }}
      >
        <h3>{t(ask.view ? 'timeline.saved.renameTitle' : 'timeline.saved.newTitle')}</h3>
        <label className="modal-field">
          {t('timeline.saved.name')}
          <input type="text" autoFocus value={name} maxLength={200} onChange={(e) => setName(e.target.value)} />
        </label>
        {!ask.view && <p className="modal-note">{t('timeline.saved.newNote')}</p>}
        {failure}
        <div className="modal-actions">
          <button type="button" disabled={busy} onClick={close}>
            {t('common.cancel')}
          </button>
          <button type="submit" className="modal-action-primary" disabled={busy || name.trim() === ''}>
            {t(ask.view ? 'timeline.saved.rename' : 'timeline.saved.save')}
          </button>
        </div>
      </form>
    </div>
  )
}
