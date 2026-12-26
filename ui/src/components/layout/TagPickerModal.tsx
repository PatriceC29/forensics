import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useQueryClient } from '@tanstack/react-query'
import {
  createTag,
  listArtifactTags,
  listFileTags,
  listMailMessageTags,
  listMessengerMessageTags,
  listSearchHitTags,
  tagArtifacts,
  tagMailMessages,
  tagMessengerMessages,
  tagSearchHits,
  tagFiles,
  tagSource,
  untagArtifacts,
  untagMailMessages,
  untagMessengerMessages,
  untagSearchHits,
  untagFiles,
  untagSource,
} from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import type { Tag } from '../../types/bindings'
import { DEFAULT_TAG_COLOR, NO_TAGS, TAG_COLORS, tagGroups, type TagPickerTarget } from '../../utils/tags'

interface TagPickerModalProps {
  target: TagPickerTarget
  targetName: string
  onClose: () => void
}

// "Marqueurs…" on a source (§6.5), a file/directory inside a mounted
// volume (§9), or several of those at once (a multi-selection in the file
// browser) — a checkbox per existing tag (checked = every target carries
// it, dash = only some do; toggling applies to all), plus a row to create a
// new tag and apply it in one step. Every toggle writes through immediately
// and refreshes the tag lists, so the tree chips / InfoPanel (source) or a
// later reopen of this same modal (file) reflect it live — there's no
// separate "save" step, matching the case's autosave model.
//
// A source's own tags live in the store (`sourceTags`, needed "at a
// glance" by the tree's chips); a file's don't (nothing else needs them
// yet) so they're fetched locally here, same reasoning as
// `SourceNotesModal`'s notes.
export function TagPickerModal({ target, targetName, onClose }: TagPickerModalProps) {
  const { t } = useTranslation()
  const allTags = useAppStore((s) => s.allTags)
  const sourceTags = useAppStore((s) =>
    target.kind === 'source' ? (s.sourceTags[target.id] ?? NO_TAGS) : NO_TAGS,
  )
  const reloadTags = useAppStore((s) => s.reloadTags)
  // Every row's own tag list, by `kind:id`.
  const [itemTags, setItemTags] = useState<Map<string, Tag[]> | null>(null)
  const [busy, setBusy] = useState(false)
  const [newName, setNewName] = useState('')
  const [newColor, setNewColor] = useState(DEFAULT_TAG_COLOR)
  const [error, setError] = useState<string | null>(null)

  const groups = tagGroups(target)
  const items = groups.flatMap(({ kind, ids }) => ids.map((id) => ({ kind, id, key: `${kind}:${id}` })))
  const queryClient = useQueryClient()
  const itemsKey = items.map((i) => i.key).join(',')

  async function loadItemTags() {
    const lists = await Promise.all(
      groups.map(async ({ kind, ids }): Promise<Tag[][]> => {
        const byId = await (kind === 'file'
          ? listFileTags(ids)
          : kind === 'artifact'
            ? listArtifactTags(ids)
            : kind === 'mail'
              ? listMailMessageTags(ids)
              : kind === 'messenger'
                ? listMessengerMessageTags(ids)
                : listSearchHitTags(kind === 'rawHit' ? 'raw' : 'text', ids))
        return ids.map((id) => byId[id] ?? [])
      }),
    )
    const flat = lists.flat()
    setItemTags(new Map(items.map((item, i) => [item.key, flat[i]])))
  }

  useEffect(() => {
    if (items.length > 0) void loadItemTags()
    // Re-running only when the targets themselves change -- not a
    // dependency this modal expects to see change while open (it's mounted
    // per target), but correct either way.
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [itemsKey])

  // How many targets carry each tag (a source is a single target).
  const total = target.kind === 'source' ? 1 : items.length
  const carriers = new Map<number, number>()
  const perTarget: Tag[][] =
    target.kind === 'source' ? [sourceTags] : items.map((i) => itemTags?.get(i.key) ?? [])
  for (const tags of perTarget) {
    for (const tag of tags) carriers.set(tag.id, (carriers.get(tag.id) ?? 0) + 1)
  }

  // Applies a tag to `chosen` or takes it away (one transaction for a kind,
  // which may be a whole filter's result).
  async function mark(chosen: typeof items, tagId: number, on: boolean) {
    for (const { kind } of groups) {
      const ids = chosen.filter((i) => i.kind === kind).map((i) => i.id)
      if (ids.length === 0) continue
      if (kind === 'file') await (on ? tagFiles : untagFiles)(ids, tagId)
      else if (kind === 'artifact') await (on ? tagArtifacts : untagArtifacts)(ids, tagId)
      else if (kind === 'mail') await (on ? tagMailMessages : untagMailMessages)(ids, tagId)
      else if (kind === 'messenger') await (on ? tagMessengerMessages : untagMessengerMessages)(ids, tagId)
      else await (on ? tagSearchHits : untagSearchHits)(kind === 'rawHit' ? 'raw' : 'text', ids, tagId)
    }
  }

  async function refreshAfterChange() {
    // The tables that show tags, and the list of what a tag marks.
    void queryClient.invalidateQueries({ queryKey: ['windowsArtifacts'] })
    void queryClient.invalidateQueries({ queryKey: ['mail'] })
    // The conversation's pages carry each message's tags.
    void queryClient.invalidateQueries({ queryKey: ['messenger', 'messages'] })
    void queryClient.invalidateQueries({ queryKey: ['messenger', 'message'] })
    void queryClient.invalidateQueries({ queryKey: ['rawSearchHits'] })
    void queryClient.invalidateQueries({ queryKey: ['textSearchHits'] })
    void queryClient.invalidateQueries({ queryKey: ['taggedSearchHit'] })
    void queryClient.invalidateQueries({ queryKey: ['taggedItems'] })
    await reloadTags()
    if (items.length > 0) await loadItemTags()
  }

  async function toggle(tagId: number, next: boolean) {
    setBusy(true)
    setError(null)
    try {
      if (target.kind === 'source') {
        await (next ? tagSource(target.id, tagId) : untagSource(target.id, tagId))
      } else {
        // Only the targets that need to change (tag those lacking it, untag
        // those carrying it): re-applying is harmless but pointless writes.
        const changing = items.filter((_, i) => perTarget[i].some((tag) => tag.id === tagId) !== next)
        await mark(changing, tagId, next)
      }
      await refreshAfterChange()
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  async function handleCreate() {
    const name = newName.trim()
    if (name === '') return
    setBusy(true)
    setError(null)
    try {
      const tag = await createTag(name, newColor)
      if (target.kind === 'source') await tagSource(target.id, tag.id)
      else await mark(items, tag.id, true)
      await refreshAfterChange()
      setNewName('')
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="modal-backdrop">
      <div className="modal" data-size-key="TagPickerModal" role="dialog" aria-modal="true">
        <h3>{t('tagPickerModal.heading', { name: targetName })}</h3>

        {allTags.length === 0 ? (
          <p className="modal-note">{t('tagPickerModal.noTags')}</p>
        ) : (
          <ul className="tag-picker-list">
            {allTags.map((tag) => (
              <li key={tag.id}>
                <label>
                  <input
                    type="checkbox"
                    checked={(carriers.get(tag.id) ?? 0) === total && total > 0}
                    // Dash: some of the selected files carry it, not all.
                    ref={(el) => {
                      if (el) {
                        const n = carriers.get(tag.id) ?? 0
                        el.indeterminate = n > 0 && n < total
                      }
                    }}
                    disabled={busy}
                    onChange={(e) => void toggle(tag.id, e.target.checked)}
                  />
                  <span
                    className="tag-chip-dot"
                    style={{ background: tag.color ?? 'var(--border)' }}
                    aria-hidden="true"
                  />
                  {tag.name}
                </label>
              </li>
            ))}
          </ul>
        )}

        <h4 className="modal-subheading">{t('tagPickerModal.newTagHeading')}</h4>
        <div className="settings-row">
          <input
            type="text"
            value={newName}
            placeholder={t('tagPickerModal.newTagPlaceholder')}
            onChange={(e) => setNewName(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') void handleCreate()
            }}
          />
          <button
            type="button"
            onClick={() => void handleCreate()}
            disabled={busy || newName.trim() === ''}
          >
            {t('tagPickerModal.createAndApply')}
          </button>
        </div>
        <div className="tag-color-palette">
          {TAG_COLORS.map((color) => (
            <button
              key={color.value}
              type="button"
              className={
                'tag-color-swatch' + (newColor === color.value ? ' tag-color-swatch--selected' : '')
              }
              style={{ background: color.value }}
              title={color.label}
              aria-label={color.label}
              aria-pressed={newColor === color.value}
              onClick={() => setNewColor(color.value)}
            />
          ))}
        </div>

        {error && <div className="modal-error">{t('common.error', { detail: error })}</div>}

        <div className="modal-actions">
          <button type="button" onClick={onClose}>
            {t('common.close')}
          </button>
        </div>
      </div>
    </div>
  )
}
