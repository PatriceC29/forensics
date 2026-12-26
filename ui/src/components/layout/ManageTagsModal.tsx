import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { createTag, deleteTag, renameTag, setTagColor } from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import { DEFAULT_TAG_COLOR, TAG_COLORS } from '../../utils/tags'

interface ManageTagsModalProps {
  onClose: () => void
}

// "Gérer les marqueurs…" (§6.5) -- the case-wide tag vocabulary: create,
// rename, recolour, delete. Mirrors ManageHostsModal. Deleting a tag
// removes it from every source it was on (server-side, see
// `tags::soft_delete_tag`); `reloadTags` then refreshes the tree chips.
export function ManageTagsModal({ onClose }: ManageTagsModalProps) {
  const { t } = useTranslation()
  const allTags = useAppStore((s) => s.allTags)
  const reloadTags = useAppStore((s) => s.reloadTags)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [newName, setNewName] = useState('')
  const [newColor, setNewColor] = useState(DEFAULT_TAG_COLOR)
  const [editingId, setEditingId] = useState<number | null>(null)
  const [editingName, setEditingName] = useState('')

  async function run(action: () => Promise<unknown>) {
    setBusy(true)
    setError(null)
    try {
      await action()
      await reloadTags()
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  async function handleCreate() {
    const name = newName.trim()
    if (name === '') return
    await run(() => createTag(name, newColor))
    setNewName('')
  }

  async function handleRename(id: number) {
    const name = editingName.trim()
    if (name === '') return
    await run(() => renameTag(id, name))
    setEditingId(null)
  }

  return (
    <div className="modal-backdrop">
      <div className="modal" data-size-key="ManageTagsModal" role="dialog" aria-modal="true">
        <h3>{t('manageTagsModal.heading')}</h3>

        {allTags.length === 0 ? (
          <p className="modal-note">{t('manageTagsModal.noTags')}</p>
        ) : (
          <ul className="manage-tags-list">
            {allTags.map((tag) => (
              <li key={tag.id}>
                <span
                  className="tag-chip-dot"
                  style={{ background: tag.color ?? 'var(--border)' }}
                  aria-hidden="true"
                />
                {editingId === tag.id ? (
                  <input
                    type="text"
                    value={editingName}
                    autoFocus
                    onChange={(e) => setEditingName(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') void handleRename(tag.id)
                      if (e.key === 'Escape') setEditingId(null)
                    }}
                  />
                ) : (
                  <span className="manage-tags-name">{tag.name}</span>
                )}

                <span className="tag-color-palette">
                  {TAG_COLORS.map((color) => (
                    <button
                      key={color.value}
                      type="button"
                      className={
                        'tag-color-swatch' +
                        (tag.color === color.value ? ' tag-color-swatch--selected' : '')
                      }
                      style={{ background: color.value }}
                      title={color.label}
                      aria-label={color.label}
                      disabled={busy}
                      onClick={() => void run(() => setTagColor(tag.id, color.value))}
                    />
                  ))}
                </span>

                {editingId === tag.id ? (
                  <button type="button" disabled={busy} onClick={() => void handleRename(tag.id)}>
                    {t('common.save')}
                  </button>
                ) : (
                  <button
                    type="button"
                    className="link-button"
                    onClick={() => {
                      setEditingId(tag.id)
                      setEditingName(tag.name)
                    }}
                  >
                    {t('manageTagsModal.rename')}
                  </button>
                )}
                <button
                  type="button"
                  className="link-button link-button--danger"
                  disabled={busy}
                  onClick={() => void run(() => deleteTag(tag.id))}
                >
                  {t('common.delete')}
                </button>
              </li>
            ))}
          </ul>
        )}

        <h4 className="modal-subheading">{t('manageTagsModal.newTagHeading')}</h4>
        <div className="settings-row">
          <input
            type="text"
            value={newName}
            placeholder={t('manageTagsModal.newTagPlaceholder')}
            onChange={(e) => setNewName(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') void handleCreate()
            }}
          />
          <button type="button" disabled={busy || newName.trim() === ''} onClick={() => void handleCreate()}>
            {t('common.create')}
          </button>
        </div>
        <div className="tag-color-palette">
          {TAG_COLORS.map((color) => (
            <button
              key={color.value}
              type="button"
              className={'tag-color-swatch' + (newColor === color.value ? ' tag-color-swatch--selected' : '')}
              style={{ background: color.value }}
              title={color.label}
              aria-label={color.label}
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
