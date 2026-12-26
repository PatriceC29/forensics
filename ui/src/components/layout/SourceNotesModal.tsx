import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  addFileNote,
  addSourceNote,
  deleteFileNote,
  deleteSourceNote,
  listFileNotes,
  listSourceNotes,
} from '../../api/tauri'
import { invalidateFileMarks } from '../../api/queryClient'
import { useAppStore } from '../../store/useAppStore'
import type { SourceNote } from '../../types/bindings'
import type { TagTarget } from '../../utils/tags'
import { formatTimestamp } from '../../utils/timezones'

interface SourceNotesModalProps {
  target: TagTarget
  targetName: string
  onClose: () => void
}

// "Notes…" on a source (§6.5) or a file/directory inside a mounted volume
// (§9) -- an append-only thread of dated notes. Never held in the store
// (unlike a source's tags, nothing else needs a note list at a glance), so
// this fetches its own list and re-fetches after each change regardless of
// which kind of target it's open on.
export function SourceNotesModal({ target, targetName, onClose }: SourceNotesModalProps) {
  const { t, i18n } = useTranslation()
  const displayTimezone = useAppStore((s) => s.currentCase?.displayTimezone ?? null)
  const [notes, setNotes] = useState<SourceNote[] | null>(null)
  const [draft, setDraft] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const listNotes = target.kind === 'source' ? listSourceNotes : listFileNotes
  const addNote = target.kind === 'source' ? addSourceNote : addFileNote

  useEffect(() => {
    let cancelled = false
    listNotes(target.id)
      .then((list) => {
        if (!cancelled) setNotes(list)
      })
      .catch((e) => {
        if (!cancelled) setError(String(e))
      })
    return () => {
      cancelled = true
    }
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [target.kind, target.id])

  async function refresh() {
    setNotes(await listNotes(target.id))
    // Note counts/threads shown elsewhere (browser column, Artefacts
    // lists, the "Détails" note view) follow along.
    invalidateFileMarks()
  }

  async function handleAdd() {
    const body = draft.trim()
    if (body === '') return
    setBusy(true)
    setError(null)
    try {
      await addNote(target.id, body)
      await refresh()
      setDraft('')
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  async function handleDelete(noteId: number) {
    setBusy(true)
    setError(null)
    try {
      await (target.kind === 'source' ? deleteSourceNote(noteId) : deleteFileNote(noteId))
      await refresh()
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="modal-backdrop">
      <div className="modal" data-size-key="SourceNotesModal" role="dialog" aria-modal="true">
        <h3>{t('sourceNotesModal.heading', { name: targetName })}</h3>

        {notes === null ? (
          <p className="modal-note">{t('common.loading')}</p>
        ) : notes.length === 0 ? (
          <p className="modal-note">{t('sourceNotesModal.noNotes')}</p>
        ) : (
          <ul className="source-note-list">
            {notes.map((note) => (
              <li key={note.id}>
                <div className="source-note-body">{note.body}</div>
                <div className="source-note-meta">
                  <span>
                    {formatTimestamp(Date.parse(note.createdOn), i18n.language, displayTimezone)}
                  </span>
                  <button
                    type="button"
                    className="link-button"
                    disabled={busy}
                    onClick={() => void handleDelete(note.id)}
                  >
                    {t('common.delete')}
                  </button>
                </div>
              </li>
            ))}
          </ul>
        )}

        <div className="settings-row">
          <textarea
            className="acquisition-textarea"
            value={draft}
            placeholder={t('sourceNotesModal.addPlaceholder')}
            onChange={(e) => setDraft(e.target.value)}
          />
        </div>

        {error && <div className="modal-error">{t('common.error', { detail: error })}</div>}

        <div className="modal-actions">
          <button type="button" onClick={onClose}>
            {t('common.close')}
          </button>
          <button type="button" onClick={() => void handleAdd()} disabled={busy || draft.trim() === ''}>
            {t('sourceNotesModal.add')}
          </button>
        </div>
      </div>
    </div>
  )
}
