import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { listFileNotes } from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import { formatTimestamp } from '../../utils/timezones'

interface FileNoteDetailsProps {
  fileId: number
}

// The Artefacts tab's "Notes" view (§9): the "Détails" tab shows the
// selected file's own note thread directly, instead of `FsEntryDetails`'s
// filesystem metadata -- the whole point of that view is reading what the
// note says. Read-only here (same list markup as `SourceNotesModal`,
// minus the add/delete controls) -- editing happens in that modal instead,
// opened from the row's own Notes badge (`ArtifactFilesList`).
export function FileNoteDetails({ fileId }: FileNoteDetailsProps) {
  const { t, i18n } = useTranslation()
  const displayTimezone = useAppStore((s) => s.currentCase?.displayTimezone ?? null)
  const {
    data: notes,
    isLoading,
    error,
  } = useQuery({
    queryKey: ['fileNotes', fileId],
    queryFn: () => listFileNotes(fileId),
  })

  if (isLoading) return <p className="modal-note">{t('common.loading')}</p>
  if (error) {
    return (
      <div className="partition-table-status partition-table-status--error">
        {t('common.error', { detail: String(error) })}
      </div>
    )
  }
  if (!notes || notes.length === 0) {
    return <p className="modal-note">{t('sourceNotesModal.noNotes')}</p>
  }

  return (
    <ul className="source-note-list">
      {notes.map((note) => (
        <li key={note.id}>
          <div className="source-note-body">{note.body}</div>
          <div className="source-note-meta">
            <span>{formatTimestamp(Date.parse(note.createdOn), i18n.language, displayTimezone)}</span>
          </div>
        </li>
      ))}
    </ul>
  )
}
