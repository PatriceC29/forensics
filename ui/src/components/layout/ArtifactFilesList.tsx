import { useQuery } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { listNotedFiles, listTaggedItems } from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import type { ArtifactFile, MailScope, MessengerScope, TaggedItem } from '../../types/bindings'
import { windowsArtifactIcon } from '../../utils/windowsArtifactIcons'
import { formatBytes } from '../../utils/format'
import { rowNavigationTarget } from '../../utils/rowNavigation'
import { ContextMenu } from './ContextMenu'
import { TagChips } from './TagChips'
import { FsIcon } from '../icons/FsIcon'
import { artifactOriginLabel } from '../../utils/artifactOrigin'
import { artifactTitle } from '../../utils/artifactCells'

export type TagOrNotesView =
  | { kind: 'tag'; tagId: number; tagName: string }
  | { kind: 'notes' }
export type ArtifactView =
  | TagOrNotesView
  | { kind: 'windows'; artifactId: string; browser?: string; source?: number }
  | { kind: 'mail'; scope: MailScope }
  | { kind: 'messenger'; scope: MessengerScope }

interface ArtifactFilesListProps {
  view: TagOrNotesView
  // Single click on a file: same as a `FilesystemBrowser` row -- preview it
  // in the panel's bottom half without leaving this list.
  onSelect: (f: ArtifactFile) => void
  // Double click on a file, or the context menu's "Aller à l'origine":
  // reopens the file's volume (if needed) and navigates the file browser to
  // it, leaving the Artefacts view (see `AppShell.handleArtifactFileOpen`).
  onOpen: (f: ArtifactFile) => void
  // The same for a Windows artefact or a mail message: its table, on the
  // right row (`AppShell.handleTaggedItemOpen`).
  onOpenItem: (item: TaggedItem) => void
  // The row picked, whatever it is: the bottom half follows its origin (a
  // file's tabs, a Windows artefact's details, a mail message's panes).
  onPickItem: (item: TaggedItem) => void
  // The Notes column's badge is its own click target (a note is content to
  // read, not just a marker) -- opens the note thread in a modal instead of
  // selecting the row.
  onNoteClick: (f: ArtifactFile) => void
  selectedFileId: number | null
}

// A file of the notes view as a row like the others.
const fromFile = (f: ArtifactFile): TaggedItem => ({
  origin: 'file',
  id: f.fileId,
  sourceId: f.sourceId,
  sourceDisplayName: f.sourceDisplayName,
  name: f.path,
  detail: f.path,
  sizeBytes: f.sizeBytes,
  when: null,
  address: f.address,
  artifactKind: null,
  folderId: null,
  tags: f.tags,
  noteCount: f.noteCount,
  searchId: null,
  termId: null,
})

// The file a row stands for, for the file browser and the preview.
const toFile = (i: TaggedItem): ArtifactFile => ({
  fileId: i.id,
  sourceId: i.sourceId,
  sourceDisplayName: i.sourceDisplayName,
  path: i.detail,
  address: i.address,
  sizeBytes: i.sizeBytes,
  tags: i.tags,
  noteCount: i.noteCount,
})

const keyOf = (i: TaggedItem) => `${i.origin}:${i.id}`

// The Artefacts tab's "Tags"/"Notes" filtered view (§9) -- same table
// styling as `FilesystemBrowser` (`.filesystem-browser`/
// `.partition-table-scroll`/`directory-browser-row`), and the same "Tags"/
// "Notes" columns, but a "Source" column stands in for "Modifié"/
// "Attributs": unlike the per-directory file browser, this list isn't
// scoped to one open volume -- a tag or a note can sit on files across
// every source in the case, so each row names its own `sourceDisplayName`
// rather than relying on a shared breadcrumb. A tag can mark more than
// files -- a Windows artefact, a mail message -- so an "Origine" column
// says where each row comes from, and opening one goes back there.
export function ArtifactFilesList({
  view,
  onSelect,
  onOpen,
  onOpenItem,
  onPickItem,
  onNoteClick,
  selectedFileId,
}: ArtifactFilesListProps) {
  const { t } = useTranslation()
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; item: TaggedItem } | null>(
    null,
  )
  const { data, isLoading, error } = useQuery({
    queryKey: view.kind === 'tag' ? ['taggedItems', view.tagId] : ['notedFiles'],
    queryFn: async (): Promise<TaggedItem[]> =>
      view.kind === 'tag' ? listTaggedItems(view.tagId) : (await listNotedFiles()).map(fromFile),
  })
  const items: TaggedItem[] = data ?? []

  // The row picked: a file's is the parent's (it drives the preview), the
  // others' is kept here.
  const [pickedKey, setPickedKey] = useState<string | null>(null)
  const highlighted = pickedKey ?? (selectedFileId != null ? `file:${selectedFileId}` : null)
  const pick = (i: TaggedItem) => {
    setPickedKey(keyOf(i))
    onPickItem(i)
    if (i.origin === 'file') onSelect(toFile(i))
  }
  const open = (i: TaggedItem) => (i.origin === 'file' ? onOpen(toFile(i)) : onOpenItem(i))

  const scrollRef = useRef<HTMLDivElement | null>(null)
  useEffect(() => {
    scrollRef.current
      ?.querySelector('.directory-browser-row--selected')
      ?.scrollIntoView({ block: 'nearest' })
  }, [highlighted])

  // The live name, not the one captured when the tag was picked -- it may
  // have been renamed since ("Gérer les marqueurs…").
  const liveTagName = useAppStore((s) =>
    view.kind === 'tag' ? s.allTags.find((tag) => tag.id === view.tagId)?.name : undefined,
  )
  const heading =
    view.kind === 'tag'
      ? t('artifactFilesList.tagHeading', { name: liveTagName ?? view.tagName })
      : t('artifactFilesList.notesHeading')

  const originLabel = (i: TaggedItem) =>
    i.origin === 'artifact'
      ? artifactOriginLabel(t, i.artifactKind)
      : t(`artifactFilesList.origins.${i.origin}`)

  return (
    <div className="filesystem-browser">
      <nav className="fs-breadcrumb" aria-label={t('filesystemBrowser.breadcrumb')}>
        <button type="button" disabled>
          {heading}
        </button>
      </nav>

      {isLoading ? (
        <div className="partition-table-status">{t('filesystemBrowser.loading')}</div>
      ) : error ? (
        <div className="partition-table-status partition-table-status--error">
          {t('common.error', { detail: String(error) })}
        </div>
      ) : (
        <div
          ref={scrollRef}
          className="partition-table-scroll"
          tabIndex={0}
          onKeyDown={(e) => {
            // Enter goes to the selected row's origin, as a double click does.
            const current = items.findIndex((i) => keyOf(i) === highlighted)
            if (e.key === 'Enter' && current >= 0 && (e.target as HTMLElement).tagName !== 'BUTTON') {
              e.preventDefault()
              open(items[current])
              return
            }
            const target = rowNavigationTarget(e, current, items.length)
            if (target != null) pick(items[target])
          }}
        >
          <table>
            <thead>
              <tr>
                <th>{t('filesystemBrowser.name')}</th>
                <th>{t('artifactFilesList.origin')}</th>
                <th>{t('artifactFilesList.source')}</th>
                <th>{t('common.size')}</th>
                <th>{t('filesystemBrowser.tags')}</th>
                <th>{t('filesystemBrowser.notes')}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((i) => (
                <tr
                  key={keyOf(i)}
                  className={
                    'directory-browser-row' +
                    (highlighted === keyOf(i) ? ' directory-browser-row--selected' : '')
                  }
                  onClick={() => pick(i)}
                  onDoubleClick={() => open(i)}
                  onContextMenu={(e) => {
                    e.preventDefault()
                    setContextMenu({ x: e.clientX, y: e.clientY, item: i })
                  }}
                >
                  <td>
                    {i.origin === 'file' ? (
                      <>
                        <FsIcon kind={i.detail.endsWith('/') ? 'folder' : 'file'} />{' '}
                        {i.detail.split('/').filter(Boolean).pop() ?? i.detail}
                      </>
                    ) : i.origin === 'artifact' ? (
                      <>
                        <FsIcon kind={windowsArtifactIcon(i.artifactKind ?? '')} />{' '}
                        {artifactTitle(i.artifactKind ?? '', i.name, t)}
                      </>
                    ) : i.origin === 'messenger' ? (
                      <>
                        <FsIcon kind="email" /> {i.name}
                      </>
                    ) : i.origin === 'rawHit' || i.origin === 'textHit' ? (
                      <>
                        <FsIcon kind="search" /> {i.name}
                      </>
                    ) : (
                      <>
                        <FsIcon kind="email" /> {i.name || t('mail.noSubject')}
                      </>
                    )}
                  </td>
                  <td>{originLabel(i)}</td>
                  <td>
                    {i.sourceDisplayName}
                    <span className="fs-artifact-path">{i.detail}</span>
                  </td>
                  <td>{i.sizeBytes != null ? formatBytes(i.sizeBytes) : (i.when ?? '—')}</td>
                  <td>{i.tags.length > 0 ? <TagChips tags={i.tags} /> : '—'}</td>
                  <td>
                    {i.noteCount > 0 ? (
                      <button
                        type="button"
                        className="link-button"
                        title={t('filesystemBrowser.noteCount', { count: i.noteCount })}
                        onClick={(e) => {
                          e.stopPropagation()
                          onNoteClick(toFile(i))
                        }}
                      >
                        <FsIcon kind="note" /> {i.noteCount}
                      </button>
                    ) : (
                      '—'
                    )}
                  </td>
                </tr>
              ))}
              {data && data.length === 0 && (
                <tr>
                  <td colSpan={6} className="partition-table-status">
                    {t('artifactFilesList.empty')}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {contextMenu && (
        <ContextMenu
          x={contextMenu.x}
          y={contextMenu.y}
          onClose={() => setContextMenu(null)}
          items={[
            {
              label: t('artifactFilesList.goToOrigin'),
              onSelect: () => open(contextMenu.item),
            },
          ]}
        />
      )}
    </div>
  )
}
