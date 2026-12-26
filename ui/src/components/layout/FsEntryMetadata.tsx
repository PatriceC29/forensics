import { useQuery } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { filesystemEntryMetadataQuery } from '../../api/tauri'
import type { FsEntry } from '../../types/bindings'
import { entryPath } from '../../utils/fsPath'
import { formatBytes } from '../../utils/format'
import { useFsDate } from './useClock'

interface FsEntryMetadataProps {
  entry: FsEntry
  // Needed to fetch the entry's own metadata (`getFilesystemEntryMetadata`)
  // -- absent for a note/artifact-only view that has no real volume behind
  // it, in which case only the common fields are shown.
  sourceId: number | null
  dir: string
}

// The "Métadonnées" tab content (§9/§23) -- every field the filesystem
// itself records about the entry (dates, attributes, size, node id, ...),
// not just the ones beyond "Détails"'s own fixed set: "Détails" is the
// curated summary, this tab is the exhaustive one, so the common fields
// below are deliberately shown in both places. Format-specific fields with
// nothing else to attach them to (`entry.filesystemMetadata`, from each
// module's own on-disk record -- see `DirEntry::filesystem_metadata`'s doc
// comment) are appended after, merged with whatever `extra_metadata` fetches
// for this one selected entry (some formats, e.g. NTFS, only put a subset
// on the row itself -- see that command's own doc comment for why). A
// second table, for metadata embedded in the file's own content (EXIF,
// etc.), is deferred to the "traitements" work -- this component is kept
// narrow/named so adding it later (an optional second prop) doesn't need a
// rewrite.
export function FsEntryMetadata({ entry, sourceId, dir }: FsEntryMetadataProps) {
  const { t } = useTranslation()
  const { date } = useFsDate(sourceId, true)
  const path = entryPath(dir, entry.name)
  // The row's own format-specific fields and xattrs come with this same
  // per-entry fetch -- they don't travel with each listing row.
  const { data: meta } = useQuery({
    ...filesystemEntryMetadataQuery(sourceId ?? -1, path, entry.address),
    enabled: sourceId != null,
  })

  const commonFields: Array<{ label: string; value: ReactNode }> = [
    { label: t('filesystemBrowser.name'), value: entry.name },
    {
      label: t('infoPanel.type'),
      value: entry.isDir ? t('addedSourcesTree.folderTitle') : t('addedSourcesTree.fileTitle'),
    },
    {
      label: t('filesystemBrowser.logicalSize'),
      value: entry.isDir ? '—' : formatBytes(entry.logicalSize),
    },
    { label: t('filesystemBrowser.physicalSize'), value: formatBytes(entry.physicalSize) },
    { label: t('infoPanel.created'), value: date(entry.created, entry.timeBasis) },
    { label: t('infoPanel.modified'), value: date(entry.modified, entry.timeBasis) },
    { label: t('infoPanel.accessed'), value: date(entry.accessed, entry.timeBasis) },
    { label: t('filesystemBrowser.attributes'), value: entry.attributes.join(', ') || '—' },
    { label: t('filesystemBrowser.nodeId'), value: String(entry.nodeId) },
    { label: t('filesystemBrowser.clustersUsed'), value: String(entry.clustersUsed) },
    { label: t('filesystemBrowser.deletedLabel'), value: entry.deleted ? t('common.ok') : '—' },
    ...(entry.recoveryStatus
      ? [
          {
            label: t('filesystemBrowser.recoveryStatusLabel'),
            value: t(`filesystemBrowser.recoveryStatus.${entry.recoveryStatus}`),
          },
        ]
      : []),
  ]
  // A label present in both (e.g. a deleted/orphan NTFS entry, whose row
  // already carries these from the recovery scan) keeps the freshly-fetched
  // `extra` value rather than showing the same field twice. Two fields of `extra`
  // may share theirs (an attribute of the file named like one of ours): both show.
  const extra = meta?.extra ?? []
  const fetched = new Set(extra.map((f) => f.label))
  const own = (meta?.filesystemMetadata ?? []).filter((f) => !fetched.has(f.label))
  const xattrs = meta?.extendedAttributes ?? []
  const fields = [
    ...commonFields,
    ...[...own, ...extra].map((f) => ({
      label: f.label,
      value: f.timestamp ? date(f.value, entry.timeBasis) : f.value,
    })),
  ]

  // A single shared scroll region for the whole tab (rather than one per
  // table): both tables render at their natural full height, one below the
  // other, and one scrollbar covers everything -- `.partition-table-scroll`
  // is normally used per-table (`flex: 1`), but nothing stops it wrapping
  // several tables' worth of content instead, since it's just the scroll
  // container, not tied to a single `<table>`.
  return (
    <div className="partition-table">
      <div className="partition-table-scroll">
        <div className="partition-table-scheme">{t('mainPanel.filesystemMetadataHeading')}</div>
        <table>
          <thead>
            <tr>
              <th>{t('mainPanel.metadataField')}</th>
              <th>{t('mainPanel.metadataValue')}</th>
            </tr>
          </thead>
          <tbody>
            {fields.map((f, i) => (
              <tr key={i}>
                <td>{f.label}</td>
                <td>{f.value}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {xattrs.length > 0 && (
          <>
            <div className="partition-table-scheme">
              {t('mainPanel.extendedAttributesHeading')}
            </div>
            <table>
              <thead>
                <tr>
                  <th>{t('mainPanel.extendedAttributeName')}</th>
                  <th>{t('mainPanel.extendedAttributeValue')}</th>
                </tr>
              </thead>
              <tbody>
                {xattrs.map((a, i) => (
                  <tr key={i}>
                    <td>{a.label}</td>
                    <td>
                      {a.color && (
                        <span
                          className="metadata-tag-swatch"
                          style={{ backgroundColor: a.color }}
                        />
                      )}
                      {a.value}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </div>
    </div>
  )
}
