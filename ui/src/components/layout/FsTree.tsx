import { useQuery } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import i18n from '../../i18n'
import { dirChildCountsQuery, filesystemDirQuery, filesystemInfoQuery } from '../../api/tauri'
import type { DirChildCounts, FsEntry, SourceInfo } from '../../types/bindings'
import { isBranchEntry, isCarvingEntry, joinFsPath } from '../../utils/fsPath'
import { orphansProgressText, useOrphansProgress } from '../../utils/orphansProgress'
import { FsIcon } from '../icons/FsIcon'

// The tree shows the folder *hierarchy* only -- unlike the central
// `FilesystemBrowser` list, `.`/`..` (now listed there too, §9) have no
// place here: they're the same directory or its own already-visible
// parent, not a distinct subtree to descend into. A *deleted* directory is
// shown too, in grey: once the volume's whole scan is done its parent lists
// it (NTFS: `deleted_children`) and listing it works like any folder; before
// that the listing waits for the scan (`ensure_scanned`). Under
// `[orphans]` every entry is deleted by definition and the folder is
// reconstructed from the same cached scan.
function isRealSubdir(e: FsEntry): boolean {
  return e.isDir && e.name !== '.' && e.name !== '..'
}

// Branch labels under a volume -- deliberately literal (bracketed, like the
// `$`-prefixed virtual folders themselves), not translated.
const ROOT_LABEL = '[root]'
const ORPHANS_LABEL = '[orphans]'
const CARVING_LABEL = '[carving]'
// The files carving found (`filesystem::carved`): a folder of the volume's root
// for the backend, a branch of its own beside `[root]` and `[orphans]` here --
// at `/[carving]`, or `/[carving] (2)`... when a real folder has that name.
// The orphans branch (§9, NTFS: `/[orphans]`, or `/[orphans] (2)`... when a
// real folder has that name) and anything underneath it -- the one part of
// the tree where every entry is legitimately `deleted` and still worth
// recursing into (see `isRealSubdir`).
function isUnderOrphans(path: string, orphansPath: string | null): boolean {
  return orphansPath != null && (path === orphansPath || path.startsWith(`${orphansPath}/`))
}

interface CommonProps {
  volume: SourceInfo
  ancestorIsLast: boolean[]
  activePath: string | null
  activeSourceId: number | null
  onSelect: (volume: SourceInfo, path: string) => void
}

// The directory subtree shown in the left "Sources" tree directly under a
// mounted filesystem volume (X-Ways-style). `list_filesystem_dir` runs for
// every *rendered* node (needed just to know whether it has a real
// subdirectory to show a [+]/[−] toggle for at all -- see `FsDirNode`), but
// no deeper: a node's own children stay unfetched until it's rendered too,
// so this is still bounded to one level ahead of what's visible, not the
// whole subtree at once. Nothing here is persisted in the case — a case
// reopen re-reads it the same way. Files are never shown here (only the
// folder hierarchy, like the §5.1 folder tree); they appear in the main
// panel's `FilesystemBrowser` once a directory is selected. Deleted
// directory entries are skipped in the tree — they still show, badged, in
// the browser.
//
// A node auto-expands (in addition to its manual toggle) whenever it sits
// on the path to `activePath` — so navigating the central browser "updates
// the tree's own position" without the user having to hunt for and expand
// each ancestor by hand.

// Rendered as the volume node's own children: fetches the root listing and
// maps each live subdirectory to an `FsDirNode`. Any open source may hold a
// filesystem (a plain `.img` file just as much as a partition), so the
// expand toggle is offered on all of them — which means this has to say so
// when there turns out to be none, rather than revealing an empty branch
// and leaving the user wondering whether it broke.
export function VolumeFsChildren({
  quietIfNotFs,
  ...props
}: CommonProps & {
  // The node already shows persisted children (an image's partitions, a
  // container's volumes): a source that turns out not to hold a filesystem
  // of its own then shows nothing extra rather than a status row under
  // them. Without it (a leaf), the "not a filesystem" note still appears --
  // expanding must never reveal an empty branch with no explanation.
  quietIfNotFs: boolean
}) {
  const { t } = useTranslation()
  // `getFilesystemInfo` answers "no filesystem here" with a clean `null`,
  // unlike `listFilesystemDir`, whose only way to say so is an error --
  // which showed as "Erreur : this source is not a recognized filesystem"
  // under every image/partition node once their own children and a folder
  // tree could both be expanded (caught live, 2026-09-27). Only that
  // definite `null` stops the listing: an info call that *fails* (it can,
  // independently of `read_dir` -- caught live the same day) or is still
  // loading never blocks it.
  const { data: info } = useQuery(filesystemInfoQuery(props.volume.sourceId))
  const notAFilesystem = info === null
  const { data, isLoading, error } = useQuery({
    ...filesystemDirQuery(props.volume.sourceId, '/'),
    enabled: !notAFilesystem,
  })

  if (notAFilesystem)
    return quietIfNotFs ? null : (
      <FsStatusRow ancestorIsLast={props.ancestorIsLast} text={t('filesystemBrowser.notAFilesystem')} />
    )
  if (isLoading)
    return <FsStatusRow ancestorIsLast={props.ancestorIsLast} text={t('filesystemBrowser.loading')} />
  if (error)
    return (
      <FsStatusRow
        ancestorIsLast={props.ancestorIsLast}
        text={t('common.error', { detail: String(error) })}
      />
    )

  // Sibling branches under the volume (X-Ways-style), not the root's folders
  // spilled directly under it: `[root]` is the live filesystem, `[orphans]`
  // the deleted/orphaned files -- present only when the filesystem actually
  // has a `[orphans]` entry -- and `[carving]` the files carving found,
  // present once the volume was carved.
  const branches = (data ?? []).filter(isBranchEntry)
  const orphans = branches.find((e) => !isCarvingEntry(e))
  const orphansPath = orphans ? joinFsPath('/', orphans.name) : null
  const carving = branches.find(isCarvingEntry)
  return (
    <>
      <FsDirNode
        {...props}
        orphansPath={orphansPath}
        name={ROOT_LABEL}
        path="/"
        isLast={!orphans && !carving}
      />
      {orphansPath && (
        <FsDirNode
          {...props}
          orphansPath={orphansPath}
          name={ORPHANS_LABEL}
          path={orphansPath}
          isLast={!carving}
        />
      )}
      {carving && (
        <FsDirNode
          {...props}
          orphansPath={orphansPath}
          name={CARVING_LABEL}
          path={joinFsPath('/', carving.name)}
          isLast
        />
      )}
    </>
  )
}

interface FsDirNodeProps extends CommonProps {
  // The orphans branch's path, from the volume root's listing.
  orphansPath: string | null
  name: string
  path: string
  isLast: boolean
  // This folder's size from the case's file table, fetched by its parent
  // for the whole level at once (`dirChildCountsQuery`). Absent for
  // `[root]`/`[orphans]`/`[carving]` themselves and for a volume not inventoried yet.
  hint?: DirChildCounts
  // A deleted folder: drawn in grey.
  deleted?: boolean
}

// Children drawn per folder before a "show more" row: a real
// `[orphans]` holds tens of thousands of recovered folders (40 894
// entries, 17 082 of them folders, on a real case) -- drawing them all
// cost a DOM node tree each, and used to cost a listing request each too.
const TREE_PAGE = 200

function FsDirNode({
  volume,
  name,
  path,
  ancestorIsLast,
  isLast,
  activePath,
  activeSourceId,
  onSelect,
  orphansPath,
  hint,
  deleted,
}: FsDirNodeProps) {
  const { t } = useTranslation()
  const isActive = activeSourceId === volume.sourceId && activePath === path
  // Deliberately excludes `activePath === path` (this node itself): a plain
  // click only selects (`onSelect` below) and must never also expand the
  // node it's clicking -- only a genuine *descent* past this node (browsing
  // something underneath it) should auto-reveal it as an ancestor. Selecting
  // this exact node is what `isActive`/`onSelect` already cover.
  const childPrefix = path === '/' ? '/' : `${path}/`
  const isOnActivePath =
    activeSourceId === volume.sourceId &&
    activePath != null &&
    activePath !== path &&
    activePath.startsWith(childPrefix)
  // `null` = collapsed by default; `true`/`false` = either a genuine
  // arrival on this node's path, or the user's own last click on its
  // toggle (or a double click on the row -- same action) -- both are
  // "sticky" from here on, not just a live reflection of `isOnActivePath`.
  // The `[root]` branch starts open, so the volume's folders are visible
  // right away as before; every other node starts collapsed.
  const [manualOverride, setManualOverride] = useState<boolean | null>(path === '/' ? true : null)
  const expanded = manualOverride ?? isOnActivePath
  // A *fresh* arrival on this node's path (navigation just moved onto or
  // into it) expands it -- and that expansion then sticks even after
  // navigation later moves elsewhere: a click on some other branch must
  // never re-collapse a branch the user (or a prior navigation) opened.
  // Only an explicit collapse (the toggle / a double click) closes it back
  // up. `isOnActivePath` going false is therefore *not* reflected here at
  // all -- it only ever pushes this towards `true`, never back to
  // "follow automatically".
  useEffect(() => {
    if (isOnActivePath) setManualOverride(true)
  }, [isOnActivePath])
  const toggleExpanded = () => setManualOverride(!expanded)
  // A folder is listed only once it's expanded. Whether a *collapsed* one
  // deserves a [+], and its gray "(N)", come from `hint` -- its parent asks
  // the case's file table for its whole level in one call -- instead of
  // listing every visible folder through its filesystem one level ahead,
  // which is what this used to do: expanding a real `[orphans]` (17 082
  // recovered folders) fired 17 082 listing requests at once and froze the
  // app (2026-09-30). Without a hint (volume not inventoried yet), the [+]
  // is shown optimistically and disappears on expand if there's nothing.
  const underOrphans = isUnderOrphans(path, orphansPath)
  const isOrphansRoot = path === orphansPath
  const { data, isLoading, error } = useQuery({
    ...filesystemDirQuery(volume.sourceId, path),
    enabled: expanded,
  })
  const [visible, setVisible] = useState(TREE_PAGE)
  const orphansProgress = useOrphansProgress(volume.sourceId, isLoading && underOrphans)

  // `[orphans]` and `[carving]` are branches of their own, not children of `[root]`.
  const subdirs = (data ?? []).filter(
    (e) => isRealSubdir(e) && !(path === '/' && isBranchEntry(e)),
  )
  // The first `visible` rows -- plus the one on the way to wherever the
  // central browser currently is, if it lies further down, so the active
  // folder stays visible in the tree.
  const activeChild =
    isOnActivePath && activePath ? activePath.slice(childPrefix.length).split('/')[0] : null
  const shown = subdirs.slice(0, visible)
  const activeRow = subdirs.findIndex((e) => e.name === activeChild)
  if (activeRow >= visible) shown.push(subdirs[activeRow])
  const hidden = subdirs.length - shown.length
  const hasChildren = data
    ? subdirs.length > 0
    : isOrphansRoot || hint == null || hint.subdirs > 0
  // Direct entries in this folder, files and folders alike (`.`/`..` and,
  // under `[root]`, the separate `[orphans]` branch don't count), shown in
  // grey parentheses like X-Ways: from the listing once expanded, from the
  // file table (`hint`) before that.
  const childCount = data
    ? data.filter(
        (e) => e.name !== '.' && e.name !== '..' && !(path === '/' && isBranchEntry(e)),
      ).length
    : (hint?.total ?? null)
  // One call for every folder drawn at this level, not one per folder.
  const { data: counts } = useQuery(
    dirChildCountsQuery(
      volume.sourceId,
      expanded ? shown.map((e) => e.address) : [],
      true,
    ),
  )
  const hintOf = new Map((counts ?? []).map((c) => [c.address, c]))

  return (
    <div className="device-tree-group">
      <div className="device-row-with-toggle">
        {ancestorIsLast.map((last, i) => (
          <span key={i} className={'device-tree-guide' + (last ? ' device-tree-guide--blank' : '')} />
        ))}
        <span className={'device-tree-branch' + (isLast ? ' device-tree-branch--last' : '')} />
        {hasChildren ? (
          <button
            type="button"
            className="device-row-toggle"
            aria-label={expanded ? t('addedSourcesTree.collapse') : t('addedSourcesTree.expand')}
            onClick={toggleExpanded}
          >
            {expanded ? '−' : '+'}
          </button>
        ) : (
          <span className="device-row-toggle device-row-toggle--empty" />
        )}
        <div className="device-row-line">
          <button
            type="button"
            className={
              'device-row' + (isActive ? ' device-row--active' : '') + (deleted ? ' device-row--deleted' : '')
            }
            title={deleted ? t('filesystemBrowser.deleted') : undefined}
            onClick={() => onSelect(volume, path)}
            onDoubleClick={toggleExpanded}
          >
            <span className="device-row-kind" aria-hidden="true" title={t('addedSourcesTree.folderTitle')}>
              <FsIcon kind="folder" deleted={deleted} />
            </span>
            <span className="device-row-name">{name}</span>
            <span className="device-row-size">
              {childCount != null ? `(${childCount.toLocaleString(i18n.language)})` : ''}
            </span>
          </button>
        </div>
      </div>
      {expanded &&
        (isLoading ? (
          <FsStatusRow
            ancestorIsLast={[...ancestorIsLast, isLast]}
            text={
              orphansProgress
                ? orphansProgressText(t, orphansProgress)
                : t('filesystemBrowser.loading')
            }
          />
        ) : error ? (
          <FsStatusRow
            ancestorIsLast={[...ancestorIsLast, isLast]}
            text={t('common.error', { detail: String(error) })}
          />
        ) : (
          <>
            {shown.map((entry, i) => (
              <FsDirNode
                key={`${entry.name}:${entry.nodeId}`}
                volume={volume}
                name={entry.name}
                path={joinFsPath(path, entry.name)}
                ancestorIsLast={[...ancestorIsLast, isLast]}
                isLast={hidden === 0 && i === shown.length - 1}
                activePath={activePath}
                activeSourceId={activeSourceId}
                onSelect={onSelect}
                orphansPath={orphansPath}
                hint={hintOf.get(entry.address)}
                deleted={entry.deleted}
              />
            ))}
            {hidden > 0 && (
              <div className="device-row-with-toggle">
                {[...ancestorIsLast, isLast].map((last, i) => (
                  <span
                    key={i}
                    className={'device-tree-guide' + (last ? ' device-tree-guide--blank' : '')}
                  />
                ))}
                <span className="device-tree-branch device-tree-branch--last" />
                <span className="device-row-toggle device-row-toggle--empty" />
                <button
                  type="button"
                  className="device-row fs-tree-more"
                  onClick={() => setVisible((v) => v * 2)}
                >
                  {t('filesystemBrowser.treeShowMore', { count: hidden })}
                </button>
              </div>
            )}
          </>
        ))}
    </div>
  )
}

function FsStatusRow({ ancestorIsLast, text }: { ancestorIsLast: boolean[]; text: string }) {
  return (
    <div className="device-row-with-toggle">
      {ancestorIsLast.map((last, i) => (
        <span key={i} className={'device-tree-guide' + (last ? ' device-tree-guide--blank' : '')} />
      ))}
      <span className="device-row-toggle device-row-toggle--empty" />
      <span className="device-list-status">{text}</span>
    </div>
  )
}
