// POSIX-style path join for the native filesystem browser (§9): `"/"` at
// the root, `"/DIR/SUB"` otherwise. Shared by every place that turns a
// (directory, entry name) pair from `list_filesystem_dir` back into the
// full path the backend commands expect.
export function joinFsPath(dir: string, name: string): string {
  return dir === '/' ? `/${name}` : `${dir}/${name}`
}

// `[orphans]` and `[carving]`: folders of the volume's root for the backend,
// branches of their own beside `[root]` for the examiner -- never shown as
// its children (no `..` up to them, no root before them in the breadcrumb).
// Told by what they are, never by their name: a real folder may be named
// `[carving]` (the carving's then takes `[carving] (2)`) or `[orphans]`.
export function isBranchEntry(e: { address: string }): boolean {
  return isCarvingEntry(e) || isOrphansEntry(e)
}

// NTFS's orphans folder (`filesystem::ntfs::ORPHANS_FOLDER_ADDRESS`), whatever
// name it takes (`[orphans] (2)`... beside a real `[orphans]`).
export function isOrphansEntry(e: { address: string }): boolean {
  return e.address === 'ntfs:virtual:[orphans]'
}

export function isCarvingEntry(e: { address: string }): boolean {
  return e.address.startsWith('carve:dir:')
}

// The paths of the branches, from the volume root's listing.
export function branchRootsOf(
  root: { name: string; address: string; virtualFile: boolean }[] | undefined,
): Set<string> {
  return new Set((root ?? []).filter(isBranchEntry).map((e) => joinFsPath('/', e.name)))
}

// The directory a path lives in -- `"/"` if it's already a direct child of
// the root. Used to land on a tagged/noted file's containing directory
// (Artefacts tab) without needing to know whether the path itself names a
// file or a directory.
export function parentFsPath(path: string): string {
  const segments = path.split('/').filter(Boolean)
  return segments.length <= 1 ? '/' : '/' + segments.slice(0, -1).join('/')
}

// The path an entry named `name`, listed in `dir`, actually denotes -- "."
// is `dir` itself and ".." its parent (the root included: it opens like
// any directory). The backend treats "."/".." segments as no-ops rather
// than resolving them, so a plain `joinFsPath(dir, '..')` would silently
// address `dir` instead of its parent.
export function entryPath(dir: string, name: string): string {
  if (name === '.') return dir
  if (name === '..') return parentFsPath(dir)
  return joinFsPath(dir, name)
}
