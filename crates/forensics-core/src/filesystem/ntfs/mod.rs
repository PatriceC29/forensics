//! NTFS (cahier des charges §8/§9, third Phase-5 slice). Unlike FAT/exFAT,
//! structure parsing here goes through the [`ntfs`] crate (Colin Finck,
//! MIT/Apache-2.0) rather than being hand-rolled: the MFT, attribute lists
//! and $I30 B+-tree indexes are subtle enough that reimplementing them from
//! scratch would trade a well-tested, widely used implementation for a
//! bespoke one at real correctness risk -- the same class of choice already
//! made for `ewf`/`dmg-core` (§5.3). This module only adapts that crate to
//! `FileSystem`/[`DataSource`] and adds the one thing it deliberately
//! leaves out: LZNT1 decompression ([`lznt1`]).
//!
//! **No on-disk `.`/`..` records** -- like exFAT, NTFS directories don't
//! store self/parent pointers. `read_dir` (and `read_dir_raw`, which for
//! NTFS is the same curated view -- see below) synthesizes a `".."` row
//! anyway, navigation convenience only, on explicit user request -- its
//! address is the parent's own *real* address (from the current directory's
//! own $FILE_NAME, no extra lookup needed), so opening/tagging it acts on
//! the parent directory itself, same as FAT/exFAT's own genuine `..`
//! record. No `"."` (opening the current directory needs no shortcut).
//!
//! **Every `$`-prefixed metadata file (`$MFT`, `$Bitmap`, `$Extend`, ...) is
//! a real root-directory entry** -- never filtered by the hidden/system
//! attributes Windows Explorer normally hides them behind, same convention
//! as FAT never hiding anything beyond its own volume-label pseudo-entry.
//!
//! **Directory listing rows come from the $I30 index's own $FILE_NAME key,
//! not a full MFT-record read per row** -- exactly what `FindFirstFile`/
//! Explorer's own list view does, and for the same reason: opening every
//! child's MFT record just to list a directory would turn a large folder
//! into one read per row. $FILE_NAME duplicates $STANDARD_INFORMATION's
//! timestamps and the file's size, refreshed only when the file is renamed
//! -- a documented, accepted trade-off, not an oversight.
//!
//! **A name is unique within one NTFS directory** (enforced by the $I30
//! B+-tree itself) -- unlike FAT, there's no same-directory homonym
//! collision to disambiguate by address. A hard-linked file's *own*
//! identity is therefore just its MFT record: `ntfs:<record>-<seq>`,
//! stable and sufficient wherever it's listed.
//!
//! **A directory's raw bytes ($INDEX_ROOT + $INDEX_ALLOCATION) are real
//! on-disk B+-tree node data**, not FAT's flat entry table -- opening a
//! directory as a "file" (§9) still shows its genuine bytes for the hex
//! view, but `read_dir_raw` shows the same curated listing as `read_dir`
//! rather than attempting to parse individual B+-tree nodes, which nobody
//! has asked for and FAT/exFAT's own `read_dir_raw` has no equivalent of
//! anyway (both already hide LFN continuation records the same way).
//!
//! **Deleted/orphaned files are browsable live, not just tag-reachable** --
//! a root-only virtual folder, `[orphans]` (X-Ways' "Path unknown", and
//! the case-side inventory's synthetic bucket name), lists what
//! [`NtfsFs::scan_unreachable`] finds *and could not place*: no recorded
//! parent, or a parent that is gone or was reused (its sequence number
//! changed). **A deleted file whose parent is known and still there is listed
//! in that directory** ([`FileSystem::deleted_children`], merged into
//! `read_dir`'s result by the command), and a deleted directory is entered
//! from it ([`NtfsFs::resolve_dir_or_deleted`]): the recycle bin's deleted
//! `$I...` files stay in their user's folder. That needs the finished scan,
//! which a listing never waits for -- the app starts it in the background on
//! the first listing and lists again when it is done (`orphans://ready`);
//! until then only the live entries show. The root listing of the orphans
//! folder itself stays cheap: the folder is always shown, empty or not, since
//! knowing which needs the same expensive scan. **A recovered
//! subtree is shown nested, not flattened**: only the top of each one
//! appears directly under `[orphans]` ([`top_level_unreachable`]), and
//! descending into it ([`NtfsFs::resolve_orphan_path`]) reconstructs its
//! children from the same scan ([`NtfsFs::children_of`]) rather than reading
//! its own $I30 -- deleting a directory tree clears a directory's own index
//! of its children at the same time it deletes them, so a recovered
//! directory's real index reads back empty, not merely unreachable. The
//! same reconstruction, and the underlying scan, is memoized for the
//! volume's whole open session once the app installs a cache (see
//! [`FileSystem::install_unreachable_cache`]) -- without one, every listing
//! and every level of navigation re-scans the whole MFT from scratch.

#[cfg(test)]
mod tests;

mod efs;
mod lznt1;
mod metadata;
mod scan;
mod stream;
mod wof;

use metadata::*;
use stream::*;

use std::io::{self, Read as _};
use std::sync::{Arc, Mutex};

use ntfs::attribute_value::NtfsAttributeValue;
use ntfs::indexes::NtfsFileNameIndex;
use ntfs::structured_values::{
    NtfsFileAttributeFlags, NtfsFileName, NtfsFileNamespace, NtfsObjectId, NtfsStandardInformation,
    NtfsVolumeFlags,
};
use ntfs::{
    KnownNtfsFileRecordNumber, Ntfs, NtfsAttribute, NtfsAttributeFlags, NtfsAttributeType,
    NtfsError, NtfsFile, NtfsFileFlags, NtfsReadSeek,
};

use super::container::{LazySource, StaticContainer, StaticEntry};
use super::{
    path_segments, ChildInfo, ChildKind, DirEntry, FileSystem, FileSystemParser, FsCreated, FsInfo,
    FsProperty, MetadataField, NameCompare, RawStream, RecoveryStatus, TimeBasis, UnreachableEntry,
    UnreachableScan, UnreachableViews,
};
use crate::datasource::{BackendKind, DataSource, SourceMetadata};
use crate::error::ForensicsError;

/// MS-FSCC 2.1.2.11: an NTFS compression unit is always 16 clusters, on
/// every Windows version ever shipped -- not the `compression_unit_exponent`
/// field's theoretical range, which the crate doesn't even expose (nothing
/// reads it: real volumes never vary it). Sleuth Kit and ntfs-3g hardcode
/// the same constant rather than trusting that field.
const COMPRESSION_UNIT_CLUSTERS: u64 = 16;

/// How many decompressed compression units to keep cached per opened
/// compressed stream -- same rationale as `dmg_image.rs`'s `BlockCache`
/// (decompression is the expensive part; a hex-view window or a search
/// pass re-reads the same unit repeatedly).
const COMPRESSED_UNIT_CACHE_UNITS: usize = 8;

/// Name of the root-only virtual folder [`NtfsFs::list_orphans`]/
/// [`NtfsFs::orphans_folder_entry`] expose -- same name as the synthetic
/// case-side bucket `inventory.rs` files deleted/orphaned entries under
/// (Sleuth Kit/Autopsy's own convention), so a file found here and one
/// reached via "Aller à la source" from a tag land on the same identity.
const ORPHANS_FOLDER_NAME: &str = "[orphans]";

/// The address of that folder, whatever name it takes
/// ([`NtfsFs::orphans_name`]): what the case knows it by.
pub(crate) const ORPHANS_FOLDER_ADDRESS: &str = "ntfs:virtual:[orphans]";

/// What that folder's address was before it was named `[orphans]` (Sleuth
/// Kit's name, case schema v56): a case inventoried then still holds it.
pub(crate) const OLD_ORPHANS_FOLDER_ADDRESS: &str = "ntfs:virtual:$OrphanFiles";

pub struct NtfsParser;

impl FileSystemParser for NtfsParser {
    fn name(&self) -> &'static str {
        "NTFS"
    }

    fn detect(&self, source: &dyn DataSource) -> bool {
        // The OEM id first: the `ntfs` crate hits its own `unreachable!()`
        // on a read error it doesn't expect (every read of an APFS volume
        // source errors by design) -- caught by the registry's
        // `catch_unwind`, but never worth reaching for non-NTFS bytes.
        let mut oem = [0u8; 8];
        if source.read_at(3, &mut oem).ok() != Some(8) || &oem != b"NTFS    " {
            return false;
        }
        let mut cursor = DataSourceCursor::borrowed(source);
        Ntfs::new(&mut cursor).is_ok()
    }

    fn mount(&self, source: Arc<dyn DataSource>) -> Result<Box<dyn FileSystem>, ForensicsError> {
        Ok(Box::new(mount_ntfs(source)?))
    }
}

fn mount_ntfs(source: Arc<dyn DataSource>) -> Result<NtfsFs, ForensicsError> {
    let mut cursor = DataSourceCursor::owned(Arc::clone(&source));
    let mut ntfs = Ntfs::new(&mut cursor).map_err(ntfs_err)?;
    // Needed for case-insensitive name lookups ($I30 `find`, named-
    // stream lookup) -- one read of $UpCase, done once at mount.
    if let Err(e) = ntfs.read_upcase_table(&mut cursor) {
        // An image cut short (an acquisition cancelled part way) can end before
        // `$UpCase`: the volume stays browsable with an approximate table.
        if !matches!(&e, NtfsError::Io(io) if io.kind() == io::ErrorKind::UnexpectedEof) {
            return Err(ntfs_err(e));
        }
        ntfs.read_upcase_table(&mut UpcaseFallback(&mut cursor))
            .map_err(ntfs_err)?;
    }
    Ok(NtfsFs {
        inner: Arc::new(NtfsInner {
            ntfs,
            source,
            reader: Mutex::new(cursor),
        }),
        unreachable_cache: None,
        local_scan: std::sync::OnceLock::new(),
        security_owners: std::sync::OnceLock::new(),
        orphans_name: std::sync::OnceLock::new(),
        efs_keys: Default::default(),
    })
}

/// Bytes of a `$UpCase` table: 65 536 UTF-16 units.
const UPCASE_BYTES: usize = 131_072;

/// The table Rust's own case mapping gives: what `$UpCase` holds for every
/// letter with a one-unit upper case, the unit itself for the others. Windows'
/// own differs on a few rare characters, so a name compared on those may order
/// differently from the volume's.
fn default_upcase_table() -> Vec<u8> {
    (0..=u16::MAX)
        .flat_map(|unit| {
            let upper = char::from_u32(u32::from(unit))
                .and_then(|c| {
                    let mut up = c.to_uppercase();
                    let first = up.next()?;
                    let single = up.next().is_none();
                    u16::try_from(u32::from(first)).ok().filter(|_| single)
                })
                .unwrap_or(unit);
            upper.to_le_bytes()
        })
        .collect()
}

/// A cursor that answers the one whole-table read of `$UpCase` with
/// [`default_upcase_table`] when the volume's own copy lies past the image's end.
struct UpcaseFallback<'a, 'b>(&'a mut DataSourceCursor<'b>);

impl io::Read for UpcaseFallback<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.0.read(buf)?;
        if n == 0 && buf.len() == UPCASE_BYTES {
            buf.copy_from_slice(&default_upcase_table());
            self.0.pos += UPCASE_BYTES as u64;
            return Ok(UPCASE_BYTES);
        }
        Ok(n)
    }
}

impl io::Seek for UpcaseFallback<'_, '_> {
    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        self.0.seek(pos)
    }
}

/// Either a borrowed reference (cheap detection, no ownership needed) or an
/// owned handle (held for the mounted filesystem's whole lifetime) to the
/// volume's bytes -- one adapter type serves both `detect` (`&dyn
/// DataSource`) and `mount` (`Arc<dyn DataSource>`) instead of duplicating
/// the `Read`/`Seek` impl for each. `Owned` doesn't actually use `'a` --
/// `mount` instantiates this as `SourceRef<'static>`.
enum SourceRef<'a> {
    Borrowed(&'a dyn DataSource),
    Owned(Arc<dyn DataSource>),
}

impl SourceRef<'_> {
    fn as_ref(&self) -> &dyn DataSource {
        match self {
            Self::Borrowed(s) => *s,
            Self::Owned(s) => s.as_ref(),
        }
    }
}

/// Adapts a [`DataSource`] (random-access, `&self`-based) to `std::io::{Read,
/// Seek}` (sequential, cursor-based) -- what the `ntfs` crate's whole API is
/// built on. Same role as `dmg_image.rs`'s `ReadSeek`/`open_readonly`
/// adapters play for `dmg-core`.
struct DataSourceCursor<'a> {
    source: SourceRef<'a>,
    pos: u64,
}

impl<'a> DataSourceCursor<'a> {
    fn borrowed(source: &'a dyn DataSource) -> Self {
        Self {
            source: SourceRef::Borrowed(source),
            pos: 0,
        }
    }

    fn owned(source: Arc<dyn DataSource>) -> DataSourceCursor<'static> {
        DataSourceCursor {
            source: SourceRef::Owned(source),
            pos: 0,
        }
    }
}

impl io::Read for DataSourceCursor<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.source.as_ref().read_at(self.pos, buf)?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl io::Seek for DataSourceCursor<'_> {
    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        let len = self.source.as_ref().len();
        let new_pos = match pos {
            io::SeekFrom::Start(p) => p as i128,
            io::SeekFrom::End(p) => len as i128 + p as i128,
            io::SeekFrom::Current(p) => self.pos as i128 + p as i128,
        };
        let new_pos = u64::try_from(new_pos).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "seek to a negative position")
        })?;
        self.pos = new_pos;
        Ok(self.pos)
    }
}

/// The mounted filesystem's shared state, always behind an `Arc` so a
/// lazily-reading [`NtfsStreamSource`] (a file opened for hex/text/search)
/// can keep reading through the very same volume/cursor after `open_entry`
/// returns, without `NtfsFs` itself needing to be `Arc`-wrapped by the
/// registry (which boxes `dyn FileSystem` instead).
/// A directory's index (`$I30`) read whole at most: millions of entries fit.
const MAX_INDEX_BYTES: u64 = 1 << 30;

struct NtfsInner {
    ntfs: Ntfs,
    /// The volume's bytes, kept alongside the shared cursor below so a
    /// caller that needs to read *in parallel* can open a cursor of its own
    /// rather than serializing on that one mutex -- see
    /// [`NtfsFs::scan_unreachable`], the only place that does.
    source: Arc<dyn DataSource>,
    /// The one shared cursor every read goes through -- the crate's API is
    /// built around a temporarily-borrowed `&mut` reader passed to each
    /// call rather than one held internally (see its own `NtfsReadSeek` doc
    /// comment), so a `Mutex` here is what lets shared `&self` access read
    /// at all. Same shape as `FatFs`'s FAT-window mutex and `DmgDataSource`'s
    /// reader mutex.
    reader: Mutex<DataSourceCursor<'static>>,
}

impl NtfsInner {
    /// A cursor of this volume's own, independent of the shared one --
    /// several may be live at once, each with its own position, since
    /// [`DataSource::read_at`] is `&self` and thread-safe by contract.
    fn new_cursor(&self) -> DataSourceCursor<'static> {
        DataSourceCursor::owned(Arc::clone(&self.source))
    }

    fn with_reader<R>(
        &self,
        f: impl FnOnce(&mut DataSourceCursor<'static>) -> ntfs::Result<R>,
    ) -> ntfs::Result<R> {
        let mut guard = self
            .reader
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // The `ntfs` crate indexes some on-disk structures without bounds
        // checks (e.g. `NtfsIndexEntry::index_entry_length` on a crafted
        // $I30 index): a panic there becomes this call's error rather than
        // taking the caller's whole listing/inventory down.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut guard))).unwrap_or_else(
            |_| {
                Err(ntfs::NtfsError::Io(std::io::Error::other(
                    "corrupt NTFS structure (parser panicked)",
                )))
            },
        )
    }
}

pub struct NtfsFs {
    inner: Arc<NtfsInner>,
    /// See [`FileSystem::install_unreachable_cache`] -- `None` until the app
    /// installs one, which is what lets the scan (and everything derived
    /// from it) survive across the fresh mount every command gets.
    unreachable_cache: Option<Arc<std::sync::OnceLock<UnreachableScan>>>,
    /// Fallback for a caller that installs no shared cache (a test, or
    /// direct library use): still memoized, but only for this one mount's
    /// lifetime, so a single command never scans twice.
    local_scan: std::sync::OnceLock<UnreachableScan>,
    /// `$Secure:$SDS` parsed once into `security_id` -> (owner, group), on
    /// first use -- see [`Self::resolve_owner_group`].
    security_owners: std::sync::OnceLock<SecurityOwners>,
    /// The orphans folder's name at the root ([`Self::orphans_name`]).
    orphans_name: std::sync::OnceLock<String>,
    /// The users' EFS keys ([`efs`]), found on the first encrypted file.
    efs_keys: efs::KeyCache,
}

impl NtfsFs {
    /// The orphans folder's name at the root: `[orphans]`, or the first of
    /// `[orphans] (2)`, `[orphans] (3)`... that no live entry of the root's
    /// index bears (looked up as Windows does, ignoring case). A real folder
    /// named `[orphans]` keeps its path; the orphans are still told by their
    /// folder's address ([`ORPHANS_FOLDER_ADDRESS`]).
    fn orphans_name(&self) -> &str {
        self.orphans_name.get_or_init(|| {
            let Ok(root) = self.root() else {
                return ORPHANS_FOLDER_NAME.to_string();
            };
            let taken = |name: &str| {
                self.inner
                    .with_reader(|fs| {
                        let index = root.directory_index(fs)?;
                        let mut finder = index.finder();
                        Ok(
                            NtfsFileNameIndex::find(&mut finder, &self.inner.ntfs, fs, name)
                                .is_some_and(|r| r.is_ok()),
                        )
                    })
                    .unwrap_or(false)
            };
            // The root's entries are finite: a free name is always found.
            std::iter::once(ORPHANS_FOLDER_NAME.to_string())
                .chain((2u64..).map(|i| format!("{ORPHANS_FOLDER_NAME} ({i})")))
                .find(|n| !taken(n))
                .unwrap_or_default()
        })
    }

    /// Whether `segments` start in the orphans folder.
    fn in_orphans(&self, segments: &[&str]) -> bool {
        segments.first() == Some(&self.orphans_name())
    }

    fn root(&self) -> Result<NtfsFile<'_>, ForensicsError> {
        self.inner
            .with_reader(|fs| self.inner.ntfs.root_directory(fs))
            .map_err(ntfs_err)
    }

    /// Resolves `segments` to the directory they name, `[]` meaning the
    /// root. Uses the $I30 B+-tree's own `find` (a real index lookup, not a
    /// full scan) at each level. A path rooted at `[orphans]` (§9) never
    /// reaches here -- `read_dir`/`resolve_file` route those to
    /// [`Self::resolve_orphan_path`] instead, since a deleted directory's
    /// own $I30 is exactly as empty as the volume root's view of it (see
    /// that method's own doc comment).
    fn resolve_dir(&self, segments: &[&str]) -> Result<NtfsFile<'_>, ForensicsError> {
        self.resolve_dir_within(self.root()?, segments)
    }

    fn resolve_dir_within<'a>(
        &'a self,
        start: NtfsFile<'a>,
        segments: &[&str],
    ) -> Result<NtfsFile<'a>, ForensicsError> {
        let mut dir = start;
        for seg in segments {
            dir = self
                .inner
                .with_reader(|fs| {
                    let index = dir.directory_index(fs)?;
                    let mut finder = index.finder();
                    let entry = NtfsFileNameIndex::find(&mut finder, &self.inner.ntfs, fs, seg)
                        .ok_or_else(|| name_not_found(seg))??;
                    let file_name = entry
                        .key()
                        .ok_or_else(|| not_found(dir.position(), NtfsAttributeType::FileName))??;
                    if !file_name.is_directory() {
                        return Err(NtfsError::NotADirectory {
                            position: dir.position(),
                        });
                    }
                    entry.to_file(&self.inner.ntfs, fs)
                })
                .map_err(ntfs_err)?;
        }
        Ok(dir)
    }

    /// [`Self::resolve_dir`], going on into a directory that was **deleted**
    /// when the live one it was in no longer lists it: found by name among
    /// the entries the finished scan filed under that live directory, then,
    /// below it, among the recovered children of each deleted directory
    /// (their own indexes are empty). Without a finished scan, a deleted
    /// directory is simply not found, as before.
    fn resolve_dir_or_deleted(&self, segments: &[&str]) -> Result<Resolved<'_>, ForensicsError> {
        let views = self.views_if_ready();
        let mut current = Resolved::Live(self.root()?);
        for seg in segments {
            current = match current {
                Resolved::Live(dir) => {
                    let record = dir.file_record_number();
                    match self.resolve_dir_within(dir, &[*seg]) {
                        Ok(next) => Resolved::Live(next),
                        Err(e) => views
                            .and_then(|v| v.under_live.get(&record))
                            .and_then(|group| find_deleted_dir(group, seg))
                            .map(Resolved::Deleted)
                            .ok_or(e)?,
                    }
                }
                Resolved::Deleted(record) => views
                    .and_then(|v| v.children.get(&record))
                    .and_then(|group| find_deleted_dir(group, seg))
                    .map(Resolved::Deleted)
                    .ok_or_else(|| fs_err(format!("{seg} not found")))?,
            };
        }
        Ok(current)
    }

    /// Resolves a non-empty path rooted at `[orphans]`, one segment at a
    /// time, entirely through the reconstructed tree ([`Self::list_orphans`]
    /// for the first segment, [`Self::children_of`] for every one after) --
    /// **never** through a real $I30 lookup past the first step. That's not
    /// an optimization choice: deleting a directory tree removes every one
    /// of its (also now-deleted) children from its own $INDEX_ROOT/
    /// $INDEX_ALLOCATION immediately, the exact same way deleting a single
    /// file removes just that one entry -- so a recovered directory's own
    /// index reads back genuinely empty, not merely unreachable. Rebuilding
    /// the structure means walking the parent/child relationships
    /// [`NtfsFs::scan_unreachable`] already recorded for every record, not
    /// asking the (deleted) directory itself what it once contained. Each
    /// step is a lookup by name among that level's siblings, made safe by
    /// [`Self::disambiguate_orphan_names`]: unlike a real directory, a
    /// reconstructed sibling list has no $I30 to guarantee those names are
    /// actually unique on its own, so both [`Self::list_orphans`] and
    /// [`Self::children_of`] enforce it themselves before this ever runs.
    /// Returns the MFT record number, not an [`NtfsFile`] -- unlike a real
    /// recovered directory, a synthetic "Unknown directory" bucket
    /// ([`top_level_unreachable`]) is never backed by an actually resolvable
    /// record (that's exactly why it exists: its own record is gone), so
    /// forcing a lookup here would fail for precisely the directories this
    /// whole mechanism recovers. Callers that need the real `NtfsFile`
    /// behind a record look it up themselves and handle it
    /// not resolving.
    fn resolve_orphan_path(&self, segments: &[&str]) -> Result<u64, ForensicsError> {
        let (name, rest) = segments
            .split_first()
            .ok_or_else(|| fs_err("cannot open [orphans] itself as a directory to descend into"))?;
        let views = self.orphan_views();
        // Borrows straight from the derived views rather than going through
        // `list_orphans`/`children_of`: resolving a path has no use for the
        // synthesized `".."` row or the display ordering those add, and this
        // runs once per path segment on every navigation.
        let mut current = views
            .top_level
            .iter()
            .find(|e| e.name == *name)
            .ok_or_else(|| fs_err(format!("{name} not found under [orphans]")))?;
        for seg in rest {
            let record = parse_address(&current.address)
                .ok_or_else(|| fs_err(format!("{} has no resolvable address", current.name)))?;
            current = views
                .children
                .get(&record)
                .and_then(|group| group.iter().find(|e| e.name == *seg))
                .ok_or_else(|| fs_err(format!("{seg} not found under {}", current.name)))?;
        }
        parse_address(&current.address)
            .ok_or_else(|| fs_err(format!("{} has no resolvable address", current.name)))
    }

    /// Resolves `path`'s own record: either straight from `address`
    /// (`ntfs:<record>-<seq>`, bypassing the tree entirely -- how a
    /// deleted/orphan record found by a future volume-wide scan would be
    /// reopened, since it may have no resolvable path at all) or by
    /// looking up its name in its parent's $I30 index.
    fn resolve_file(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<NtfsFile<'_>, ForensicsError> {
        if let Some(record) = address.and_then(parse_address) {
            return self.file_by_record(record);
        }
        let segments = path_segments(path);
        if self.in_orphans(&segments) {
            return self.file_by_record(self.resolve_orphan_path(&segments[1..])?);
        }
        let (name, parent) = segments
            .split_last()
            .ok_or_else(|| fs_err("cannot open the root as an entry"))?;
        let dir = match self.resolve_dir(parent) {
            Ok(dir) => dir,
            // A folder on the way is not live: below a deleted folder,
            // whose own index is empty -- found through the volume's scan,
            // made now if it has not been (rare: only a path into a deleted
            // folder gets here).
            Err(e) => {
                let views = self.orphan_views();
                return match self.resolve_dir_or_deleted(parent).ok() {
                    Some(Resolved::Deleted(record)) => views
                        .children
                        .get(&record)
                        .and_then(|group| find_deleted(group, name, false))
                        .map(|r| self.file_by_record(r))
                        .unwrap_or(Err(e)),
                    _ => Err(e),
                };
            }
        };
        let live = self
            .inner
            .with_reader(|fs| {
                let index = dir.directory_index(fs)?;
                let mut finder = index.finder();
                let entry = NtfsFileNameIndex::find(&mut finder, &self.inner.ntfs, fs, name)
                    .ok_or_else(|| name_not_found(name))??;
                entry.to_file(&self.inner.ntfs, fs)
            })
            .map_err(ntfs_err);
        // A deleted entry of a live folder is in its index no longer: found
        // among those the scan filed under it -- only when the scan is
        // already there. A name that is simply absent (a sibling probed for:
        // `SYSTEM.LOG1`, `<db>-wal`) must not start a whole-volume scan.
        match live {
            Ok(file) => Ok(file),
            Err(e) => self
                .views_if_ready()
                .and_then(|v| v.under_live.get(&dir.file_record_number()))
                .and_then(|group| find_deleted(group, name, false))
                .map(|r| self.file_by_record(r))
                .unwrap_or(Err(e)),
        }
    }

    fn file_by_record(&self, record: u64) -> Result<NtfsFile<'_>, ForensicsError> {
        self.inner
            .with_reader(|fs| self.inner.ntfs.file(fs, record))
            .map_err(ntfs_err)
    }

    /// A synthetic `".."` row, navigation convenience only -- NTFS stores no
    /// such record on disk at all (see the module doc comment), unlike FAT
    /// where it's a real entry. Its address is the parent's own *real*
    /// address (read straight off `dir`'s own $FILE_NAME, no extra B+-tree
    /// lookup needed), so opening or tagging it acts on the parent directory
    /// itself -- the same convention FAT/exFAT already use for a genuine
    /// `..` record. `None` only if `dir`'s own name can't be resolved
    /// (shouldn't happen for anything `resolve_dir` just returned).
    fn parent_dir_entry(&self, dir: &NtfsFile) -> Option<DirEntry> {
        let parent_address = self
            .inner
            .with_reader(|fs| Ok(best_name(dir, fs)))
            .ok()
            .flatten()
            .map(|name| {
                let parent = name.parent_directory_reference();
                make_address(parent.file_record_number(), parent.sequence_number())
            })?;
        Some(DirEntry {
            time_basis: None,
            children: None,
            name: "..".to_string(),
            is_dir: true,
            logical_size: 0,
            physical_size: 0,
            created: None,
            modified: None,
            accessed: None,
            attributes: Vec::new(),
            node_id: 0,
            clusters_used: 0,
            deleted: false,
            recovery_status: None,
            virtual_file: false,
            filesystem_metadata: Vec::new(),
            extended_attributes: Vec::new(),
            address: parent_address,
        })
    }

    /// A $FILE_NAME record's own cached size fields (`data_size`/
    /// `allocated_size`, what [`Self::to_dir_entry_from_key`] normally
    /// trusts) are a duplicate of the real $DATA attribute's length,
    /// refreshed by Windows only on rename -- unreliable, sometimes
    /// literally always zero, for any file that was never renamed after
    /// being written. Overwrites `entry`'s size fields with the real $DATA
    /// attribute length instead.
    ///
    /// Two call sites, two different reasons the extra read this needs is
    /// affordable: [`Self::read_dir`] only calls this for `$`-prefixed
    /// metadata files ($MFT, $LogFile, $Bitmap, ... -- known to hit this
    /// staleness in practice, e.g. `$MFT`/`$Bitmap`/`$LogFile` keep growing
    /// for the volume's entire life without their $FILE_NAME size ever
    /// catching up), there are only ever a handful of them, and reading it
    /// for every ordinary file in a listing would reintroduce the
    /// one-read-per-row cost that listing deliberately avoids.
    /// [`Self::scan_unreachable`] calls it for every recovered file
    /// unconditionally -- ground-truthed against a real X-Ways export
    /// (§24, which shows accurate sizes for recovered files generally, not
    /// just `$`-prefixed ones) -- since that scan already opens every
    /// record's own `NtfsFile` to begin with; one more attribute lookup on
    /// an already-open file is marginal next to a full-MFT walk, not a new
    /// per-row cost the way it would be for an ordinary live listing.
    fn fix_up_size_from_data(&self, file: &NtfsFile, entry: &mut DirEntry) {
        let measured = self.inner.with_reader(|fs| Self::measure_data(file, fs));
        self.apply_fixed_up_size(entry, measured);
    }

    /// Same fix-up, for a caller that already holds the reader --
    /// [`Self::scan_unreachable`]'s own per-record closure runs entirely
    /// inside one [`NtfsInner::with_reader`] call already; `with_reader`
    /// locks a plain (non-reentrant) `Mutex`, so calling
    /// [`Self::fix_up_size_from_data`] (which locks it again) from in
    /// there deadlocks the calling thread forever -- confirmed live, the
    /// exact freeze observed opening `[orphans]` on a large real volume
    /// right after this fix-up was first wired into that scan.
    fn fix_up_size_from_data_with_reader(
        &self,
        fs: &mut DataSourceCursor<'static>,
        file: &NtfsFile,
        entry: &mut DirEntry,
    ) {
        let measured = Self::measure_data(file, fs);
        self.apply_fixed_up_size(entry, measured);
    }

    /// The unnamed $DATA attribute's real length, and whether it's resident
    /// (stored inside the MFT record itself rather than in clusters of its
    /// own).
    fn measure_data(
        file: &NtfsFile,
        fs: &mut DataSourceCursor<'static>,
    ) -> ntfs::Result<(u64, bool)> {
        let item = file
            .data(fs, "")
            .ok_or_else(|| not_found(file.position(), NtfsAttributeType::Data))??;
        let attribute = item.to_attribute()?;
        Ok((attribute.value_length(), attribute.is_resident()))
    }

    fn apply_fixed_up_size(&self, entry: &mut DirEntry, measured: ntfs::Result<(u64, bool)>) {
        let Ok((size, resident)) = measured else {
            return;
        };
        entry.logical_size = size;
        // A resident file's bytes live inside its own MFT record, so it
        // occupies no cluster of its own at all -- rounding its size up to a
        // whole cluster the way a non-resident file's allocation works would
        // invent storage it never used. Small recovered files (a manifest, a
        // fingerprint, a shortcut) are resident far more often than not.
        if resident {
            entry.clusters_used = 0;
            entry.physical_size = 0;
            return;
        }
        let cluster_size = self.inner.ntfs.cluster_size().max(1) as u64;
        entry.clusters_used = size.div_ceil(cluster_size);
        entry.physical_size = entry.clusters_used * cluster_size;
    }

    /// `filesystem_metadata` is always empty here: `$STANDARD_INFORMATION`'s
    /// NTFS 3.x extras (owner/security id, quota, USN -- see
    /// [`ntfs_metadata_fields`]) live in a different attribute than
    /// `$FILE_NAME`, and this is the ordinary, deliberately cheap $I30-index
    /// listing path -- reading a fresh record per row to populate them would
    /// reintroduce exactly the per-file MFT read this design avoids (module
    /// doc comment). Callers that already have the record open anyway (the
    /// whole-MFT recovery scan, `Self::scan_record`) fill it in themselves
    /// afterward.
    fn to_dir_entry_from_key(&self, record: u64, seq: u16, key: &NtfsFileName) -> DirEntry {
        DirEntry {
            time_basis: None,
            children: None,
            name: key.name().to_string_lossy(),
            is_dir: key.is_directory(),
            logical_size: key.data_size(),
            physical_size: key.allocated_size(),
            created: ntfs_datetime(key.creation_time()),
            modified: ntfs_datetime(key.modification_time()),
            accessed: ntfs_datetime(key.access_time()),
            attributes: attr_names(key.file_attributes()),
            node_id: record,
            clusters_used: key
                .allocated_size()
                .div_ceil(self.inner.ntfs.cluster_size().max(1) as u64),
            deleted: false,
            recovery_status: None,
            virtual_file: false,
            // The $FILE_NAME namespace -- free to read here (already the
            // exact `key` object every other field above comes from, no
            // extra record open), unlike the NTFS 3.x extras below
            // (`ntfs_metadata_fields`), which do need one and are therefore
            // deliberately kept out of this cheap, ordinary-listing path.
            filesystem_metadata: vec![MetadataField::new(
                "Name namespace",
                namespace_label(key.namespace()).to_string(),
            )],
            extended_attributes: Vec::new(),
            address: make_address(record, seq),
        }
    }

    /// Placeholder [`DirEntry`] for a record [`Self::scan_unreachable`] found
    /// with no surviving $FILE_NAME at all -- comparing against a real
    /// X-Ways export (§24) is what surfaced this kind of record in the first
    /// place (X-Ways recovers these too, rather than dropping them, under
    /// its own "Directory with ID `<n>`"/"`#<n>`-`<seq>` (no name)" labels --
    /// this module names them its own way instead of reusing X-Ways' own
    /// product-specific text). Dates/attributes come from
    /// $STANDARD_INFORMATION (`NtfsFile::info`, independent of $FILE_NAME,
    /// so still readable here) when it's there; size stays `0` -- unlike
    /// X-Ways, which sums a recovered directory's own reconstructed content
    /// into a "size" for display, not attempted here.
    fn to_dir_entry_nameless(
        record: u64,
        seq: u16,
        is_dir: bool,
        info: Option<&NtfsStandardInformation>,
    ) -> DirEntry {
        DirEntry {
            time_basis: None,
            children: None,
            name: if is_dir {
                format!("Unknown directory (record {record})")
            } else {
                format!("Unnamed file (record {record})")
            },
            is_dir,
            logical_size: 0,
            physical_size: 0,
            created: info.and_then(|i| ntfs_datetime(i.creation_time())),
            modified: info.and_then(|i| ntfs_datetime(i.modification_time())),
            accessed: info.and_then(|i| ntfs_datetime(i.access_time())),
            attributes: info
                .map(|i| attr_names(i.file_attributes()))
                .unwrap_or_default(),
            node_id: record,
            clusters_used: 0,
            deleted: false,
            recovery_status: None,
            virtual_file: false,
            filesystem_metadata: info.map(ntfs_metadata_fields).unwrap_or_default(),
            extended_attributes: Vec::new(),
            address: make_address(record, seq),
        }
    }

    /// The named $DATA attributes of `file` -- its Alternate Data Streams --
    /// as `(name, size)`. They are the file's *children* (entered like a
    /// folder, `open_container`), not rows next to it. A failure to walk
    /// the attributes just reports none (§22): it must not hide the file.
    fn named_streams(&self, file: &NtfsFile) -> Vec<(String, u64)> {
        self.inner
            .with_reader(|fs| {
                let mut out = Vec::new();
                let mut attrs = file.attributes();
                while let Some(item) = attrs.next(fs) {
                    let item = item?;
                    let attribute = item.to_attribute()?;
                    if attribute.ty()? != NtfsAttributeType::Data {
                        continue;
                    }
                    let name = attribute.name()?;
                    if name.is_empty() {
                        continue; // the default, unnamed stream -- the file itself
                    }
                    out.push((name.to_string_lossy(), attribute.value_length()));
                }
                Ok(out)
            })
            .unwrap_or_default()
    }

    /// How many names (hard links) `file` has: its $FILE_NAME attributes,
    /// not counting a short DOS 8.3 name, which only doubles a long one in
    /// the same directory (the record header's own count includes it).
    fn link_count(&self, file: &NtfsFile) -> usize {
        self.inner
            .with_reader(|fs| {
                let mut count = 0;
                let mut attrs = file.attributes();
                while let Some(item) = attrs.next(fs) {
                    let item = item?;
                    let attribute = item.to_attribute()?;
                    if attribute.ty()? != NtfsAttributeType::FileName {
                        continue;
                    }
                    let name = attribute.structured_value::<_, NtfsFileName>(fs)?;
                    if name.namespace() != NtfsFileNamespace::Dos {
                        count += 1;
                    }
                }
                Ok(count)
            })
            .unwrap_or(0)
    }

    /// A directory's own on-disk bytes for the hex view (§9's "opens like a
    /// file") -- $INDEX_ROOT (always resident, always present) followed by
    /// $INDEX_ALLOCATION's raw non-resident bytes when the index is large
    /// enough to need one.
    fn directory_bytes(&self, dir: &NtfsFile) -> Result<Vec<u8>, ForensicsError> {
        self.inner
            .with_reader(|fs| {
                let mut out = Vec::new();
                let mut attrs = dir.attributes_raw();
                for attribute in &mut attrs {
                    let attribute = attribute?;
                    let ty = attribute.ty()?;
                    if ty != NtfsAttributeType::IndexRoot
                        && ty != NtfsAttributeType::IndexAllocation
                    {
                        continue;
                    }
                    if attribute.name()?.to_string_lossy() != "$I30" {
                        continue;
                    }
                    let mut value = attribute.value(fs)?;
                    // Never bigger than the volume nor than the bytes the
                    // source holds (a boot sector may declare any size: a
                    // corrupt one must not become a huge allocation).
                    let cap = self
                        .inner
                        .ntfs
                        .size()
                        .min(self.inner.source.len())
                        .min(MAX_INDEX_BYTES);
                    let mut buf = vec![0u8; value.len().min(cap) as usize];
                    value.read_exact(fs, &mut buf)?;
                    out.extend_from_slice(&buf);
                }
                Ok(out)
            })
            .map_err(ntfs_err)
    }

    /// $Bitmap's own bytes, read in full -- one bit per cluster, the only
    /// reliable source of free/used space (there's no "FAT" to scan). Same
    /// principle as exFAT's Allocation Bitmap; small enough on any real
    /// volume to read whole rather than windowed (1 bit/cluster is ~32x
    /// smaller than a 32-bit-entry FAT covering the same cluster count).
    fn read_bitmap(&self) -> Result<Vec<u8>, ForensicsError> {
        self.inner
            .with_reader(|fs| {
                let bitmap_file = self
                    .inner
                    .ntfs
                    .file(fs, KnownNtfsFileRecordNumber::Bitmap as u64)?;
                let data = bitmap_file
                    .data(fs, "")
                    .ok_or_else(|| not_found(bitmap_file.position(), NtfsAttributeType::Data))??;
                let attribute = data.to_attribute()?;
                let mut value = attribute.value(fs)?;
                // One bit per cluster of a volume the source can hold: never
                // the size a damaged `$Bitmap` (or boot sector) declares.
                let clusters = self.inner.ntfs.size().min(self.inner.source.len())
                    / (self.inner.ntfs.cluster_size() as u64).max(1);
                let mut buf = vec![0u8; value.len().min(clusters / 8 + 1) as usize];
                value.read_exact(fs, &mut buf)?;
                Ok(buf)
            })
            .map_err(ntfs_err)
    }

    fn free_space(&self) -> Result<(u64, u64), ForensicsError> {
        let bitmap = self.read_bitmap()?;
        let cluster_size = self.inner.ntfs.cluster_size() as u64;
        let total_clusters = self.inner.ntfs.size() / cluster_size.max(1);
        let free = crate::filesystem::count_free_bits(&bitmap, total_clusters);
        Ok((free * cluster_size, free))
    }

    /// The free clusters as merged `(volume byte offset, length)` runs, from
    /// the same `$Bitmap` [`Self::free_space`] counts. Clusters past the end
    /// of a short bitmap are never reported free.
    fn free_space_runs(&self) -> Result<Vec<(u64, u64)>, ForensicsError> {
        let bitmap = self.read_bitmap()?;
        let cluster_size = (self.inner.ntfs.cluster_size() as u64).max(1);
        let total = (self.inner.ntfs.size() / cluster_size).min(bitmap.len() as u64 * 8);
        let mut runs: Vec<(u64, u64)> = Vec::new();
        for c in 0..total {
            if bitmap[(c / 8) as usize] & (1 << (c % 8)) != 0 {
                continue;
            }
            match runs.last_mut() {
                Some((off, len)) if *off + *len == c * cluster_size => *len += cluster_size,
                _ => runs.push((c * cluster_size, cluster_size)),
            }
        }
        Ok(runs)
    }

    /// The bytes of a root-level virtual file (`ntfs:virtual:<name>`), or
    /// `None` if `name` isn't one this module knows.
    fn open_virtual_root_file(
        &self,
        name: &str,
    ) -> Result<Option<Box<dyn DataSource>>, ForensicsError> {
        if name != "Free space" {
            return Ok(None);
        }
        let runs = self.free_space_runs()?;
        let size = runs.iter().map(|&(_, l)| l).sum();
        Ok(Some(Box::new(super::RunFileSource::new(
            Arc::clone(&self.inner.source),
            runs,
            size,
            name.to_string(),
            None,
            None,
            None,
        ))))
    }

    /// "Free space" (§9's virtual-file convention, matching FAT/exFAT) --
    /// every free cluster concatenated, built from the same bitmap
    /// [`Self::free_space`] counts.
    fn free_space_entry(&self) -> Result<DirEntry, ForensicsError> {
        let (free_bytes, _) = self.free_space()?;
        Ok(DirEntry {
            time_basis: None,
            children: None,
            name: "Free space".to_string(),
            is_dir: false,
            logical_size: free_bytes,
            physical_size: free_bytes,
            created: None,
            modified: None,
            accessed: None,
            attributes: Vec::new(),
            node_id: 0,
            clusters_used: 0,
            deleted: false,
            recovery_status: None,
            virtual_file: true,
            filesystem_metadata: Vec::new(),
            extended_attributes: Vec::new(),
            address: virtual_address("Free space"),
        })
    }
}

impl FileSystem for NtfsFs {
    fn attribute_names(&self) -> Vec<&'static str> {
        vec![
            "read-only",
            "hidden",
            "system",
            "archive",
            "directory",
            "compressed",
            "encrypted",
            "sparse",
            "reparse-point",
            "device",
            "normal",
            "temporary",
            "offline",
            "not-content-indexed",
            "hard link",
        ]
    }

    /// NTFS matches names case-insensitively under Win32 semantics (the
    /// volume's own $UpCase table). The POSIX namespace can distinguish
    /// case, but no Windows-written volume this reader targets uses it.
    /// Declared for callers rather than consumed here: this module's own
    /// path resolution goes through the `ntfs` crate's `$I30` index lookup
    /// (`NtfsFileNameIndex::find`), which already applies the volume's own
    /// comparison rule.
    fn name_compare(&self) -> NameCompare {
        NameCompare::Insensitive
    }

    fn info(&self) -> Result<FsInfo, ForensicsError> {
        let g = &self.inner.ntfs;
        let cluster_size = g.cluster_size() as u64;
        let sector_size = (g.sector_size() as u64).max(1);
        let total = g.size();
        let total_clusters = total / cluster_size.max(1);
        let (free_bytes, free_clusters) = self.free_space().unwrap_or((0, 0));
        let (label, version, flags, created) = self
            .inner
            .with_reader(|fs| {
                let label = g
                    .volume_name(fs)
                    .and_then(|r| r.ok())
                    .map(|n| n.name().to_string_lossy());
                let volume = g.volume_info(fs).ok();
                let version = volume
                    .as_ref()
                    .map(|v| format!("NTFS {}.{}", v.major_version(), v.minor_version()));
                let flags = volume.as_ref().map(|v| v.flags());
                // The `$MFT`'s own creation time is when the volume was
                // formatted (its record is the first thing `format` writes).
                let created = g
                    .file(fs, KnownNtfsFileRecordNumber::MFT as u64)
                    .ok()
                    .and_then(|f| f.info().ok())
                    .and_then(|i| ntfs_datetime(i.creation_time()));
                Ok::<_, NtfsError>((label, version, flags, created))
            })
            .unwrap_or((None, None, None, None));
        // The boot sector's own MFT/index geometry, which the `ntfs` crate
        // parses but doesn't expose (offsets: MS NTFS boot sector layout).
        let boot = self.inner.source.read_range(0..512).unwrap_or_default();
        let u64_at = |o: usize| {
            boot.get(o..o + 8)
                .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
        };
        let used_bytes = total.saturating_sub(free_bytes);

        let mut properties = vec![
            FsProperty::byte_count("totalBytes", total),
            FsProperty::number("sectorCount", total / sector_size),
            FsProperty::bytes("bytesPerSector", sector_size),
            FsProperty::bytes("clusterSize", cluster_size),
            FsProperty::number("sectorsPerCluster", cluster_size / sector_size),
            FsProperty::number("totalClusters", total_clusters),
            FsProperty::ratio("freeClusters", free_clusters, total_clusters),
            FsProperty::bytes("usedBytes", used_bytes),
            FsProperty::bytes("freeBytes", free_bytes),
            FsProperty::bytes("mftRecordSize", g.file_record_size() as u64),
        ];
        if let Ok(records) = self.total_mft_records() {
            properties.push(FsProperty::number("mftRecords", records));
        }
        if let Some(lcn) = u64_at(0x30) {
            properties.push(FsProperty::number("mftStartCluster", lcn));
        }
        if let Some(lcn) = u64_at(0x38) {
            properties.push(FsProperty::number("mftMirrorCluster", lcn));
        }
        // `$Volume`'s own flags: whether Windows left the volume needing
        // `chkdsk`, and whether `chkdsk` has modified it since.
        if let Some(flags) = flags {
            properties.push(FsProperty::flag(
                "ntfsDirty",
                flags.contains(NtfsVolumeFlags::IS_DIRTY),
            ));
            properties.push(FsProperty::flag(
                "ntfsModifiedByChkdsk",
                flags.contains(NtfsVolumeFlags::MODIFIED_BY_CHKDSK),
            ));
        }
        let serial = g.serial_number();
        let on_disk: String = serial
            .to_le_bytes()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        properties.push(FsProperty::text("volumeSerialHex", on_disk));
        properties.push(FsProperty::text(
            "volumeSerialValue",
            format!("{serial:016X}"),
        ));
        properties.push(FsProperty::text(
            "volumeSerialShort",
            format!("{:04X}-{:04X}", (serial >> 16) as u16, serial as u16),
        ));

        Ok(FsInfo {
            time_basis: TimeBasis::Utc,
            fs_type: version.unwrap_or_else(|| "NTFS".to_string()),
            label,
            total_bytes: total,
            used_bytes,
            free_bytes,
            properties,
            created: created.map(|timestamp| FsCreated {
                timestamp,
                source: "$MFT".to_string(),
                basis: TimeBasis::Utc,
            }),
        })
    }

    /// A file's Alternate Data Streams, entered like a folder: one child per
    /// named $DATA attribute, `:<stream>` (X-Ways/Explorer's own notation),
    /// each read lazily. A child keeps the address it always had
    /// (`ntfs:<record>-<seq>:data:<stream>`, see `make_stream_address`) --
    /// `container::compose_address` leaves an address that already extends
    /// its file's own alone -- so marks and inventory rows made when streams
    /// were sibling rows stay attached to the same stream.
    fn open_container(&self, address: &str) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
        // Only a file's own address has streams: not a stream's, not a virtual file's.
        let Some((record, None)) = parse_full_address(address)? else {
            return Ok(None);
        };
        let file = self.file_by_record(record)?;
        let seq = file.sequence_number();
        let entries: Vec<StaticEntry> = self
            .named_streams(&file)
            .into_iter()
            .map(|(stream, size)| {
                let inner = Arc::clone(&self.inner);
                let (name, opened) = (format!(":{stream}"), stream.clone());
                StaticEntry {
                    address: make_stream_address(record, seq, &stream),
                    attributes: vec!["ADS"],
                    source: Arc::new(LazySource::new(name.clone(), size, true, move || {
                        open_stream_of(&inner, record, Some(&opened), true).map(Arc::from)
                    })),
                    name,
                    raw: Vec::new(),
                    nested: None,
                }
            })
            .collect();
        Ok((!entries.is_empty())
            .then(|| Box::new(StaticContainer::new(entries)) as Box<dyn FileSystem>))
    }

    /// A compressed stream's stored form: its LZNT1 compression units as they
    /// sit on disk (see [`open_stream_of`]). A stream that isn't compressed
    /// is stored as it reads: no streams.
    fn raw_streams(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<RawStream>, ForensicsError> {
        let (record, stream) = match address.map(parse_full_address).transpose()?.flatten() {
            Some(target) => target,
            None => match self.resolve_file(path, address) {
                Ok(file) if !file.is_directory() => (file.file_record_number(), None),
                _ => return Ok(Vec::new()),
            },
        };
        let name = stream.clone().unwrap_or_default();
        // A WOF file (`wof.rs`): its placeholder stream as stored (sparse,
        // zeros) and the compressed chunks it actually reads from.
        if stream.is_none() {
            let wof = self
                .inner
                .with_reader(|fs| {
                    let file = self.inner.ntfs.file(fs, record)?;
                    Ok(wof_algorithm(&file, fs))
                })
                .unwrap_or(None);
            if let Some(algorithm) = wof {
                let mut out = vec![RawStream {
                    label: "$DATA (WOF placeholder, sparse)".to_string(),
                    source: Arc::from(open_stream_of(&self.inner, record, None, false)?),
                }];
                if let Ok(stored) =
                    open_stream_of(&self.inner, record, Some(wof::COMPRESSED_STREAM), false)
                {
                    out.push(RawStream {
                        label: format!(
                            "$DATA:{} ({} chunks)",
                            wof::COMPRESSED_STREAM,
                            algorithm.name()
                        ),
                        source: Arc::from(stored),
                    });
                }
                return Ok(out);
            }
        }
        let compressed = self
            .inner
            .with_reader(|fs| {
                let file = self.inner.ntfs.file(fs, record)?;
                let Some(item) = file.data(fs, &name) else {
                    return Ok(false);
                };
                let item = item?;
                let attribute = item.to_attribute()?;
                Ok(attribute.flags().contains(NtfsAttributeFlags::COMPRESSED))
            })
            .unwrap_or(false);
        if !compressed {
            return Ok(Vec::new());
        }
        Ok(vec![RawStream {
            label: if name.is_empty() {
                "$DATA (LZNT1 units)".to_string()
            } else {
                format!("$DATA:{name} (LZNT1 units)")
            },
            source: Arc::from(open_stream_of(
                &self.inner,
                record,
                stream.as_deref(),
                false,
            )?),
        }])
    }

    fn root_address(&self) -> String {
        let seq = self.root().map(|r| r.sequence_number()).unwrap_or(0);
        make_address(KnownNtfsFileRecordNumber::RootDirectory as u64, seq)
    }

    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        let segments = path_segments(path);
        if self.in_orphans(&segments) {
            return self.read_orphans_dir(&segments[1..]);
        }
        // A directory that was deleted, entered from the live directory it was
        // in, has no index of its own left: its listing is rebuilt.
        let dir = match self.resolve_dir_or_deleted(&segments)? {
            Resolved::Live(dir) => dir,
            Resolved::Deleted(record) => return Ok(self.list_recovered_dir(record)),
        };
        let keys: Vec<(u64, u16, NtfsFileName)> = self
            .inner
            .with_reader(|fs| {
                let index = dir.directory_index(fs)?;
                let mut iter = index.entries();
                let mut out = Vec::new();
                while let Some(entry) = iter.next(fs) {
                    let entry = entry?;
                    let Some(key) = entry.key() else { continue };
                    let file_ref = entry.file_reference();
                    out.push((
                        file_ref.file_record_number(),
                        file_ref.sequence_number(),
                        key?,
                    ));
                }
                Ok(out)
            })
            .map_err(ntfs_err)?;

        // A file whose long name doesn't fit 8.3 gets *two* $I30 entries --
        // one Win32 (long), one auto-generated Dos (short) -- both pointing
        // at the same record. Left undeduplicated, every such file (most of
        // them, in practice) would show up twice, its short name alongside
        // its long one. Keep one row per record, preferring any non-Dos
        // namespace over the short-only one.
        let mut best: std::collections::HashMap<u64, (u16, NtfsFileName)> =
            std::collections::HashMap::new();
        for (record, seq, key) in keys {
            match best.get(&record) {
                Some((_, existing)) if existing.namespace() != NtfsFileNamespace::Dos => {}
                _ => {
                    best.insert(record, (seq, key));
                }
            }
        }

        let mut out = Vec::with_capacity(best.len());
        for (record, (seq, key)) in best {
            let name = key.name().to_string_lossy();
            let is_dir = key.is_directory();
            let mut entry = self.to_dir_entry_from_key(record, seq, &key);
            if !is_dir {
                if let Ok(file) = self.file_by_record(record) {
                    // $-prefixed metadata files commonly carry a stale
                    // (often zero) size in this very $FILE_NAME record --
                    // see `Self::fix_up_size_from_data`.
                    if name.starts_with('$') {
                        self.fix_up_size_from_data(&file, &mut entry);
                    }
                    if self.link_count(&file) > 1 {
                        entry.attributes.push("hard link");
                    }
                    let streams = self.named_streams(&file);
                    if !streams.is_empty() {
                        entry.children = Some(ChildInfo {
                            kind: ChildKind::Ads,
                            count: Some(streams.len() as u32),
                        });
                    }
                }
            }
            out.push(entry);
        }
        if segments.is_empty() {
            if let Ok(free) = self.free_space_entry() {
                out.push(free);
            }
            out.push(self.orphans_folder_entry());
        } else if let Some(parent) = self.parent_dir_entry(&dir) {
            out.push(parent);
        }
        out.sort_by(|a, b| {
            a.virtual_file
                .cmp(&b.virtual_file)
                .then_with(|| super::dot_rank(&a.name).cmp(&super::dot_rank(&b.name)))
                .then_with(|| b.is_dir.cmp(&a.is_dir))
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(out)
    }

    fn read_dir_raw(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<DirEntry>, ForensicsError> {
        // A literal byte-for-byte reinterpretation would mean parsing
        // $INDEX_ALLOCATION's B+-tree node structure ourselves -- unlike
        // FAT's flat entry table, that's internal tree bookkeeping, not
        // "every record actually there" in FAT's sense. See the module doc
        // comment: the curated view is the only one on offer for NTFS.
        let segments = path_segments(path);
        if segments.is_empty() {
            return self.read_dir(path);
        }
        match self.resolve_file(path, address) {
            Ok(dir) => {
                if !dir.is_directory() {
                    return Err(fs_err(format!("{path} is not a directory")));
                }
                self.read_dir(path)
            }
            // Anywhere under `[orphans]`, a failure to resolve isn't
            // necessarily an error: `[orphans]` itself has no record of
            // its own, and neither does a synthetic "Unknown directory"
            // bucket (`top_level_unreachable`) by construction -- `read_dir`'s
            // own orphan-aware routing is the only thing that can list
            // either correctly.
            Err(_) if self.in_orphans(&segments) => self.read_dir(path),
            Err(e) => Err(e),
        }
    }

    fn open_file(&self, path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
        self.open_entry(path, None)
    }

    fn open_entry(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        if let Some((record, Some(stream))) = address.map(parse_full_address).transpose()?.flatten()
        {
            return self.open_stream(record, Some(&stream));
        }
        if path_segments(path).is_empty() && address.is_none() {
            let dir = self.root()?;
            return self.open_directory_bytes(&dir);
        }
        // Virtual root files have no MFT record: matched by address, or by
        // path when no address is given (a real root file named "Free
        // space" has a record address and never reaches here with `None`).
        let virtual_name = match address {
            Some(a) => a.strip_prefix(VIRTUAL_ADDRESS_PREFIX),
            None => match path_segments(path).as_slice() {
                [name] => Some(*name),
                _ => None,
            },
        };
        if let Some(name) = virtual_name {
            if let Some(source) = self.open_virtual_root_file(name)? {
                return Ok(source);
            }
        }
        match self.resolve_file(path, address) {
            Ok(file) => {
                if file.is_directory() {
                    self.open_directory_bytes(&file)
                } else {
                    self.open_stream(file.file_record_number(), None)
                }
            }
            // `[orphans]` itself has no real bytes (no single record
            // backs it), and neither does a synthetic "Unknown directory"
            // bucket (`top_level_unreachable`) by construction -- both
            // preview as an empty stream rather than erroring. Checked
            // regardless of `address`: a single-click preview passes the
            // row's own address along, which fails to resolve the exact
            // same way path-only resolution would.
            Err(_) if self.in_orphans(&path_segments(path)) => {
                Ok(Box::new(OwnedBytesSource::new(Vec::new(), String::new())))
            }
            Err(e) => Err(e),
        }
    }

    /// The full-MFT-record fields `to_dir_entry_from_key`'s own doc comment
    /// says are deliberately never read on an ordinary listing row -- paid
    /// for here instead, once, for the single file the "Métadonnées" tab is
    /// actually showing. Uses [`NtfsInner::new_cursor`], not the shared
    /// reader lock: [`Self::resolve_owner_group`] (below) needs that lock
    /// itself, and taking it twice on one thread would deadlock (`std::sync::
    /// Mutex` isn't reentrant) -- same reasoning as `scan_unreachable`'s own
    /// dedicated cursor, just for one record instead of the whole table.
    fn extra_metadata(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<MetadataField>, ForensicsError> {
        let file = match self.resolve_file(path, address) {
            Ok(file) => file,
            // `[orphans]` itself and a synthetic "Unknown directory"
            // bucket resolve to nothing real (same cases `open_entry`
            // above already carves out) -- no extra fields, not an error.
            Err(_) => return Ok(Vec::new()),
        };
        let mut fs = self.inner.new_cursor();
        Ok(self.full_record_metadata_fields(&file, &mut fs))
    }

    /// Walks every MFT record and hands the caller each one the normal tree
    /// walk can't reach, in ascending record order. Reads through a cursor
    /// of its own ([`NtfsInner::new_cursor`]) rather than the shared one, so
    /// a scan this long never holds the lock other commands need.
    ///
    /// (Historical note, superseded: threading was first judged not worth it; `scan_mft_records_with` now
    /// scans in parallel, measured 2x faster in release. Original text:) Spreading the records over threads was
    /// tried and measured on a real 118 GB volume: 2 threads bought 17 %,
    /// 4 bought less, and 8 came out *slower* than no threads at all. The
    /// limit isn't the CPU but the image backend's own decompressed-chunk
    /// cache -- shared, behind one lock, and thrashing harder the more
    /// regions are read at once -- so the fan-out (worker scope, channel,
    /// cancellation by dropping the receiver, and a sort to put the results
    /// back in order) bought complexity and no speed.
    fn has_unreachable_scan(&self) -> bool {
        true
    }

    fn orphans_folder(&self) -> Option<String> {
        Some(self.orphans_name().to_string())
    }

    fn deleted_children(&self, path: &str) -> Option<Vec<DirEntry>> {
        let views = self.views_if_ready()?;
        let segments = path_segments(path);
        if self.in_orphans(&segments) {
            return Some(Vec::new());
        }
        Some(match self.resolve_dir_or_deleted(&segments) {
            Ok(Resolved::Live(dir)) => views
                .under_live
                .get(&dir.file_record_number())
                .cloned()
                .unwrap_or_default(),
            _ => Vec::new(),
        })
    }

    /// Every ordinary read (`resolve_file`/`open_stream`, so every
    /// `open_entry` call) serializes on `NtfsInner`'s one shared reader
    /// `Mutex` -- the `ntfs` crate's own API borrows a reader per call
    /// rather than holding one internally, so a `Mutex` is what lets
    /// `&self` access it at all (see that field's own doc comment).
    /// `scan_unreachable` above avoids this by giving each of its own
    /// worker threads a fresh cursor (`new_cursor`); a generic caller going
    /// through the public `open_entry` trait method (the file-type-
    /// identification treatment) has no such option. Past a handful of
    /// threads, more only adds contention on that one lock -- wasted CPU,
    /// no extra throughput, and, worse, every *other* command needing this
    /// volume (an ordinary directory listing while the treatment runs)
    /// queues up behind it too. `4` -- not `1`, since there's real overlap
    /// to win between one thread's lock-free `typeid::identify` and
    /// another's next locked read -- matches the same order of magnitude
    /// `scan_unreachable`'s own real-volume measurement above found for a
    /// *different* shared-lock bottleneck (that one the image backend's
    /// decompression cache): 2 threads helped, 4 bought less, 8 was slower
    /// than none.
    fn preferred_read_concurrency(&self) -> usize {
        4
    }

    fn record_owner(&self, address: &str, offset: u64) -> Option<String> {
        let (record, stream) = parse_full_address(address).ok().flatten()?;
        (record == KnownNtfsFileRecordNumber::MFT as u64 && stream.is_none()).then(|| {
            let size = u64::from(self.inner.ntfs.file_record_size()).max(1);
            format!("{ADDRESS_PREFIX}{:x}-", offset / size)
        })
    }

    fn preload_unreachable(&self, entries: Vec<UnreachableEntry>) {
        let cell = match &self.unreachable_cache {
            Some(cache) => cache.as_ref(),
            None => &self.local_scan,
        };
        let _ = cell.set(UnreachableScan::new(entries));
    }

    fn scan_unreachable_with_progress(
        &self,
        sink: &mut dyn FnMut(UnreachableEntry) -> bool,
        progress: &mut dyn FnMut(u64, u64),
    ) {
        // The inventory's own scan doubles as the volume's shared index: a
        // finished, uncancelled run is stored where `[orphans]`'s
        // browsing already looks (`scan`), so opening it afterwards -- or a
        // second inventory pass -- never scans the MFT again. An index that
        // already exists is replayed as is.
        let cell = match &self.unreachable_cache {
            Some(cache) => cache.as_ref(),
            None => &self.local_scan,
        };
        if let Some(done) = cell.get() {
            for u in done.entries() {
                if !sink(u.clone()) {
                    return;
                }
            }
            return;
        }
        let mut entries = Vec::new();
        let mut stopped = false;
        self.scan_mft_records(
            &mut |u| {
                entries.push(u.clone());
                let keep_going = sink(u);
                stopped |= !keep_going;
                keep_going
            },
            progress,
        );
        if !stopped {
            let _ = cell.set(UnreachableScan::new(entries));
        }
    }

    fn scan_unreachable(&self, sink: &mut dyn FnMut(UnreachableEntry) -> bool) {
        self.scan_mft_records(sink, &mut |_, _| {});
    }

    /// By record number, as the `[orphans]` listing itself matches
    /// (`orphan_views`) -- and with the folders that listing invents: a
    /// child whose recorded parent is neither among the entries found nor
    /// still that live record is filed under an "Unknown directory (record
    /// N)", added here (one MFT read per distinct such parent, as the
    /// listing's own `top_level_unreachable`). Left to the orphans' bucket,
    /// the case's file table (the recursive view) showed these children flat
    /// under `[orphans]` while the tree and the listing nested them.
    fn link_unreachable(&self, entries: &mut Vec<UnreachableEntry>) {
        let dirs: std::collections::HashMap<u64, String> = entries
            .iter()
            .filter(|u| u.entry.is_dir)
            .filter_map(|u| Some((parse_address(&u.entry.address)?, u.entry.address.clone())))
            .collect();
        let mut live: std::collections::HashMap<(u64, u16), bool> =
            std::collections::HashMap::new();
        let mut missing: Vec<u64> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for u in entries.iter_mut() {
            let Some((record, seq)) = u.parent_address.as_deref().and_then(parse_address_seq)
            else {
                continue;
            };
            if let Some(address) = dirs.get(&record) {
                u.parent_address = Some(address.clone());
                continue;
            }
            // Its parent is known and still there: filed in that folder.
            if *live
                .entry((record, seq))
                .or_insert_with(|| self.record_is_live(record, Some(seq)))
            {
                continue;
            }
            u.parent_address = Some(make_address(record, 0));
            if seen.insert(record) {
                missing.push(record);
            }
        }
        entries.extend(missing.into_iter().map(|record| {
            let entry = Self::unknown_directory(record);
            UnreachableEntry {
                path_hint: format!("/{}", entry.name),
                entry,
                parent_address: None,
            }
        }));
    }

    fn install_unreachable_cache(&mut self, cache: Arc<std::sync::OnceLock<UnreachableScan>>) {
        self.unreachable_cache = Some(cache);
    }
}

impl NtfsFs {
    fn open_directory_bytes(&self, dir: &NtfsFile) -> Result<Box<dyn DataSource>, ForensicsError> {
        let bytes = self.directory_bytes(dir)?;
        Ok(Box::new(OwnedBytesSource::new(bytes, "/".to_string())))
    }

    /// Opens $DATA (`stream = None` for the default unnamed stream, `Some`
    /// for a named ADS) as its own lazily-reading [`DataSource`].
    ///
    /// A handful of real NTFS system files carry no unnamed $DATA attribute
    /// at all -- `$UsnJrnl`'s own base record is the concrete case that
    /// surfaced this (real Windows volume, single-click preview): every
    /// byte it ever holds lives in its named streams (`$J`, `$Max`), already
    /// listed as their own rows by `ads_entries`, and its $FILE_NAME size is
    /// correctly `0` for the same reason. That's a real NTFS state, not
    /// corruption -- Explorer shows such a file as simply empty rather than
    /// refusing to open it, so requesting the *unnamed* stream and finding
    /// none behaves the same way here. Only that leniency is unnamed-stream
    /// specific: a named stream that fails to resolve (`stream.is_some()`)
    /// means a caller passed a stale ADS address, which should still surface
    /// as an error.
    fn open_stream(
        &self,
        record: u64,
        stream: Option<&str>,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        let source = open_stream_of(&self.inner, record, stream, true)?;
        // An EFS file: read decrypted when a key of the volume's users opens it.
        if stream.is_none()
            && source
                .metadata()
                .platform_attributes
                .contains_key(stream::ENCRYPTED)
        {
            if let Some(plain) = self.efs_decrypted(record, source.as_ref()) {
                return Ok(plain);
            }
        }
        Ok(source)
    }
}

// --- addresses -------------------------------------------------------------

const ADDRESS_PREFIX: &str = "ntfs:";
const VIRTUAL_ADDRESS_PREFIX: &str = "ntfs:virtual:";

fn make_address(record: u64, seq: u16) -> String {
    format!("{ADDRESS_PREFIX}{record:x}-{seq:x}")
}

fn make_stream_address(record: u64, seq: u16, stream: &str) -> String {
    format!("{ADDRESS_PREFIX}{record:x}-{seq:x}:data:{stream}")
}

fn virtual_address(name: &str) -> String {
    format!("{VIRTUAL_ADDRESS_PREFIX}{name}")
}

/// Parses `ntfs:<record>-<seq>[:data:<stream>]` back to its record number,
/// dropping the sequence number (content is shared by every hard link to a
/// record regardless of which one's address opened it) and, when present,
/// its stream name.
fn parse_full_address(addr: &str) -> Result<Option<(u64, Option<String>)>, ForensicsError> {
    let Some(rest) = addr.strip_prefix(ADDRESS_PREFIX) else {
        return Ok(None);
    };
    if rest.starts_with("virtual:") {
        return Ok(None);
    }
    let (record_seq, stream) = match rest.split_once(":data:") {
        Some((rs, s)) => (rs, Some(s.to_string())),
        None => (rest, None),
    };
    let record_hex = record_seq.split('-').next().unwrap_or(record_seq);
    let record = u64::from_str_radix(record_hex, 16)
        .map_err(|_| fs_err(format!("malformed NTFS address: {addr}")))?;
    Ok(Some((record, stream)))
}

/// What a path walk ends on: a live directory, or the record of a deleted one.
enum Resolved<'a> {
    Live(NtfsFile<'a>),
    Deleted(u64),
}

/// The deleted directory named `seg` among `group`: by its name, or by the
/// `(record N)` suffix a name collision gave it.
fn find_deleted_dir(group: &[DirEntry], seg: &str) -> Option<u64> {
    find_deleted(group, seg, true)
}

/// The deleted entry named `seg` among `group` (only folders when
/// `dirs_only`): by its name, or by the `(record N)` suffix.
fn find_deleted(group: &[DirEntry], seg: &str, dirs_only: bool) -> Option<u64> {
    let suffix_record = seg
        .strip_suffix(')')
        .and_then(|s| s.rsplit_once(" (record "))
        .and_then(|(_, n)| n.parse::<u64>().ok());
    group
        .iter()
        .find(|e| (e.is_dir || !dirs_only) && (e.name == seg || Some(e.node_id) == suffix_record))
        .and_then(|e| parse_address(&e.address))
}

fn parse_address(addr: &str) -> Option<u64> {
    parse_full_address(addr).ok().flatten().map(|(r, _)| r)
}

/// `ntfs:<record>-<seq>` as its record and sequence numbers.
fn parse_address_seq(addr: &str) -> Option<(u64, u16)> {
    let rest = addr.strip_prefix(ADDRESS_PREFIX)?;
    let record_seq = rest.split(":data:").next()?;
    let (record, seq) = record_seq.split_once('-')?;
    Some((
        u64::from_str_radix(record, 16).ok()?,
        u16::from_str_radix(seq, 16).ok()?,
    ))
}

// --- formatting/mapping helpers ---------------------------------------------

fn attr_names(attr: NtfsFileAttributeFlags) -> Vec<&'static str> {
    let mut v = Vec::new();
    if attr.contains(NtfsFileAttributeFlags::READ_ONLY) {
        v.push("read-only");
    }
    if attr.contains(NtfsFileAttributeFlags::HIDDEN) {
        v.push("hidden");
    }
    if attr.contains(NtfsFileAttributeFlags::SYSTEM) {
        v.push("system");
    }
    if attr.contains(NtfsFileAttributeFlags::ARCHIVE) {
        v.push("archive");
    }
    if attr.contains(NtfsFileAttributeFlags::IS_DIRECTORY) {
        v.push("directory");
    }
    if attr.contains(NtfsFileAttributeFlags::COMPRESSED) {
        v.push("compressed");
    }
    if attr.contains(NtfsFileAttributeFlags::ENCRYPTED) {
        v.push("encrypted");
    }
    if attr.contains(NtfsFileAttributeFlags::SPARSE_FILE) {
        v.push("sparse");
    }
    if attr.contains(NtfsFileAttributeFlags::REPARSE_POINT) {
        v.push("reparse-point");
    }
    if attr.contains(NtfsFileAttributeFlags::DEVICE) {
        v.push("device");
    }
    if attr.contains(NtfsFileAttributeFlags::NORMAL) {
        v.push("normal");
    }
    if attr.contains(NtfsFileAttributeFlags::TEMPORARY) {
        v.push("temporary");
    }
    if attr.contains(NtfsFileAttributeFlags::OFFLINE) {
        v.push("offline");
    }
    if attr.contains(NtfsFileAttributeFlags::NOT_CONTENT_INDEXED) {
        v.push("not-content-indexed");
    }
    v
}

/// Cap on how many bytes of one attribute's value [`read_attribute_value`]
/// will read into memory -- every attribute type it's used for
/// (`$REPARSE_POINT`, an inline `$SECURITY_DESCRIPTOR`) is small on any real
/// volume; this only bounds a corrupt/crafted one (§22).
const MAX_ATTRIBUTE_VALUE_READ: u64 = 64 * 1024;

const REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
const REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;

/// Every "Métadonnées" tab field this reader can get from a file's own
/// attributes beyond `$STANDARD_INFORMATION`/`$FILE_NAME` -- one pass over
/// `file.attributes()` (this already transparently follows
/// `$ATTRIBUTE_LIST` into extension records when a file has one, per the
/// crate's own doc comment on `NtfsFile::attributes`, so nothing extra is
/// needed here for that case): `$OBJECT_ID`'s GUIDs, `$REPARSE_POINT`'s real
/// target, an inline `$SECURITY_DESCRIPTOR`'s owner/group (the legacy,
/// pre-deduplication case -- `$Secure:$SDS`, resolved separately via
/// `security_id`, is what a modern file actually uses), `$EA`'s own
/// presence/size (the OS/2-era extended-attributes mechanism, rare on a
/// real modern volume), and `$LOGGED_UTILITY_STREAM` -- flagged by name as
/// real EFS encryption when it's literally named `$EFS`, the one case
/// genuinely actionable without decrypting anything. A single malformed
/// attribute must not hide a well-formed one that comes after it -- skipped
/// individually, same as `ads_entries`'s own attribute walk. Only ever
/// called where `file`'s full MFT record is already open for another
/// reason (recovery scan, address-based reopen, `extra_metadata`) -- see
/// `to_dir_entry_from_key`'s own doc comment for why this never runs on an
/// ordinary listing row.
const MAX_ATTRIBUTES_INSPECTED: usize = 64;

/// MFT records per unit of work (and per progress report) of the orphan scan.
const SCAN_BLOCK_RECORDS: u64 = 2048;

/// Upper bound on the threads one MFT scan uses.
const MAX_SCAN_WORKERS: usize = 8;

/// Cap on how much of `$Secure:$SDS` [`NtfsFs::resolve_owner_group`] will
/// pull into memory for one lookup -- generous for any real volume (a
/// `$Secure` stream is typically well under a few MiB even after years of
/// use, since Windows deduplicates identical security descriptors by id)
/// while still bounding a pathological/crafted one (§22).
const MAX_SDS_SCAN_BYTES: u64 = 64 * 1024 * 1024;

/// The `(offset_in_file, size)` of a `security_id`'s own `SECURITY_DESCRIPTOR`
/// inside `$Secure:$SDS`, as the descriptor's own bytes (past its 20-byte
/// `SDS_ENTRY` header: hash(4)@0x00, security_id(4)@0x04, offset_in_file(8)
/// @0x08, size(4)@0x10 -- verified against flatcap's NTFS documentation and
/// cross-checked against a real Windows-written volume this session, see
/// `TODO.md`). Every entry is padded to a 16-byte boundary and the whole
/// stream is a flat, **not necessarily contiguous or sorted**, sequence of
/// them (duplicated again at every 256 KiB boundary -- MS-FSCC's own cache-
/// manager restriction on crossing one) -- so this is a linear scan, not a
/// binary search, stepping by each entry's own declared `size` on a match
/// and by a plain 16 bytes to resynchronize past anything that doesn't look
/// like a valid entry (a zero/oversized `size`) rather than trusting a
/// single corrupt header to desync the whole rest of the scan. Deliberately
/// not implemented via the `$SII`/`$SDH` index attributes: those are
/// ordinary NTFS index B+-trees, and this reader has no generic index
/// walker beyond the crate's own $I30-specific one -- a linear scan avoids
/// writing a second one for a system file that stays small on any real
/// volume. Capped at `MAX_SDS_SCAN_ENTRIES` iterations against a corrupt/
/// crafted stream that never resolves (§22).
const MAX_SDS_SCAN_ENTRIES: usize = 200_000;

/// Every security id in `$SDS` with its owner/group -- the same scan as
/// [`find_security_descriptor`] (first entry for an id wins), done once.
type SecurityOwners = std::collections::HashMap<u32, (Option<String>, Option<String>)>;

/// NT time (100ns intervals since 1601-01-01, always UTC) -> the project's
/// usual `"YYYY-MM-DD HH:MM:SS"` string. Not converted to any particular
/// timezone -- same display convention as FAT's naive timestamps, just an
/// actually-UTC instant here rather than an unspecified local one; kept
/// consistent rather than introducing per-filesystem display rules.
fn ntfs_datetime(t: ntfs::NtfsTime) -> Option<String> {
    let ticks = t.nt_timestamp();
    // Windows itself takes a negative one for no date.
    i64::try_from(ticks).ok()?;
    crate::dates::text_of_filetime(ticks)
}

/// The best display name for `file` -- long Win32 name preferred over the
/// short DOS 8.3 one when a hard-linked file has both, matching
/// `best_file_name` in the crate's own example. Cosmetic only (a preview's
/// window title): the persisted, authoritative name for a listed entry
/// always comes from the $I30 index key that listed it, not this.
fn best_name(file: &NtfsFile, fs: &mut DataSourceCursor<'static>) -> Option<NtfsFileName> {
    for namespace in [
        Some(NtfsFileNamespace::Win32),
        Some(NtfsFileNamespace::Win32AndDos),
        None,
    ] {
        if let Some(name) = file.name(fs, namespace, None) {
            return name.ok();
        }
    }
    None
}

fn not_found(position: ntfs::types::NtfsPosition, ty: NtfsAttributeType) -> NtfsError {
    NtfsError::AttributeNotFound { position, ty }
}

/// A name no entry of the folder's index carries: said as that, not as a record
/// "with no attribute of type FileName" (what `AttributeNotFound` reads like to
/// whoever clicked on a file the volume does not hold).
fn name_not_found(name: &str) -> NtfsError {
    NtfsError::Io(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!("{name}: no such file or folder"),
    ))
}

fn fs_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::FileSystem(msg.into())
}

fn ntfs_err(e: NtfsError) -> ForensicsError {
    // A name the folder does not hold (`name_not_found`): said in its own words,
    // not as the library prints an I/O error.
    if let NtfsError::Io(io) = &e {
        if io.kind() == std::io::ErrorKind::NotFound {
            return ForensicsError::FileSystem(io.to_string());
        }
    }
    ForensicsError::Ntfs(e.to_string())
}
