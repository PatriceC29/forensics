//! APFS (Apple File System, cahier des charges §8/§9, Phase 6 second slice
//! -- catalog tree + a mountable volume). Hand-written, like HFS+ before
//! it -- same explicit user decision at the start of this Phase (over the
//! young `Dil4rd/dpp` crates), the same real risk acknowledged (object-map
//! indirection, copy-on-write, a variable-KV B-tree -- closer to NTFS than
//! ext2/3/4 on this project's own risk scale). Byte-level format verified
//! this session against Apple's own reference, `libyal/libfsapfs`,
//! `linux-apfs/linux-apfs-rw`, `sgan81/apfs-fuse` -- see `crate::apfs`'s
//! own module doc and `crate::apfs::catalog`'s for the full writeup.
//!
//! **A volume has no fixed byte range of its own** (`crate::apfs`'s module
//! doc: space is shared across the container) -- `ApfsVolumeSource`
//! (`crate::apfs`) exists purely so [`ApfsParser`] has something to
//! `detect`/`mount`: `detect` just checks the source's own `BackendKind`
//! (no byte probing possible, `ApfsVolumeSource::read_at` is deliberately
//! non-functional), and `mount` downcasts it (`datasource::downcast_source`) to
//! recover the real parent source, container offset and volume UUID, then
//! reads through the *parent* from there on -- every catalog/extent byte
//! is at a container-relative physical offset, never volume-relative.
//!
//! **Structural difference from HFS+'s catalog, driving this module's
//! shape**: HFS+ has one record per file/folder carrying its own dates and
//! size directly. APFS splits a directory entry (`DIR_REC` -- name → child
//! id, nothing else) from that child's own `INODE` record (dates,
//! permissions, ...), found under the *child's own* id, not the parent's.
//! Listing a directory therefore costs one extra catalog lookup per entry
//! -- the same accepted cost class already documented for ext2/3/4's own
//! "no size/dates in a plain dirent" limitation in this codebase.
//!
//! **`scan_unreachable` stays at its default no-op**, same reasoning as
//! HFS+: no separate inode/MFT-style table exists to sweep -- a deleted
//! object simply vanishes from the catalog B-tree.
//!
//! **Known scope limits, documented rather than silently missing**:
//! - **Encrypted (FileVault) volumes are unlocked at `mount`** with the case's
//!   secrets (`apfs::keybag`, `crypto::document_passwords`) and read through a
//!   decrypting view of the container; one no secret opens is refused with
//!   its hint. Their snapshots are read the same way; per-file keys (Apple silicon
//!   Macs, iOS) are not, and cannot be from a raw image: the refusal says to make a
//!   logical acquisition of the unlocked volume ([`refuse_per_file_keys`]).
//! - **Shared/cloned extents** (the `extentref` tree) are out of scope --
//!   only the common case of a single-owner extent is resolved, exactly as
//!   planned from the start of this Phase.
//! - **Compressed files (`decmpfs`) read decompressed** (`super::decmpfs`,
//!   the resource fork reached through its own xattr stream) -- zlib, LZVN,
//!   LZFSE and stored types; `LZBITMAP` isn't. No Fusion Drive.
//! - **No "virtual files for analysis"** (§9's boot-sector/allocation-table/
//!   free-space convention every other module exposes at its root) --
//!   would need the container's own Space Manager (free space) and a
//!   located volume superblock block, neither read by this first slice;
//!   left for later rather than half-done here.

// Synthetic and real-image tests live in `crate::apfs::tests` rather than a
// sibling module here: building a valid image needs `crate::apfs::mod`'s own
// private byte-offset constants, which only a descendant of that module
// (like `apfs::tests`) can see -- it exercises this module's `ApfsParser`/
// `ApfsFs` too, via their `pub` items, so nothing here goes untested.

use std::io;
use std::sync::Arc;

use super::container::{
    element_metadata, LazySource, StaticContainer, StaticEntry, RESOURCE_FORK_CONTENT,
};
use super::decmpfs;
use super::{
    finder_tag_metadata_fields, format_xattr_value, path_segments, ChildInfo, ChildKind, DirEntry,
    FileSystem, FileSystemParser, FsCreated, FsInfo, FsProperty, MetadataField, NameCompare,
    RawStream, RunFileSource, TimeBasis,
};
use crate::apfs::catalog::{CatalogChild, CatalogInode, CatalogTree, CatalogXattr, DT_DIR};
use crate::apfs::{self, ApfsVolumeInfo, ApfsVolumeSource};
use crate::datasource::{downcast_source, BackendKind, DataSource, SourceMetadata};
use crate::error::ForensicsError;

/// APFS's universally-cited well-known root directory id -- unlike a byte
/// offset, a low-risk named constant in the same class as HFS+'s 1904
/// epoch or ext's inode-2 root, not chased against a real image the way a
/// struct field offset was.
const ROOT_DIR_INO_NUM: u64 = 2;

const S_IFMT: u16 = 0xF000;
const S_IFDIR: u16 = 0x4000;
const S_IFLNK: u16 = 0xA000;

pub struct ApfsParser;

impl FileSystemParser for ApfsParser {
    fn name(&self) -> &'static str {
        "APFS"
    }

    fn detect(&self, source: &dyn DataSource) -> bool {
        matches!(
            source.metadata().backend_kind,
            BackendKind::ApfsVolume | BackendKind::ApfsSnapshot
        )
    }

    fn mount(&self, source: Arc<dyn DataSource>) -> Result<Box<dyn FileSystem>, ForensicsError> {
        let volume = downcast_source::<ApfsVolumeSource>(source.as_ref())
            .ok_or_else(|| fs_err("not an APFS volume source"))?;
        // Unlike a plain `apfs::read_volume` (used just to enumerate/size
        // volumes), mounting one for browsing needs its catalog root to
        // actually be reachable -- `mount_volume_with_working_root` retries
        // older container checkpoints when the newest one's isn't (a live
        // acquisition can catch the container mid-transaction).
        let (info, oid_to_paddr, container_source, tweaks) = match volume.snapshot_xid() {
            // A local snapshot (e.g. a Big Sur+ system volume's sealed
            // `com.apple.os.update-...`) resolves through its own frozen
            // superblock, never the live one -- see `catalog::open_snapshot`.
            Some(xid) => {
                // Whether the *live* volume is encrypted decides, not the
                // snapshot's own frozen superblock: one taken before FileVault
                // was switched on says "not encrypted", yet its blocks were
                // encrypted in place with the rest (found on a real Air).
                // An image made through the Mac's own decryption holds the
                // live volume in the clear, its snapshots with it.
                let live = apfs::mount_volume_with_working_root(
                    volume.parent().as_ref(),
                    volume.container_offset(),
                    volume.volume_uuid(),
                    None,
                )
                .map(|(info, _)| info)
                .or_else(|_| {
                    apfs::read_volume(
                        volume.parent().as_ref(),
                        volume.container_offset(),
                        volume.volume_uuid(),
                    )
                })?;
                let open = |view: &Arc<dyn DataSource>| {
                    apfs::catalog::open_snapshot(
                        volume.parent().as_ref(),
                        volume.container_offset(),
                        volume.volume_uuid(),
                        xid,
                        view.as_ref(),
                    )
                };
                if live.needs_keys() {
                    let ((info, map), view, tweaks) = with_unlocked(volume, &live, open)?;
                    (info, map, view, Some(tweaks))
                } else {
                    let view = Arc::clone(volume.parent());
                    let (mut info, map) = open(&view)?;
                    info.decrypted_on_image = live.decrypted_on_image;
                    (info, map, view, None)
                }
            }
            None => {
                let (info, map) = apfs::mount_volume_with_working_root(
                    volume.parent().as_ref(),
                    volume.container_offset(),
                    volume.volume_uuid(),
                    None,
                )
                .map_err(|e| with_snapshot_hint(e, volume))?;
                if info.needs_keys() {
                    // Unlocked with the secrets the case knows, then read
                    // again through the decrypting view of the container.
                    let ((info, map), view, tweaks) =
                        with_unlocked(volume, &info, |view: &Arc<dyn DataSource>| {
                            apfs::mount_volume_with_working_root(
                                volume.parent().as_ref(),
                                volume.container_offset(),
                                volume.volume_uuid(),
                                Some(view.as_ref()),
                            )
                            .map_err(|e| with_snapshot_hint(e, volume))
                        })?;
                    (info, map, view, Some(tweaks))
                } else {
                    (info, map, Arc::clone(volume.parent()), None)
                }
            }
        };
        let catalog = CatalogTree::from_oid_map(&info, oid_to_paddr);
        let catalog = Arc::new(match tweaks {
            Some(t) => catalog.with_tweaks(t),
            None => catalog,
        });
        Ok(Box::new(ApfsFs {
            source: container_source,
            info,
            catalog,
        }))
    }
}

/// The decrypting view of an encrypted volume's container with `keys`, plus the
/// (still empty) per-extent tweaks the catalog fills in as it reads file extents.
fn decrypting_view(
    volume: &ApfsVolumeSource,
    info: &apfs::ApfsVolumeInfo,
    keys: &apfs::keybag::VolumeKeys,
) -> Result<(Arc<dyn DataSource>, Arc<apfs::keybag::ExtentTweaks>), ForensicsError> {
    let blocks = volume
        .parent()
        .len()
        .saturating_sub(volume.container_offset())
        / u64::from(info.block_size.max(1));
    let tweaks = Arc::new(apfs::keybag::ExtentTweaks::for_container(blocks));
    let view: Arc<dyn DataSource> = Arc::new(apfs::keybag::DecryptingSource::new(
        Arc::clone(volume.parent()),
        volume.container_offset(),
        info.block_size,
        Arc::clone(&tweaks),
        keys,
    )?);
    Ok((view, tweaks))
}

/// A volume with a key for each file (a Mac with Apple silicon, iOS) cannot be
/// read from an image of its disk: those keys, and the metadata they protect,
/// depend on the machine's own hardware (the Secure Enclave), whatever secret
/// the examiner holds. Checked on a raw image of a MacBook Air M2: the catalog
/// root of its data volume is not readable without decrypting it.
pub(crate) fn refuse_per_file_keys(info: &apfs::ApfsVolumeInfo) -> Result<(), ForensicsError> {
    if info.is_one_key() {
        return Ok(());
    }
    Err(fs_err(
        "volume APFS chiffré avec des clés par fichier (Mac Apple Silicon, iOS) : ces clés \
         dépendent du matériel de l'appareil et ne se déduisent pas d'une image brute du \
         disque, même avec le mot de passe. Il faut acquérir le volume déverrouillé depuis \
         le Mac lui-même (copie logique, par exemple depuis recoveryOS avec Fuji).",
    ))
}

/// What [`with_unlocked`] gives: what `read` returned, the decrypting view of
/// the container, the per-extent tweaks the catalog fills in.
type Unlocked<T> = (T, Arc<dyn DataSource>, Arc<apfs::keybag::ExtentTweaks>);

/// `read` (what the mount needs of the volume, its catalog root checked) through
/// the decrypting view of the encrypted volume: with the keys this session
/// already has for this very encryption (by its wrapped key), else unlocked with
/// the secrets the case knows. `read`'s own errors (a damaged snapshot, a
/// damaged tree) come back as they are. Refuses per-file keys (iOS).
fn with_unlocked<T>(
    volume: &ApfsVolumeSource,
    info: &apfs::ApfsVolumeInfo,
    read: impl FnOnce(&Arc<dyn DataSource>) -> Result<T, ForensicsError>,
) -> Result<Unlocked<T>, ForensicsError> {
    refuse_per_file_keys(info)?;
    let keys = apfs::keybag::session_keys(
        volume.parent().as_ref(),
        volume.container_offset(),
        info,
        &crate::crypto::document_passwords::get(),
        true,
    )?;
    let (view, tweaks) = decrypting_view(volume, info, &keys)?;
    Ok((read(&view)?, view, tweaks))
}

/// Whether `password` opens the encrypted APFS volume `source` (an
/// [`ApfsVolumeSource`]): tried alone, so the caller can offer to keep a
/// typed one that works. `Ok(false)` when it is wrong or the volume is not
/// encrypted at all, `Err` when the volume cannot be read.
pub fn password_opens(source: &dyn DataSource, password: &str) -> Result<bool, ForensicsError> {
    let volume = downcast_source::<ApfsVolumeSource>(source)
        .ok_or_else(|| fs_err("not an APFS volume source"))?;
    let info = apfs::read_volume(
        volume.parent().as_ref(),
        volume.container_offset(),
        volume.volume_uuid(),
    )?;
    if !info.is_encrypted() {
        return Ok(false);
    }
    // Tried alone, whatever was found before; kept for the session when it opens
    // (the next mount uses these keys instead of deriving them again).
    match apfs::keybag::session_keys(
        volume.parent().as_ref(),
        volume.container_offset(),
        &info,
        &[password.to_string()],
        false,
    ) {
        Ok(_) => Ok(true),
        Err(apfs::keybag::UnlockError::NoSecretMatches { .. }) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

pub struct ApfsFs {
    /// The container-level source (physical, container-offset-relative
    /// reads) -- **not** `ApfsVolumeSource` itself, whose `read_at` is
    /// non-functional by design.
    source: Arc<dyn DataSource>,
    info: ApfsVolumeInfo,
    /// Shared (`Arc`) so a lazily-opened element (`open_container`) can keep
    /// resolving extents after the call that listed it returned.
    catalog: Arc<CatalogTree>,
}

impl ApfsFs {
    fn children(&self, dir_id: u64) -> Result<Vec<CatalogChild>, ForensicsError> {
        self.catalog.children(self.source.as_ref(), dir_id)
    }

    fn inode(&self, obj_id: u64) -> Result<CatalogInode, ForensicsError> {
        self.catalog.inode(self.source.as_ref(), obj_id)
    }

    /// Extended attributes as their own "Métadonnées" table rows (name +
    /// value) -- an embedded xattr's real bytes ([`format_xattr_value`]),
    /// or -- specifically for Finder tags -- one row *per tag* with its own
    /// color swatch ([`finder_tag_metadata_fields`]); a `XATTR_DATA_STREAM`
    /// one (too large to embed, e.g. a real `com.apple.ResourceFork`) shown
    /// only as a size placeholder, never resolved through its own extent
    /// stream (module doc on `CatalogXattr`).
    fn xattrs(&self, obj_id: u64) -> Vec<CatalogXattr> {
        self.catalog
            .xattrs(self.source.as_ref(), obj_id)
            .unwrap_or_default()
    }

    fn extended_attribute_fields(xattrs: &[CatalogXattr]) -> Vec<MetadataField> {
        xattrs
            .iter()
            .flat_map(|x| match &x.embedded_data {
                Some(data) => finder_tag_metadata_fields(&x.name, data)
                    .unwrap_or_else(|| vec![MetadataField::new(&x.name, format_xattr_value(data))]),
                None => vec![MetadataField::new(
                    &x.name,
                    format!("(données externes, {} octets — non affichées)", x.size),
                )],
            })
            .collect()
    }

    /// The `com.apple.ResourceFork` xattr when it holds anything -- APFS has
    /// no native second fork: the one HFS+ kept in the catalog record is an
    /// extended attribute here.
    fn resource_fork(xattrs: &[CatalogXattr]) -> Option<&CatalogXattr> {
        xattrs
            .iter()
            .find(|x| x.name == decmpfs::RESOURCE_FORK_XATTR && x.size > 0)
    }

    /// An xattr's value as a source, whether it's embedded in the record
    /// or (large values) stored as its own extent stream.
    fn xattr_source(&self, x: &CatalogXattr, name: &str) -> Option<Arc<dyn DataSource>> {
        match &x.embedded_data {
            Some(data) => Some(Arc::new(OwnedBytesSource::new(
                data.clone(),
                name.to_string(),
            ))),
            None => self.xattr_stream(x, name.to_string()),
        }
    }

    /// A `XATTR_DATA_STREAM` value as its own source: the stream's extents
    /// are keyed by its own id, exactly like a file's by its `private_id`.
    fn xattr_stream(&self, x: &CatalogXattr, name: String) -> Option<Arc<dyn DataSource>> {
        Self::stream_source(&self.catalog, &self.source, x.dstream_id?, x.size, name)
    }

    /// The extent stream `id` of `size` bytes as a source -- an associated
    /// function over owned/shared pieces (not `&self`) so a *lazy* element
    /// can call it later, from a closure that outlives the listing.
    fn stream_source(
        catalog: &CatalogTree,
        source: &Arc<dyn DataSource>,
        id: u64,
        size: u64,
        name: String,
    ) -> Option<Arc<dyn DataSource>> {
        let runs = catalog.file_runs(source.as_ref(), id).ok()?;
        Some(Arc::new(RunFileSource::new(
            Arc::clone(source),
            runs,
            size,
            name,
            None,
            None,
            None,
        )))
    }

    /// [`Self::xattr_source`] without touching the disk yet: an embedded
    /// value is already in hand, an extent stream is only *resolved* on first
    /// read (`LazySource`), its size being the one the xattr records.
    fn lazy_xattr_source(&self, x: &CatalogXattr, name: &str) -> Arc<dyn DataSource> {
        if let Some(data) = &x.embedded_data {
            return Arc::new(OwnedBytesSource::new(data.clone(), name.to_string()));
        }
        let (catalog, source) = (Arc::clone(&self.catalog), Arc::clone(&self.source));
        let (id, size, label) = (x.dstream_id, x.size, name.to_string());
        Arc::new(LazySource::new(name.to_string(), size, true, move || {
            id.and_then(|id| Self::stream_source(&catalog, &source, id, size, label.clone()))
                .ok_or_else(|| fs_err(format!("{label}: its extents can't be resolved")))
        }))
    }

    /// A compressed file's whole `com.apple.decmpfs` value -- embedded, or
    /// (rarely) in its own stream, read up to [`MAX_DECMPFS_XATTR`]. `None`
    /// when the file isn't compressed or has no such attribute: it's then
    /// read as a plain file.
    fn decmpfs_xattr(&self, ino: &CatalogInode, xattrs: &[CatalogXattr]) -> Option<Vec<u8>> {
        if ino.bsd_flags & BSD_FLAG_COMPRESSED == 0 {
            return None;
        }
        let x = xattrs.iter().find(|x| x.name == decmpfs::DECMPFS_XATTR)?;
        match &x.embedded_data {
            Some(d) => Some(d.clone()),
            None => self
                .xattr_stream(x, decmpfs::DECMPFS_XATTR.to_string())?
                .read_range(0..x.size.min(MAX_DECMPFS_XATTR))
                .ok(),
        }
    }

    fn resolve_dir(&self, segments: &[&str]) -> Result<u64, ForensicsError> {
        let mut cur = ROOT_DIR_INO_NUM;
        for seg in segments {
            let hit = self
                .children(cur)?
                .into_iter()
                .find(|c| self.name_compare().eq(&c.name, seg));
            let hit = hit.ok_or_else(|| fs_err(format!("no such directory: {seg}")))?;
            // Every other module refuses a path that goes through a file; an
            // APFS `children` of a file's id is just an empty list, so the
            // type the directory record carries is what says no -- for free.
            // An unknown type (`0`) is settled by the inode instead. Required
            // by `container::ContainerFs`, which trusts an `Ok` listing --
            // empty or not -- as a real directory and only looks for a file
            // with children behind an `Err`.
            let is_dir = match hit.dtype {
                0 => self.inode(hit.file_id)?.mode & S_IFMT == S_IFDIR,
                t => t == DT_DIR,
            };
            if !is_dir {
                return Err(fs_err(format!("not a directory: {seg}")));
            }
            cur = hit.file_id;
        }
        Ok(cur)
    }

    fn find_child(&self, segments: &[&str]) -> Result<CatalogChild, ForensicsError> {
        let (want_name, parent_segs) = segments
            .split_last()
            .ok_or_else(|| fs_err("cannot open the root as an entry"))?;
        let parent = self.resolve_dir(parent_segs)?;
        self.children(parent)?
            .into_iter()
            .find(|c| self.name_compare().eq(&c.name, want_name))
            .ok_or_else(|| fs_err(format!("no such entry: {want_name}")))
    }

    /// `(logical_size, allocated_size)` for a non-directory inode -- the
    /// inode's own `DSTREAM` xfield when present (the real logical byte
    /// count; a real Apple-written file's own extent is block-rounded
    /// allocation, never the exact size -- confirmed this session against
    /// a genuine volume, not assumed), falling back to summed extent
    /// lengths only for the rare case a `DSTREAM` is missing (an inode
    /// with no data at all has no extents either, so that fallback is
    /// correctly `0`, not a guess).
    fn file_sizes(&self, ino: &CatalogInode) -> Result<(u64, u64), ForensicsError> {
        if let Some(logical) = ino.dstream_size {
            return Ok((logical, ino.dstream_alloced_size.unwrap_or(logical)));
        }
        let extents = self
            .catalog
            .file_extents(self.source.as_ref(), ino.private_id)?;
        let total: u64 = extents.iter().map(|&(_, len)| len).sum();
        Ok((total, total))
    }

    fn dir_entry_for(&self, child: &CatalogChild) -> Result<DirEntry, ForensicsError> {
        let ino = self.inode(child.file_id)?;
        let is_dir = ino.mode & S_IFMT == S_IFDIR;
        let mut attributes = Vec::new();
        if ino.mode & S_IFMT == S_IFLNK {
            attributes.push("symlink");
        }
        // For a file the inode's union is its link count (for a directory,
        // its number of children).
        if !is_dir && ino.nchildren_or_nlink > 1 {
            attributes.push("hard link");
        }
        let xattrs = self.xattrs(child.file_id);
        // A compressed file's data fork is empty: its real size is the one
        // its decmpfs header declares, and what it actually occupies is its
        // resource fork (none for the small inline types).
        let decmpfs_value = if is_dir {
            None
        } else {
            self.decmpfs_xattr(&ino, &xattrs)
        };
        let compressed = decmpfs_value.as_deref().and_then(decmpfs::parse_header);
        if compressed.is_some() {
            attributes.push("compressed");
        }
        let (logical_size, physical_size, clusters_used) = if is_dir {
            (0, 0, 0)
        } else if let Some(h) = compressed {
            let rsrc = xattrs
                .iter()
                .find(|x| x.name == decmpfs::RESOURCE_FORK_XATTR)
                .map_or(0, |x| x.size);
            (
                h.uncompressed_size,
                rsrc,
                rsrc.div_ceil(self.info.block_size.max(1) as u64),
            )
        } else {
            let (logical_size, alloced_size) = self.file_sizes(&ino)?;
            (
                logical_size,
                alloced_size,
                alloced_size.div_ceil(self.info.block_size.max(1) as u64),
            )
        };
        // A resource fork is a child of the *file*, like any other -- a
        // directory carrying one is left alone (a folder is entered as a
        // folder already). That includes the fork a compressed file keeps its
        // compressed blocks in: it reads decompressed like any file, and its
        // stored bytes are in that child's "Données brutes" (`open_container`).
        let children = (!is_dir && Self::resource_fork(&xattrs).is_some()).then_some(ChildInfo {
            kind: ChildKind::ResourceFork,
            count: Some(1),
        });
        Ok(DirEntry {
            time_basis: None,
            children,
            name: child.name.clone(),
            is_dir,
            logical_size,
            physical_size,
            created: apfs_datetime(ino.create),
            modified: apfs_datetime(ino.modify),
            accessed: apfs_datetime(ino.access),
            attributes,
            node_id: child.file_id,
            clusters_used,
            deleted: false,
            recovery_status: None,
            virtual_file: false,
            filesystem_metadata: inode_metadata_fields(&ino, is_dir),
            extended_attributes: Self::extended_attribute_fields(&xattrs),
            address: format!("apfs:{}", child.file_id),
        })
    }

    fn open_content(&self, obj_id: u64) -> Result<Box<dyn DataSource>, ForensicsError> {
        let ino = self.inode(obj_id)?;
        if ino.mode & S_IFMT == S_IFDIR {
            let bytes = self
                .catalog
                .children_raw_bytes(self.source.as_ref(), obj_id)?;
            Ok(Box::new(OwnedBytesSource::new(
                bytes,
                format!("obj_id {obj_id}"),
            )))
        } else {
            let xattrs = self.xattrs(obj_id);
            if let Some(x) = self.decmpfs_xattr(&ino, &xattrs) {
                if decmpfs::parse_header(&x).is_some() {
                    return self.open_compressed(obj_id, &ino, &x, &xattrs);
                }
            }
            Ok(Box::new(self.data_fork(obj_id, &ino)?))
        }
    }

    /// A file's own data fork -- its extents, read as stored (a compressed
    /// file's is empty).
    fn data_fork(&self, obj_id: u64, ino: &CatalogInode) -> Result<RunFileSource, ForensicsError> {
        // Each extent at its logical offset, gaps and sparse extents read as
        // zeros; an implausible block number is an error, not a shift.
        let runs = self
            .catalog
            .file_runs(self.source.as_ref(), ino.private_id)?;
        // The real logical size (`file_sizes`, module doc): runs may
        // legitimately cover more bytes than this (block-rounded
        // allocation) -- `RunFileSource` never reads past `total`
        // regardless of how much the run list itself spans.
        let (total, _) = self.file_sizes(ino)?;
        Ok(RunFileSource::new(
            Arc::clone(&self.source),
            runs,
            total,
            format!("obj_id {obj_id}"),
            apfs_datetime(ino.create),
            apfs_datetime(ino.modify),
            apfs_datetime(ino.access),
        ))
    }

    /// A compressed file's decompressed content (`filesystem::decmpfs`),
    /// with the same name/timestamps a plain file would carry.
    fn open_compressed(
        &self,
        obj_id: u64,
        ino: &CatalogInode,
        decmpfs_xattr: &[u8],
        xattrs: &[CatalogXattr],
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        let rsrc = if decmpfs::needs_resource_fork(decmpfs_xattr) {
            Self::resource_fork(xattrs)
                .and_then(|x| self.xattr_source(x, decmpfs::RESOURCE_FORK_XATTR))
        } else {
            None
        };
        let template = RunFileSource::new(
            Arc::clone(&self.source),
            Vec::new(),
            0,
            format!("obj_id {obj_id}"),
            apfs_datetime(ino.create),
            apfs_datetime(ino.modify),
            apfs_datetime(ino.access),
        );
        let src = decmpfs::open(decmpfs_xattr, rsrc, template.metadata().clone())
            .map_err(|e| fs_err(format!("compressed file (decmpfs): {e}")))?;
        Ok(Box::new(src))
    }
}

/// Bound on reading a `com.apple.decmpfs` value stored as its own stream
/// (it's normally embedded -- a 16-byte header plus, for the inline types,
/// data small enough to fit an attribute).
const MAX_DECMPFS_XATTR: u64 = 1 << 20;

impl FileSystem for ApfsFs {
    fn attribute_names(&self) -> Vec<&'static str> {
        vec!["symlink", "hard link", "compressed"]
    }

    /// Straight from the volume's own `apfs_incompatible_features`: macOS
    /// creates case-insensitive volumes by default, but a case-sensitive
    /// (`APFSX`) one is a normal, supported choice -- and there,
    /// `Rapport.doc` and `rapport.doc` are two separate pieces of evidence.
    fn name_compare(&self) -> NameCompare {
        if self.info.is_case_insensitive() {
            NameCompare::Insensitive
        } else {
            NameCompare::Sensitive
        }
    }

    fn info(&self) -> Result<FsInfo, ForensicsError> {
        let used_bytes = self.info.summary.used_bytes;
        let d = self.info.details();
        let mut p = vec![
            FsProperty::bytes("blockSize", self.info.block_size as u64),
            FsProperty::byte_count("apfsContainerSize", self.info.container_bytes),
            FsProperty::text("volumeUuid", self.info.summary.uuid.clone()),
            FsProperty::text("apfsRole", apfs_role_name(d.role)),
            FsProperty::flag("apfsSealed", d.sealed),
            FsProperty::flag("apfsEncrypted", d.encrypted),
            FsProperty::flag("apfsCaseInsensitive", d.case_insensitive),
            FsProperty::flag("apfsNormalizationInsensitive", d.normalization_insensitive),
            FsProperty::number("apfsFiles", d.num_files),
            FsProperty::number("apfsDirectories", d.num_directories),
            FsProperty::number("apfsSymlinks", d.num_symlinks),
            FsProperty::number("apfsOtherObjects", d.num_other),
            FsProperty::number("apfsSnapshots", d.num_snapshots),
        ];
        // Said only when it is so (an encrypted volume the image holds decrypted).
        if d.decrypted_on_image {
            p.push(FsProperty::flag("apfsDecryptedOnImage", true));
        }
        if let Some(g) = d.volume_group_uuid {
            p.push(FsProperty::text("apfsVolumeGroup", g));
        }
        if let Some(t) = d.last_modified.and_then(unix_datetime) {
            p.push(FsProperty::timestamp("apfsLastModified", t));
        }
        if let Some(t) = d.unmount_time.and_then(unix_datetime) {
            p.push(FsProperty::timestamp("apfsLastUnmount", t));
        }
        let created = d
            .formatted_at
            .and_then(unix_datetime)
            .map(|timestamp| FsCreated {
                timestamp,
                source: if d.formatted_by.is_empty() {
                    "apfs_formatted_by".to_string()
                } else {
                    format!("apfs_formatted_by ({})", d.formatted_by)
                },
                basis: TimeBasis::Utc,
            });
        Ok(FsInfo {
            time_basis: TimeBasis::Utc,
            fs_type: "APFS".to_string(),
            label: Some(self.info.summary.name.clone()).filter(|n| !n.is_empty()),
            // A volume has no fixed size of its own (space is shared across
            // the container): `total_bytes`/`used_bytes` both report the
            // volume's own allocated footprint, `free_bytes` is unknown, not
            // zero-but-wrong. The container's size is its own property.
            total_bytes: used_bytes,
            used_bytes,
            free_bytes: 0,
            properties: p,
            created,
        })
    }

    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        let segments = path_segments(path);
        let dir_id = self.resolve_dir(&segments)?;
        // A `DIR_REC` whose own `INODE` record can't be read (a damaged
        // catalog, §22) is skipped, not fatal: losing one entry must not
        // cost the caller every intact sibling in the same directory --
        // the same choice `ext::read_dir` makes for a dangling inode
        // number, and `hfsplus::catalog_children` for a malformed record.
        let mut out: Vec<DirEntry> = self
            .children(dir_id)?
            .iter()
            .filter_map(|c| self.dir_entry_for(c).ok())
            .collect();
        out.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(out)
    }

    fn open_file(&self, path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
        self.open_entry(path, None)
    }

    fn open_entry(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        let segments = path_segments(path);
        let obj_id = match address.and_then(parse_address) {
            Some(id) => id,
            None if segments.is_empty() => ROOT_DIR_INO_NUM,
            None => self.find_child(&segments)?.file_id,
        };
        self.open_content(obj_id)
    }

    fn estimated_entries(&self) -> Option<u64> {
        Some(self.info.object_count)
    }

    /// A compressed file's stored form: its (empty) data fork, the
    /// `com.apple.decmpfs` attribute holding the compression header (and,
    /// for the small types, the data itself), and the resource fork holding
    /// the compressed blocks -- while the file itself reads decompressed.
    /// Anything else (an ordinary file, a directory) is stored as it reads:
    /// no streams.
    fn raw_streams(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<RawStream>, ForensicsError> {
        let segments = path_segments(path);
        let obj_id = match address.and_then(parse_address) {
            Some(id) => id,
            None if segments.is_empty() => ROOT_DIR_INO_NUM,
            None => self.find_child(&segments)?.file_id,
        };
        let ino = self.inode(obj_id)?;
        if ino.mode & S_IFMT == S_IFDIR {
            return Ok(Vec::new());
        }
        let xattrs = self.xattrs(obj_id);
        let Some(decmpfs_value) = self.decmpfs_xattr(&ino, &xattrs) else {
            return Ok(Vec::new());
        };
        let mut streams = Vec::new();
        // The data fork is listed even when empty (a compressed file's
        // always is): it is what the file's own record points at.
        streams.push(RawStream {
            label: "Data fork".to_string(),
            source: Arc::new(self.data_fork(obj_id, &ino)?),
        });
        streams.push(RawStream {
            label: decmpfs::DECMPFS_XATTR.to_string(),
            source: Arc::new(OwnedBytesSource::new(
                decmpfs_value,
                decmpfs::DECMPFS_XATTR.to_string(),
            )),
        });
        if let Some(fork) = Self::resource_fork(&xattrs) {
            if let Some(source) = self.xattr_source(fork, decmpfs::RESOURCE_FORK_XATTR) {
                streams.push(RawStream {
                    label: decmpfs::RESOURCE_FORK_XATTR.to_string(),
                    source,
                });
            }
        }
        Ok(streams)
    }

    /// A file's resource fork (`:rsrc`) -- see [`Self::resource_fork`].
    ///
    /// The fork of a **compressed** file is where its compressed blocks are
    /// stored, so, like any compressed data, it *reads decompressed* (the
    /// element's content is what those blocks decode to -- which is the
    /// file's own content) while its stored bytes are its "Données brutes"
    /// (`StaticEntry::raw`), tagged `compressed`.
    ///
    /// **Nothing here reads the disk beyond two catalog lookups**: sizes come
    /// from the xattr record and the decmpfs header, and both sources are
    /// lazy (`LazySource`) -- a volume inventory lists every fork, and
    /// resolving each one's extents and chunk table up front tripled its
    /// run time. The price: a fork whose chunk table turns out to be junk
    /// fails when *read* (its stored bytes stay one click away, in
    /// "Données brutes"), it isn't detected at listing time.
    fn open_container(&self, address: &str) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
        let Some(obj_id) = parse_address(address) else {
            return Ok(None);
        };
        let xattrs = self.xattrs(obj_id);
        let Some(fork) = Self::resource_fork(&xattrs) else {
            return Ok(None);
        };
        let stored = self.lazy_xattr_source(fork, decmpfs::RESOURCE_FORK_XATTR);
        let ino = self.inode(obj_id)?;
        let compression = self
            .decmpfs_xattr(&ino, &xattrs)
            .filter(|x| decmpfs::needs_resource_fork(x))
            .and_then(|x| decmpfs::parse_header(&x).map(|h| (x, h)));
        let (source, raw, attributes, nested): (Arc<dyn DataSource>, _, _, _) = match compression {
            Some((decmpfs_value, header)) => {
                let blocks = Arc::clone(&stored);
                let content = LazySource::new(
                    ":rsrc".to_string(),
                    header.uncompressed_size,
                    true,
                    move || {
                        let meta =
                            element_metadata(":rsrc".to_string(), header.uncompressed_size, true);
                        decmpfs::open(&decmpfs_value, Some(Arc::clone(&blocks)), meta)
                            .map(|s| Arc::new(s) as Arc<dyn DataSource>)
                            .map_err(|e| fs_err(format!("compressed resource fork (decmpfs): {e}")))
                    },
                );
                (
                    Arc::new(content),
                    vec![RawStream {
                        label: decmpfs::RESOURCE_FORK_XATTR.to_string(),
                        source: stored,
                    }],
                    vec!["resource fork", "compressed"],
                    None,
                )
            }
            // An ordinary fork may be a classic resource fork: decoded on
            // demand (`resource_fork`), entered from the `(?)` chevron.
            None => (
                stored,
                Vec::new(),
                vec!["resource fork"],
                Some(RESOURCE_FORK_CONTENT),
            ),
        };
        Ok(Some(Box::new(StaticContainer::new(vec![StaticEntry {
            name: ":rsrc".to_string(),
            address: "rsrc".to_string(),
            attributes,
            source,
            raw,
            nested,
        }]))))
    }

    fn root_address(&self) -> String {
        format!("apfs:{ROOT_DIR_INO_NUM}")
    }

    fn read_dir_raw(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<DirEntry>, ForensicsError> {
        let dir_id = match address.and_then(parse_address) {
            Some(id) => id,
            None => self.resolve_dir(&path_segments(path))?,
        };
        // Same per-entry tolerance as `read_dir` above.
        Ok(self
            .children(dir_id)?
            .iter()
            .filter_map(|c| self.dir_entry_for(c).ok())
            .collect())
    }
}

/// `UF_NODUMP`/`UF_IMMUTABLE`/`UF_APPEND`/`UF_COMPRESSED`/`UF_TRACKED`/
/// `UF_HIDDEN` -- the standard BSD `chflags` bit values (`sys/stat.h`),
/// unchanged across Darwin versions; APFS's `bsd_flags` field stores
/// exactly these, not an APFS-specific encoding. A real `chflags`-family
/// concept, distinct from `internal_flags` below (APFS-internal
/// housekeeping bits with no BSD equivalent).
const BSD_FLAG_NODUMP: u32 = 0x00000001;
const BSD_FLAG_IMMUTABLE: u32 = 0x00000002;
const BSD_FLAG_APPEND: u32 = 0x00000004;
const BSD_FLAG_COMPRESSED: u32 = 0x00000020;
const BSD_FLAG_TRACKED: u32 = 0x00000040;
const BSD_FLAG_HIDDEN: u32 = 0x00008000;

const BSD_FLAG_NAMES: &[(u32, &str)] = &[
    (BSD_FLAG_NODUMP, "nodump"),
    (BSD_FLAG_IMMUTABLE, "immutable"),
    (BSD_FLAG_APPEND, "append-only"),
    (BSD_FLAG_COMPRESSED, "compressed"),
    (BSD_FLAG_TRACKED, "tracked (document id)"),
    (BSD_FLAG_HIDDEN, "hidden"),
];

/// The "Métadonnées" tab's rows for an inode -- owner/group, permission
/// bits (octal), the nchildren/nlink union (labeled per the caller's own
/// `is_dir`, since it's a real on-disk union, not two separate fields),
/// the inode change time (ctime equivalent -- metadata changed, distinct
/// from `modified`'s "content changed"), `bsd_flags` decoded by name (the
/// real `chflags` bits -- immutable/append-only/..., not to be confused
/// with `internal_flags`'s own APFS-internal housekeeping bits, shown
/// separately in hex as before), the write generation counter, data
/// protection class, and (only when the file is actually compressed) its
/// real uncompressed size -- same spirit as HFS+'s own
/// `bsd_metadata_fields`/ext's `ext_metadata_fields`.
fn inode_metadata_fields(ino: &CatalogInode, is_dir: bool) -> Vec<MetadataField> {
    let mut fields = vec![
        MetadataField::new("Owner UID", ino.owner.to_string()),
        MetadataField::new("Group GID", ino.group.to_string()),
        MetadataField::new("Permissions", format!("{:04o}", ino.mode & 0o7777)),
        MetadataField::new(
            if is_dir {
                "Children count"
            } else {
                "Link count"
            },
            ino.nchildren_or_nlink.to_string(),
        ),
    ];
    if let Some(change) = apfs_datetime(ino.change) {
        fields.push(MetadataField::timestamp("Inode change time", change));
    }
    let bsd_flag_names: Vec<&str> = BSD_FLAG_NAMES
        .iter()
        .filter(|&&(bit, _)| ino.bsd_flags & bit != 0)
        .map(|&(_, name)| name)
        .collect();
    if !bsd_flag_names.is_empty() {
        fields.push(MetadataField::new("BSD flags", bsd_flag_names.join(", ")));
    }
    if ino.internal_flags != 0 {
        fields.push(MetadataField::new(
            "Internal flags",
            format!("0x{:X}", ino.internal_flags),
        ));
    }
    fields.push(MetadataField::new(
        "Write generation counter",
        ino.write_generation_counter.to_string(),
    ));
    if ino.default_protection_class != 0 {
        fields.push(MetadataField::new(
            "Data protection class",
            ino.default_protection_class.to_string(),
        ));
    }
    if ino.bsd_flags & BSD_FLAG_COMPRESSED != 0 && ino.uncompressed_size != 0 {
        fields.push(MetadataField::new(
            "Uncompressed size",
            ino.uncompressed_size.to_string(),
        ));
    }
    fields
}

fn parse_address(addr: &str) -> Option<u64> {
    addr.strip_prefix("apfs:")?.parse().ok()
}

/// APFS timestamps are nanoseconds since the Unix epoch (widely documented
/// -- a low-risk conversion in the same class as HFS+'s 1904 epoch, not an
/// on-disk struct offset chased against a real image this session).
fn apfs_datetime(ns: u64) -> Option<String> {
    crate::apfs::catalog::apfs_timestamp_to_string(ns)
}

fn fs_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::FileSystem(msg.into())
}

/// When no generation of the volume's own live root is readable (a torn
/// or damaged acquisition) but the volume does have a local snapshot on
/// record, say so: the snapshot's own tree may well still be intact, and
/// it's the one other way into the volume's content. Best effort: if
/// listing snapshots itself fails too, the original error is left as it
/// was rather than compounded with a second one.
fn with_snapshot_hint(err: ForensicsError, volume: &ApfsVolumeSource) -> ForensicsError {
    if err.is_locked() {
        return err;
    }
    let has_snapshot = apfs::list_snapshots(
        volume.parent().as_ref(),
        volume.container_offset(),
        volume.volume_uuid(),
    )
    .is_ok_and(|snaps| !snaps.is_empty());
    if has_snapshot {
        fs_err(format!(
            "{err} -- this volume has a local snapshot on record: its own tree may \
             still be readable, browse the snapshot instead"
        ))
    } else {
        err
    }
}

/// A directory's synthesized raw content, owned outright -- same tiny
/// per-module copy as `hfsplus::OwnedBytesSource`/`ext::OwnedBytesSource`.
struct OwnedBytesSource {
    data: Vec<u8>,
    metadata: SourceMetadata,
}

impl OwnedBytesSource {
    fn new(data: Vec<u8>, name: String) -> Self {
        let metadata = SourceMetadata {
            display_name: name,
            backend_kind: BackendKind::FsFile,
            origin_path: None,
            size: data.len() as u64,
            created: None,
            modified: None,
            accessed: None,
            readonly_verified: true,
            platform_attributes: Default::default(),
        };
        Self { data, metadata }
    }
}

impl DataSource for OwnedBytesSource {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.data.len() as u64 || buf.is_empty() {
            return Ok(0);
        }
        let off = offset as usize;
        let n = buf.len().min(self.data.len() - off);
        buf[..n].copy_from_slice(&self.data[off..off + n]);
        Ok(n)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }
}

/// Apple's role names (`APFS_VOL_ROLE_*`); the low six bits are single-flag
/// roles, the rest a value shifted left by 6.
fn apfs_role_name(role: u16) -> String {
    match role {
        0 => "None",
        0x1 => "System",
        0x2 => "User",
        0x4 => "Recovery",
        0x8 => "VM",
        0x10 => "Preboot",
        0x20 => "Installer",
        r if r == 1 << 6 => "Data",
        r if r == 2 << 6 => "Baseband",
        r if r == 3 << 6 => "Update",
        r if r == 4 << 6 => "XART",
        r if r == 5 << 6 => "Hardware",
        r if r == 6 << 6 => "Backup",
        r if r == 9 << 6 => "Enterprise",
        r if r == 11 << 6 => "Prelogin",
        r => return format!("0x{r:X}"),
    }
    .to_string()
}

fn unix_datetime(secs: i64) -> Option<String> {
    crate::dates::text(secs)
}
