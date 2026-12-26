//! The central abstraction of the whole architecture (cahier des charges
//! §25): every backend — a local file (Phase 1), later a physical device, a
//! RAW/E01 image, a VMDK, or a decrypted BitLocker/LUKS volume — exposes the
//! same read-only, random-access byte-range interface. Upstream consumers
//! (hex viewer, search, hashing, and later partition/filesystem parsers)
//! depend only on this trait, never on a concrete backend, so adding a new
//! source type never requires changing them.

pub mod counting;
pub mod device;
pub mod device_enum;
pub mod dmg_image;
pub mod encrypted_dmg;
pub mod ewf_image;
pub mod file_source;
pub mod memory;
pub mod partition_view;
pub mod provider;
pub mod raw_image;
pub mod reader;
mod sparse_image;
pub mod vdisk;
pub mod vfs;

use std::collections::BTreeMap;
use std::io;
use std::ops::Range;
use std::path::PathBuf;
use std::time::SystemTime;

pub type SourceId = u64;

/// Contract: implementations MUST NOT mutate the source (backing resources
/// are opened in OS-level read-only mode — see `file_source::open_readonly`)
/// and MUST be `Send + Sync` so a single `Arc<dyn DataSource>` can be shared
/// between UI-triggered reads and background jobs without reopening.
///
/// Deliberately has no write method: nothing built against this trait can
/// ever write through it, by construction. A future writer (image
/// acquisition, export) is a separate, differently named trait that writes
/// to a destination the user chose — never to the analyzed source.
pub trait DataSource: Send + Sync + std::any::Any {
    fn len(&self) -> u64;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Positioned read (no shared cursor/seek), safe to call concurrently
    /// from multiple threads on one shared instance. Short reads are only
    /// valid at end-of-source; an unreadable region (e.g. a bad sector) must
    /// surface as `Err`, not a silent short read, so callers can render an
    /// "unreadable region" instead of mistaking it for EOF (spec §21).
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize>;

    fn read_range(&self, range: Range<u64>) -> io::Result<Vec<u8>> {
        // Clamped to the source's own end before allocating: ranges are
        // routinely computed from on-disk (untrusted) sizes, and a bogus one
        // must yield a short read, never a multi-GB allocation (an abort).
        let end = range.end.min(self.len());
        let len = end.saturating_sub(range.start) as usize;
        let mut buf = vec![0u8; len];
        let mut filled = 0usize;
        while filled < len {
            let n = self.read_at(range.start + filled as u64, &mut buf[filled..])?;
            if n == 0 {
                buf.truncate(filled);
                break;
            }
            filled += n;
        }
        Ok(buf)
    }

    fn metadata(&self) -> &SourceMetadata;

    /// Whether a read before the last one costs decoding again from the start
    /// (a decompressed stream): what a reader that seeks back and forth -- an
    /// archive opened inside an archive -- must not be handed as is
    /// (`filesystem::archive::random_access`).
    fn sequential(&self) -> bool {
        false
    }

    /// Bytes of this source that its container declares but does not hold: a
    /// partition of an image whose acquisition stopped before the partition's
    /// end. Reads there come back empty. `0` for everything else.
    fn missing_bytes(&self) -> u64 {
        0
    }

    /// Overridden by future block-device backends to report the true sector
    /// size; a plain file has no natural block size.
    fn block_size_hint(&self) -> u32 {
        4096
    }

    /// Where this source's bytes are stored in the volume it was opened
    /// from, in order: `(offset in the volume, length)`, a sparse gap as
    /// `filesystem::RUN_HOLE` (nothing stored behind it). `None` when that
    /// is not a plain list of ranges -- inline data, an image, a decoded
    /// stream. Compressed content gives the ranges of its stored bytes.
    /// What a raw search's hit is matched to its file with (`search::owners`).
    fn extents(&self) -> Option<Vec<(u64, u64)>> {
        None
    }
}

/// The OS device a source reads (`/dev/disk4`, `\\.\PhysicalDrive1`),
/// through any partition view over it; `None` for an image file. A device is
/// live: what it holds may change between two sessions.
// ponytail: partition views only; a volume decrypted or reassembled over a
// device (BitLocker, APFS, LVM) is not followed down to it.
pub fn device_path(source: &std::sync::Arc<dyn DataSource>) -> Option<String> {
    let mut current = source.clone();
    for _ in 0..8 {
        if let Some(view) = downcast_source::<partition_view::PartitionViewSource>(current.as_ref())
        {
            current = view.parent().clone();
            continue;
        }
        let meta = current.metadata();
        return match meta.backend_kind {
            BackendKind::PhysicalDevice => meta
                .origin_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            _ => None,
        };
    }
    None
}

/// Downcasts a type-erased `&dyn DataSource` to a concrete backend --
/// used by `filesystem::apfs::ApfsParser::mount` to recover
/// `apfs::ApfsVolumeSource` (its `container_offset`/`volume_uuid`/parent
/// source, none of which the trait itself exposes) from the plain
/// `Arc<dyn DataSource>` it's handed. A free function, not a trait method:
/// `Any` is a supertrait above (trait-upcasting coercion, stable since Rust
/// 1.86), so this needs no per-implementor code at all -- not even a
/// default method body, unlike an `as_any`-style helper would.
pub fn downcast_source<T: DataSource>(source: &dyn DataSource) -> Option<&T> {
    (source as &dyn std::any::Any).downcast_ref::<T>()
}

#[derive(Debug, Clone)]
pub struct SourceMetadata {
    pub display_name: String,
    pub backend_kind: BackendKind,
    pub origin_path: Option<PathBuf>,
    pub size: u64,
    pub created: Option<SystemTime>,
    pub modified: Option<SystemTime>,
    pub accessed: Option<SystemTime>,
    pub readonly_verified: bool,
    pub platform_attributes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind {
    LocalFile,
    PhysicalDevice,
    RawImage,
    /// Expert Witness Format (§5.3's other priority image format alongside
    /// RAW/DD) — `datasource::ewf_image`.
    E01Image,
    /// Apple Disk Image / UDIF (§5.3, read-only) — `datasource::dmg_image`.
    DmgImage,
    /// A byte-range view into an already-open parent source — a partition
    /// inside a disk image, shown as a child in the Sources tree
    /// (`datasource::partition_view`). Never itself an `OpenHint` target:
    /// only ever constructed by wrapping an already-open `DataSource`.
    PartitionView,
    /// An APFS volume enumerated inside a container partition
    /// (`crate::apfs`). Unlike a plain byte-range source, its own `read_at`
    /// is deliberately non-functional (an APFS volume has no contiguous
    /// byte range of its own — space is shared across the container, and
    /// object/extent addresses need object-map/catalog resolution) — its
    /// `ApfsVolumeSource` exists only so `filesystem::apfs::ApfsParser` has
    /// something to `detect`/`mount` (via `downcast_source`), never to be
    /// read directly. Content is reached exclusively through the mounted
    /// `FileSystem`, same as any other volume.
    ApfsVolume,
    /// A VSS shadow copy reconstructed inside an NTFS partition
    /// (`crate::vss`). Unlike `ApfsVolume`, this **is** a full `DataSource`
    /// — a byte-for-byte NTFS volume at that point in time — so it mounts
    /// and browses exactly like any other volume, no filesystem-side
    /// special-casing needed.
    VssSnapshot,
    /// One local snapshot of an APFS volume (`crate::apfs::catalog`'s own
    /// snapshot metadata tree) -- e.g. the sealed `com.apple.os.update-...`
    /// snapshot every Big Sur+ system volume carries (the state macOS boots
    /// from), or a Data volume's own. Unlike `VssSnapshot`, this is **not** a full byte-level
    /// reconstruction: an APFS snapshot is a tree-level, copy-on-write view
    /// of the *same* container, so this shares `ApfsVolume`'s own
    /// non-functional `read_at` -- only `filesystem::apfs::ApfsParser::mount`
    /// (via `ApfsVolumeSource::snapshot_xid`) ever does anything with it.
    ApfsSnapshot,
    /// A Linux LVM logical volume resolved inside a physical volume
    /// (`crate::lvm`) — nested either under a partition typed `Linux LVM`
    /// or directly under the image/device itself when the PV has no
    /// partition table at all. Like `VssSnapshot`, this **is** a full
    /// `DataSource` (its segments resolved into real byte runs), not an
    /// informational row like `ApfsVolume`.
    Lv,
    /// A single file read out of a mounted filesystem (§8/§9,
    /// `crate::filesystem`) — its bytes reassembled from the file's
    /// cluster/block run-list over the volume's own `DataSource`. A
    /// transient runtime source in this first Phase-5 slice: not tracked
    /// in the case DB (no `file_ref` row yet), so it has no durable
    /// `source_row_id`.
    FsFile,
    /// A BitLocker volume unlocked via `crate::crypto::bitlocker`. Like
    /// `VssSnapshot`/`Lv`, this **is** a full `DataSource` -- sector
    /// decryption happens transparently in `read_at`, so the filesystem
    /// mounted on top (almost always NTFS) needs no special-casing at all.
    BitLockerVolume,
    /// A LUKS volume unlocked via `crate::crypto::luks`: sectors are decrypted in `read_at`.
    LuksVolume,
    /// A partition of a PlayStation 4's disk unlocked via `crate::crypto::ps4`.
    Ps4Volume,
    /// Virtual machine disks (§5.4) -- `datasource::vdisk`: Virtual PC /
    /// Hyper-V VHD and VHDX, VMware VMDK, VirtualBox VDI, QEMU QCOW2.
    VhdImage,
    VhdxImage,
    VmdkImage,
    VdiImage,
    Qcow2Image,
    /// An AFF4 container (`vdisk::aff4`): a forensic image whose bytes are a
    /// map of compressed or stored chunks.
    Aff4Image,
    // Later phases: Luks.
}

impl BackendKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            BackendKind::LocalFile => "local_file",
            BackendKind::PhysicalDevice => "physical_device",
            BackendKind::RawImage => "raw_image",
            BackendKind::E01Image => "e01_image",
            BackendKind::DmgImage => "dmg_image",
            BackendKind::PartitionView => "partition",
            BackendKind::ApfsVolume => "apfs_volume",
            BackendKind::VssSnapshot => "vss_snapshot",
            BackendKind::ApfsSnapshot => "apfs_snapshot",
            BackendKind::Lv => "lv",
            BackendKind::FsFile => "fs_file",
            BackendKind::BitLockerVolume => "bitlocker_volume",
            BackendKind::LuksVolume => "luks_volume",
            BackendKind::Ps4Volume => "ps4_volume",
            BackendKind::VhdImage => "vhd_image",
            BackendKind::VhdxImage => "vhdx_image",
            BackendKind::VmdkImage => "vmdk_image",
            BackendKind::Aff4Image => "aff4_image",
            BackendKind::VdiImage => "vdi_image",
            BackendKind::Qcow2Image => "qcow2_image",
        }
    }
}
