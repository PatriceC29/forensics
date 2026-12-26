//! Virtual machine disks (cahier des charges §5.4): VHD and VHDX
//! (Hyper-V, Virtual PC), VMDK (VMware), VDI (VirtualBox), QCOW2 (QEMU/KVM)
//! -- each read as the disk the virtual machine saw, through the same
//! `DataSource` as any image, so partitions, file systems and treatments
//! need nothing of their own. All hand-written from the formats'
//! published descriptions (Microsoft's VHD/MS-VHDX specifications, VMware's
//! Virtual Disk Format 5.0, QEMU's `qcow2.txt`, VirtualBox's `VDICore.h`
//! layout); `qemu-img` (GPL) is used only to make test images, never as a
//! source.
//!
//! **Recognized by content, never by name** ([`detect`]): a `.img` that is
//! really a QCOW2, or a fixed VHD renamed `.raw`, reads as what it is; a
//! file none of them recognizes is left to `RawImageProvider`.
//!
//! **One shape for every format** ([`VirtualDisk`]): a format only says,
//! for a virtual offset, where its bytes are ([`Layout::locate`] -> a
//! [`Run`]: a range of one of its files, zeros, the parent disk, or bytes it
//! decoded) and for how long; reading, the parent chain and bounds live
//! here once.
//!
//! **Differencing disks read through their parent chain** (VHD/VHDX
//! differencing, VMware snapshots, VirtualBox differencing images, QCOW2
//! backing files): the parent is looked for where the format records it
//! (relative path first -- an evidence folder is never at its original
//! location -- then the recorded absolute path, then by name beside the
//! child) and **checked against the identity the child recorded** (VHD
//! unique id, VHDX data-write GUID, VMDK CID, VDI creation UUID): a wrong
//! parent would silently give wrong data, so it is refused with what was
//! tried. Chains are capped ([`MAX_CHAIN`]).
//!
//! Every table read from the file is bounded by the disk's own size and
//! the file's length before anything is allocated (untrusted input).

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::file_source::FileDataSource;
use super::provider::{OpenHint, SourceProvider};
use super::{BackendKind, DataSource, SourceMetadata};
use crate::error::ForensicsError;

mod aff4;
mod qcow2;
mod snapshots;
mod vdi;
mod vhd;
mod vhdx;
mod vmdk;

pub use aff4::{
    open_stream as aff4_open_stream, recorded_hashes as aff4_recorded_hashes, RecordedHashes,
};
pub use snapshots::{open_snapshot, snapshots, DiskSnapshot, SnapshotKind};

#[cfg(test)]
mod tests;

/// Parent disks at most below a differencing one.
const MAX_CHAIN: usize = 32;
/// The largest table (allocation map, grain directory, L1...) read whole.
const MAX_TABLE: u64 = 512 << 20;

/// The formats this module reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Vhd,
    Vhdx,
    Vmdk,
    Vdi,
    Qcow2,
    /// An AFF4 container (a forensic image, not a virtual machine disk).
    Aff4,
}

impl Format {
    fn kind(self) -> BackendKind {
        match self {
            Format::Vhd => BackendKind::VhdImage,
            Format::Vhdx => BackendKind::VhdxImage,
            Format::Vmdk => BackendKind::VmdkImage,
            Format::Vdi => BackendKind::VdiImage,
            Format::Qcow2 => BackendKind::Qcow2Image,
            Format::Aff4 => BackendKind::Aff4Image,
        }
    }
}

/// Which format `path` holds, from its content.
pub fn detect(path: &Path) -> io::Result<Option<Format>> {
    let file = FileDataSource::open(path).map_err(io::Error::other)?;
    detect_source(&file)
}

/// [`detect`] for any source: a file read through a volume as well as a file
/// of the host.
pub fn detect_source(file: &dyn DataSource) -> io::Result<Option<Format>> {
    let len = file.len();
    let mut head = [0u8; 512];
    let n = read_up_to(file, 0, &mut head)?;
    let head = &head[..n];
    if head.starts_with(b"vhdxfile") {
        return Ok(Some(Format::Vhdx));
    }
    if head.starts_with(b"KDMV") || head.starts_with(b"COWD") || vmdk::is_descriptor(head) {
        return Ok(Some(Format::Vmdk));
    }
    if aff4::is_container(head) {
        return Ok(Some(Format::Aff4));
    }
    if head.starts_with(b"QFI\xfb") {
        return Ok(Some(Format::Qcow2));
    }
    if head.len() >= 68 && le32(head, 64) == vdi::SIGNATURE {
        return Ok(Some(Format::Vdi));
    }
    // A dynamic VHD carries a copy of its footer at the start; a fixed one
    // only at the end (512 bytes, or 511 in Virtual PC's oldest images).
    if head.starts_with(b"conectix") {
        return Ok(Some(Format::Vhd));
    }
    for tail in [512u64, 511] {
        if len >= tail + 512 {
            let mut cookie = [0u8; 8];
            if read_up_to(file, len - tail, &mut cookie)? == 8 && &cookie == b"conectix" {
                return Ok(Some(Format::Vhd));
            }
        }
    }
    Ok(None)
}

/// Opens `path` as the virtual disk it holds, or `None` when it's none.
pub fn open(path: &Path) -> Result<Option<VirtualDisk>, ForensicsError> {
    match detect(path)? {
        Some(format) => open_format(path, format, 0).map(Some),
        None => Ok(None),
    }
}

fn open_format(path: &Path, format: Format, depth: usize) -> Result<VirtualDisk, ForensicsError> {
    if depth > MAX_CHAIN {
        return Err(unsupported(format!(
            "chaîne de disques parents trop longue (plus de {MAX_CHAIN})"
        )));
    }
    match format {
        Format::Vhd => vhd::open(path, depth),
        Format::Vhdx => vhdx::open(path, depth),
        Format::Vmdk => vmdk::open(path, depth),
        Format::Vdi => vdi::open(path, depth),
        Format::Qcow2 => qcow2::open(path, depth),
        Format::Aff4 => aff4::open(path, depth),
    }
}

/// A backing file of any kind (QCOW2's may be raw): a virtual disk when
/// recognized, else the file's bytes.
fn open_any(path: &Path, depth: usize) -> Result<Arc<dyn DataSource>, ForensicsError> {
    Ok(match detect(path)? {
        Some(format) => Arc::new(open_format(path, format, depth)?),
        None => Arc::new(FileDataSource::open_with_kind(path, BackendKind::RawImage)?),
    })
}

/// Opens the first of `candidates` that exists, opens with `opener` and
/// carries the identity `expected` (when given) -- a parent disk. The
/// error says what was tried and why each failed.
fn open_parent(
    candidates: &[PathBuf],
    expected: Option<&[u8]>,
    opener: impl Fn(&Path) -> Result<VirtualDisk, ForensicsError>,
) -> Result<Arc<dyn DataSource>, ForensicsError> {
    let mut tried = Vec::new();
    for path in candidates {
        if !super::vfs::is_file(path) {
            continue;
        }
        match opener(path) {
            Ok(disk) => match expected {
                Some(id) if disk.identity.as_deref() != Some(id) => tried.push(format!(
                    "{} : identité différente de celle enregistrée",
                    path.display()
                )),
                _ => return Ok(Arc::new(disk)),
            },
            Err(e) => tried.push(format!("{} : {e}", path.display())),
        }
    }
    let looked: Vec<String> = candidates.iter().map(|p| p.display().to_string()).collect();
    Err(unsupported(if tried.is_empty() {
        format!(
            "disque parent introuvable (cherché : {})",
            looked.join(", ")
        )
    } else {
        format!("disque parent inutilisable ({})", tried.join(" ; "))
    }))
}

/// Where a parent recorded as `recorded` may be now, relative to the child
/// at `child`: the recorded path taken relative to the child's folder, then
/// its file name beside the child -- each once. Windows separators are
/// understood whatever the platform. Never the recorded path as is when it
/// is absolute or a network share (`C:\VMs\base.vhdx`, `\\server\share`): a
/// file of the examiner's machine, or a connection to another, is no part of
/// the evidence; a `..` stops at the root of the volume the child is in.
fn parent_candidates(child: &Path, recorded: &[String]) -> Vec<PathBuf> {
    candidates_within(child, recorded, true)
}

/// [`parent_candidates`]; `climb`: whether `..` may leave the child's folder
/// (a VMDK's extents never do: they are files of its own folder).
fn candidates_within(child: &Path, recorded: &[String], climb: bool) -> Vec<PathBuf> {
    let dir = child.parent().unwrap_or(Path::new("."));
    // The volume's root when the child is inside one (`/__forensics_volume__/<n>`).
    let floor: Option<PathBuf> = super::vfs::volume_root(child);
    let mut out: Vec<PathBuf> = Vec::new();
    let mut push = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    for r in recorded {
        let r = r.trim().trim_end_matches('\0');
        if r.is_empty() {
            continue;
        }
        let unified = r.replace('\\', "/");
        let unified = unified.strip_prefix("file://").unwrap_or(&unified);
        let parts: Vec<&str> = unified
            .split('/')
            .filter(|p| !p.is_empty() && *p != ".")
            .collect();
        let is_absolute = unified.starts_with('/') || r.as_bytes().get(1) == Some(&b':');
        if !is_absolute {
            let mut p = dir.to_path_buf();
            let mut inside = true;
            for part in &parts {
                if *part == ".." {
                    let at_floor = floor.as_deref().is_some_and(|f| p == f);
                    if !climb || at_floor || !p.pop() {
                        inside = false;
                        break;
                    }
                } else {
                    p.push(part);
                }
            }
            if inside {
                push(p);
            }
        }
        if let Some(name) = parts.last().filter(|n| **n != "..") {
            push(dir.join(name));
        }
    }
    out
}

/// Where the bytes at a virtual offset are.
pub(super) enum Run {
    /// In file number `file` of the layout, at `offset`.
    File { file: usize, offset: u64 },
    /// Zeros (never written, or recorded as zero).
    Zero,
    /// In the parent disk, at the same offset (zeros without one).
    Parent,
    /// Bytes the format decoded (a compressed cluster), from `start`.
    Bytes(Arc<Vec<u8>>, usize),
}

/// A format's map of its virtual disk.
pub(super) trait Layout: Send + Sync {
    /// What backs `offset` (below the disk's size), and for how many bytes
    /// from there on (at least one).
    fn locate(&self, offset: u64) -> io::Result<(Run, u64)>;
    /// File number `index`, as `Run::File` refers to it.
    fn file(&self, index: usize) -> Option<&dyn DataSource>;
}

/// A virtual machine disk, read as the disk its machine saw.
pub struct VirtualDisk {
    layout: Box<dyn Layout>,
    parent: Option<Arc<dyn DataSource>>,
    /// What a child disk records of this one to find it again (see the
    /// module's documentation).
    identity: Option<Vec<u8>>,
    metadata: SourceMetadata,
}

impl VirtualDisk {
    fn new(
        path: &Path,
        format: Format,
        size: u64,
        layout: Box<dyn Layout>,
        parent: Option<Arc<dyn DataSource>>,
        identity: Option<Vec<u8>>,
        details: Vec<(&str, String)>,
    ) -> VirtualDisk {
        let display_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string_lossy().into_owned());
        let mut platform_attributes: std::collections::BTreeMap<String, String> = details
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        if let Some(p) = &parent {
            let m = p.metadata();
            let shown = m
                .origin_path
                .as_ref()
                .map(|o| o.display().to_string())
                .unwrap_or_else(|| m.display_name.clone());
            platform_attributes.insert("parent".into(), shown);
        }
        VirtualDisk {
            layout,
            parent,
            identity,
            metadata: SourceMetadata {
                display_name,
                backend_kind: format.kind(),
                origin_path: Some(path.to_path_buf()),
                size,
                // The image file's own dates say nothing of the evidence
                // (same as E01/DMG).
                created: None,
                modified: None,
                accessed: None,
                readonly_verified: true,
                platform_attributes,
            },
        }
    }
}

impl DataSource for VirtualDisk {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let len = self.metadata.size;
        if offset >= len {
            return Ok(0);
        }
        let want = (len - offset).min(buf.len() as u64) as usize;
        let mut done = 0;
        while done < want {
            let pos = offset + done as u64;
            let (run, run_len) = self.layout.locate(pos)?;
            let n = (run_len.max(1)).min((want - done) as u64) as usize;
            let out = &mut buf[done..done + n];
            match run {
                Run::File { file, offset } => {
                    let source = self.layout.file(file).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "extent file out of range")
                    })?;
                    read_exact_at(source, offset, out)?;
                }
                Run::Zero => out.fill(0),
                Run::Parent => match &self.parent {
                    Some(parent) => {
                        let got = read_up_to(parent.as_ref(), pos, out)?;
                        out[got..].fill(0);
                    }
                    None => out.fill(0),
                },
                Run::Bytes(bytes, start) => {
                    let avail = bytes.len().saturating_sub(start).min(n);
                    out[..avail].copy_from_slice(&bytes[start..start + avail]);
                    out[avail..].fill(0);
                }
            }
            done += n;
        }
        Ok(done)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }
}

/// Claims any image whose content is a virtual disk; anything else is left
/// to the next provider (RAW/DD).
pub struct VirtualDiskProvider;

impl SourceProvider for VirtualDiskProvider {
    fn can_handle(&self, hint: &OpenHint) -> bool {
        matches!(hint, OpenHint::Image(_))
    }

    fn open(&self, hint: &OpenHint) -> Result<Box<dyn DataSource>, ForensicsError> {
        let OpenHint::Image(path) = hint else {
            return Err(unsupported("VirtualDiskProvider received a non-image hint"));
        };
        match open(path)? {
            Some(disk) => Ok(Box::new(disk)),
            None => Err(unsupported("not a virtual machine disk")),
        }
    }

    fn kind(&self) -> BackendKind {
        BackendKind::VhdImage
    }
}

// --- Shared helpers -----------------------------------------------------------

fn unsupported(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::Unsupported(msg.into())
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// As many bytes as there are at `offset`, up to `buf`'s length.
fn read_up_to(source: &dyn DataSource, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    let mut done = 0;
    while done < buf.len() {
        match source.read_at(offset + done as u64, &mut buf[done..])? {
            0 => break,
            n => done += n,
        }
    }
    Ok(done)
}

/// Exactly `buf`'s length at `offset`: a file that ends early is an error
/// (a truncated image), never silent zeros.
fn read_exact_at(source: &dyn DataSource, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    if read_up_to(source, offset, buf)? < buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("image file truncated (reading at {offset})"),
        ));
    }
    Ok(())
}

/// `len` bytes at `offset` of `file` into a new buffer, bounded first by
/// [`MAX_TABLE`] and the file's own length.
fn read_table(file: &dyn DataSource, offset: u64, len: u64) -> io::Result<Vec<u8>> {
    if len > MAX_TABLE || offset.checked_add(len).is_none_or(|end| end > file.len()) {
        return Err(invalid(format!(
            "table of {len} bytes at {offset} beyond the image file"
        )));
    }
    let mut buf = vec![0u8; len as usize];
    read_exact_at(file, offset, &mut buf)?;
    Ok(buf)
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap_or([0; 4]))
}
fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap_or([0; 8]))
}
fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().unwrap_or([0; 4]))
}
fn be64(b: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(b[at..at + 8].try_into().unwrap_or([0; 8]))
}

/// A GUID as text (`xxxxxxxx-xxxx-...`), mixed-endian as Windows stores it.
fn guid_text(b: &[u8]) -> String {
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{}",
        le32(b, 0),
        le16(b, 4),
        le16(b, 6),
        b[8],
        b[9],
        b[10..16]
            .iter()
            .map(|x| format!("{x:02X}"))
            .collect::<String>()
    )
}

/// A least-recently-used cache of decoded tables or clusters, by key. Loading
/// happens outside the lock (two readers may both load one entry: harmless).
/// A lookup is a hash, the eviction order a sorted map of use stamps: AFF4 sizes
/// it in thousands of chunks, where a scan of a list on every read cost more
/// than the decompression.
pub(super) struct Lru<V> {
    capacity: usize,
    inner: Mutex<LruInner<V>>,
}

struct LruInner<V> {
    /// Key -> (value, stamp of its last use).
    map: HashMap<u64, (Arc<V>, u64)>,
    /// Stamp -> key, oldest first.
    order: BTreeMap<u64, u64>,
    clock: u64,
}

impl<V> Lru<V> {
    pub(super) fn new(capacity: usize) -> Self {
        Lru {
            capacity: capacity.max(1),
            inner: Mutex::new(LruInner {
                map: HashMap::new(),
                order: BTreeMap::new(),
                clock: 0,
            }),
        }
    }

    pub(super) fn get(&self, key: u64, load: impl FnOnce() -> io::Result<V>) -> io::Result<Arc<V>> {
        {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            let inner = &mut *guard;
            if let Some((value, stamp)) = inner.map.get_mut(&key) {
                inner.order.remove(stamp);
                inner.clock += 1;
                *stamp = inner.clock;
                inner.order.insert(inner.clock, key);
                return Ok(Arc::clone(value));
            }
        }
        let value = Arc::new(load()?);
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let inner = &mut *guard;
        if let Some((loaded, _)) = inner.map.get(&key) {
            return Ok(Arc::clone(loaded));
        }
        while inner.map.len() >= self.capacity {
            let Some((_, oldest)) = inner.order.pop_first() else {
                break;
            };
            inner.map.remove(&oldest);
        }
        inner.clock += 1;
        inner.order.insert(inner.clock, key);
        inner.map.insert(key, (Arc::clone(&value), inner.clock));
        Ok(value)
    }
}

/// How many consecutive units from `first` (below `count`) share the bit
/// of `first` in `bitmap`, and that bit -- `msb_first`: VHD's order (bit 7
/// of byte 0 is unit 0), else VHDX's (bit 0).
fn bit_run(bitmap: &[u8], first: u64, count: u64, msb_first: bool) -> (bool, u64) {
    let bit = |i: u64| {
        let byte = bitmap.get((i / 8) as usize).copied().unwrap_or(0);
        let shift = if msb_first { 7 - (i % 8) } else { i % 8 };
        (byte >> shift) & 1 == 1
    };
    let value = bit(first);
    let mut end = first + 1;
    while end < count && bit(end) == value {
        end += 1;
    }
    (value, end - first)
}
