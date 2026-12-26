//! QCOW2 (QEMU/KVM, Proxmox, libvirt -- QEMU's `docs/interop/qcow2.txt`),
//! versions 2 and 3: a big-endian header, a two-level table (L1 -> L2 ->
//! cluster) mapping guest clusters to host clusters, which may be
//! compressed (deflate, or zstd when the header says so) or recorded as
//! zeros (v3). An unallocated cluster reads from the **backing file**
//! (named in the header, relative to the image; of any format, raw
//! included), else zeros.
//!
//! The current state is read, and each **internal snapshot** (`qemu-img
//! snapshot`, libvirt/Proxmox snapshots of a QCOW2 disk) is a state of its
//! own: its own L1 table (and size) in the snapshot table
//! ([`internal_snapshots`], [`open_snapshot`]). Refused by name: encryption (AES or LUKS), an external
//! data file, extended L2 entries (subclusters), unknown incompatible
//! features.

use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;

use super::{
    be32, be64, detect, invalid, open_any, parent_candidates, read_exact_at, read_table,
    read_up_to, unsupported, Format, Layout, Lru, Run, VirtualDisk,
};
use crate::datasource::file_source::FileDataSource;
use crate::datasource::DataSource;
use crate::error::ForensicsError;

const OFFSET_MASK: u64 = 0x00FF_FFFF_FFFF_FE00;
const COMPRESSED: u64 = 1 << 62;
const ZERO_FLAG: u64 = 1;
const DIRTY: u64 = 1;
const CORRUPT: u64 = 1 << 1;
const EXTERNAL_DATA: u64 = 1 << 2;
const COMPRESSION_TYPE: u64 = 1 << 3;
const EXTENDED_L2: u64 = 1 << 4;

pub(super) fn open(path: &Path, depth: usize) -> Result<VirtualDisk, ForensicsError> {
    open_with(path, depth, None)
}

/// The disk as internal snapshot `id` left it.
pub(super) fn open_snapshot(path: &Path, id: &str) -> Result<VirtualDisk, ForensicsError> {
    open_with(path, 0, Some(id))
}

fn open_with(
    path: &Path,
    depth: usize,
    snapshot: Option<&str>,
) -> Result<VirtualDisk, ForensicsError> {
    let file = FileDataSource::open(path)?;
    let h = read_table(&file, 0, 112.min(file.len()))?;
    if h.len() < 72 || !h.starts_with(b"QFI\xfb") {
        return Err(invalid("not a QCOW2 image").into());
    }
    let version = be32(&h, 4);
    if !(version == 2 || version == 3) {
        return Err(unsupported(format!(
            "QCOW version {version} non prise en charge"
        )));
    }
    let backing_at = be64(&h, 8);
    let backing_len = be32(&h, 16) as u64;
    let cluster_bits = be32(&h, 20);
    let mut size = be64(&h, 24);
    let crypt = be32(&h, 32);
    let mut l1_entries = be32(&h, 36) as u64;
    let mut l1_at = be64(&h, 40);
    if let Some(id) = snapshot {
        let snap = snapshot_table(&file, &h, size)?
            .into_iter()
            .find(|s| s.id == id)
            .ok_or_else(|| unsupported(format!("snapshot QCOW2 « {id} » introuvable")))?;
        l1_at = snap.l1_at;
        l1_entries = snap.l1_entries;
        size = snap.size;
    }
    if crypt != 0 {
        return Err(unsupported("QCOW2 chiffré non pris en charge"));
    }
    if !(9..=21).contains(&cluster_bits) {
        return Err(invalid(format!("QCOW2 cluster bits {cluster_bits}")).into());
    }
    let mut details = vec![("format", format!("QCOW2 v{version}"))];
    let mut zstd = false;
    if version == 3 && h.len() >= 104 {
        let incompatible = be64(&h, 72);
        if incompatible & EXTERNAL_DATA != 0 {
            return Err(unsupported(
                "QCOW2 à fichier de données externe non pris en charge",
            ));
        }
        if incompatible & EXTENDED_L2 != 0 {
            return Err(unsupported(
                "QCOW2 à sous-clusters (extended L2) non pris en charge",
            ));
        }
        let known = DIRTY | CORRUPT | COMPRESSION_TYPE;
        if incompatible & !known != 0 {
            return Err(unsupported(format!(
                "QCOW2 : fonctionnalités incompatibles inconnues ({incompatible:#x})"
            )));
        }
        if incompatible & DIRTY != 0 {
            details.push(("state", "fermé sans être synchronisé (dirty)".into()));
        }
        if incompatible & CORRUPT != 0 {
            details.push(("state", "marqué corrompu par QEMU".into()));
        }
        let header_len = be32(&h, 100) as usize;
        if incompatible & COMPRESSION_TYPE != 0 && header_len > 104 && h.len() > 104 {
            match h[104] {
                0 => {}
                1 => zstd = true,
                other => {
                    return Err(unsupported(format!(
                        "QCOW2 : compression de type {other} non prise en charge"
                    )))
                }
            }
        }
    }
    let cluster = 1u64 << cluster_bits;
    let per_l2 = cluster / 8;
    if l1_entries < size.div_ceil(cluster * per_l2) {
        return Err(invalid("QCOW2 L1 table smaller than the disk").into());
    }
    let l1: Vec<u64> = read_table(&file, l1_at, size.div_ceil(cluster * per_l2) * 8)?
        .chunks_exact(8)
        .map(|c| u64::from_be_bytes(c.try_into().unwrap_or([0; 8])))
        .collect();
    let backing: Option<Arc<dyn DataSource>> = if backing_at != 0 && backing_len > 0 {
        let name = read_table(&file, backing_at, backing_len.min(1023))?;
        let name = String::from_utf8_lossy(&name).into_owned();
        if name.contains("://") || name.starts_with("json:") {
            return Err(unsupported(format!(
                "fichier de base QCOW2 non local : {name}"
            )));
        }
        details.push(("backing", name.clone()));
        // QCOW2 records no identity of its backing file to check it by:
        // one that is a disk image is taken where it is found, a plain file
        // (a raw backing) only beside the child -- never a file of the
        // examiner's machine that a crafted path names.
        let here = path.parent();
        let candidates = parent_candidates(path, std::slice::from_ref(&name));
        let found = candidates
            .iter()
            .filter(|p| super::super::vfs::is_file(p))
            .find(|p| matches!(detect(p), Ok(Some(_))) || p.parent() == here)
            .ok_or_else(|| unsupported(format!("fichier de base QCOW2 introuvable : {name}")))?;
        Some(open_any(found, depth + 1)?)
    } else {
        None
    };
    details.push(("cluster_size", cluster.to_string()));
    if let Some(id) = snapshot {
        details.push(("snapshot", id.to_string()));
    }
    Ok(VirtualDisk::new(
        path,
        Format::Qcow2,
        size,
        Box::new(Qcow2Layout {
            files: vec![file],
            l1,
            cluster_bits,
            has_backing: backing.is_some(),
            zstd,
            tables: Lru::new(64),
            clusters: Lru::new(64),
        }),
        backing,
        None,
        details,
    ))
}

/// One internal snapshot: its id, name, date (UTC), the disk's size then
/// and where its L1 table is.
pub(super) struct InternalSnapshot {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) date: Option<String>,
    pub(super) size: u64,
    l1_at: u64,
    l1_entries: u64,
}

/// The internal snapshots of the QCOW2 image at `path`.
pub(super) fn internal_snapshots(path: &Path) -> Result<Vec<InternalSnapshot>, ForensicsError> {
    let file = FileDataSource::open(path)?;
    let h = read_table(&file, 0, 112.min(file.len()))?;
    if h.len() < 72 || !h.starts_with(b"QFI\xfb") {
        return Err(invalid("not a QCOW2 image").into());
    }
    snapshot_table(&file, &h, be64(&h, 24))
}

/// The snapshot table (`nb_snapshots` entries at `snapshots_offset`, each
/// 8-byte aligned): L1 offset and size, id and name, date, and -- in an
/// extra data of 16 bytes or more -- the disk's size at the time.
fn snapshot_table(
    file: &FileDataSource,
    h: &[u8],
    current_size: u64,
) -> Result<Vec<InternalSnapshot>, ForensicsError> {
    let count = be32(h, 60) as u64;
    let at = be64(h, 64);
    if count == 0 || at == 0 {
        return Ok(Vec::new());
    }
    if count > 65536 {
        return Err(invalid(format!("QCOW2 snapshot count {count}")).into());
    }
    // Each entry is at most 40 + 64 KiB + two 64 KiB strings.
    let table = read_table(
        file,
        at,
        (count * (40 + 3 * 65536)).min(file.len() - at.min(file.len())),
    )?;
    let mut out = Vec::new();
    let mut p = 0usize;
    for _ in 0..count {
        if p + 40 > table.len() {
            break;
        }
        let e = &table[p..];
        let id_len = u16::from_be_bytes([e[12], e[13]]) as usize;
        let name_len = u16::from_be_bytes([e[14], e[15]]) as usize;
        let extra_len = be32(e, 36) as usize;
        let end = 40 + extra_len + id_len + name_len;
        if end > e.len() {
            break;
        }
        let extra = &e[40..40 + extra_len];
        let size = if extra.len() >= 16 {
            be64(extra, 8)
        } else {
            current_size
        };
        let text =
            |from: usize, len: usize| String::from_utf8_lossy(&e[from..from + len]).into_owned();
        let secs = be32(e, 16) as i64;
        out.push(InternalSnapshot {
            id: text(40 + extra_len, id_len),
            name: text(40 + extra_len + id_len, name_len),
            date: crate::dates::text(secs).filter(|_| secs > 0),
            size,
            l1_at: be64(e, 0),
            l1_entries: be32(e, 8) as u64,
        });
        p += end.div_ceil(8) * 8;
    }
    Ok(out)
}

struct Qcow2Layout {
    files: Vec<FileDataSource>,
    l1: Vec<u64>,
    cluster_bits: u32,
    has_backing: bool,
    zstd: bool,
    tables: Lru<Vec<u64>>,
    clusters: Lru<Vec<u8>>,
}

impl Qcow2Layout {
    fn cluster(&self) -> u64 {
        1 << self.cluster_bits
    }

    /// A compressed cluster: its host offset and length are packed in the
    /// L2 entry (QEMU's "compressed clusters descriptor").
    fn inflate(&self, entry: u64) -> io::Result<Vec<u8>> {
        let x = 62 - (self.cluster_bits - 8);
        let host = entry & ((1u64 << x) - 1);
        let sectors = (entry >> x) & ((1u64 << (self.cluster_bits - 8)) - 1);
        let len = (sectors + 1) * 512 - (host & 511);
        let file = &self.files[0];
        // The last compressed cluster may end before its sectors do.
        let len = len.min(file.len().saturating_sub(host));
        let mut packed = vec![0u8; len as usize];
        let got = read_up_to(file, host, &mut packed)?;
        packed.truncate(got);
        let cluster = self.cluster();
        let mut out = Vec::with_capacity(cluster as usize);
        if self.zstd {
            ruzstd::decoding::StreamingDecoder::new(packed.as_slice())
                .map_err(io::Error::other)?
                .take(cluster)
                .read_to_end(&mut out)?;
        } else {
            flate2::read::DeflateDecoder::new(packed.as_slice())
                .take(cluster)
                .read_to_end(&mut out)?;
        }
        if out.len() as u64 != cluster {
            return Err(invalid("QCOW2 compressed cluster decodes short"));
        }
        Ok(out)
    }
}

impl Layout for Qcow2Layout {
    fn locate(&self, offset: u64) -> io::Result<(Run, u64)> {
        let cluster = self.cluster();
        let per_l2 = cluster / 8;
        let index = offset / cluster;
        let within = offset % cluster;
        let rest = cluster - within;
        let absent = if self.has_backing {
            Run::Parent
        } else {
            Run::Zero
        };
        let l2_at = self.l1.get((index / per_l2) as usize).copied().unwrap_or(0) & OFFSET_MASK;
        if l2_at == 0 {
            return Ok((absent, rest));
        }
        let table = self.tables.get(l2_at, || {
            let mut b = vec![0u8; cluster as usize];
            read_exact_at(&self.files[0], l2_at, &mut b)?;
            Ok(b.chunks_exact(8)
                .map(|c| u64::from_be_bytes(c.try_into().unwrap_or([0; 8])))
                .collect())
        })?;
        let entry = table[(index % per_l2) as usize];
        if entry & COMPRESSED != 0 {
            let data = self.clusters.get(entry, || self.inflate(entry))?;
            return Ok((Run::Bytes(data, within as usize), rest));
        }
        if entry & ZERO_FLAG != 0 {
            return Ok((Run::Zero, rest));
        }
        match entry & OFFSET_MASK {
            0 => Ok((absent, rest)),
            host => Ok((
                Run::File {
                    file: 0,
                    offset: host + within,
                },
                rest,
            )),
        }
    }
    fn file(&self, index: usize) -> Option<&dyn DataSource> {
        self.files.get(index).map(|f| f as &dyn DataSource)
    }
}
