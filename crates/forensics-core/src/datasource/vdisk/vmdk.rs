//! VMDK (VMware, "Virtual Disk Format 5.0"): a text **descriptor** -- in its
//! own small file, or embedded in a sparse file -- lists the disk's
//! **extents** in order, each `FLAT` (raw bytes in a file, from an offset),
//! `ZERO`, or `SPARSE` (a `KDMV` hosted sparse file: a grain directory of
//! grain tables of grains, allocated as written). One reader covers the
//! usual creation types: `monolithicSparse`, `monolithicFlat`,
//! `twoGbMaxExtentSparse`/`Flat` (2 GB pieces), ESXi's `vmfs` (`-flat`
//! file), and `streamOptimized` (OVA/OVF exports: deflate-compressed grains,
//! the grain directory at the end). A **snapshot** is a sparse disk whose
//! unwritten grains read from its parent (`parentFileNameHint`), checked by
//! its content id (`parentCID` = the parent's `CID`).
//!
//! Not read, refused by name: ESX's own sparse formats (`vmfsSparse`, the
//! `COWD` files, and `seSparse`) and raw device mappings (they point at a
//! device, not a file).

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::Path;

use super::{
    candidates_within, invalid, le32, le64, open_parent, parent_candidates, read_exact_at,
    read_table, unsupported, Format, Layout, Lru, Run, VirtualDisk,
};
use crate::datasource::file_source::FileDataSource;
use crate::datasource::DataSource;
use crate::error::ForensicsError;

/// The marker of a grain directory written at the end (stream-optimized).
const GD_AT_END: u64 = u64::MAX;
const FLAG_COMPRESSED: u32 = 1 << 16;
/// The largest descriptor read.
const MAX_DESCRIPTOR: u64 = 1 << 20;

/// Whether `head` is the start of a text descriptor file.
pub(super) fn is_descriptor(head: &[u8]) -> bool {
    let text = String::from_utf8_lossy(head);
    let text = text.trim_start_matches('\u{feff}').trim_start();
    text.to_ascii_lowercase()
        .starts_with("# disk descriptorfile")
}

pub(super) fn open(path: &Path, depth: usize) -> Result<VirtualDisk, ForensicsError> {
    let file = FileDataSource::open(path)?;
    let mut head = [0u8; 512];
    let n = super::read_up_to(&file, 0, &mut head)?;
    let head = &head[..n];
    if head.starts_with(b"COWD") {
        return Err(unsupported("VMDK VMFS sparse (COWD) non pris en charge"));
    }
    let embedded = head.starts_with(b"KDMV");
    let text = if embedded {
        let header = SparseHeader::parse(head)?;
        let len = sectors(header.descriptor_size)?.min(MAX_DESCRIPTOR);
        let text = if len == 0 {
            Vec::new()
        } else {
            read_table(&file, sectors(header.descriptor_offset)?, len)?
        };
        // A piece of a split disk (`-s001.vmdk`...) has no descriptor, or
        // an empty area reserved for one (qemu): the disk is that piece.
        if Descriptor::parse(&String::from_utf8_lossy(&text))
            .extents
            .is_empty()
        {
            // A lone extent of a split disk: the disk is that extent.
            let files = vec![file];
            let sparse = Sparse::open(&files, 0, path)?;
            let size = sparse.capacity;
            return Ok(VirtualDisk::new(
                path,
                Format::Vmdk,
                size,
                Box::new(VmdkLayout {
                    files,
                    extents: vec![(0, size, Extent::Sparse(Box::new(sparse)))],
                    has_parent: false,
                }),
                None,
                None,
                vec![(
                    "format",
                    "VMDK (une partie d'un disque découpé : ouvrir son descripteur pour le disque entier)"
                        .into(),
                )],
            ));
        }
        text
    } else {
        read_table(&file, 0, file.len().min(MAX_DESCRIPTOR))?
    };
    let descriptor = Descriptor::parse(&String::from_utf8_lossy(&text));
    let create_type = descriptor
        .keys
        .get("createtype")
        .cloned()
        .unwrap_or_default();
    if matches!(
        create_type.to_ascii_lowercase().as_str(),
        "vmfssparse"
            | "sesparse"
            | "vmfsrdm"
            | "vmfsrawdevicemap"
            | "vmfspassthroughrawdevicemap"
            | "fulldevice"
            | "partitioneddevice"
    ) {
        return Err(unsupported(format!(
            "VMDK de type « {create_type} » non pris en charge"
        )));
    }

    let mut files: Vec<FileDataSource> = Vec::new();
    let mut extents = Vec::new();
    let mut start = 0u64;
    for e in &descriptor.extents {
        let len = sectors(e.sectors)?;
        let extent = match e.kind.as_str() {
            "ZERO" => Extent::Zero,
            "FLAT" | "VMFS" => {
                let index = open_extent_file(&mut files, path, &e.file)?;
                Extent::Flat {
                    file: index,
                    offset: sectors(e.offset)?,
                }
            }
            "SPARSE" => {
                // A monolithic sparse file names itself: still itself once
                // renamed (evidence often is).
                let index = if embedded && descriptor.extents.len() == 1 {
                    files.push(FileDataSource::open(path)?);
                    files.len() - 1
                } else {
                    open_extent_file(&mut files, path, &e.file)?
                };
                Extent::Sparse(Box::new(Sparse::open(&files, index, path)?))
            }
            other => {
                return Err(unsupported(format!(
                    "extent VMDK de type « {other} » non pris en charge"
                )))
            }
        };
        extents.push((start, len, extent));
        start = start
            .checked_add(len)
            .ok_or_else(|| invalid("VMDK: extents past 2^64"))?;
    }
    if extents.is_empty() {
        return Err(invalid("VMDK descriptor lists no extent").into());
    }
    let identity = descriptor
        .keys
        .get("cid")
        .and_then(|c| u32::from_str_radix(c, 16).ok())
        .map(|c| c.to_be_bytes().to_vec());
    let parent_cid = descriptor
        .keys
        .get("parentcid")
        .and_then(|c| u32::from_str_radix(c, 16).ok())
        .filter(|&c| c != 0xFFFF_FFFF);
    let mut details = vec![
        ("format", "VMDK".to_string()),
        ("type", create_type.clone()),
    ];
    let parent = match parent_cid {
        Some(cid) => {
            let hint = descriptor
                .keys
                .get("parentfilenamehint")
                .cloned()
                .unwrap_or_default();
            details.push(("parent_cid", format!("{cid:08x}")));
            Some(open_parent(
                &parent_candidates(path, &[hint]),
                Some(&cid.to_be_bytes()),
                |p| super::open_format(p, Format::Vmdk, depth + 1),
            )?)
        }
        None => None,
    };
    Ok(VirtualDisk::new(
        path,
        Format::Vmdk,
        start,
        Box::new(VmdkLayout {
            files,
            extents,
            has_parent: parent.is_some(),
        }),
        parent,
        identity,
        details,
    ))
}

/// `n` sectors in bytes: a count read from the disk that would overflow is an
/// error, never a wrapped size (or, with overflow checks, a panic).
fn sectors(n: u64) -> Result<u64, ForensicsError> {
    n.checked_mul(512)
        .ok_or_else(|| invalid(format!("VMDK: {n} sectors")).into())
}

/// Opens an extent's file (named relative to the descriptor), once.
fn open_extent_file(
    files: &mut Vec<FileDataSource>,
    descriptor: &Path,
    name: &str,
) -> Result<usize, ForensicsError> {
    let candidates = candidates_within(descriptor, &[name.to_string()], false);
    let found = candidates
        .iter()
        .find(|p| super::super::vfs::is_file(p))
        .ok_or_else(|| unsupported(format!("extent VMDK introuvable : {name}")))?;
    if let Some(i) = files
        .iter()
        .position(|f| f.metadata().origin_path.as_deref() == Some(found.as_path()))
    {
        return Ok(i);
    }
    files.push(FileDataSource::open(found)?);
    Ok(files.len() - 1)
}

/// A descriptor's `key = value` lines (keys lowercased) and extents.
struct Descriptor {
    keys: BTreeMap<String, String>,
    extents: Vec<ExtentLine>,
}

struct ExtentLine {
    sectors: u64,
    kind: String,
    file: String,
    offset: u64,
}

impl Descriptor {
    fn parse(text: &str) -> Descriptor {
        let mut keys = BTreeMap::new();
        let mut extents = Vec::new();
        for line in text.lines() {
            let line = line.trim().trim_end_matches('\0');
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let first = line.split_whitespace().next().unwrap_or("");
            if matches!(first, "RW" | "RDONLY" | "NOACCESS") {
                // ACCESS SECTORS TYPE ["FILE" [OFFSET]]
                let (before, quoted, after) = match (line.find('"'), line.rfind('"')) {
                    (Some(a), Some(b)) if b > a => (&line[..a], &line[a + 1..b], &line[b + 1..]),
                    _ => (line, "", ""),
                };
                let words: Vec<&str> = before.split_whitespace().collect();
                if words.len() >= 3 {
                    extents.push(ExtentLine {
                        sectors: words[1].parse().unwrap_or(0),
                        kind: words[2].to_ascii_uppercase(),
                        file: quoted.to_string(),
                        offset: after.trim().parse().unwrap_or(0),
                    });
                }
            } else if let Some((k, v)) = line.split_once('=') {
                keys.insert(
                    k.trim().to_ascii_lowercase(),
                    v.trim().trim_matches('"').to_string(),
                );
            }
        }
        Descriptor { keys, extents }
    }
}

enum Extent {
    Flat { file: usize, offset: u64 },
    Zero,
    Sparse(Box<Sparse>),
}

struct SparseHeader {
    flags: u32,
    capacity: u64,
    grain_sectors: u64,
    descriptor_offset: u64,
    descriptor_size: u64,
    gtes_per_gt: u64,
    gd_offset: u64,
}

impl SparseHeader {
    fn parse(b: &[u8]) -> io::Result<SparseHeader> {
        if b.len() < 80 || !b.starts_with(b"KDMV") {
            return Err(invalid("VMDK sparse header not found"));
        }
        Ok(SparseHeader {
            flags: le32(b, 8),
            capacity: le64(b, 12),
            grain_sectors: le64(b, 20),
            descriptor_offset: le64(b, 28),
            descriptor_size: le64(b, 36),
            gtes_per_gt: le32(b, 44) as u64,
            gd_offset: le64(b, 56),
        })
    }
}

/// A hosted sparse extent: grain directory -> grain tables -> grains.
struct Sparse {
    file: usize,
    capacity: u64,
    grain: u64,
    gtes_per_gt: u64,
    directory: Vec<u32>,
    compressed: bool,
    tables: Lru<Vec<u32>>,
    grains: Lru<Vec<u8>>,
}

impl Sparse {
    fn open(files: &[FileDataSource], index: usize, path: &Path) -> Result<Sparse, ForensicsError> {
        let file = &files[index];
        let mut b = [0u8; 512];
        read_exact_at(file, 0, &mut b)?;
        let mut header = SparseHeader::parse(&b)?;
        if header.gd_offset == GD_AT_END {
            // Stream-optimized: the real header is the footer, 1 KiB from
            // the end (before the end-of-stream marker).
            let len = file.len();
            if len < 1536 {
                return Err(invalid("VMDK footer missing").into());
            }
            read_exact_at(file, len - 1024, &mut b)?;
            header = SparseHeader::parse(&b)?;
        }
        let grain = sectors(header.grain_sectors)?;
        if !(4096..=(1 << 30)).contains(&grain)
            || !header.grain_sectors.is_power_of_two()
            || header.gtes_per_gt == 0
            || header.gtes_per_gt > 1 << 16
            || header.gd_offset == GD_AT_END
        {
            return Err(invalid(format!(
                "VMDK sparse geometry ({}: grain {grain})",
                path.display()
            ))
            .into());
        }
        let capacity = sectors(header.capacity)?;
        let tables = capacity.div_ceil(grain * header.gtes_per_gt);
        let directory = read_table(file, sectors(header.gd_offset)?, tables.saturating_mul(4))?
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        Ok(Sparse {
            file: index,
            capacity,
            grain,
            gtes_per_gt: header.gtes_per_gt,
            directory,
            compressed: header.flags & FLAG_COMPRESSED != 0,
            tables: Lru::new(256),
            grains: Lru::new(64),
        })
    }

    /// What backs `offset` within the extent (`absent`: an unwritten grain).
    fn locate(&self, file: &dyn DataSource, offset: u64, absent: Run) -> io::Result<(Run, u64)> {
        let grain = offset / self.grain;
        let within = offset % self.grain;
        let rest = self.grain - within;
        let table = (grain / self.gtes_per_gt) as usize;
        let sector = match self.directory.get(table) {
            None | Some(0) => return Ok((absent, rest)),
            Some(&s) => s as u64,
        };
        let gt = self.tables.get(sector, || {
            Ok(read_table(file, sector * 512, self.gtes_per_gt * 4)?
                .chunks_exact(4)
                .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect())
        })?;
        match gt
            .get((grain % self.gtes_per_gt) as usize)
            .copied()
            .unwrap_or(0)
        {
            0 => Ok((absent, rest)),
            // Sector 1 is the header's: 1 can only mean "zeroed grain".
            1 => Ok((Run::Zero, rest)),
            s if self.compressed => {
                let data = self.grains.get(s as u64, || self.inflate(file, s as u64))?;
                Ok((Run::Bytes(data, within as usize), rest))
            }
            s => Ok((
                Run::File {
                    file: self.file,
                    offset: s as u64 * 512 + within,
                },
                rest,
            )),
        }
    }

    /// A compressed grain: its LBA (8), size (4), then zlib data.
    fn inflate(&self, file: &dyn DataSource, sector: u64) -> io::Result<Vec<u8>> {
        let mut head = [0u8; 12];
        read_exact_at(file, sector * 512, &mut head)?;
        let size = le32(&head, 8) as u64;
        if size == 0 || size > self.grain * 2 + 4096 {
            return Err(invalid(format!("VMDK compressed grain of {size} bytes")));
        }
        let packed = read_table(file, sector * 512 + 12, size)?;
        let mut out = Vec::with_capacity(self.grain as usize);
        flate2::read::ZlibDecoder::new(packed.as_slice())
            .take(self.grain)
            .read_to_end(&mut out)?;
        out.resize(self.grain as usize, 0);
        Ok(out)
    }
}

struct VmdkLayout {
    files: Vec<FileDataSource>,
    /// `(start, length, extent)`, in order.
    extents: Vec<(u64, u64, Extent)>,
    has_parent: bool,
}

impl Layout for VmdkLayout {
    fn locate(&self, offset: u64) -> io::Result<(Run, u64)> {
        let i = self
            .extents
            .partition_point(|(start, _, _)| *start <= offset);
        let (start, len, extent) = self
            .extents
            .get(i.wrapping_sub(1))
            .ok_or_else(|| invalid("offset beyond the VMDK extents"))?;
        let within = offset - start;
        let rest = len - within;
        let absent = if self.has_parent {
            Run::Parent
        } else {
            Run::Zero
        };
        match extent {
            Extent::Zero => Ok((Run::Zero, rest)),
            Extent::Flat { file, offset: base } => Ok((
                Run::File {
                    file: *file,
                    offset: base + within,
                },
                rest,
            )),
            Extent::Sparse(sparse) => {
                if within >= sparse.capacity {
                    return Ok((Run::Zero, rest));
                }
                let (run, n) = sparse.locate(&self.files[sparse.file], within, absent)?;
                Ok((run, n.min(rest)))
            }
        }
    }
    fn file(&self, index: usize) -> Option<&dyn DataSource> {
        self.files.get(index).map(|f| f as &dyn DataSource)
    }
}
