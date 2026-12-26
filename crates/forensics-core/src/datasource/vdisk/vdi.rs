//! VDI (VirtualBox, header version 1.1 -- every image VirtualBox has
//! written since 2008): a text banner, the signature `0xBEDA107F` at 64,
//! then a little-endian header -- disk size, block size, a block map (one
//! `u32` per block: its index in the file, `0xFFFFFFFF` never written,
//! `0xFFFFFFFE` zeroed). Normal (dynamic) and fixed images read alone; a
//! differencing image (a snapshot) reads unwritten blocks from its parent.
//!
//! **A VDI doesn't record where its parent is** -- only its creation UUID
//! (`uuidLinkage`); VirtualBox finds it through its media registry. Here
//! the `.vdi` files beside the child and in the folder above (a VM's
//! `Snapshots/` sits in the folder of its base disk) are read for that
//! UUID.

use std::io;
use std::path::{Path, PathBuf};

use super::{
    guid_text, invalid, le32, le64, open_parent, read_table, unsupported, Format, Layout, Run,
    VirtualDisk,
};
use crate::datasource::file_source::FileDataSource;
use crate::datasource::DataSource;
use crate::error::ForensicsError;

pub(super) const SIGNATURE: u32 = 0xBEDA_107F;
const VERSION_1_1: u32 = 0x0001_0001;
const FIXED: u32 = 2;
const UNDO: u32 = 3;
const DIFF: u32 = 4;
const FREE: u32 = 0xFFFF_FFFF;
const ZERO: u32 = 0xFFFF_FFFE;
/// `.vdi` files read at most when looking for a parent.
const MAX_SCAN: usize = 4096;

struct Header {
    kind: u32,
    blocks_at: u64,
    data_at: u64,
    size: u64,
    block: u64,
    block_extra: u64,
    blocks: u64,
    uuid_create: [u8; 16],
    uuid_linkage: [u8; 16],
}

fn header(file: &FileDataSource) -> Result<Header, ForensicsError> {
    let b = read_table(file, 0, 512)?;
    if le32(&b, 64) != SIGNATURE {
        return Err(invalid("not a VDI image").into());
    }
    let version = le32(&b, 68);
    if version != VERSION_1_1 {
        return Err(unsupported(format!(
            "VDI version {}.{} non prise en charge",
            version >> 16,
            version & 0xFFFF
        )));
    }
    let id = |at: usize| -> [u8; 16] { b[at..at + 16].try_into().unwrap_or([0; 16]) };
    Ok(Header {
        kind: le32(&b, 76),
        blocks_at: le32(&b, 340) as u64,
        data_at: le32(&b, 344) as u64,
        size: le64(&b, 368),
        block: le32(&b, 376) as u64,
        block_extra: le32(&b, 380) as u64,
        blocks: le32(&b, 384) as u64,
        uuid_create: id(392),
        uuid_linkage: id(424),
    })
}

pub(super) fn open(path: &Path, depth: usize) -> Result<VirtualDisk, ForensicsError> {
    let file = FileDataSource::open(path)?;
    let h = header(&file)?;
    if h.block < 512 || h.block > 1 << 30 || h.blocks < h.size.div_ceil(h.block) {
        return Err(invalid(format!(
            "VDI geometry (block {}, {} blocks)",
            h.block, h.blocks
        ))
        .into());
    }
    let map: Vec<u32> = read_table(&file, h.blocks_at, h.size.div_ceil(h.block) * 4)?
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let differencing = matches!(h.kind, UNDO | DIFF);
    let mut details = vec![
        ("format", "VDI".to_string()),
        (
            "type",
            match h.kind {
                FIXED => "fixe",
                UNDO | DIFF => "différenciation",
                _ => "dynamique",
            }
            .into(),
        ),
        ("uuid", guid_text(&h.uuid_create)),
    ];
    let parent = if differencing {
        details.push(("parent_uuid", guid_text(&h.uuid_linkage)));
        let candidates = parent_candidates(path, &h.uuid_linkage)?;
        Some(open_parent(&candidates, Some(&h.uuid_linkage), |p| {
            super::open_format(p, Format::Vdi, depth + 1)
        })?)
    } else {
        None
    };
    Ok(VirtualDisk::new(
        path,
        Format::Vdi,
        h.size,
        Box::new(VdiLayout {
            files: vec![file],
            map,
            block: h.block,
            stride: h.block + h.block_extra,
            data_at: h.data_at + h.block_extra,
            differencing,
        }),
        parent,
        Some(h.uuid_create.to_vec()),
        details,
    ))
}

/// The `.vdi` files near `child` whose creation UUID is `linkage`.
fn parent_candidates(child: &Path, linkage: &[u8; 16]) -> Result<Vec<PathBuf>, ForensicsError> {
    let dir = child.parent().unwrap_or(Path::new("."));
    let mut dirs = vec![dir.to_path_buf()];
    if let Some(up) = dir.parent() {
        dirs.push(up.to_path_buf());
        dirs.push(up.join("Snapshots"));
    }
    let mut out = Vec::new();
    let mut scanned = 0;
    for d in dirs {
        let Ok(entries) = super::super::vfs::read_dir(&d) else {
            continue;
        };
        for p in entries {
            let is_vdi = p.extension().is_some_and(|e| e.eq_ignore_ascii_case("vdi"));
            if !is_vdi || p == child || out.contains(&p) {
                continue;
            }
            scanned += 1;
            if scanned > MAX_SCAN {
                break;
            }
            let matches = FileDataSource::open(&p)
                .ok()
                .and_then(|f| header(&f).ok())
                .is_some_and(|h| &h.uuid_create == linkage);
            if matches {
                out.push(p);
            }
        }
    }
    if out.is_empty() {
        return Err(unsupported(format!(
            "disque parent VDI {} introuvable à côté de l'image ni dans le dossier au-dessus",
            guid_text(linkage)
        )));
    }
    Ok(out)
}

struct VdiLayout {
    files: Vec<FileDataSource>,
    map: Vec<u32>,
    block: u64,
    stride: u64,
    data_at: u64,
    differencing: bool,
}

impl Layout for VdiLayout {
    fn locate(&self, offset: u64) -> io::Result<(Run, u64)> {
        let index = offset / self.block;
        let within = offset % self.block;
        let rest = self.block - within;
        match self.map.get(index as usize).copied() {
            None => Err(invalid("offset beyond the VDI block map")),
            Some(FREE) if self.differencing => Ok((Run::Parent, rest)),
            Some(FREE) | Some(ZERO) => Ok((Run::Zero, rest)),
            Some(n) => Ok((
                Run::File {
                    file: 0,
                    offset: self.data_at + n as u64 * self.stride + within,
                },
                rest,
            )),
        }
    }
    fn file(&self, index: usize) -> Option<&dyn DataSource> {
        self.files.get(index).map(|f| f as &dyn DataSource)
    }
}
