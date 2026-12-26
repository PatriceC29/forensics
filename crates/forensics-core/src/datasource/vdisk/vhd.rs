//! VHD (Virtual PC / Hyper-V, Microsoft's "Virtual Hard Disk Image Format
//! Specification" 1.0): a 512-byte big-endian footer at the end (`conectix`)
//! says the type -- **fixed** (the disk itself, then the footer), **dynamic**
//! (a `cxsparse` header, a block allocation table, blocks allocated as
//! written) or **differencing** (dynamic, unwritten sectors read from a
//! parent VHD). An allocated block starts with a sector bitmap (bit 7 of
//! byte 0 = its first sector): a clear bit is a sector never written --
//! zeros, or the parent's in a differencing disk.

use std::io;
use std::path::Path;

use super::{
    be32, be64, bit_run, guid_text, invalid, open_parent, parent_candidates, read_exact_at,
    read_table, read_up_to, Format, Layout, Lru, Run, VirtualDisk,
};
use crate::datasource::file_source::FileDataSource;
use crate::datasource::DataSource;
use crate::error::ForensicsError;

const FIXED: u32 = 2;
const DYNAMIC: u32 = 3;
const DIFFERENCING: u32 = 4;
const UNALLOCATED: u32 = 0xFFFF_FFFF;

pub(super) fn open(path: &Path, depth: usize) -> Result<VirtualDisk, ForensicsError> {
    let file = FileDataSource::open(path)?;
    let len = file.len();
    let footer = read_footer(&file)?;
    let disk_type = be32(&footer, 60);
    let size = be64(&footer, 48);
    let identity = footer[68..84].to_vec();
    let mut details = vec![("format", "VHD".to_string())];
    match disk_type {
        FIXED => {
            details.push(("type", "fixe".into()));
            if size > len {
                return Err(invalid("fixed VHD smaller than its disk").into());
            }
            Ok(VirtualDisk::new(
                path,
                Format::Vhd,
                size,
                Box::new(Fixed { files: vec![file] }),
                None,
                Some(identity),
                details,
            ))
        }
        DYNAMIC | DIFFERENCING => {
            let header_at = be64(&footer, 16);
            let header = read_table(&file, header_at, 1024)?;
            if &header[..8] != b"cxsparse" {
                return Err(invalid("VHD dynamic header not found").into());
            }
            let table_at = be64(&header, 16);
            let entries = be32(&header, 28) as u64;
            let block_size = be32(&header, 32) as u64;
            if block_size < 512 || !block_size.is_power_of_two() {
                return Err(invalid(format!("VHD block size {block_size}")).into());
            }
            let blocks = size.div_ceil(block_size);
            if entries < blocks {
                return Err(invalid("VHD allocation table smaller than the disk").into());
            }
            let bat: Vec<u32> = read_table(&file, table_at, blocks * 4)?
                .chunks_exact(4)
                .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                .collect();
            // One bit per sector, padded to whole sectors.
            let bitmap_len = (block_size / 512).div_ceil(8).div_ceil(512) * 512;
            let differencing = disk_type == DIFFERENCING;
            let parent = if differencing {
                details.push(("type", "différenciation".into()));
                let recorded = parent_paths(&file, &header)?;
                let expected = header[40..56].to_vec();
                details.push(("parent_id", guid_text(&expected)));
                Some(open_parent(
                    &parent_candidates(path, &recorded),
                    Some(&expected),
                    |p| super::open_format(p, Format::Vhd, depth + 1),
                )?)
            } else {
                details.push(("type", "dynamique".into()));
                None
            };
            details.push(("block_size", block_size.to_string()));
            Ok(VirtualDisk::new(
                path,
                Format::Vhd,
                size,
                Box::new(Dynamic {
                    files: vec![file],
                    bat,
                    block_size,
                    bitmap_len,
                    differencing,
                    bitmaps: Lru::new(64),
                }),
                parent,
                Some(identity),
                details,
            ))
        }
        other => Err(invalid(format!("VHD disk type {other}")).into()),
    }
}

/// The footer: at the end (512 bytes, 511 in the oldest images), else the
/// copy a dynamic disk keeps at its start.
fn read_footer(file: &FileDataSource) -> io::Result<Vec<u8>> {
    let len = file.len();
    for tail in [512u64, 511] {
        if len >= tail {
            let mut footer = vec![0u8; 512];
            let n = read_up_to(file, len - tail, &mut footer)?;
            if n >= 84 && footer.starts_with(b"conectix") {
                return Ok(footer);
            }
        }
    }
    let mut footer = vec![0u8; 512];
    read_exact_at(file, 0, &mut footer)?;
    if footer.starts_with(b"conectix") {
        Ok(footer)
    } else {
        Err(invalid("VHD footer not found"))
    }
}

/// The parent's paths a differencing disk recorded: its locators (relative
/// and absolute Windows paths, a Mac file URL) and its name.
fn parent_paths(file: &FileDataSource, header: &[u8]) -> io::Result<Vec<String>> {
    let mut out = Vec::new();
    for i in 0..8 {
        let at = 576 + i * 24;
        let code = &header[at..at + 4];
        let length = be32(header, at + 8) as u64;
        let offset = be64(header, at + 16);
        if length == 0 || length > 64 * 1024 {
            continue;
        }
        let Ok(data) = read_table(file, offset, length) else {
            continue;
        };
        let text = match code {
            b"W2ru" | b"W2ku" => utf16(&data, false),
            b"Wi2r" | b"Wi2k" => String::from_utf8_lossy(&data).into_owned(),
            b"MacX" => String::from_utf8_lossy(&data).into_owned(),
            _ => continue,
        };
        // Relative first: the evidence has moved, its folder layout hasn't.
        if code == b"W2ru" || code == b"Wi2r" {
            out.insert(0, text);
        } else {
            out.push(text);
        }
    }
    out.push(utf16(&header[64..576], true));
    Ok(out)
}

fn utf16(b: &[u8], big_endian: bool) -> String {
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| {
            if big_endian {
                u16::from_be_bytes([c[0], c[1]])
            } else {
                u16::from_le_bytes([c[0], c[1]])
            }
        })
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

struct Fixed {
    files: Vec<FileDataSource>,
}

impl Layout for Fixed {
    fn locate(&self, offset: u64) -> io::Result<(Run, u64)> {
        Ok((Run::File { file: 0, offset }, u64::MAX))
    }
    fn file(&self, index: usize) -> Option<&dyn DataSource> {
        self.files.get(index).map(|f| f as &dyn DataSource)
    }
}

struct Dynamic {
    files: Vec<FileDataSource>,
    bat: Vec<u32>,
    block_size: u64,
    bitmap_len: u64,
    differencing: bool,
    bitmaps: Lru<Vec<u8>>,
}

impl Layout for Dynamic {
    fn locate(&self, offset: u64) -> io::Result<(Run, u64)> {
        let block = offset / self.block_size;
        let within = offset % self.block_size;
        let absent = if self.differencing {
            Run::Parent
        } else {
            Run::Zero
        };
        let entry = *self
            .bat
            .get(block as usize)
            .ok_or_else(|| invalid("offset beyond the VHD allocation table"))?;
        if entry == UNALLOCATED {
            return Ok((absent, self.block_size - within));
        }
        let start = entry as u64 * 512;
        let bitmap = self.bitmaps.get(block, || {
            let mut b = vec![0u8; self.bitmap_len as usize];
            read_exact_at(&self.files[0], start, &mut b)?;
            Ok(b)
        })?;
        let sectors = self.block_size / 512;
        let (written, count) = bit_run(&bitmap, within / 512, sectors, true);
        let run_len = count * 512 - within % 512;
        if written {
            let data = start + self.bitmap_len + within;
            Ok((
                Run::File {
                    file: 0,
                    offset: data,
                },
                run_len,
            ))
        } else {
            Ok((absent, run_len))
        }
    }
    fn file(&self, index: usize) -> Option<&dyn DataSource> {
        self.files.get(index).map(|f| f as &dyn DataSource)
    }
}
