//! Apple's single-file sparse image (`.sparseimage`, `sprs` header), read as the
//! flat disk it stands for. `dmg-core`'s reader keeps to the table in the first
//! 4 096 bytes (1 008 bands, about 1 GiB with the usual 1 MiB bands); an
//! acquisition of a real volume (`asr` of Fuji's) has hundreds of thousands, so
//! the whole chain of tables is read here.
//!
//! **Layout** (found on a 347 GB image, and checked against `hdiutil`'s own
//! flat conversion): a 4 096-byte table node, then the bands its entries stand
//! for, one after the other, then the next table node, and so on.
//! - The first node: `sprs`, version, sectors per band (offset 8), total
//!   sectors (0x10), the file offset of the next node (a big-endian 64-bit
//!   number at 0x14, 0 at the end); its entries start at 0x40 (1 008 of them).
//! - The next nodes: `sprs`, a counter, the next node's file offset at 0x0C
//!   (the same 64-bit number); entries from 0x38 (1 010 of them).
//! - An entry, by *slot* (the order of the bands after its node), is the
//!   virtual band number plus one, or 0 for an unused slot. A virtual band no
//!   slot names is a hole, read as zeros, and so is what a short file lacks.
//!
//! The file is untrusted: nodes only go forward, within the file, their number
//! and the bands they name are bounded.

use std::collections::HashMap;
use std::io::{self, Read, Seek, SeekFrom};

use crate::error::ForensicsError;

const SPRS_MAGIC: u32 = 0x7370_7273; // b"sprs"
const NODE_SIZE: u64 = 4096;
const SECTOR: u64 = 512;
const FIRST_TABLE: usize = 0x40;
const NEXT_TABLE: usize = 0x38;
/// Nodes read at most (a petabyte of 1 MiB bands).
const MAX_NODES: u64 = 1 << 20;
/// Bands named at most: the map holds one entry for each.
const MAX_BANDS: usize = 1 << 24;

fn be_u64(data: &[u8], off: usize) -> u64 {
    (u64::from(be_u32(data, off)) << 32) | u64::from(be_u32(data, off + 4))
}

fn be_u32(data: &[u8], off: usize) -> u32 {
    data.get(off..off + 4)
        .map_or(0, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_node<R: Read + Seek>(
    reader: &mut R,
    at: u64,
    node: &mut [u8],
) -> Result<(), ForensicsError> {
    reader
        .seek(SeekFrom::Start(at))
        .and_then(|_| reader.read_exact(node))
        .map_err(ForensicsError::Io)
}

fn bad(msg: impl std::fmt::Display) -> ForensicsError {
    ForensicsError::Dmg(format!("invalid sparse image: {msg}"))
}

pub(super) struct SparseImageReader<R: Read + Seek> {
    inner: R,
    band_size: u64,
    virtual_size: u64,
    file_size: u64,
    /// Virtual band -> file offset of its bytes.
    band_offset: HashMap<u64, u64>,
    position: u64,
}

impl<R: Read + Seek> SparseImageReader<R> {
    pub(super) fn open(mut reader: R) -> Result<Self, ForensicsError> {
        let file_size = reader.seek(SeekFrom::End(0)).map_err(ForensicsError::Io)?;
        if file_size < NODE_SIZE {
            return Err(bad(format!("{file_size} bytes, less than its header")));
        }
        let mut node = vec![0u8; NODE_SIZE as usize];
        read_node(&mut reader, 0, &mut node)?;
        let magic = be_u32(&node, 0);
        if magic != SPRS_MAGIC {
            return Err(bad(format!("magic {magic:#010x}, not `sprs`")));
        }
        let sectors_per_band = u64::from(be_u32(&node, 0x08));
        if sectors_per_band == 0 {
            return Err(bad("0 sectors per band"));
        }
        let band_size = sectors_per_band.saturating_mul(SECTOR);
        let virtual_size = u64::from(be_u32(&node, 0x10)).saturating_mul(SECTOR);

        let mut band_offset = HashMap::new();
        let (mut at, mut table, mut next_field) = (0u64, FIRST_TABLE, 0x14usize);
        for nodes in 1.. {
            for i in 0..(NODE_SIZE as usize - table) / 4 {
                let v = be_u32(&node, table + i * 4);
                if v != 0 {
                    let offset = at
                        .saturating_add(NODE_SIZE)
                        .saturating_add((i as u64).saturating_mul(band_size));
                    band_offset.insert(u64::from(v) - 1, offset);
                }
            }
            if band_offset.len() > MAX_BANDS {
                return Err(bad("too many bands"));
            }
            let next = be_u64(&node, next_field);
            if next == 0 {
                break;
            }
            // Forward, whole, in the file: else the chain is damaged (a table
            // quietly cut short would hide bands).
            if next < at + NODE_SIZE
                || next.saturating_add(NODE_SIZE) > file_size
                || nodes >= MAX_NODES
            {
                return Err(bad(format!(
                    "table node at {next} out of the file or the chain"
                )));
            }
            read_node(&mut reader, next, &mut node)?;
            if be_u32(&node, 0) != SPRS_MAGIC {
                return Err(bad(format!("no table node at {next}")));
            }
            (at, table, next_field) = (next, NEXT_TABLE, 0x0C);
        }
        Ok(Self {
            inner: reader,
            band_size,
            virtual_size,
            file_size,
            band_offset,
            position: 0,
        })
    }

    /// The disk's size: total sectors x 512.
    pub(super) fn virtual_disk_size(&self) -> u64 {
        self.virtual_size
    }
}

impl<R: Read + Seek> Read for SparseImageReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.position >= self.virtual_size {
            return Ok(0);
        }
        let band = self.position / self.band_size;
        let off = self.position % self.band_size;
        let to_read = (buf.len() as u64)
            .min(self.band_size - off)
            .min(self.virtual_size - self.position) as usize;
        match self.band_offset.get(&band) {
            None => buf[..to_read].fill(0),
            Some(&start) => {
                let at = start.saturating_add(off);
                if at >= self.file_size {
                    buf[..to_read].fill(0);
                } else {
                    let avail = (self.file_size - at).min(to_read as u64) as usize;
                    self.inner.seek(SeekFrom::Start(at))?;
                    self.inner.read_exact(&mut buf[..avail])?;
                    buf[avail..to_read].fill(0);
                }
            }
        }
        self.position += to_read as u64;
        Ok(to_read)
    }
}

impl<R: Read + Seek> Seek for SparseImageReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.position = match pos {
            SeekFrom::Start(n) => n,
            SeekFrom::End(n) => offset_by(self.virtual_size, n),
            SeekFrom::Current(n) => offset_by(self.position, n),
        };
        Ok(self.position)
    }
}

/// `base` moved by `delta`, clamped (a hostile offset never panics).
fn offset_by(base: u64, delta: i64) -> u64 {
    if delta >= 0 {
        base.saturating_add(delta as u64)
    } else {
        base.saturating_sub(delta.unsigned_abs())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// A sparse image of `bands` virtual bands of `sectors` sectors, stored in
    /// the order of `order` (the virtual band of each slot, 0 = unused), with
    /// the chain of table nodes `hdiutil` writes.
    fn image(sectors: u32, total_bands: u64, order: &[u64]) -> (Vec<u8>, Vec<u8>) {
        let band = sectors as usize * 512;
        let content = |v: u64| -> Vec<u8> {
            (0..band)
                .map(|i| ((v * 31 + i as u64) % 251) as u8)
                .collect()
        };
        let mut file = Vec::new();
        let mut slots = order.iter();
        let mut at = 0usize;
        let mut first = true;
        loop {
            let (table, per) = if first {
                (FIRST_TABLE, 1008)
            } else {
                (NEXT_TABLE, 1010)
            };
            let chunk: Vec<u64> = slots.by_ref().take(per).copied().collect();
            let mut node = vec![0u8; 4096];
            node[..4].copy_from_slice(b"sprs");
            if first {
                node[4..8].copy_from_slice(&3u32.to_be_bytes());
                node[8..12].copy_from_slice(&sectors.to_be_bytes());
                node[12..16].copy_from_slice(&1u32.to_be_bytes());
                node[16..20].copy_from_slice(&((total_bands as u32) * sectors).to_be_bytes());
            }
            for (i, v) in chunk.iter().enumerate() {
                node[table + i * 4..table + i * 4 + 4].copy_from_slice(&(*v as u32).to_be_bytes());
            }
            let more = slots.len() > 0;
            let next = at + 4096 + per * band;
            if more {
                let field = if first { 0x14 } else { 0x0C };
                node[field..field + 8].copy_from_slice(&(next as u64).to_be_bytes());
            }
            file.extend(node);
            for v in &chunk {
                file.extend(if *v == 0 {
                    vec![0u8; band]
                } else {
                    content(*v - 1)
                });
            }
            // A full node's bands are all there; pad the last one's unused slots away.
            if !more {
                break;
            }
            at = next;
            first = false;
        }
        let flat: Vec<u8> = (0..total_bands)
            .flat_map(|v| {
                if order.contains(&(v + 1)) {
                    content(v)
                } else {
                    vec![0u8; band]
                }
            })
            .collect();
        (file, flat)
    }

    #[test]
    fn a_table_chain_of_several_nodes_reads_as_the_disk_it_stands_for() {
        // 2 100 bands of one sector: three nodes (1 008 + 1 010 + 82), the bands
        // stored in a scrambled order, some bands never written.
        let total = 2_300u64;
        let mut order: Vec<u64> = (1..=2_100u64).map(|i| (i * 7) % total + 1).collect();
        order.sort_unstable();
        order.dedup();
        order.reverse();
        let (file, flat) = image(1, total, &order);
        let mut r = SparseImageReader::open(Cursor::new(file)).unwrap();
        assert_eq!(r.virtual_disk_size(), total * 512);
        let mut got = Vec::new();
        r.read_to_end(&mut got).unwrap();
        assert!(got == flat, "the flat disk differs");
        // Random access across the node boundaries agrees too.
        for at in [
            511u64,
            1008 * 512 - 3,
            1008 * 512 + 100,
            2018 * 512,
            2299 * 512 + 500,
        ] {
            let mut b = [0u8; 40];
            r.seek(SeekFrom::Start(at)).unwrap();
            let n = r.read(&mut b).unwrap();
            assert_eq!(&b[..n], &flat[at as usize..at as usize + n], "at {at}");
        }
    }

    #[test]
    fn an_image_of_one_node_still_reads() {
        let (file, flat) = image(1, 20, &[3, 1, 20]);
        let mut r = SparseImageReader::open(Cursor::new(file)).unwrap();
        let mut got = Vec::new();
        r.read_to_end(&mut got).unwrap();
        assert!(got == flat);
    }

    #[test]
    fn a_damaged_chain_is_refused_never_followed_into_a_loop() {
        let (mut file, _) = image(1, 2_300, &(1..=2_100).collect::<Vec<_>>());
        // The first node's pointer sent back to itself, then past the end.
        let mut looped = file.clone();
        looped[0x14..0x1c].copy_from_slice(&1u64.to_be_bytes());
        assert!(SparseImageReader::open(Cursor::new(looped)).is_err());
        file[0x14..0x1c].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(SparseImageReader::open(Cursor::new(file)).is_err());
        assert!(SparseImageReader::open(Cursor::new(vec![0u8; 100])).is_err());
        assert!(SparseImageReader::open(Cursor::new(vec![0u8; 5000])).is_err());
    }

    /// Against a real image and its flat conversion by `hdiutil convert -format UDTO`
    /// (`FORENSICS_SPARSE_IMAGE`, `FORENSICS_SPARSE_FLAT`): the same bytes, from
    /// more than one table node.
    #[test]
    #[ignore]
    fn real_sparse_image_reads_as_hdiutil_flattens_it() {
        let (Ok(image), Ok(flat)) = (
            std::env::var("FORENSICS_SPARSE_IMAGE"),
            std::env::var("FORENSICS_SPARSE_FLAT"),
        ) else {
            return;
        };
        let mut ours = SparseImageReader::open(std::fs::File::open(image).unwrap()).unwrap();
        let mut theirs = std::fs::File::open(flat).unwrap();
        assert_eq!(ours.virtual_disk_size(), theirs.metadata().unwrap().len());
        let (mut a, mut b) = (vec![0u8; 1 << 20], vec![0u8; 1 << 20]);
        let mut done = 0u64;
        loop {
            let n = theirs.read(&mut b).unwrap();
            if n == 0 {
                break;
            }
            ours.read_exact(&mut a[..n]).unwrap();
            assert!(a[..n] == b[..n], "differs in the megabyte at {done}");
            done += n as u64;
        }
        eprintln!("{done} bytes identical");
    }

    #[test]
    fn damaged_sparse_images_never_panic() {
        let (file, _) = image(1, 2_300, &(1..=1_500).collect::<Vec<_>>());
        let mut x = 0x2545_f491u32;
        for _ in 0..300 {
            let mut f = file.clone();
            for _ in 0..4 {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                let at = x as usize % 8192;
                f[at] = (x >> 8) as u8;
            }
            if let Ok(mut r) = SparseImageReader::open(Cursor::new(f)) {
                let mut buf = vec![0u8; 4096];
                let _ = r.seek(SeekFrom::Start(u64::from(x) % (3000 * 512)));
                let _ = r.read(&mut buf);
            }
        }
    }
}
