//! A hive builder for tests, byte by byte after the specification: the
//! registry's own tests and the artefact readers' use it.

use super::*;

/// Builds the hive bins: cells appended after the 32-byte `hbin` header.
pub(crate) struct Bins(Vec<u8>);

impl Bins {
    pub(crate) fn new() -> Self {
        let mut b = vec![0u8; 32];
        b[..4].copy_from_slice(b"hbin");
        Bins(b)
    }

    /// Adds a cell, returns its offset (relative to the bins).
    pub(crate) fn cell(&mut self, body: &[u8]) -> u32 {
        let off = self.0.len() as u32;
        let total = (4 + body.len()).div_ceil(8) * 8;
        self.0.extend((-(total as i32)).to_le_bytes());
        self.0.extend(body);
        self.0.resize(off as usize + total, 0);
        off
    }

    pub(crate) fn nk(
        &mut self,
        name: &str,
        subkeys: &[u32],
        values: &[u32],
        written_unix: u64,
    ) -> u32 {
        let list = if subkeys.is_empty() {
            0xFFFF_FFFF
        } else {
            let mut lf = b"lf".to_vec();
            lf.extend((subkeys.len() as u16).to_le_bytes());
            for &s in subkeys {
                lf.extend(s.to_le_bytes());
                lf.extend([0; 4]);
            }
            self.cell(&lf)
        };
        let vlist = if values.is_empty() {
            0xFFFF_FFFF
        } else {
            let l: Vec<u8> = values.iter().flat_map(|v| v.to_le_bytes()).collect();
            self.cell(&l)
        };
        let mut b = vec![0u8; 76];
        b[..2].copy_from_slice(b"nk");
        b[2..4].copy_from_slice(&0x20u16.to_le_bytes());
        let ft = (written_unix + 11_644_473_600) * 10_000_000;
        b[4..12].copy_from_slice(&ft.to_le_bytes());
        b[20..24].copy_from_slice(&(subkeys.len() as u32).to_le_bytes());
        b[28..32].copy_from_slice(&list.to_le_bytes());
        b[36..40].copy_from_slice(&(values.len() as u32).to_le_bytes());
        b[40..44].copy_from_slice(&vlist.to_le_bytes());
        b[72..74].copy_from_slice(&(name.len() as u16).to_le_bytes());
        b.extend(name.as_bytes());
        self.cell(&b)
    }

    /// A leaf key (no subkeys, no values) with a class name (`JD`, `Skew1`...
    /// hold the boot key's pieces there): its UTF-16LE text, stored as its
    /// own cell and pointed to from the key node (offset 48, length 74).
    pub(crate) fn nk_with_class(&mut self, name: &str, class: &str, written_unix: u64) -> u32 {
        let class_bytes = utf16z(class);
        let class_bytes = &class_bytes[..class_bytes.len() - 2]; // no trailing NUL
        let class_off = self.cell(class_bytes);
        let mut b = vec![0u8; 76];
        b[..2].copy_from_slice(b"nk");
        b[2..4].copy_from_slice(&0x20u16.to_le_bytes());
        let ft = (written_unix + 11_644_473_600) * 10_000_000;
        b[4..12].copy_from_slice(&ft.to_le_bytes());
        b[28..32].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        b[40..44].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        b[48..52].copy_from_slice(&class_off.to_le_bytes());
        b[72..74].copy_from_slice(&(name.len() as u16).to_le_bytes());
        b[74..76].copy_from_slice(&(class_bytes.len() as u16).to_le_bytes());
        b.extend(name.as_bytes());
        self.cell(&b)
    }

    /// A key with its values given as `(name, type, data)`: the values are
    /// built first, so a call needs no other borrow of the builder.
    pub(crate) fn key(
        &mut self,
        name: &str,
        subkeys: &[u32],
        values: &[(&str, u32, Vec<u8>)],
        written_unix: u64,
    ) -> u32 {
        let vks: Vec<u32> = values.iter().map(|(n, k, d)| self.vk(n, *k, d)).collect();
        self.nk(name, subkeys, &vks, written_unix)
    }

    pub(crate) fn vk(&mut self, name: &str, kind: u32, data: &[u8]) -> u32 {
        let (size, off) = if data.len() <= 4 {
            let mut inline = [0u8; 4];
            inline[..data.len()].copy_from_slice(data);
            (0x8000_0000 | data.len() as u32, u32::from_le_bytes(inline))
        } else if data.len() > BIG_SEGMENT {
            // Big data: a `db` cell over a list of segments.
            let segs: Vec<u32> = data.chunks(BIG_SEGMENT).map(|c| self.cell(c)).collect();
            let list: Vec<u8> = segs.iter().flat_map(|s| s.to_le_bytes()).collect();
            let list = self.cell(&list);
            let mut db = b"db".to_vec();
            db.extend((segs.len() as u16).to_le_bytes());
            db.extend(list.to_le_bytes());
            (data.len() as u32, self.cell(&db))
        } else {
            (data.len() as u32, self.cell(data))
        };
        let mut b = vec![0u8; 20];
        b[..2].copy_from_slice(b"vk");
        b[2..4].copy_from_slice(&(name.len() as u16).to_le_bytes());
        b[4..8].copy_from_slice(&size.to_le_bytes());
        b[8..12].copy_from_slice(&off.to_le_bytes());
        b[12..16].copy_from_slice(&kind.to_le_bytes());
        b[16..18].copy_from_slice(&1u16.to_le_bytes());
        b.extend(name.as_bytes());
        self.cell(&b)
    }

    /// The whole file: base block + bins.
    pub(crate) fn file(mut self, root: u32, dirty: bool) -> Vec<u8> {
        let size = self.0.len().div_ceil(4096) * 4096;
        self.0.resize(size, 0);
        self.0[8..12].copy_from_slice(&(size as u32).to_le_bytes());
        let mut base = vec![0u8; BASE];
        base[..4].copy_from_slice(b"regf");
        base[4..8].copy_from_slice(&5u32.to_le_bytes());
        base[8..12].copy_from_slice(&(if dirty { 4u32 } else { 5 }).to_le_bytes());
        let ft = (1_700_000_000u64 + 11_644_473_600) * 10_000_000;
        base[12..20].copy_from_slice(&ft.to_le_bytes());
        base[24..28].copy_from_slice(&5u32.to_le_bytes());
        base[36..40].copy_from_slice(&root.to_le_bytes());
        base[40..44].copy_from_slice(&(size as u32).to_le_bytes());
        for (i, u) in "\\SystemRoot\\x\\NTUSER.DAT".encode_utf16().enumerate() {
            base[48 + i * 2..50 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        base.extend(self.0);
        base
    }
}

pub(crate) fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}
