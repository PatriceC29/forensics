//! TIFF structure (TIFF 6.0, Adobe), which nearly every camera RAW format
//! is built on: a header, then image file directories (IFDs) of tagged
//! entries, chained and nested (SubIFDs, EXIF). Reads any byte order and
//! the Olympus (`IIRO`/`IIRS`) and Panasonic (`IIU`) variants of the magic.
//! Every offset comes from the file: checked, and every walk bounded.

use std::collections::HashMap;

use super::{bad, Result};

/// IFDs followed at most in one file, entries read at most per IFD.
const MAX_IFDS: usize = 256;
const MAX_ENTRIES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Order {
    Little,
    Big,
}

#[derive(Debug, Clone)]
pub(super) struct Entry {
    pub typ: u16,
    pub count: u32,
    /// Where the value is: inline in the entry, or at an offset.
    pub offset: usize,
}

#[derive(Debug, Clone, Default)]
pub(super) struct Ifd {
    pub entries: HashMap<u16, Entry>,
}

pub(super) struct Tiff<'a> {
    pub data: &'a [u8],
    pub order: Order,
    /// Every IFD reached, in order of discovery: IFD0, its chain, SubIFDs,
    /// EXIF.
    pub ifds: Vec<Ifd>,
    /// Offsets are relative to this byte of `data` (a TIFF embedded in a
    /// maker note).
    base: usize,
}

fn type_size(typ: u16) -> usize {
    match typ {
        1 | 2 | 6 | 7 => 1,
        3 | 8 => 2,
        4 | 9 | 11 | 13 => 4,
        5 | 10 | 12 => 8,
        _ => 1,
    }
}

impl<'a> Tiff<'a> {
    /// The TIFF structure of `data` (whose header is at `base`).
    pub(super) fn parse(data: &'a [u8], base: usize) -> Result<Tiff<'a>> {
        let h = data
            .get(base..base + 8)
            .ok_or_else(|| bad("en-tête TIFF absent"))?;
        let order = match &h[..2] {
            b"II" => Order::Little,
            b"MM" => Order::Big,
            _ => return Err(bad("en-tête TIFF invalide")),
        };
        let mut t = Tiff {
            data,
            order,
            ifds: Vec::new(),
            base,
        };
        let first = t.u32_at(base + 4)? as usize;
        t.walk(first)?;
        Ok(t)
    }

    /// A TIFF-structured block without a TIFF header (a maker note whose
    /// IFDs are at offsets relative to `base`, in `order`): read with
    /// `ifd_at`.
    pub(super) fn headerless(data: &'a [u8], base: usize, order: Order) -> Tiff<'a> {
        Tiff {
            data,
            order,
            ifds: Vec::new(),
            base,
        }
    }

    pub(super) fn u16_at(&self, at: usize) -> Result<u16> {
        let b = self
            .data
            .get(at..at + 2)
            .ok_or_else(|| bad("lecture TIFF hors du fichier"))?;
        Ok(match self.order {
            Order::Little => u16::from_le_bytes([b[0], b[1]]),
            Order::Big => u16::from_be_bytes([b[0], b[1]]),
        })
    }

    pub(super) fn u32_at(&self, at: usize) -> Result<u32> {
        let b = self
            .data
            .get(at..at + 4)
            .ok_or_else(|| bad("lecture TIFF hors du fichier"))?;
        Ok(match self.order {
            Order::Little => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            Order::Big => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        })
    }

    /// One IFD at `offset` (relative to the base) -- a maker note's.
    pub(super) fn ifd_at(&self, offset: usize) -> Option<Ifd> {
        let at = self.base.checked_add(offset)?;
        let count = self.u16_at(at).ok()?;
        let mut ifd = Ifd::default();
        for i in 0..usize::from(count).min(MAX_ENTRIES) {
            let e = at + 2 + i * 12;
            let (Ok(tag), Ok(typ), Ok(n)) =
                (self.u16_at(e), self.u16_at(e + 2), self.u32_at(e + 4))
            else {
                break;
            };
            let size = type_size(typ).saturating_mul(n as usize);
            let offset = if size <= 4 {
                e + 8
            } else {
                match self.u32_at(e + 8) {
                    Ok(o) => self.base + o as usize,
                    Err(_) => continue,
                }
            };
            ifd.entries.insert(
                tag,
                Entry {
                    typ,
                    count: n,
                    offset,
                },
            );
        }
        Some(ifd)
    }

    /// Walks the IFD at `offset` (relative to the base), its chain, and
    /// the SubIFDs / EXIF IFDs it points to.
    fn walk(&mut self, first: usize) -> Result<()> {
        let mut pending = vec![first];
        let mut seen = std::collections::HashSet::new();
        while let Some(offset) = pending.pop() {
            if offset == 0 || !seen.insert(offset) || self.ifds.len() >= MAX_IFDS {
                continue;
            }
            let at = self.base + offset;
            let Ok(count) = self.u16_at(at) else { continue };
            let mut ifd = Ifd::default();
            for i in 0..usize::from(count).min(MAX_ENTRIES) {
                let e = at + 2 + i * 12;
                let (Ok(tag), Ok(typ), Ok(n)) =
                    (self.u16_at(e), self.u16_at(e + 2), self.u32_at(e + 4))
                else {
                    break;
                };
                let size = type_size(typ).saturating_mul(n as usize);
                let offset = if size <= 4 {
                    e + 8
                } else {
                    match self.u32_at(e + 8) {
                        Ok(o) => self.base + o as usize,
                        Err(_) => continue,
                    }
                };
                ifd.entries.insert(
                    tag,
                    Entry {
                        typ,
                        count: n,
                        offset,
                    },
                );
            }
            // Nested IFDs: SubIFDs (330), EXIF (34665), Fujifilm's raw IFD
            // (0xF000).
            for tag in [330u16, 34665, 0xF000] {
                if let Some(e) = ifd.entries.get(&tag).cloned() {
                    for v in self.values(&e).into_iter().take(64) {
                        pending.push(v as usize);
                    }
                }
            }
            if let Ok(next) = self.u32_at(at + 2 + usize::from(count) * 12) {
                pending.push(next as usize);
            }
            self.ifds.push(ifd);
        }
        Ok(())
    }

    /// An entry's values as unsigned integers (BYTE/SHORT/LONG/IFD, and
    /// the integer part of a RATIONAL).
    pub(super) fn values(&self, e: &Entry) -> Vec<u64> {
        let n = (e.count as usize).min(1 << 20);
        let mut out = Vec::with_capacity(n.min(4096));
        for i in 0..n {
            let at = e.offset + i * type_size(e.typ);
            let v = match e.typ {
                1 | 7 | 6 | 2 => self.data.get(at).map(|&b| u64::from(b)),
                3 | 8 => self.u16_at(at).ok().map(u64::from),
                4 | 9 | 13 => self.u32_at(at).ok().map(u64::from),
                5 | 10 => self
                    .u32_at(at)
                    .ok()
                    .zip(self.u32_at(at + 4).ok())
                    .map(|(a, b)| u64::from(a.checked_div(b).unwrap_or(0))),
                _ => None,
            };
            match v {
                Some(v) => out.push(v),
                None => break,
            }
        }
        out
    }

    /// An entry's values as real numbers (RATIONAL, SRATIONAL, FLOAT,
    /// DOUBLE, or any integer type).
    pub(super) fn reals(&self, e: &Entry) -> Vec<f64> {
        let n = (e.count as usize).min(4096);
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let at = e.offset + i * type_size(e.typ);
            let v = match e.typ {
                5 => self
                    .u32_at(at)
                    .ok()
                    .zip(self.u32_at(at + 4).ok())
                    .map(|(a, b)| {
                        if b == 0 {
                            0.0
                        } else {
                            f64::from(a) / f64::from(b)
                        }
                    }),
                10 => self
                    .u32_at(at)
                    .ok()
                    .zip(self.u32_at(at + 4).ok())
                    .map(|(a, b)| {
                        if b == 0 {
                            0.0
                        } else {
                            f64::from(a as i32) / f64::from(b as i32)
                        }
                    }),
                11 => self.u32_at(at).ok().map(|v| f64::from(f32::from_bits(v))),
                12 => self.data.get(at..at + 8).map(|b| {
                    let a: [u8; 8] = b.try_into().unwrap_or_default();
                    match self.order {
                        Order::Little => f64::from_le_bytes(a),
                        Order::Big => f64::from_be_bytes(a),
                    }
                }),
                8 => self.u16_at(at).ok().map(|v| f64::from(v as i16)),
                9 => self.u32_at(at).ok().map(|v| f64::from(v as i32)),
                _ => self
                    .values(&Entry {
                        count: 1,
                        offset: at,
                        typ: e.typ,
                    })
                    .first()
                    .map(|&v| v as f64),
            };
            match v {
                Some(v) => out.push(v),
                None => break,
            }
        }
        out
    }

    pub(super) fn bytes(&self, e: &Entry) -> &'a [u8] {
        let len = (e.count as usize).saturating_mul(type_size(e.typ));
        let end = e.offset.saturating_add(len).min(self.data.len());
        self.data.get(e.offset.min(end)..end).unwrap_or(&[])
    }

    pub(super) fn string(&self, e: &Entry) -> String {
        let b = self.bytes(e);
        let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
        String::from_utf8_lossy(&b[..end]).trim().to_string()
    }

    /// The first value of `tag` in any IFD.
    pub(super) fn find(&self, tag: u16) -> Option<(&Ifd, &Entry)> {
        self.ifds
            .iter()
            .find_map(|ifd| ifd.entries.get(&tag).map(|e| (ifd, e)))
    }

    pub(super) fn find_value(&self, tag: u16) -> Option<u64> {
        self.find(tag)
            .and_then(|(_, e)| self.values(e).first().copied())
    }

    pub(super) fn value(&self, ifd: &Ifd, tag: u16) -> Option<u64> {
        ifd.entries
            .get(&tag)
            .and_then(|e| self.values(e).first().copied())
    }
}
