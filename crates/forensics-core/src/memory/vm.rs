//! Virtual memory over a physical memory image: the four-level page-table walk of
//! x86-64 and of ARM64 (Windows' 4 KiB granule, 48-bit addresses), from a root
//! (`CR3` / a `TTBR`) -- what lets the structures of the kernel and of a process
//! (the loaded modules, a process's command line, its DLLs) be followed through
//! the pointers they hold. Only the pages the image holds can be read: a page that
//! was paged out, or that a kernel dump leaves out, is simply absent, and so is
//! what lies on it.
//!
//! The root and every table are untrusted bytes: a table outside the image, a
//! descriptor that is not valid, an address that is not canonical end the walk
//! with `None`; reads are bounded; nothing is sized by what is read.

use std::collections::HashMap;

use crate::datasource::DataSource;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X64,
    Arm64,
}

impl Arch {
    /// From the name a dump's header gives (`AMD64`, `ARM64`).
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim() {
            "AMD64" => Some(Arch::X64),
            "ARM64" => Some(Arch::Arm64),
            _ => None,
        }
    }
}

const PAGE: u64 = 4096;
/// Pages kept at once (the tables of a walk are read again and again).
const CACHE: usize = 8192;
/// Bytes one read gives at most.
pub const MAX_READ: usize = 1 << 20;

pub struct Space<'a> {
    memory: &'a dyn DataSource,
    arch: Arch,
    root: u64,
    cache: HashMap<u64, Option<Box<[u8; PAGE as usize]>>>,
}

impl<'a> Space<'a> {
    pub fn new(memory: &'a dyn DataSource, arch: Arch, root: u64) -> Self {
        Self {
            memory,
            arch,
            root: root & 0x0000_ffff_ffff_f000,
            cache: HashMap::new(),
        }
    }

    pub fn with_root(&self, root: u64) -> Space<'a> {
        Space::new(self.memory, self.arch, root)
    }

    fn page(&mut self, pa: u64) -> Option<&[u8; PAGE as usize]> {
        if !pa.is_multiple_of(PAGE) || pa >= self.memory.len() {
            return None;
        }
        if self.cache.len() >= CACHE {
            self.cache.clear();
        }
        let memory = self.memory;
        self.cache
            .entry(pa)
            .or_insert_with(|| {
                let mut p = Box::new([0u8; PAGE as usize]);
                (memory.read_at(pa, &mut p[..]).ok()? == PAGE as usize).then_some(p)
            })
            .as_deref()
    }

    fn entry(&mut self, table: u64, index: u64) -> Option<u64> {
        let page = self.page(table)?;
        let at = (index * 8) as usize;
        Some(u64::from_le_bytes(page[at..at + 8].try_into().ok()?))
    }

    /// Whether the page at `pa` looks like the top level of a set of page tables:
    /// not empty, and every entry in use points to a table inside the image. What
    /// tells a root from a number that merely looks like an address.
    pub fn is_root(&mut self, pa: u64) -> bool {
        let (arch, len) = (self.arch, self.memory.len());
        let Some(page) = self.page(pa & 0x0000_ffff_ffff_f000) else {
            return false;
        };
        let (mut used, mut good) = (0, 0);
        for c in page.chunks_exact(8) {
            let e = u64::from_le_bytes(c.try_into().unwrap_or([0; 8]));
            if e == 0 {
                continue;
            }
            used += 1;
            let table_bits = match arch {
                Arch::X64 => e & 1 == 1,
                Arch::Arm64 => e & 3 == 3,
            };
            if table_bits && (e & 0x0000_ffff_ffff_f000) < len {
                good += 1;
            }
        }
        used > 0 && good * 10 >= used * 9
    }

    /// The physical address `va` maps to, if the tables say it is mapped.
    pub fn translate(&mut self, va: u64) -> Option<u64> {
        // Canonical: the high bits repeat bit 47.
        let high = va >> 47;
        if high != 0 && high != 0x1ffff {
            return None;
        }
        let mut table = self.root;
        for level in 0..4u32 {
            let shift = 39 - 9 * level;
            let e = self.entry(table, (va >> shift) & 0x1ff)?;
            match self.arch {
                Arch::X64 => {
                    if e & 1 == 0 {
                        return None;
                    }
                    // A large page: 1 GiB at the third level, 2 MiB at the second.
                    if level > 0 && level < 3 && e & 0x80 != 0 {
                        let size = 1u64 << shift;
                        return Some((e & 0x000f_ffff_ffff_f000 & !(size - 1)) | (va & (size - 1)));
                    }
                    if level == 3 {
                        return Some((e & 0x000f_ffff_ffff_f000) | (va & (PAGE - 1)));
                    }
                    table = e & 0x000f_ffff_ffff_f000;
                }
                Arch::Arm64 => {
                    if e & 1 == 0 {
                        return None;
                    }
                    if level == 3 {
                        // A page descriptor is `11`.
                        if e & 2 == 0 {
                            return None;
                        }
                        return Some((e & 0x0000_ffff_ffff_f000) | (va & (PAGE - 1)));
                    }
                    if e & 2 == 0 {
                        // A block: 1 GiB at level 1, 2 MiB at level 2 (none at 0).
                        if level == 0 {
                            return None;
                        }
                        let size = 1u64 << shift;
                        return Some((e & 0x0000_ffff_ffff_f000 & !(size - 1)) | (va & (size - 1)));
                    }
                    table = e & 0x0000_ffff_ffff_f000;
                }
            }
        }
        None
    }

    /// Up to `len` bytes at `va` (at most [`MAX_READ`]): what is mapped from `va` on,
    /// stopping at the first page that is not; `None` when not even the first is.
    pub fn read(&mut self, va: u64, len: usize) -> Option<Vec<u8>> {
        let len = len.min(MAX_READ);
        let mut out = Vec::with_capacity(len.min(4096));
        while out.len() < len {
            let at = va.checked_add(out.len() as u64)?;
            let Some(pa) = self.translate(at) else {
                break;
            };
            let within = (at & (PAGE - 1)) as usize;
            let n = (PAGE as usize - within).min(len - out.len());
            let Some(page) = self.page(pa & !(PAGE - 1)) else {
                break;
            };
            out.extend_from_slice(&page[within..within + n]);
        }
        (!out.is_empty()).then_some(out)
    }

    pub fn read_exact(&mut self, va: u64, len: usize) -> Option<Vec<u8>> {
        self.read(va, len).filter(|b| b.len() == len)
    }

    pub fn u64_at(&mut self, va: u64) -> Option<u64> {
        Some(u64::from_le_bytes(self.read_exact(va, 8)?.try_into().ok()?))
    }

    /// A `UNICODE_STRING` (length, maximum length, pointer) at `va`.
    pub fn unicode_string(&mut self, va: u64) -> Option<String> {
        let head = self.read_exact(va, 16)?;
        let len = usize::from(u16::from_le_bytes([head[0], head[1]]));
        let ptr = u64::from_le_bytes(head[8..16].try_into().ok()?);
        if len == 0 || len > 2080 || !len.is_multiple_of(2) {
            return None;
        }
        let bytes = self.read_exact(ptr, len)?;
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&units))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::datasource::memory::BytesSource;

    /// A physical memory of `pages` pages with a mapping of `va` to the page `target`,
    /// built for `arch`: tables in pages 1..=4 (root = page 1).
    pub fn mapped(arch: Arch, va: u64, target: usize, pages: usize) -> Vec<u8> {
        let mut m = vec![0u8; pages * 4096];
        let put = |m: &mut Vec<u8>, page: usize, index: u64, value: u64| {
            let at = page * 4096 + index as usize * 8;
            m[at..at + 8].copy_from_slice(&value.to_le_bytes());
        };
        let flags = match arch {
            Arch::X64 => 0x23,
            // Valid, table/page.
            Arch::Arm64 => 0x3,
        };
        for (i, shift) in [39u32, 30, 21, 12].into_iter().enumerate() {
            let next = if i == 3 { target } else { i + 2 };
            put(
                &mut m,
                i + 1,
                (va >> shift) & 0x1ff,
                ((next as u64) * 4096) | flags,
            );
        }
        m
    }

    #[test]
    fn both_walks_reach_the_page_a_virtual_address_maps_to() {
        for (arch, va) in [
            (Arch::X64, 0x0000_7ff6_1234_5678u64),
            (Arch::X64, 0xffff_f802_d856_af70),
            (Arch::Arm64, 0x0000_0001_2345_6789),
            (Arch::Arm64, 0xffff_f802_d856_af70),
        ] {
            let mut m = mapped(arch, va, 9, 16);
            m[9 * 4096 + (va & 0xfff) as usize..][..4].copy_from_slice(b"WXYZ");
            let src = BytesSource::new(m);
            let mut s = Space::new(&src, arch, 4096);
            assert_eq!(s.translate(va), Some(9 * 4096 + (va & 0xfff)), "{arch:?}");
            assert_eq!(s.read_exact(va, 4).as_deref(), Some(&b"WXYZ"[..]));
            // A page beside it is not mapped.
            assert_eq!(s.translate(va + 0x1000), None);
            // Not canonical.
            assert_eq!(s.translate(va ^ (1 << 60)), None);
        }
    }

    #[test]
    fn a_damaged_table_ends_the_walk_never_panics() {
        let src = BytesSource::new(vec![0xffu8; 16 * 4096]);
        for arch in [Arch::X64, Arch::Arm64] {
            let mut s = Space::new(&src, arch, 4096);
            for va in [0u64, 0x1000, 0xffff_ffff_ffff_f000, 0x7fff_ffff_f000] {
                let _ = s.translate(va);
                let _ = s.read(va, 10_000);
                let _ = s.unicode_string(va);
            }
        }
        assert_eq!(Arch::from_name("ARM64"), Some(Arch::Arm64));
        assert_eq!(Arch::from_name("x86"), None);
    }
}
