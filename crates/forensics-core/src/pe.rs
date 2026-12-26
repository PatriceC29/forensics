//! The resources of a Windows executable (PE: `.exe`, `.dll`, `.mui`): the
//! headers, the section table, and the resource tree (type, name, language)
//! of the resource data directory -- read by ranges from the file, never the
//! whole of it. What the event logs' messages need (`MESSAGETABLE`,
//! `WEVT_TEMPLATE`); format: Microsoft's *PE Format* (described, not copied).
//!
//! Untrusted: every offset is checked against the bytes there are, the tree
//! is three levels deep and its entries are bounded.

use crate::datasource::DataSource;
use crate::filesystem::archive::{le16, le32};

/// The resource section is read up to this.
const MAX_RSRC: u64 = 64 << 20;
/// A resource's data is read up to this.
const MAX_DATA: u64 = 32 << 20;
/// Entries of the resource tree visited at most.
const MAX_ENTRIES: usize = 100_000;
/// Sections listed at most (the format allows 96).
const MAX_SECTIONS: usize = 96;

/// A resource's type or name: a number, or a string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Id {
    Num(u32),
    Name(String),
}

pub const RT_MESSAGETABLE: u32 = 11;

struct Section {
    rva: u32,
    size: u32,
    raw: u32,
    raw_size: u32,
}

/// A PE file's resources.
pub struct Resources<'a> {
    src: &'a dyn DataSource,
    sections: Vec<Section>,
    /// The section holding the resource directory, read.
    rsrc: Vec<u8>,
    /// Its relative virtual address.
    base: u32,
}

/// One resource found: its name and language, where its data is.
#[derive(Debug, Clone)]
pub struct Resource {
    pub name: Id,
    pub lang: u32,
    rva: u32,
    size: u32,
}

impl<'a> Resources<'a> {
    /// The resources of the PE file `src`; `None` when it is no PE file or
    /// has no resources.
    pub fn open(src: &'a dyn DataSource) -> Option<Self> {
        let head = src.read_range(0..4096).ok()?;
        if head.get(..2) != Some(b"MZ") {
            return None;
        }
        let pe = le32(&head, 0x3c)? as usize;
        if pe > 4096 - 24 {
            return None;
        }
        // The headers may run past the first 4 KiB (many sections).
        let head = src
            .read_range(0..(pe as u64 + 24 + 0x10000).min(src.len()))
            .ok()?;
        if head.get(pe..pe + 4) != Some(b"PE\0\0") {
            return None;
        }
        let sections_n = le16(&head, pe + 6)? as usize;
        let optional_size = le16(&head, pe + 20)? as usize;
        let opt = pe + 24;
        let dirs = match le16(&head, opt)? {
            0x10b => opt + 96,
            0x20b => opt + 112,
            _ => return None,
        };
        let (base, size) = (le32(&head, dirs + 2 * 8)?, le32(&head, dirs + 2 * 8 + 4)?);
        if base == 0 || size == 0 {
            return None;
        }
        let table = opt + optional_size;
        let sections: Vec<Section> = (0..sections_n.min(MAX_SECTIONS))
            .filter_map(|i| {
                let s = table + i * 40;
                Some(Section {
                    size: le32(&head, s + 8)?,
                    rva: le32(&head, s + 12)?,
                    raw_size: le32(&head, s + 16)?,
                    raw: le32(&head, s + 20)?,
                })
            })
            .collect();
        let mut r = Resources {
            src,
            sections,
            rsrc: Vec::new(),
            base,
        };
        let s = r.section_of(base)?;
        let start = u64::from(s.raw) + u64::from(base - s.rva);
        let end = u64::from(s.raw) + u64::from(s.raw_size);
        let len = end.saturating_sub(start).min(MAX_RSRC);
        r.rsrc = src.read_range(start..start + len).ok()?;
        Some(r)
    }

    fn section_of(&self, rva: u32) -> Option<&Section> {
        self.sections.iter().find(|s| {
            let span = s.size.max(s.raw_size);
            rva >= s.rva && rva - s.rva < span
        })
    }

    /// The directory at `off` of the resource section: its entries, `(id, offset, is a directory)`.
    fn entries(&self, off: usize) -> Vec<(Id, u32, bool)> {
        let d = &self.rsrc;
        let (Some(named), Some(ids)) = (le16(d, off + 12), le16(d, off + 14)) else {
            return Vec::new();
        };
        let n = (named as usize + ids as usize).min(MAX_ENTRIES);
        (0..n)
            .filter_map(|i| {
                let e = off + 16 + i * 8;
                let (name, data) = (le32(d, e)?, le32(d, e + 4)?);
                let id = if name & 0x8000_0000 != 0 {
                    let at = (name & 0x7FFF_FFFF) as usize;
                    let len = le16(d, at)? as usize;
                    let units: Vec<u16> = d
                        .get(at + 2..at + 2 + len * 2)?
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    Id::Name(String::from_utf16_lossy(&units))
                } else {
                    Id::Num(name)
                };
                Some((id, data & 0x7FFF_FFFF, data & 0x8000_0000 != 0))
            })
            .collect()
    }

    /// Every resource of type `ty` (a name compared without case), each
    /// name in each language.
    pub fn of_type(&self, ty: &Id) -> Vec<Resource> {
        let same = |a: &Id| match (a, ty) {
            (Id::Num(a), Id::Num(b)) => a == b,
            (Id::Name(a), Id::Name(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        };
        let mut out = Vec::new();
        for (t, names, dir) in self.entries(0) {
            if !dir || !same(&t) {
                continue;
            }
            for (name, langs, dir) in self.entries(names as usize) {
                if !dir {
                    continue;
                }
                for (lang, data, dir) in self.entries(langs as usize) {
                    let d = data as usize;
                    if dir {
                        continue;
                    }
                    let (Some(rva), Some(size)) = (le32(&self.rsrc, d), le32(&self.rsrc, d + 4))
                    else {
                        continue;
                    };
                    out.push(Resource {
                        name: name.clone(),
                        lang: match lang {
                            Id::Num(n) => n,
                            Id::Name(_) => 0,
                        },
                        rva,
                        size,
                    });
                    if out.len() >= MAX_ENTRIES {
                        return out;
                    }
                }
            }
        }
        out
    }

    /// A resource's bytes.
    pub fn data(&self, r: &Resource) -> Option<Vec<u8>> {
        let size = u64::from(r.size).min(MAX_DATA) as usize;
        // In the resource section (nearly always): already read.
        if let Some(at) = r.rva.checked_sub(self.base).map(|o| o as usize) {
            if let Some(b) = self.rsrc.get(at..at.checked_add(size)?) {
                return Some(b.to_vec());
            }
        }
        let s = self.section_of(r.rva)?;
        let start = u64::from(s.raw) + u64::from(r.rva - s.rva);
        self.src.read_range(start..start + size as u64).ok()
    }
}

#[cfg(test)]
pub(crate) mod testing {
    /// A resource to build: type, name, language, data.
    type Spec = (super::Id, u32, u32, Vec<u8>);

    /// A PE32+ file with the given resources `(type, name, language, data)`:
    /// headers, one `.rsrc` section, the three-level tree.
    pub(crate) fn pe_with(resources: &[Spec]) -> Vec<u8> {
        use super::Id;
        const RVA: u32 = 0x1000;
        // The tree: types, then each type's names, then each name's languages.
        let mut types: Vec<&Id> = Vec::new();
        for (t, ..) in resources {
            if !types.contains(&t) {
                types.push(t);
            }
        }
        let dir = |n: usize| {
            let mut d = vec![0u8; 16];
            d[14..16].copy_from_slice(&(n as u16).to_le_bytes());
            d
        };
        // Layout: root dir, then per type a name dir, then per resource a
        // language dir and a data entry, then strings, then data.
        let mut tree = dir(types.len());
        let mut fix: Vec<(usize, usize)> = Vec::new(); // (where, what) offsets to patch later
        let root_entries = tree.len();
        tree.resize(root_entries + types.len() * 8, 0);
        let mut strings: Vec<(usize, String)> = Vec::new();
        let mut datas: Vec<(usize, usize)> = Vec::new(); // (data entry offset, resource index)
        for (ti, t) in types.iter().enumerate() {
            let names: Vec<(usize, &Spec)> = resources
                .iter()
                .enumerate()
                .filter(|(_, r)| &&r.0 == t)
                .collect();
            let names_dir = tree.len();
            let e = root_entries + ti * 8;
            match t {
                Id::Num(n) => tree[e..e + 4].copy_from_slice(&n.to_le_bytes()),
                Id::Name(s) => strings.push((e, s.clone())),
            }
            tree[e + 4..e + 8].copy_from_slice(&(names_dir as u32 | 0x8000_0000).to_le_bytes());
            tree.extend(dir(names.len()));
            let first = tree.len();
            tree.resize(first + names.len() * 8, 0);
            for (ni, (ri, r)) in names.iter().enumerate() {
                let ne = first + ni * 8;
                tree[ne..ne + 4].copy_from_slice(&r.1.to_le_bytes());
                let langs = tree.len();
                tree[ne + 4..ne + 8].copy_from_slice(&(langs as u32 | 0x8000_0000).to_le_bytes());
                tree.extend(dir(1));
                let le = tree.len();
                tree.resize(le + 8, 0);
                tree[le..le + 4].copy_from_slice(&r.2.to_le_bytes());
                let entry = tree.len();
                tree[le + 4..le + 8].copy_from_slice(&(entry as u32).to_le_bytes());
                tree.resize(entry + 16, 0);
                datas.push((entry, *ri));
            }
        }
        for (at, s) in strings {
            let off = tree.len();
            tree.extend((s.encode_utf16().count() as u16).to_le_bytes());
            tree.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
            fix.push((at, off));
        }
        for (at, off) in fix {
            tree[at..at + 4].copy_from_slice(&(off as u32 | 0x8000_0000).to_le_bytes());
        }
        for (entry, ri) in datas {
            while tree.len() % 8 != 0 {
                tree.push(0);
            }
            let off = tree.len();
            tree.extend(&resources[ri].3);
            tree[entry..entry + 4].copy_from_slice(&(RVA + off as u32).to_le_bytes());
            tree[entry + 4..entry + 8]
                .copy_from_slice(&(resources[ri].3.len() as u32).to_le_bytes());
        }
        // Headers: MZ, PE at 0x40, optional header (PE32+) with 16 data
        // directories, one section at file offset 0x400.
        let mut f = vec![0u8; 0x400];
        f[..2].copy_from_slice(b"MZ");
        f[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        f[0x40..0x44].copy_from_slice(b"PE\0\0");
        f[0x46..0x48].copy_from_slice(&1u16.to_le_bytes());
        let opt_size = 112 + 16 * 8;
        f[0x54..0x56].copy_from_slice(&(opt_size as u16).to_le_bytes());
        let opt = 0x58;
        f[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        let rsrc_dir = opt + 112 + 2 * 8;
        f[rsrc_dir..rsrc_dir + 4].copy_from_slice(&RVA.to_le_bytes());
        f[rsrc_dir + 4..rsrc_dir + 8].copy_from_slice(&(tree.len() as u32).to_le_bytes());
        let s = opt + opt_size;
        f[s..s + 5].copy_from_slice(b".rsrc");
        f[s + 8..s + 12].copy_from_slice(&(tree.len() as u32).to_le_bytes());
        f[s + 12..s + 16].copy_from_slice(&RVA.to_le_bytes());
        f[s + 16..s + 20].copy_from_slice(&(tree.len() as u32).to_le_bytes());
        f[s + 20..s + 24].copy_from_slice(&0x400u32.to_le_bytes());
        f.extend(tree);
        f
    }
}

#[cfg(test)]
mod tests {
    use super::testing::pe_with;
    use super::*;
    use crate::datasource::memory::BytesSource;

    #[test]
    fn resources_are_found_by_type_name_and_language() {
        let f = pe_with(&[
            (Id::Num(RT_MESSAGETABLE), 1, 0x40c, b"messages".to_vec()),
            (
                Id::Name("WEVT_TEMPLATE".into()),
                1,
                0x409,
                b"CRIM....".to_vec(),
            ),
            (Id::Num(RT_MESSAGETABLE), 2, 0x409, b"other".to_vec()),
        ]);
        let src = BytesSource::new(f.clone());
        let r = Resources::open(&src).unwrap();
        let tables = r.of_type(&Id::Num(RT_MESSAGETABLE));
        assert_eq!(tables.len(), 2);
        assert_eq!(tables[0].lang, 0x40c);
        assert_eq!(r.data(&tables[0]).unwrap(), b"messages");
        let wevt = r.of_type(&Id::Name("wevt_template".into()));
        assert_eq!(r.data(&wevt[0]).unwrap(), b"CRIM....");
        assert!(r.of_type(&Id::Num(16)).is_empty());
        // Not a PE file; cut anywhere: no panic.
        assert!(Resources::open(&BytesSource::new(b"MZ".to_vec())).is_none());
        for n in (0..f.len()).step_by(7) {
            let src = BytesSource::new(f[..n].to_vec());
            if let Some(r) = Resources::open(&src) {
                for t in r.of_type(&Id::Num(RT_MESSAGETABLE)) {
                    let _ = r.data(&t);
                }
            }
        }
    }
}
