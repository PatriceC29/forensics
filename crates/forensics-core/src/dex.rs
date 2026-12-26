//! The class definitions of Android code: a DEX file (`dex\n035`...) or the compact DEX files an
//! Android 9+ `base.vdex` holds (`cdex001`), read for **the instance fields of each class** -- what a
//! reader of an application's serialized objects needs to know their layout (a Kryo stream follows the
//! declared fields). Nothing of the code itself is read.
//!
//! The ids sections (strings, types, fields, classes) are those of the DEX format; a compact DEX's data
//! (string data, class data) lies in a section shared by the files of its `vdex`, at `data_off` from the
//! file's own start. Everything is bounded by the bytes given: a table that points outside them, or a count
//! larger than they could hold, ends the reading of that file.

use std::collections::HashMap;

/// What a class declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassFields {
    /// The class's access flags (`0x10` final, `0x4000` an enum...).
    pub access: u32,
    /// Its superclass's descriptor (`Ljava/lang/Object;`), when it has one.
    pub superclass: Option<String>,
    /// Its instance fields, in the file's order (by name): `(name, type descriptor, access flags)`.
    pub fields: Vec<(String, String, u32)>,
}

/// Classes read at most from one file.
const MAX_CLASSES: usize = 200_000;

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn uleb(b: &[u8], at: &mut usize) -> Option<u32> {
    let mut v = 0u32;
    for i in 0..5 {
        let c = *b.get(*at)?;
        *at += 1;
        v |= u32::from(c & 0x7f).checked_shl(7 * i)?;
        if c < 0x80 {
            return Some(v);
        }
    }
    None
}

/// One DEX (or compact DEX) file of `b`, starting at `base`.
struct File<'a> {
    b: &'a [u8],
    base: usize,
    /// Where offsets into the data point from.
    data: usize,
    strings: (usize, usize),
    types: (usize, usize),
    fields: (usize, usize),
    classes: (usize, usize),
}

impl<'a> File<'a> {
    fn new(b: &'a [u8], base: usize, compact: bool) -> Option<File<'a>> {
        let h = |o: usize| u32_at(b, base + o).map(|v| v as usize);
        let data = if compact {
            base.checked_add(h(108)?)?
        } else {
            base
        };
        let f = File {
            b,
            base,
            data,
            strings: (h(56)?, h(60)?),
            types: (h(64)?, h(68)?),
            fields: (h(80)?, h(84)?),
            classes: (h(96)?, h(100)?),
        };
        // No table larger than the bytes could hold.
        let fits = |(n, off): (usize, usize), size: usize| {
            n.checked_mul(size)
                .and_then(|l| l.checked_add(base)?.checked_add(off))
                .is_some_and(|end| end <= b.len())
        };
        (fits(f.strings, 4) && fits(f.types, 4) && fits(f.fields, 8) && fits(f.classes, 32))
            .then_some(f)
    }

    fn string(&self, i: u32) -> Option<String> {
        let i = i as usize;
        if i >= self.strings.0 {
            return None;
        }
        let off = u32_at(self.b, self.base + self.strings.1 + 4 * i)? as usize;
        let mut p = self.data.checked_add(off)?;
        uleb(self.b, &mut p)?;
        let rest = self.b.get(p..)?;
        let end = rest.iter().position(|c| *c == 0)?;
        // Modified UTF-8: the descriptors and names read here are ASCII in practice.
        Some(String::from_utf8_lossy(&rest[..end]).into_owned())
    }

    fn type_name(&self, i: u32) -> Option<String> {
        let i = i as usize;
        if i >= self.types.0 {
            return None;
        }
        self.string(u32_at(self.b, self.base + self.types.1 + 4 * i)?)
    }

    fn field(&self, i: u32) -> Option<(String, String)> {
        let i = i as usize;
        if i >= self.fields.0 {
            return None;
        }
        let at = self.base + self.fields.1 + 8 * i;
        let ty = u16_at(self.b, at + 2)?;
        let name = u32_at(self.b, at + 4)?;
        Some((self.string(name)?, self.type_name(u32::from(ty))?))
    }

    /// The classes whose descriptor starts with one of `prefixes`, into `out`.
    fn read(&self, prefixes: &[&str], out: &mut HashMap<String, ClassFields>) -> Option<()> {
        for k in 0..self.classes.0.min(MAX_CLASSES) {
            let at = self.base + self.classes.1 + 32 * k;
            let class = u32_at(self.b, at)?;
            let Some(name) = self.type_name(class) else {
                continue;
            };
            if !prefixes.iter().any(|p| name.starts_with(p)) {
                continue;
            }
            let access = u32_at(self.b, at + 4)?;
            let sup = u32_at(self.b, at + 8)?;
            let data = u32_at(self.b, at + 24)? as usize;
            let mut fields = Vec::new();
            if data != 0 {
                let mut p = self.data.checked_add(data)?;
                let statics = uleb(self.b, &mut p)?;
                let instance = uleb(self.b, &mut p)?;
                let _direct = uleb(self.b, &mut p)?;
                let _virtual = uleb(self.b, &mut p)?;
                for _ in 0..statics {
                    uleb(self.b, &mut p)?;
                    uleb(self.b, &mut p)?;
                }
                let mut idx = 0u32;
                for _ in 0..instance.min(4096) {
                    idx = idx.checked_add(uleb(self.b, &mut p)?)?;
                    let acc = uleb(self.b, &mut p)?;
                    if let Some((n, t)) = self.field(idx) {
                        fields.push((n, t, acc));
                    }
                }
            }
            out.insert(
                name,
                ClassFields {
                    access,
                    superclass: (sup != u32::MAX).then(|| self.type_name(sup)).flatten(),
                    fields,
                },
            );
        }
        Some(())
    }
}

/// The classes of `bytes` -- a DEX file, or a `vdex` with its compact DEX files -- whose descriptor
/// starts with one of `prefixes` (`Lcom/example/models/`).
pub fn classes(bytes: &[u8], prefixes: &[&str]) -> HashMap<String, ClassFields> {
    let mut out = HashMap::new();
    if bytes.starts_with(b"dex\n") {
        if let Some(f) = File::new(bytes, 0, false) {
            f.read(prefixes, &mut out);
        }
        return out;
    }
    // A vdex: its compact DEX files, each where its magic number is.
    let mut from = 0;
    while let Some(at) = memchr::memmem::find(&bytes[from..], b"cdex001\0") {
        let base = from + at;
        if let Some(f) = File::new(bytes, base, true) {
            f.read(prefixes, &mut out);
        }
        from = base + 8;
    }
    out
}

#[cfg(test)]
mod tests;
