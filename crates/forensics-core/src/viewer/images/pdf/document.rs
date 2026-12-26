//! The file structure (ISO 32000-1 §7.5): cross-reference tables and
//! streams (with `/Prev` chains and hybrid files), object streams, and --
//! for a damaged file whose table is missing or wrong -- a table rebuilt
//! by scanning for `n g obj`, the way every tolerant reader does.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use super::crypt::{self, Crypt, Setup};
use super::filters;
use super::object::{Dict, Lexer, Obj, Stream, Token};

/// Indirection followed at most when resolving (a reference cycle ends).
const MAX_RESOLVE: usize = 32;
/// Objects loading inside one another at most (see [`Doc::get`]).
const MAX_NESTED_LOADS: usize = 64;
/// `/Prev` sections followed at most.
const MAX_SECTIONS: usize = 64;

/// An object stream's data and its objects' (number, offset).
type ObjStm = (Vec<u8>, Vec<(u32, usize)>);

#[derive(Debug, Clone, Copy)]
enum Entry {
    At(usize),
    InStream { stream: u32, index: u32 },
}

pub(super) struct Doc<'a> {
    data: &'a [u8],
    xref: HashMap<u32, Entry>,
    pub trailer: Dict,
    cache: RefCell<HashMap<u32, Obj>>,
    /// Object streams already parsed: object number to offsets.
    objstm: RefCell<HashMap<u32, Rc<ObjStm>>>,
    /// Objects being parsed (a stream whose `/Length` refers to itself).
    loading: RefCell<HashSet<u32>>,
    /// The table rebuilt by scanning, when the stored one proved wrong.
    scanned: RefCell<Option<HashMap<u32, Entry>>>,
    /// Something had to be repaired or skipped.
    pub damaged: RefCell<bool>,
    /// The key of an encrypted document opened with a password.
    crypt: Option<Crypt>,
    /// Encrypted, and not readable without a password (or not by a handler known).
    pub locked: bool,
}

impl<'a> Doc<'a> {
    pub fn open(data: &'a [u8]) -> Doc<'a> {
        Doc::open_with(data, &crate::crypto::document_passwords::get())
    }

    /// [`open`](Doc::open) with the user `passwords` to try, after the empty
    /// one, on an encrypted document.
    pub fn open_with(data: &'a [u8], passwords: &[String]) -> Doc<'a> {
        let mut doc = Doc {
            data,
            xref: HashMap::new(),
            trailer: Dict::default(),
            cache: RefCell::default(),
            objstm: RefCell::default(),
            loading: RefCell::default(),
            scanned: RefCell::default(),
            damaged: RefCell::new(false),
            crypt: None,
            locked: false,
        };
        let ok = doc.read_xref_chain();
        if !ok || doc.trailer.get(b"Root").is_none() {
            *doc.damaged.borrow_mut() = true;
            let (table, trailer) = scan(data);
            for (k, v) in table {
                doc.xref.entry(k).or_insert(v);
            }
            if doc.trailer.get(b"Root").is_none() {
                doc.trailer = trailer;
            }
        }
        doc.start_decryption(passwords);
        doc
    }

    /// Reads `/Encrypt` (itself never encrypted) and, if the empty password
    /// or one of `passwords` opens the document, decrypts what is loaded from now on.
    fn start_decryption(&mut self, passwords: &[String]) {
        if self.trailer.get(b"Encrypt").is_none() {
            return;
        }
        let enc = self.get_in(&self.trailer.clone(), b"Encrypt");
        let id0 = self
            .get_in(&self.trailer.clone(), b"ID")
            .as_array()
            .and_then(|a| a.first().map(|o| self.resolve(o)))
            .and_then(|o| o.as_str().map(<[u8]>::to_vec))
            .unwrap_or_default();
        match enc.as_dict().map(|d| crypt::setup(d, &id0, passwords)) {
            Some(Setup::Crypt(c)) => {
                // Objects read so far (the encryption dictionary, an xref
                // stream) were not encrypted: keep them, drop the rest.
                self.crypt = Some(c);
                let keep = match self.trailer.get(b"Encrypt") {
                    Some(Obj::Ref(n, _)) => Some(*n),
                    _ => None,
                };
                self.cache.borrow_mut().retain(|k, _| Some(*k) == keep);
            }
            _ => self.locked = true,
        }
    }

    fn read_xref_chain(&mut self) -> bool {
        let Some(start) = startxref(self.data) else {
            return false;
        };
        let mut offset = start;
        let mut seen = HashSet::new();
        let mut first = true;
        while seen.insert(offset) && seen.len() <= MAX_SECTIONS {
            let Some(trailer) = self.read_section(offset) else {
                return !first;
            };
            if first {
                self.trailer = trailer.clone();
                first = false;
            }
            // A hybrid file's cross-reference stream.
            if let Some(x) = trailer.get(b"XRefStm").and_then(Obj::as_int) {
                let _ = self.read_section(x as usize);
            }
            match trailer.get(b"Prev").and_then(Obj::as_int) {
                Some(p) if p >= 0 => offset = p as usize,
                _ => break,
            }
        }
        true
    }

    /// One cross-reference section (table or stream) at `offset`; entries
    /// already known (from a newer section) are kept.
    fn read_section(&mut self, offset: usize) -> Option<Dict> {
        let mut lx = Lexer::new(self.data, offset);
        lx.skip_white();
        if self.data.get(lx.pos..lx.pos + 4) == Some(b"xref") {
            lx.pos += 4;
            loop {
                let save = lx.pos;
                match (lx.next(), lx.next()) {
                    (Some(Token::Obj(Obj::Int(first))), Some(Token::Obj(Obj::Int(count)))) => {
                        if first < 0 || !(0..=10_000_000).contains(&count) {
                            return None;
                        }
                        for i in 0..count {
                            let (Some(Token::Obj(Obj::Int(off))), Some(_), Some(Token::Word(kind))) =
                                (lx.next(), lx.next(), lx.next())
                            else {
                                return None;
                            };
                            let n = (first + i) as u32;
                            if kind == b"n" && off > 0 {
                                self.xref.entry(n).or_insert(Entry::At(off as usize));
                            }
                        }
                    }
                    _ => {
                        lx.pos = save;
                        break;
                    }
                }
            }
            lx.skip_white();
            if self.data.get(lx.pos..lx.pos + 7) != Some(b"trailer") {
                return None;
            }
            lx.pos += 7;
            return lx.object().and_then(|o| o.as_dict().cloned());
        }
        // A cross-reference stream.
        let (_, _, obj) = parse_indirect(self, offset)?;
        let Obj::Stream(s) = obj else { return None };
        let (data, _) = filters::decode(self, &s).ok()?;
        let w: Vec<usize> = s
            .dict
            .get(b"W")?
            .as_array()?
            .iter()
            .map(|o| o.as_int().unwrap_or(0).clamp(0, 8) as usize)
            .collect();
        if w.len() < 3 {
            return None;
        }
        let size = s.dict.get(b"Size").and_then(Obj::as_int).unwrap_or(0);
        let index: Vec<i64> = match s.dict.get(b"Index").and_then(Obj::as_array) {
            Some(a) => a.iter().map(|o| o.as_int().unwrap_or(0)).collect(),
            None => vec![0, size],
        };
        let row = w[0] + w[1] + w[2];
        if row == 0 {
            return None;
        }
        let field = |b: &[u8]| b.iter().fold(0u64, |v, &x| (v << 8) | u64::from(x));
        let mut rows = data.chunks_exact(row);
        for pair in index.chunks(2) {
            let (first, count) = (
                pair[0].max(0),
                pair.get(1).copied().unwrap_or(0).clamp(0, 10_000_000),
            );
            for i in 0..count {
                let Some(r) = rows.next() else { break };
                let kind = if w[0] == 0 { 1 } else { field(&r[..w[0]]) };
                let a = field(&r[w[0]..w[0] + w[1]]);
                let b = field(&r[w[0] + w[1]..]);
                let n = (first + i) as u32;
                match kind {
                    1 => {
                        self.xref.entry(n).or_insert(Entry::At(a as usize));
                    }
                    2 => {
                        self.xref.entry(n).or_insert(Entry::InStream {
                            stream: a as u32,
                            index: b as u32,
                        });
                    }
                    _ => {}
                }
            }
        }
        Some(s.dict.clone())
    }

    /// Object `n`, parsed (and cached).
    pub fn get(&self, n: u32) -> Obj {
        if let Some(o) = self.cache.borrow().get(&n) {
            return o.clone();
        }
        // Objects loading while others load (a stream's `/Length 5 0 R`,
        // object 5 a stream whose length is the next one...): a chain this
        // deep is damage, ended here -- never the stack (an overflow aborts
        // the application). Not cached: met from a shallower place, the
        // object is read.
        if self.loading.borrow().len() >= MAX_NESTED_LOADS {
            return Obj::Null;
        }
        if !self.loading.borrow_mut().insert(n) {
            return Obj::Null;
        }
        let entry = self.xref.get(&n).copied();
        let mut obj = entry.and_then(|e| self.load(n, e));
        if obj.is_none() {
            // The table pointed somewhere else: the scanned one may know.
            let scanned = self
                .scanned
                .borrow_mut()
                .get_or_insert_with(|| scan(self.data).0)
                .get(&n)
                .copied();
            if let Some(e) = scanned {
                *self.damaged.borrow_mut() = true;
                obj = self.load(n, e);
            }
        }
        self.loading.borrow_mut().remove(&n);
        let obj = obj.unwrap_or(Obj::Null);
        self.cache.borrow_mut().insert(n, obj.clone());
        obj
    }

    fn load(&self, n: u32, e: Entry) -> Option<Obj> {
        match e {
            Entry::At(off) => {
                let (num, gen, obj) = parse_indirect(self, off)?;
                if num != n {
                    return None;
                }
                Some(match &self.crypt {
                    Some(c) => c.object(n, gen, &obj),
                    None => obj,
                })
            }
            Entry::InStream { stream, index } => {
                let parsed = self.objstm.borrow().get(&stream).cloned();
                let parsed = match parsed {
                    Some(p) => p,
                    None => {
                        let Obj::Stream(s) = self.get(stream) else {
                            return None;
                        };
                        let (data, _) = filters::decode(self, &s).ok()?;
                        let count = s
                            .dict
                            .get(b"N")
                            .and_then(Obj::as_int)
                            .unwrap_or(0)
                            .clamp(0, 1_000_000) as usize;
                        let first = s
                            .dict
                            .get(b"First")
                            .and_then(Obj::as_int)
                            .unwrap_or(0)
                            .max(0) as usize;
                        let mut lx = Lexer::new(&data, 0);
                        let mut offsets = Vec::with_capacity(count.min(4096));
                        for _ in 0..count {
                            let (Some(Token::Obj(Obj::Int(num))), Some(Token::Obj(Obj::Int(off)))) =
                                (lx.next(), lx.next())
                            else {
                                break;
                            };
                            offsets.push((num.max(0) as u32, first + off.max(0) as usize));
                        }
                        let p = Rc::new((data, offsets));
                        self.objstm.borrow_mut().insert(stream, p.clone());
                        p
                    }
                };
                let (data, offsets) = &*parsed;
                let &(num, off) = offsets
                    .get(index as usize)
                    .filter(|(num, _)| *num == n)
                    .or_else(|| offsets.iter().find(|(num, _)| *num == n))?;
                let _ = num;
                Lexer::new(data, off).object()
            }
        }
    }

    /// `o` with references followed.
    pub fn resolve(&self, o: &Obj) -> Obj {
        let mut o = o.clone();
        for _ in 0..MAX_RESOLVE {
            match o {
                Obj::Ref(n, _) => o = self.get(n),
                _ => return o,
            }
        }
        Obj::Null
    }

    /// Entry `key` of `d`, resolved.
    pub fn get_in(&self, d: &Dict, key: &[u8]) -> Obj {
        d.get(key).map_or(Obj::Null, |o| self.resolve(o))
    }

    /// Array `o` as numbers, its elements resolved (widths and the like
    /// may be indirect).
    pub fn floats(&self, o: &Obj) -> Vec<f32> {
        self.resolve(o)
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|x| self.resolve(x).as_f32().unwrap_or(0.0))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The root of the page tree of the catalog `catalog`: its `/Pages`, or,
    /// when that is gone (a file cut before the tree, or the tree's root), a
    /// tree made of the page objects found in the file, in file order.
    pub fn pages_root(&self, catalog: &Dict) -> Option<Dict> {
        if let Some(pages) = self.dict_in(catalog, b"Pages") {
            if pages.get(b"Kids").is_some() {
                return Some(pages);
            }
        }
        let lone = page_objects(self.data);
        if lone.is_empty() {
            return None;
        }
        let kids: Vec<Obj> = lone.iter().map(|&n| Obj::Ref(n, 0)).collect();
        Some(Dict(vec![
            (Rc::from(&b"Kids"[..]), Obj::Array(Rc::new(kids.clone()))),
            (Rc::from(&b"Count"[..]), Obj::Int(kids.len() as i64)),
        ]))
    }

    pub fn dict_in(&self, d: &Dict, key: &[u8]) -> Option<Dict> {
        self.get_in(d, key).as_dict().cloned()
    }
}

/// The offset after the last `startxref`.
fn startxref(data: &[u8]) -> Option<usize> {
    let tail_start = data.len().saturating_sub(4096);
    let tail = &data[tail_start..];
    let at = tail.windows(9).rposition(|w| w == b"startxref")?;
    match Lexer::new(data, tail_start + at + 9).next()? {
        Token::Obj(Obj::Int(o)) if o >= 0 && (o as usize) < data.len() => Some(o as usize),
        _ => None,
    }
}

/// `n g obj ... endobj` at `offset`: its number and object (a stream's
/// data included).
fn parse_indirect(doc: &Doc, offset: usize) -> Option<(u32, u16, Obj)> {
    let data = doc.data;
    let mut lx = Lexer::new(data, offset);
    let (Some(Token::Obj(Obj::Int(n))), Some(Token::Obj(Obj::Int(gen))), Some(Token::Word(b"obj"))) =
        (lx.next(), lx.next(), lx.next())
    else {
        return None;
    };
    let n = u32::try_from(n).ok()?;
    let gen = u16::try_from(gen).unwrap_or(0);
    let obj = lx.object()?;
    lx.skip_white();
    if data.get(lx.pos..lx.pos + 6) != Some(b"stream") {
        return Some((n, gen, obj));
    }
    let Obj::Dict(dict) = obj else {
        return Some((n, gen, obj));
    };
    let mut start = lx.pos + 6;
    if data.get(start) == Some(&b'\r') {
        start += 1;
    }
    if data.get(start) == Some(&b'\n') {
        start += 1;
    }
    // The stated length if `endstream` follows it, else up to `endstream`.
    let stated = match dict.get(b"Length") {
        Some(Obj::Ref(r, _)) if *r != n => doc.get(*r).as_int(),
        Some(o) => o.as_int(),
        None => None,
    };
    let ends_at = |end: usize| {
        let mut l = Lexer::new(data, end);
        l.skip_white();
        data.get(l.pos..l.pos + 9) == Some(b"endstream")
    };
    let end = match stated {
        Some(len)
            if len >= 0
                && start
                    .checked_add(len as usize)
                    .is_some_and(|e| e <= data.len() && ends_at(e)) =>
        {
            start + len as usize
        }
        _ => {
            *doc.damaged.borrow_mut() = true;
            let rest = &data[start.min(data.len())..];
            let found = rest
                .windows(9)
                .position(|w| w == b"endstream")
                .unwrap_or(rest.len());
            let mut end = start + found;
            // The end-of-line before `endstream` isn't data.
            if end > start && data.get(end - 1) == Some(&b'\n') {
                end -= 1;
            }
            if end > start && data.get(end - 1) == Some(&b'\r') {
                end -= 1;
            }
            end
        }
    };
    let raw = data.get(start..end).unwrap_or_default().to_vec();
    Some((
        n,
        gen,
        Obj::Stream(Rc::new(Stream {
            dict: (*dict).clone(),
            raw,
        })),
    ))
}

/// Every `n g obj` of the file (the last definition of each wins) and a
/// trailer: the last `trailer` dictionary, or one naming the catalog.
/// The numbers of the objects that are pages (`/Type /Page`), in file order:
/// what is left to show of a file whose page tree is lost. A linear scan,
/// bounded, for damaged files only.
fn page_objects(data: &[u8]) -> Vec<u32> {
    const MAX_PAGES: usize = 5_000;
    let mut out: Vec<u32> = Vec::new();
    let mut i = 0;
    while let Some(found) = data[i..].windows(5).position(|w| w == b"/Page") {
        let at = i + found;
        i = at + 5;
        if data.get(at + 5) == Some(&b's') {
            continue;
        }
        // Preceded by `/Type` (white space between).
        let before = data[..at]
            .iter()
            .rposition(|&b| !super::object::is_white(b))
            .map_or(0, |p| p + 1);
        if !data[..before].ends_with(b"/Type") {
            continue;
        }
        // The object it is in: the last `n g obj` before it.
        let window = &data[at.saturating_sub(4096)..at];
        let Some(obj) = window.windows(3).rposition(|w| w == b"obj") else {
            continue;
        };
        let head = &window[..obj];
        let words: Vec<&[u8]> = head
            .rsplit(|&b| super::object::is_white(b))
            .filter(|w| !w.is_empty())
            .take(2)
            .collect();
        let Some(n) = words
            .get(1)
            .and_then(|w| std::str::from_utf8(w).ok())
            .and_then(|w| w.parse::<u32>().ok())
        else {
            continue;
        };
        if out.last() != Some(&n) && !out.contains(&n) {
            out.push(n);
            if out.len() >= MAX_PAGES {
                break;
            }
        }
    }
    out
}

fn scan(data: &[u8]) -> (HashMap<u32, Entry>, Dict) {
    let mut table = HashMap::new();
    let mut trailer = Dict::default();
    let mut catalog = None;
    let mut pages_root = None;
    let mut i = 0;
    while let Some(found) = data[i..].windows(3).position(|w| w == b"obj") {
        let at = i + found;
        i = at + 3;
        // Walk back over "n g ".
        let mut j = at;
        let back = |j: &mut usize, digits: bool| {
            let start = *j;
            while *j > 0
                && (if digits {
                    data[*j - 1].is_ascii_digit()
                } else {
                    super::object::is_white(data[*j - 1])
                })
            {
                *j -= 1;
            }
            start != *j
        };
        if !(back(&mut j, false) && back(&mut j, true)) {
            continue;
        }
        let gen_start = j;
        if !(back(&mut j, false) && back(&mut j, true)) {
            continue;
        }
        let Ok(n) = std::str::from_utf8(&data[j..gen_start])
            .unwrap_or("")
            .trim()
            .parse::<u32>()
        else {
            continue;
        };
        table.insert(n, Entry::At(j));
        if catalog.is_none()
            && data[at..(at + 200).min(data.len())]
                .windows(8)
                .any(|w| w == b"/Catalog")
        {
            catalog = Some(n);
        }
        if pages_root.is_none() {
            // The object up to its end (bounded): a `/Type /Pages` with no
            // `/Parent` is the root of the page tree.
            let body = &data[at..(at + 65_536).min(data.len())];
            let body = &body[..body
                .windows(6)
                .position(|w| w == b"endobj")
                .unwrap_or(body.len())];
            let has = |needle: &[u8]| body.windows(needle.len()).any(|w| w == needle);
            if (has(b"/Type /Pages") || has(b"/Type/Pages")) && !has(b"/Parent") {
                pages_root = Some(n);
            }
        }
    }
    let mut k = 0;
    while let Some(found) = data[k..].windows(7).position(|w| w == b"trailer") {
        let at = k + found + 7;
        k = at;
        if let Some(Obj::Dict(d)) = Lexer::new(data, at).object() {
            if d.get(b"Root").is_some() {
                trailer = (*d).clone();
            }
        }
    }
    if trailer.get(b"Root").is_none() {
        if let Some(n) = catalog {
            trailer.0.push((Rc::from(&b"Root"[..]), Obj::Ref(n, 0)));
        } else if let Some(n) = pages_root {
            // A file cut before its catalog (written last): the pages are
            // still there, a catalog of its own is made for them.
            let pages = Dict(vec![(Rc::from(&b"Pages"[..]), Obj::Ref(n, 0))]);
            trailer
                .0
                .push((Rc::from(&b"Root"[..]), Obj::Dict(Rc::new(pages))));
        } else if !table.is_empty() {
            // Not even a page tree survived: a catalog with nothing in it,
            // for `Doc::pages_root` to gather the lone pages for.
            trailer
                .0
                .push((Rc::from(&b"Root"[..]), Obj::Dict(Rc::new(Dict::default()))));
        }
    }
    (table, trailer)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A chain of streams each of whose length is the next object (thousands
    /// deep) ends without exhausting the stack.
    #[test]
    fn a_long_chain_of_indirect_lengths_ends() {
        let mut pdf = b"%PDF-1.4\n".to_vec();
        for n in 1..=5000u32 {
            pdf.extend(
                format!(
                    "{n} 0 obj << /Length {} 0 R >> stream\nab\nendstream endobj\n",
                    n + 1
                )
                .as_bytes(),
            );
        }
        pdf.extend(b"5001 0 obj 2 endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n");
        let doc = Doc::open(&pdf);
        let _ = doc.get(1);
    }
}
