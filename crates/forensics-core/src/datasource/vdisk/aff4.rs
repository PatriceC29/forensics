//! AFF4 (Advanced Forensic Format 4, the standard's `aff4:` schema): a
//! ZIP64 container holding an RDF description (`information.turtle`) and
//! the image's data as **streams**:
//!
//! - an **image stream** (`aff4:ImageStream`): fixed-size chunks (stored, or
//!   deflate, Snappy or LZ4 -- `aff4:compressionMethod`) grouped in **bevies**,
//!   one ZIP member `<stream>/%08d` each with a companion `.index` (an array of
//!   `u64` offset and `u32` length, little-endian, one per chunk);
//! - a **map** (`aff4:Map`): `<map>/map`, 28-byte records (`u64` address in
//!   the map, `u64` length, `u64` address in the target, `u32` target number,
//!   little-endian) and `<map>/idx`, the targets one URN to a line; what no
//!   record covers is zeros (or `aff4:mapGapDefaultStream`). Targets are image
//!   streams, other maps, `aff4:Zero`, `aff4:SymbolicStreamXX` (the byte `XX`
//!   repeated) and the repeated-string streams.
//!
//! An **image** (`aff4:Image` and its subclasses) names the map or stream
//! that is its bytes (`aff4:dataStream`) and its size. The first one is the
//! disk; the others are counted in the source's details. Refused by name:
//! logical images (AFF4-L: files, not a disk), a description in YAML, volumes
//! split across several files, chunks of a ZIP member that is itself
//! compressed.
//!
//! Written from the standard's description (the `aff4/Standard` repository's
//! v1.0a draft) and checked on a real BlackBag container; the standard is
//! silent on byte order and record packing, which the reference
//! implementations settle as above.

use crate::util::snappy;
use std::collections::{HashMap, HashSet};
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;

use super::{
    invalid, le16, le32, le64, read_exact_at, unsupported, Format, Layout, Lru, Run, VirtualDisk,
};
use crate::datasource::ewf_image::cache_budget_bytes;
use crate::datasource::file_source::FileDataSource;
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::archive::zip;

const NS: &str = "http://aff4.org/Schema#";
const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";

/// The description and the small members (`version.txt`, `idx`) read at most this big.
const MAX_TEXT: u64 = 64 << 20;
/// A map (28 bytes a record) read at most this big.
const MAX_MAP: u64 = 256 << 20;
/// The central directory read at most this big.
const MAX_DIRECTORY: u64 = 512 << 20;
/// Chunks at most this big (the standard's are 32 KiB).
const MAX_CHUNK: u64 = 64 << 20;
/// Chunks in a bevy, at most.
const MAX_PER_BEVY: u64 = 1 << 20;
/// Levels of maps that name maps.
const MAX_DEPTH: usize = 8;
/// Period of the repeated-string and symbolic streams.
const PATTERN: usize = 64 << 10;

/// Whether the first bytes of a file are an AFF4 container's: a ZIP whose
/// first member is the volume's description (the standard puts it first).
pub(super) fn is_container(head: &[u8]) -> bool {
    if head.len() < 30 || &head[..4] != b"PK\x03\x04" {
        return false;
    }
    let name_len = le16(head, 26) as usize;
    let name = head.get(30..30 + name_len).unwrap_or(&[]);
    matches!(name, b"container.description" | b"version.txt")
}

// --- the ZIP container --------------------------------------------------------

#[derive(Clone, Copy)]
struct Member {
    method: u16,
    compressed: u64,
    header: u64,
}

struct Zip {
    /// Members by their decoded name (`aff4%3A%2F%2F...` -> `aff4://...`).
    members: HashMap<String, Member>,
    comment: String,
}

fn read_zip(file: &FileDataSource) -> io::Result<Zip> {
    // The archive reader's own: ZIP64, the end record found under padding, the
    // bounds on what the directory claims.
    let dir = zip::read_directory(file, MAX_DIRECTORY)
        .map_err(|e| invalid(format!("AFF4 : {e}")))?
        .ok_or_else(|| invalid("AFF4 : fin de l'archive ZIP introuvable (fichier tronqué ?)"))?;
    let members = dir
        .entries
        .into_iter()
        .map(|e| {
            (
                crate::util::percent_decode(&e.name, false),
                Member {
                    method: e.method,
                    compressed: e.compressed,
                    header: e.local_offset,
                },
            )
        })
        .collect();
    Ok(Zip {
        members,
        comment: dir.comment,
    })
}

/// Where a member's bytes start, from its local header.
fn data_start(file: &FileDataSource, m: &Member) -> io::Result<u64> {
    zip::data_start(file, m.header).map_err(|e| invalid(format!("AFF4 : {e}")))
}

/// A member's content (stored, or deflated), at most `cap` bytes.
fn read_member(file: &FileDataSource, m: &Member, cap: u64) -> io::Result<Vec<u8>> {
    let start = data_start(file, m)?;
    let len = m.compressed.min(file.len().saturating_sub(start));
    match m.method {
        0 => {
            if len > cap {
                return Err(invalid("AFF4 : membre trop grand"));
            }
            let mut b = vec![0u8; len as usize];
            read_exact_at(file, start, &mut b)?;
            Ok(b)
        }
        8 => {
            if len > cap {
                return Err(invalid("AFF4 : membre trop grand"));
            }
            let mut packed = vec![0u8; len as usize];
            read_exact_at(file, start, &mut packed)?;
            let mut out = Vec::new();
            flate2::read::DeflateDecoder::new(packed.as_slice())
                .take(cap)
                .read_to_end(&mut out)?;
            Ok(out)
        }
        other => Err(invalid(format!("AFF4 : membre ZIP de méthode {other}"))),
    }
}

// --- the RDF description (Turtle) -----------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Obj {
    Iri(String),
    /// A literal and its datatype (`aff4:SHA1`...), expanded.
    Lit(String, Option<String>),
}

impl Obj {
    fn text(&self) -> &str {
        match self {
            Obj::Iri(s) | Obj::Lit(s, _) => s,
        }
    }
}

#[derive(Debug)]
struct Triple {
    s: String,
    p: String,
    o: Obj,
}

#[derive(Debug, PartialEq)]
enum Tok {
    Iri(String),
    Word(String),
    Lit(String, Option<String>),
    Punct(char),
}

fn tokens(text: &str) -> Vec<Tok> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    let word_end = |c: char| c.is_whitespace() || ";,\"<>[]()".contains(c);
    while i < chars.len() {
        let c = chars[i];
        match c {
            _ if c.is_whitespace() => i += 1,
            '#' => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '<' => {
                let start = i + 1;
                while i < chars.len() && chars[i] != '>' {
                    i += 1;
                }
                out.push(Tok::Iri(chars[start..i.min(chars.len())].iter().collect()));
                i += 1;
            }
            '"' => {
                let mut s = String::new();
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        i += 1;
                        s.push(match chars[i] {
                            'n' => '\n',
                            't' => '\t',
                            'r' => '\r',
                            other => other,
                        });
                    } else {
                        s.push(chars[i]);
                    }
                    i += 1;
                }
                i += 1;
                let mut datatype = None;
                if chars.get(i..i + 2).is_some_and(|c| c == ['^', '^']) {
                    i += 2;
                    if chars.get(i) == Some(&'<') {
                        let start = i + 1;
                        while i < chars.len() && chars[i] != '>' {
                            i += 1;
                        }
                        datatype = Some(chars[start..i.min(chars.len())].iter().collect());
                        i += 1;
                    } else {
                        let start = i;
                        while i < chars.len() && !word_end(chars[i]) {
                            i += 1;
                        }
                        datatype = Some(chars[start..i].iter().collect());
                    }
                } else if chars.get(i) == Some(&'@') {
                    while i < chars.len() && !word_end(chars[i]) {
                        i += 1;
                    }
                }
                out.push(Tok::Lit(s, datatype));
            }
            ';' | ',' | '[' | ']' | '(' | ')' => {
                out.push(Tok::Punct(c));
                i += 1;
            }
            _ => {
                let start = i;
                while i < chars.len() && !word_end(chars[i]) {
                    i += 1;
                }
                // A character that ends a word but starts no token of its own (a
                // stray `>`) is skipped: without this the loop never moved on.
                if i == start {
                    i += 1;
                    continue;
                }
                let mut word: String = chars[start..i].iter().collect();
                // A final dot ends the statement; one inside a word (a number) doesn't.
                let ends = word == "." || (word.len() > 1 && word.ends_with('.'));
                if ends {
                    word.pop();
                }
                if !word.is_empty() {
                    out.push(Tok::Word(word));
                }
                if ends {
                    out.push(Tok::Punct('.'));
                }
            }
        }
    }
    out
}

struct Graph {
    triples: Vec<Triple>,
    /// The triples' positions sorted by subject, so a lookup is a binary search,
    /// not a scan of them all (an AFF4-L container of many files has hundreds of
    /// thousands), with no copy of the subjects.
    by_subject: Vec<usize>,
}

/// An IRI against a base: `<>` is the base, an absolute one (a scheme) stays.
fn resolve(iri: &str, base: &str) -> String {
    if iri.is_empty() {
        base.to_string()
    } else if iri.contains(':') {
        iri.to_string()
    } else {
        format!("{}/{}", base.trim_end_matches('/'), iri)
    }
}

fn parse_turtle(text: &str, base: &str) -> Graph {
    let toks = tokens(text);
    let mut base = base.to_string();
    let mut prefixes: HashMap<String, String> = HashMap::new();
    let mut triples = Vec::new();
    let mut i = 0;
    // A term as its full text: an IRI, a prefixed name, `a`.
    let term = |t: &Tok, prefixes: &HashMap<String, String>, base: &str| -> Option<Obj> {
        Some(match t {
            Tok::Iri(s) => Obj::Iri(resolve(s, base)),
            Tok::Lit(s, d) => Obj::Lit(
                s.clone(),
                d.as_ref().map(|d| match d.split_once(':') {
                    Some((p, l)) if prefixes.contains_key(p) => format!("{}{l}", prefixes[p]),
                    _ => d.clone(),
                }),
            ),
            Tok::Word(w) if w == "a" => Obj::Iri(RDF_TYPE.to_string()),
            Tok::Word(w) if w == "true" || w == "false" => Obj::Lit(w.clone(), None),
            Tok::Word(w) => match w.split_once(':') {
                Some((p, l)) => Obj::Iri(format!("{}{l}", prefixes.get(p)?)),
                None => Obj::Lit(w.clone(), None),
            },
            Tok::Punct(_) => return None,
        })
    };
    while i < toks.len() {
        match &toks[i] {
            Tok::Word(w)
                if w.eq_ignore_ascii_case("@prefix") || w.eq_ignore_ascii_case("prefix") =>
            {
                if let (Some(Tok::Word(name)), Some(Tok::Iri(iri))) =
                    (toks.get(i + 1), toks.get(i + 2))
                {
                    prefixes.insert(name.trim_end_matches(':').to_string(), iri.clone());
                }
                i += 3;
            }
            Tok::Word(w) if w.eq_ignore_ascii_case("@base") || w.eq_ignore_ascii_case("base") => {
                if let Some(Tok::Iri(iri)) = toks.get(i + 1) {
                    base = iri.clone();
                }
                i += 2;
            }
            Tok::Punct('.') => i += 1,
            t => {
                let Some(Obj::Iri(subject)) = term(t, &prefixes, &base) else {
                    // Blank nodes and collections are not used by AFF4: skip the statement.
                    while i < toks.len() && toks[i] != Tok::Punct('.') {
                        i += 1;
                    }
                    continue;
                };
                i += 1;
                // predicate objects { , objects } { ; predicate ... } .
                'statement: while i < toks.len() {
                    let Some(Obj::Iri(predicate)) =
                        toks.get(i).and_then(|t| term(t, &prefixes, &base))
                    else {
                        break;
                    };
                    i += 1;
                    loop {
                        if let Some(object) = toks.get(i).and_then(|t| term(t, &prefixes, &base)) {
                            triples.push(Triple {
                                s: subject.clone(),
                                p: predicate.clone(),
                                o: object,
                            });
                            i += 1;
                        }
                        match toks.get(i) {
                            Some(Tok::Punct(',')) => i += 1,
                            Some(Tok::Punct(';')) => {
                                i += 1;
                                // `; .` ends the statement as well.
                                if toks.get(i) == Some(&Tok::Punct('.')) {
                                    i += 1;
                                    break 'statement;
                                }
                                break;
                            }
                            Some(Tok::Punct('.')) => {
                                i += 1;
                                break 'statement;
                            }
                            _ => break 'statement,
                        }
                    }
                }
            }
        }
    }
    Graph::new(triples)
}

impl Graph {
    fn new(triples: Vec<Triple>) -> Graph {
        let mut by_subject: Vec<usize> = (0..triples.len()).collect();
        // Stable: a subject's triples keep their order of appearance.
        by_subject.sort_by(|&a, &b| triples[a].s.cmp(&triples[b].s));
        Graph {
            triples,
            by_subject,
        }
    }

    fn objects(&self, subject: &str, predicate: &str) -> Vec<&Obj> {
        let start = self
            .by_subject
            .partition_point(|&i| self.triples[i].s.as_str() < subject);
        self.by_subject[start..]
            .iter()
            .map(|&i| &self.triples[i])
            .take_while(|t| t.s == subject)
            .filter(|t| t.p == predicate)
            .map(|t| &t.o)
            .collect()
    }

    fn attr(&self, subject: &str, name: &str) -> Option<&Obj> {
        self.objects(subject, &format!("{NS}{name}"))
            .into_iter()
            .next()
    }

    fn number(&self, subject: &str, name: &str) -> Option<u64> {
        self.attr(subject, name)?.text().trim().parse().ok()
    }

    fn is_a(&self, subject: &str, class: &str) -> bool {
        let class = format!("{NS}{class}");
        self.objects(subject, RDF_TYPE)
            .iter()
            .any(|o| o.text() == class)
    }

    /// Subjects in the order they first appear.
    fn subjects(&self) -> Vec<&str> {
        let mut seen = HashSet::new();
        self.triples
            .iter()
            .filter(|t| seen.insert(t.s.as_str()))
            .map(|t| t.s.as_str())
            .collect()
    }
}

// --- chunk compression ---------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Compression {
    Stored,
    Deflate,
    Snappy,
    Lz4,
}

impl Compression {
    fn of(method: Option<&str>) -> Result<Compression, ForensicsError> {
        let m = method.unwrap_or("").to_lowercase();
        Ok(
            if m.is_empty() || m.contains("nullcompressor") || m == "none" || m == "store" {
                Compression::Stored
            } else if m.contains("snappy") {
                Compression::Snappy
            } else if m.contains("lz4") {
                Compression::Lz4
            } else if m.contains("rfc1951")
                || m.contains("rfc1950")
                || m.contains("deflate")
                || m.contains("zlib")
            {
                Compression::Deflate
            } else {
                return Err(unsupported(format!(
                    "AFF4 : méthode de compression non prise en charge ({m})"
                )));
            },
        )
    }

    fn name(self) -> &'static str {
        match self {
            Compression::Stored => "none",
            Compression::Deflate => "deflate",
            Compression::Snappy => "snappy",
            Compression::Lz4 => "lz4",
        }
    }

    /// A chunk of `size` bytes once decoded.
    fn decode(self, packed: &[u8], size: usize) -> io::Result<Vec<u8>> {
        let out = match self {
            Compression::Stored => packed.to_vec(),
            Compression::Deflate => {
                // zlib-wrapped in practice, raw deflate by the letter of the standard.
                let mut out = Vec::new();
                let zlib = flate2::read::ZlibDecoder::new(packed)
                    .take(size as u64)
                    .read_to_end(&mut out);
                if zlib.is_err() || out.is_empty() {
                    out.clear();
                    flate2::read::DeflateDecoder::new(packed)
                        .take(size as u64)
                        .read_to_end(&mut out)?;
                }
                out
            }
            Compression::Snappy => {
                snappy(packed, size).ok_or_else(|| invalid("AFF4 : bloc Snappy invalide"))?
            }
            Compression::Lz4 => {
                if packed.starts_with(&[0x04, 0x22, 0x4d, 0x18]) {
                    let mut out = Vec::new();
                    lz4_flex::frame::FrameDecoder::new(packed)
                        .take(size as u64)
                        .read_to_end(&mut out)?;
                    out
                } else {
                    lz4_flex::block::decompress(packed, size)
                        .map_err(|e| invalid(format!("AFF4 : bloc LZ4 invalide ({e})")))?
                }
            }
        };
        if out.len() < size {
            // The last chunk is padded with zeros up to the chunk size.
            let mut out = out;
            out.resize(size, 0);
            return Ok(out);
        }
        Ok(out)
    }
}

// --- streams ---------------------------------------------------------------------------

struct ImageStream {
    urn: String,
    chunk_size: u64,
    per_bevy: u64,
    size: u64,
    compression: Compression,
}

struct MapEntry {
    start: u64,
    len: u64,
    target_offset: u64,
    target: usize,
}

enum Target {
    Stream(usize),
    Zero,
    /// A byte repeated, or a string repeated, forever: one period of it.
    Pattern(Arc<Vec<u8>>),
}

struct MapStream {
    entries: Vec<MapEntry>,
    targets: Vec<Target>,
    gap: Target,
}

enum Stream {
    Image(ImageStream),
    Map(MapStream),
    /// Reserved while it is being built (a map naming itself reads as an error).
    Building,
}

/// One bevy: where its chunks start in the container and each chunk's place in it.
struct Bevy {
    start: u64,
    chunks: Vec<(u64, u32)>,
}

struct Aff4Layout {
    files: Vec<FileDataSource>,
    members: HashMap<String, Member>,
    streams: Vec<Stream>,
    root: usize,
    bevies: Lru<Bevy>,
    chunks: Lru<Vec<u8>>,
}

/// `unit` repeated over [`PATTERN`] bytes or a little more -- a whole number of
/// units, so that reading on past its end starts the unit again. Built once
/// per unit and shared: an index naming the same symbolic stream ten
/// thousand times is one pattern, not ten thousand of them (there are at most
/// 258 units: a byte each, `UNKNOWN`, `UNREADABLEDATA`).
fn pattern(unit: &[u8]) -> Target {
    type Built = HashMap<Vec<u8>, Arc<Vec<u8>>>;
    static BUILT: std::sync::Mutex<Option<Built>> = std::sync::Mutex::new(None);
    let unit = if unit.is_empty() { &[0u8][..] } else { unit };
    let mut built = BUILT.lock().unwrap_or_else(|p| p.into_inner());
    let p = built
        .get_or_insert_with(HashMap::new)
        .entry(unit.to_vec())
        .or_insert_with(|| {
            let n = PATTERN.div_ceil(unit.len()) * unit.len();
            Arc::new(unit.iter().copied().cycle().take(n).collect())
        });
    Target::Pattern(Arc::clone(p))
}

impl Aff4Layout {
    fn bevy(&self, id: usize, s: &ImageStream, n: u64) -> io::Result<Arc<Bevy>> {
        self.bevies.get(((id as u64) << 40) | n, || {
            let name = format!("{}/{:08}", s.urn, n);
            let seg = self.members.get(&name).ok_or_else(|| {
                invalid(format!("AFF4 : segment {n} du flux absent du conteneur"))
            })?;
            let index = self
                .members
                .get(&format!("{name}.index"))
                .ok_or_else(|| invalid(format!("AFF4 : index du segment {n} absent")))?;
            if seg.method != 0 {
                return Err(invalid("AFF4 : segment de données compressé par le ZIP"));
            }
            let file = &self.files[0];
            let raw = read_member(file, index, s.per_bevy * 12)?;
            Ok(Bevy {
                start: data_start(file, seg)?,
                chunks: raw
                    .chunks_exact(12)
                    .map(|r| (le64(r, 0), le32(r, 8)))
                    .collect(),
            })
        })
    }

    fn locate_stream(&self, id: usize, offset: u64, depth: usize) -> io::Result<(Run, u64)> {
        if depth > MAX_DEPTH {
            return Err(invalid("AFF4 : cartes imbriquées sans fin"));
        }
        match &self.streams[id] {
            Stream::Building => Err(invalid("AFF4 : flux incomplet")),
            Stream::Image(s) => self.locate_image(id, s, offset),
            Stream::Map(m) => {
                let after = m.entries.partition_point(|e| e.start <= offset);
                if let Some(e) = after.checked_sub(1).map(|i| &m.entries[i]) {
                    if offset < e.start + e.len {
                        let left = e.start + e.len - offset;
                        let target = m.targets.get(e.target).ok_or_else(|| {
                            invalid(format!("AFF4 : cible {} de la carte inconnue", e.target))
                        })?;
                        let (run, n) = self.locate_target(
                            target,
                            e.target_offset + (offset - e.start),
                            depth,
                        )?;
                        return Ok((run, n.min(left)));
                    }
                }
                let gap = m.entries.get(after).map_or(u64::MAX, |e| e.start - offset);
                let (run, n) = self.locate_target(&m.gap, offset, depth)?;
                Ok((run, n.min(gap)))
            }
        }
    }

    fn locate_target(&self, t: &Target, offset: u64, depth: usize) -> io::Result<(Run, u64)> {
        match t {
            Target::Zero => Ok((Run::Zero, u64::MAX)),
            Target::Pattern(p) => {
                let at = (offset % p.len() as u64) as usize;
                Ok((Run::Bytes(Arc::clone(p), at), (p.len() - at) as u64))
            }
            Target::Stream(id) => self.locate_stream(*id, offset, depth + 1),
        }
    }

    fn locate_image(&self, id: usize, s: &ImageStream, offset: u64) -> io::Result<(Run, u64)> {
        if offset >= s.size {
            return Ok((Run::Zero, u64::MAX));
        }
        let number = offset / s.chunk_size;
        let within = offset % s.chunk_size;
        let in_chunk = s.chunk_size.min(s.size - number * s.chunk_size);
        let left = in_chunk - within;
        let bevy = self.bevy(id, s, number / s.per_bevy)?;
        let &(at, len) = bevy
            .chunks
            .get((number % s.per_bevy) as usize)
            .ok_or_else(|| invalid(format!("AFF4 : le chunk {number} n'a pas d'entrée d'index")))?;
        let len = len as u64;
        // A chunk of the full size, or the last chunk at its own length, is stored as is.
        if s.compression == Compression::Stored || len == s.chunk_size || len == in_chunk {
            return Ok((
                Run::File {
                    file: 0,
                    offset: bevy.start + at + within,
                },
                left,
            ));
        }
        let data = self.chunks.get(((id as u64) << 40) | number, || {
            let mut packed = vec![0u8; len.min(s.chunk_size * 2) as usize];
            read_exact_at(&self.files[0], bevy.start + at, &mut packed)?;
            s.compression.decode(&packed, in_chunk as usize)
        })?;
        Ok((Run::Bytes(data, within as usize), left))
    }
}

impl Layout for Aff4Layout {
    fn locate(&self, offset: u64) -> io::Result<(Run, u64)> {
        self.locate_stream(self.root, offset, 0)
    }
    fn file(&self, index: usize) -> Option<&dyn DataSource> {
        self.files.get(index).map(|f| f as &dyn DataSource)
    }
}

// --- opening ------------------------------------------------------------------------------

struct Builder<'a> {
    file: &'a FileDataSource,
    members: &'a HashMap<String, Member>,
    graph: &'a Graph,
    streams: Vec<Stream>,
    done: HashMap<String, usize>,
}

impl Builder<'_> {
    fn member(&self, urn: &str, suffix: &str) -> Option<&Member> {
        self.members.get(&format!("{urn}{suffix}"))
    }

    fn target(&mut self, urn: &str, depth: usize) -> Result<Target, ForensicsError> {
        let low = urn.to_lowercase();
        if low.ends_with("#zero") || low.ends_with(":zero") || low.ends_with("symbolicstream00") {
            return Ok(Target::Zero);
        }
        if let Some(hex) = low.rsplit_once("symbolicstream").map(|(_, h)| h) {
            if let Ok(b) = u8::from_str_radix(hex, 16) {
                return Ok(pattern(&[b]));
            }
        }
        if low.ends_with("unknowndata") {
            return Ok(pattern(b"UNKNOWN"));
        }
        if low.ends_with("unreadabledata") {
            return Ok(pattern(b"UNREADABLEDATA"));
        }
        Ok(Target::Stream(self.stream(urn, depth + 1)?))
    }

    /// The stream `urn` names, built once.
    fn stream(&mut self, urn: &str, depth: usize) -> Result<usize, ForensicsError> {
        if depth > MAX_DEPTH {
            return Err(unsupported("AFF4 : cartes imbriquées sans fin"));
        }
        if let Some(&id) = self.done.get(urn) {
            return Ok(id);
        }
        let id = self.streams.len();
        self.streams.push(Stream::Building);
        self.done.insert(urn.to_string(), id);
        let g = self.graph;
        let stream = if g.is_a(urn, "Map") {
            let map = self
                .member(urn, "/map")
                .ok_or_else(|| unsupported(format!("AFF4 : carte {urn} sans segment « map »")))?;
            let bytes = read_member(self.file, map, MAX_MAP)?;
            let idx = self
                .member(urn, "/idx")
                .map(|m| read_member(self.file, m, MAX_TEXT))
                .transpose()?
                .unwrap_or_default();
            let mut targets = Vec::new();
            for line in String::from_utf8_lossy(&idx)
                .lines()
                .filter(|l| !l.trim().is_empty())
            {
                targets.push(self.target(line.trim(), depth)?);
            }
            if targets.is_empty() {
                targets.push(Target::Zero);
            }
            let gap = match g.attr(urn, "mapGapDefaultStream") {
                Some(o) => self.target(o.text(), depth)?,
                None => Target::Zero,
            };
            let mut entries: Vec<MapEntry> = bytes
                .chunks_exact(28)
                .map(|r| MapEntry {
                    start: le64(r, 0),
                    len: le64(r, 8),
                    target_offset: le64(r, 16),
                    target: le32(r, 24) as usize,
                })
                .filter(|e| e.len > 0 && e.start.checked_add(e.len).is_some())
                .collect();
            entries.sort_by_key(|e| e.start);
            // Where records overlap, the later one wins.
            for i in 1..entries.len() {
                let next = entries[i].start;
                if entries[i - 1].start + entries[i - 1].len > next {
                    entries[i - 1].len = next - entries[i - 1].start;
                }
            }
            entries.retain(|e| e.len > 0);
            Stream::Map(MapStream {
                entries,
                targets,
                gap,
            })
        } else if g.is_a(urn, "ImageStream") {
            let chunk_size = g.number(urn, "chunkSize").unwrap_or(32768);
            if chunk_size == 0 || chunk_size > MAX_CHUNK {
                return Err(unsupported(format!("AFF4 : taille de chunk {chunk_size}")));
            }
            let compression = Compression::of(g.attr(urn, "compressionMethod").map(Obj::text))?;
            let mut per_bevy = g.number(urn, "chunksInSegment").unwrap_or(0);
            if per_bevy == 0 {
                // Not recorded: the first bevy's index says how many a bevy holds.
                per_bevy = self
                    .member(urn, "/00000000.index")
                    .map_or(0, |m| m.compressed / 12);
            }
            if per_bevy == 0 || per_bevy > MAX_PER_BEVY {
                return Err(unsupported("AFF4 : nombre de chunks par segment inconnu"));
            }
            Stream::Image(ImageStream {
                urn: urn.to_string(),
                chunk_size,
                per_bevy,
                size: g
                    .number(urn, "size")
                    .ok_or_else(|| unsupported(format!("AFF4 : flux {urn} sans taille")))?,
                compression,
            })
        } else {
            return Err(unsupported(format!(
                "AFF4 : « {urn} » n'est ni une carte ni un flux d'image"
            )));
        };
        self.streams[id] = stream;
        Ok(id)
    }
}

/// A container read: its file, ZIP directory, description and volume URN.
struct Container {
    file: FileDataSource,
    zip: Zip,
    graph: Graph,
    volume: String,
}

fn load(path: &Path) -> Result<Container, ForensicsError> {
    let file = FileDataSource::open(path)?;
    let zip = read_zip(&file)?;
    let volume = match zip.members.get("container.description") {
        Some(m) => String::from_utf8_lossy(&read_member(&file, m, 4096)?)
            .trim()
            .to_string(),
        None => zip.comment.trim().to_string(),
    };
    let Some(turtle) = zip.members.get("information.turtle") else {
        return Err(unsupported(
            "AFF4 : description « information.turtle » absente (une description YAML n'est pas prise en charge)",
        ));
    };
    let graph = parse_turtle(
        &String::from_utf8_lossy(&read_member(&file, turtle, MAX_TEXT)?),
        &volume,
    );
    Ok(Container {
        file,
        zip,
        graph,
        volume,
    })
}

/// What a container records of the hashes of a stream (a map or an image
/// stream), to verify it against.
#[derive(Debug, Clone)]
pub struct RecordedHashes {
    pub urn: String,
    /// `"map"` or `"stream"`.
    pub kind: &'static str,
    pub size: u64,
    /// `(algorithm as the hash service names it, lower-case hexadecimal)`.
    pub hashes: Vec<(String, String)>,
}

/// The hashes an `aff4:` datatype names: (its last word, the name the hash
/// service knows -- none for one it cannot compute --, the image's detail key).
const HASH_KINDS: &[(&str, Option<&str>, &str)] = &[
    ("md5", Some("MD5"), "hash_md5"),
    ("sha1", Some("SHA-1"), "hash_sha1"),
    ("sha256", Some("SHA-256"), "hash_sha256"),
    ("sha512", Some("SHA-512"), "hash_sha512"),
    ("blake2b", None, "hash_blake2b"),
];

fn hash_kind(
    datatype: &str,
) -> Option<&'static (&'static str, Option<&'static str>, &'static str)> {
    let word = datatype.rsplit(['#', '/']).next()?;
    HASH_KINDS
        .iter()
        .find(|(w, _, _)| word.eq_ignore_ascii_case(w))
}

/// The algorithm names the hash service knows, from an `aff4:` datatype.
fn algorithm_name(datatype: &str) -> Option<&'static str> {
    hash_kind(datatype)?.1
}

/// The hashes the container at `path` records for its maps and image streams.
pub fn recorded_hashes(path: &Path) -> Result<Vec<RecordedHashes>, ForensicsError> {
    let c = load(path)?;
    let mut out = Vec::new();
    for subject in c.graph.subjects() {
        let kind = if c.graph.is_a(subject, "Map") {
            "map"
        } else if c.graph.is_a(subject, "ImageStream") {
            "stream"
        } else {
            continue;
        };
        let hashes: Vec<(String, String)> = c
            .graph
            .objects(subject, &format!("{NS}hash"))
            .into_iter()
            .filter_map(|h| match h {
                Obj::Lit(v, Some(t)) => Some((algorithm_name(t)?.to_string(), v.to_lowercase())),
                _ => None,
            })
            .collect();
        if let (false, Some(size)) = (hashes.is_empty(), c.graph.number(subject, "size")) {
            out.push(RecordedHashes {
                urn: subject.to_string(),
                kind,
                size,
                hashes,
            });
        }
    }
    Ok(out)
}

/// The bytes of one stream of the container (a map's, an image stream's), as
/// a source: what a recorded hash is the hash of.
pub fn open_stream(path: &Path, urn: &str) -> Result<VirtualDisk, ForensicsError> {
    open_with(path, Some(urn))
}

pub(super) fn open(path: &Path, _depth: usize) -> Result<VirtualDisk, ForensicsError> {
    open_with(path, None)
}

fn open_with(path: &Path, only: Option<&str>) -> Result<VirtualDisk, ForensicsError> {
    let Container {
        file,
        zip,
        graph,
        volume,
    } = load(path)?;
    let tool = zip
        .members
        .get("version.txt")
        .and_then(|m| read_member(&file, m, 4096).ok())
        .and_then(|b| {
            String::from_utf8_lossy(&b)
                .lines()
                .find_map(|l| l.strip_prefix("tool=").map(str::to_string))
        });
    // The images: a disk, a memory image, a container's extents...
    let images: Vec<&str> = graph
        .subjects()
        .into_iter()
        .filter(|s| {
            [
                "Image",
                "ContiguousImage",
                "DiscontiguousImage",
                "DiskImage",
            ]
            .iter()
            .any(|c| graph.is_a(s, c))
                && graph.attr(s, "dataStream").is_some()
        })
        .collect();
    let (image, data_stream) = match images.first().filter(|_| only.is_none()) {
        Some(&i) => (
            Some(i),
            graph.attr(i, "dataStream").map(|o| o.text().to_string()),
        ),
        None => (None, None),
    };
    let data_stream = match only.map(str::to_string).or(data_stream) {
        Some(d) => d,
        None => {
            // No image object: the biggest map or stream is the disk.
            graph
                .subjects()
                .into_iter()
                .filter(|s| graph.is_a(s, "Map") || graph.is_a(s, "ImageStream"))
                .max_by_key(|s| graph.number(s, "size").unwrap_or(0))
                .map(str::to_string)
                .ok_or_else(|| {
                    if graph.subjects().iter().any(|s| graph.is_a(s, "FileImage")) {
                        unsupported(
                            "AFF4 : image logique (AFF4-L, des fichiers), pas une image de disque",
                        )
                    } else {
                        unsupported("AFF4 : aucune image dans ce conteneur")
                    }
                })?
        }
    };
    let mut b = Builder {
        file: &file,
        members: &zip.members,
        graph: &graph,
        streams: Vec::new(),
        done: HashMap::new(),
    };
    let root = b.stream(&data_stream, 0)?;
    let streams = std::mem::take(&mut b.streams);
    let mut stream_urns: Vec<String> = b.done.keys().cloned().collect();
    stream_urns.sort();
    let size = image
        .and_then(|i| graph.number(i, "size"))
        .or_else(|| graph.number(&data_stream, "size"))
        .ok_or_else(|| unsupported("AFF4 : taille de l'image inconnue"))?;
    let mut details = vec![("format", "AFF4".to_string()), ("volume", volume.clone())];
    if let Some(t) = tool {
        details.push(("tool", t));
    }
    if let Some(i) = image {
        details.push(("image", i.to_string()));
        // The vendor's own class (`bbt:APFSContainerImage`) says what it is.
        let kinds: Vec<String> = graph
            .objects(i, RDF_TYPE)
            .into_iter()
            .filter_map(|o| o.text().rsplit(['#', '/']).next().map(str::to_string))
            .collect();
        details.push(("image_type", kinds.join(", ")));
        if images.len() > 1 {
            details.push((
                "other_images",
                images[1..]
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
            ));
        }
    }
    let mut chunk = 32768u64;
    for s in &streams {
        if let Stream::Image(s) = s {
            chunk = s.chunk_size;
            details.push(("compression", s.compression.name().to_string()));
            details.push(("chunk_size", s.chunk_size.to_string()));
            break;
        }
    }
    // The hashes recorded when the image was made (on the image, its map or its
    // image streams), to verify it against.
    for subject in image
        .into_iter()
        .chain(std::iter::once(data_stream.as_str()))
        .chain(stream_urns.iter().map(String::as_str))
    {
        for h in graph.objects(subject, &format!("{NS}hash")) {
            if let Obj::Lit(v, Some(t)) = h {
                let Some(&(_, _, key)) = hash_kind(t) else {
                    continue;
                };
                if !details.iter().any(|(k, _)| *k == key) {
                    details.push((key, v.clone()));
                }
            }
        }
    }
    let capacity = (cache_budget_bytes() as u64 / chunk.max(1)).clamp(16, 1 << 16) as usize;
    Ok(VirtualDisk::new(
        path,
        Format::Aff4,
        size,
        Box::new(Aff4Layout {
            files: vec![file],
            members: zip.members,
            streams,
            root,
            bevies: Lru::new(64),
            chunks: Lru::new(capacity),
        }),
        None,
        None,
        details,
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_stray_closing_bracket_in_the_turtle_is_skipped_not_looped_on() {
        // `<x>>`: the IRI takes the first `>`, the second starts no token of its own.
        let toks = tokens("<aff4://a> >> <aff4://b> > aff4:size \"3\" .");
        let iris = toks.iter().filter(|t| matches!(t, Tok::Iri(_))).count();
        assert_eq!(iris, 2);
        assert!(toks
            .iter()
            .any(|t| matches!(t, Tok::Word(w) if w == "aff4:size")));
        assert!(tokens(">").is_empty());
    }

    use std::io::Write;

    use super::*;

    /// The ZIP a container is, written the way the AFF4 libraries write it: stored
    /// members, names with the URN's `://` percent-encoded, the directory last.
    struct ZipBuilder {
        out: Vec<u8>,
        dir: Vec<(String, u64, u64)>,
    }

    impl ZipBuilder {
        fn new() -> Self {
            ZipBuilder {
                out: Vec::new(),
                dir: Vec::new(),
            }
        }

        fn add(&mut self, urn_or_name: &str, data: &[u8]) {
            let name = urn_or_name.replacen("://", "%3A%2F%2F", 1);
            let at = self.out.len() as u64;
            self.out.extend(b"PK\x03\x04");
            self.out.extend(20u16.to_le_bytes());
            self.out.extend([0u8; 2 + 2 + 2 + 2 + 4]);
            self.out.extend((data.len() as u32).to_le_bytes());
            self.out.extend((data.len() as u32).to_le_bytes());
            self.out.extend((name.len() as u16).to_le_bytes());
            self.out.extend(0u16.to_le_bytes());
            self.out.extend(name.as_bytes());
            self.out.extend(data);
            self.dir.push((name, at, data.len() as u64));
        }

        fn finish(mut self, zip64: bool, comment: &str) -> Vec<u8> {
            let dir_at = self.out.len() as u64;
            for (name, at, size) in std::mem::take(&mut self.dir) {
                self.out.extend(b"PK\x01\x02");
                self.out.extend([20u8, 0, 20, 0]);
                self.out.extend([0u8; 2 + 2 + 2 + 2 + 4]);
                self.out.extend((size as u32).to_le_bytes());
                self.out.extend((size as u32).to_le_bytes());
                self.out.extend((name.len() as u16).to_le_bytes());
                // ZIP64: the offset is all ones, and in an extra field.
                self.out
                    .extend((if zip64 { 12u16 } else { 0 }).to_le_bytes());
                self.out.extend([0u8; 2 + 2 + 2 + 4]);
                self.out
                    .extend(if zip64 { u32::MAX } else { at as u32 }.to_le_bytes());
                self.out.extend(name.as_bytes());
                if zip64 {
                    self.out.extend(1u16.to_le_bytes());
                    self.out.extend(8u16.to_le_bytes());
                    self.out.extend(at.to_le_bytes());
                }
            }
            let dir_size = self.out.len() as u64 - dir_at;
            let count = (self.out.len() as u64 - dir_at > 0) as u16; // not used by the reader
            let _ = count;
            let n = self.out.windows(4).filter(|w| w == b"PK\x01\x02").count() as u16;
            if zip64 {
                let z64 = self.out.len() as u64;
                self.out.extend(b"PK\x06\x06");
                self.out.extend(44u64.to_le_bytes());
                self.out.extend([45u8, 0, 45, 0]);
                self.out.extend([0u8; 8]);
                self.out.extend((n as u64).to_le_bytes());
                self.out.extend((n as u64).to_le_bytes());
                self.out.extend(dir_size.to_le_bytes());
                self.out.extend(dir_at.to_le_bytes());
                self.out.extend(b"PK\x06\x07");
                self.out.extend(0u32.to_le_bytes());
                self.out.extend(z64.to_le_bytes());
                self.out.extend(1u32.to_le_bytes());
            }
            self.out.extend(b"PK\x05\x06");
            self.out.extend([0u8; 4]);
            self.out.extend(n.to_le_bytes());
            self.out.extend(n.to_le_bytes());
            self.out
                .extend((if zip64 { u32::MAX } else { dir_size as u32 }).to_le_bytes());
            self.out
                .extend((if zip64 { u32::MAX } else { dir_at as u32 }).to_le_bytes());
            self.out.extend((comment.len() as u16).to_le_bytes());
            self.out.extend(comment.as_bytes());
            self.out
        }
    }

    const VOLUME: &str = "aff4://11111111-1111-1111-1111-111111111111";
    const STREAM: &str = "aff4://22222222-2222-2222-2222-222222222222";
    const MAP: &str = "aff4://33333333-3333-3333-3333-333333333333";
    const IMAGE: &str = "aff4://44444444-4444-4444-4444-444444444444";

    fn snappy_literal(data: &[u8]) -> Vec<u8> {
        let mut out = vec![data.len() as u8];
        for part in data.chunks(60) {
            out.push(((part.len() - 1) << 2) as u8);
            out.extend(part);
        }
        out
    }

    /// `data` as an image stream of `chunk`-byte chunks, `per` to a bevy,
    /// coded `method`: a chunk is kept packed only when that is smaller
    /// (the standard's rule).
    fn stream(z: &mut ZipBuilder, data: &[u8], chunk: usize, per: usize, method: &str) {
        for (b, bevy) in data.chunks(chunk * per).enumerate() {
            let (mut seg, mut index) = (Vec::new(), Vec::new());
            for c in bevy.chunks(chunk) {
                let mut padded = c.to_vec();
                padded.resize(chunk, 0);
                let packed = match method {
                    "lz4" => lz4_flex::block::compress(&padded),
                    "snappy" => {
                        // A literal and a copy of it: smaller when the chunk repeats.
                        let mut s = vec![padded.len() as u8, ((padded[..4].len() - 1) << 2) as u8];
                        s.extend(&padded[..4]);
                        // copy: length 12 (tag 2: (len-1)<<2 | 2), offset 4
                        s.push(((chunk - 4 - 1) << 2) as u8 | 2);
                        s.extend(4u16.to_le_bytes());
                        if padded.iter().enumerate().all(|(i, b)| *b == padded[i % 4]) {
                            s
                        } else {
                            snappy_literal(&padded)
                        }
                    }
                    "deflate" => {
                        let mut e = flate2::write::ZlibEncoder::new(
                            Vec::new(),
                            flate2::Compression::default(),
                        );
                        e.write_all(&padded).unwrap();
                        e.finish().unwrap()
                    }
                    _ => padded.clone(),
                };
                let stored = if packed.len() < chunk - 16 {
                    packed
                } else {
                    padded
                };
                index.extend((seg.len() as u64).to_le_bytes());
                index.extend((stored.len() as u32).to_le_bytes());
                seg.extend(stored);
            }
            z.add(&format!("{STREAM}/{b:08}"), &seg);
            z.add(&format!("{STREAM}/{b:08}.index"), &index);
        }
    }

    fn turtle(
        extra: &str,
        method: &str,
        chunk: usize,
        per: usize,
        size: usize,
        image_size: usize,
    ) -> String {
        format!(
            "@base <{VOLUME}> .\n@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .\n\
             @prefix aff4: <http://aff4.org/Schema#> .\n@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n\
             <{STREAM}>\n    aff4:chunkSize {chunk} ;\n    aff4:chunksInSegment {per} ;\n{method}\
             \x20   aff4:hash \"00ff\"^^aff4:MD5 ;\n    aff4:size {size} ;\n    aff4:stored <> ;\n    a aff4:ImageStream .\n\n\
             <{IMAGE}>\n    aff4:dataStream <{}> ;\n    aff4:size {image_size} ;\n    a aff4:DiscontiguousImage, aff4:Image .\n{extra}",
            if extra.is_empty() { STREAM } else { MAP },
        )
    }

    fn container(turtle: &str, members: impl FnOnce(&mut ZipBuilder), zip64: bool) -> Vec<u8> {
        let mut z = ZipBuilder::new();
        z.add("container.description", VOLUME.as_bytes());
        z.add("version.txt", b"major=1\nminor=0\ntool=libaff4 2.0.0\n");
        members(&mut z);
        z.add("information.turtle", turtle.as_bytes());
        z.finish(zip64, VOLUME)
    }

    fn open_bytes(bytes: &[u8]) -> Result<VirtualDisk, ForensicsError> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.aff4");
        std::fs::write(&path, bytes).unwrap();
        open(&path, 0)
    }

    fn read_all(d: &VirtualDisk) -> Vec<u8> {
        d.read_range(0..d.len()).unwrap()
    }

    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 7 % 251) as u8).collect()
    }

    #[test]
    fn a_stream_of_stored_chunks_across_bevies_reads_back() {
        let data = pattern(100);
        for zip64 in [false, true] {
            let c = container(
                &turtle("", "", 16, 4, 100, 100),
                |z| stream(z, &data, 16, 4, ""),
                zip64,
            );
            let d = open_bytes(&c).unwrap();
            assert_eq!(d.len(), 100);
            assert_eq!(read_all(&d), data);
            // A read across a chunk and a bevy boundary.
            assert_eq!(d.read_range(60..70).unwrap(), data[60..70]);
            assert_eq!(d.read_range(96..100).unwrap(), data[96..100]);
            assert_eq!(d.metadata().platform_attributes["format"], "AFF4");
            assert_eq!(d.metadata().platform_attributes["hash_md5"], "00ff");
            assert_eq!(
                d.metadata().backend_kind,
                crate::datasource::BackendKind::Aff4Image
            );
        }
    }

    #[test]
    fn every_compression_reads_back_what_was_written() {
        // Repetitive enough to pack under chunk - 16 bytes; the Snappy writer
        // above only packs a chunk that repeats every four bytes.
        let data: Vec<u8> = (0..100).map(|i| b"abcd"[i % 4]).collect();
        for (name, url) in [
            ("lz4", "https://code.google.com/p/lz4/"),
            ("deflate", "https://tools.ietf.org/html/rfc1951"),
            ("snappy", "http://code.google.com/p/snappy/"),
        ] {
            let method = format!("    aff4:compressionMethod <{url}> ;\n");
            let c = container(
                &turtle("", &method, 32, 2, 100, 100),
                |z| stream(z, &data, 32, 2, name),
                false,
            );
            let d = open_bytes(&c).unwrap();
            assert_eq!(d.metadata().platform_attributes["compression"], name);
            assert_eq!(read_all(&d), data, "{name}");
            assert_eq!(d.read_range(33..40).unwrap(), data[33..40], "{name}");
        }
    }

    #[test]
    fn a_map_puts_its_extents_in_order_and_fills_the_gaps_with_zeros() {
        let data = pattern(64);
        let mut map = Vec::new();
        // Out of order on purpose: the reader sorts them. (start, length, target offset, target)
        for (start, len, target_at, target) in
            [(32u64, 8u64, 0u64, 1u32), (4, 8, 16, 0), (48, 4, 0, 2)]
        {
            map.extend(start.to_le_bytes());
            map.extend(len.to_le_bytes());
            map.extend(target_at.to_le_bytes());
            map.extend(target.to_le_bytes());
        }
        let extra =
            format!("<{MAP}>\n    aff4:size 64 ;\n    aff4:stored <> ;\n    a aff4:Map .\n");
        let c = container(
            &turtle(&extra, "", 16, 4, 64, 64),
            |z| {
                stream(z, &data, 16, 4, "");
                z.add(&format!("{MAP}/map"), &map);
                z.add(
                    &format!("{MAP}/idx"),
                    format!("{STREAM}\nhttp://aff4.org/Schema#Zero\nhttp://aff4.org/Schema#SymbolicStreamAA\n").as_bytes(),
                );
            },
            true,
        );
        let d = open_bytes(&c).unwrap();
        let all = read_all(&d);
        assert_eq!(all.len(), 64);
        assert_eq!(&all[..4], &[0; 4]);
        assert_eq!(&all[4..12], &data[16..24]);
        assert_eq!(&all[12..32], &[0; 20]);
        // Target 1 is `Zero`: the extent at 32 is zeros whatever the target offset.
        assert_eq!(&all[32..40], &[0; 8]);
        assert_eq!(&all[48..52], &[0xAA; 4]);
        assert_eq!(&all[52..], &[0; 12]);
        assert_eq!(
            d.metadata().platform_attributes["image_type"],
            "DiscontiguousImage, Image"
        );
    }

    #[test]
    fn the_recorded_hash_is_that_of_the_stream_not_of_the_image() {
        use md5::Digest;
        let data = pattern(64);
        let md5 = |b: &[u8]| format!("{:x}", md5::Md5::digest(b));
        // A map that puts the stream's second half first: the image is not the stream.
        let mut map = Vec::new();
        for (start, len, target_at) in [(0u64, 32u64, 32u64), (32, 32, 0)] {
            map.extend(start.to_le_bytes());
            map.extend(len.to_le_bytes());
            map.extend(target_at.to_le_bytes());
            map.extend(0u32.to_le_bytes());
        }
        let extra =
            format!("<{MAP}>\n    aff4:size 64 ;\n    aff4:stored <> ;\n    a aff4:Map .\n");
        let t = turtle(&extra, "", 16, 4, 64, 64).replace("00ff", &md5(&data));
        let c = container(
            &t,
            |z| {
                stream(z, &data, 16, 4, "");
                z.add(&format!("{MAP}/map"), &map);
                z.add(&format!("{MAP}/idx"), format!("{STREAM}\n").as_bytes());
            },
            true,
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.aff4");
        std::fs::write(&path, &c).unwrap();
        let recorded = recorded_hashes(&path).unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(
            (recorded[0].urn.as_str(), recorded[0].kind, recorded[0].size),
            (STREAM, "stream", 64)
        );
        assert_eq!(recorded[0].hashes, vec![("MD5".to_string(), md5(&data))]);
        // The stream's own bytes hash to it; the image (the map's view) does not.
        let stream_bytes = read_all(&open_stream(&path, STREAM).unwrap());
        assert_eq!(md5(&stream_bytes), recorded[0].hashes[0].1);
        let image = read_all(&open(&path, 0).unwrap());
        assert_ne!(md5(&image), recorded[0].hashes[0].1);
        assert_eq!(&image[..32], &data[32..]);
    }

    #[test]
    fn the_description_is_read_as_turtle() {
        let g = parse_turtle(
            "@base <aff4://v> .\n@prefix aff4: <http://aff4.org/Schema#> .\n# a comment\n\
             <aff4://s> aff4:size 5 ; aff4:stored <> ;\n  a aff4:Map, aff4:Image .\n\
             <aff4://t> aff4:hash \"ab\"^^aff4:SHA1, \"cd\"^^aff4:MD5 ; aff4:size 1.5.",
            "aff4://v",
        );
        assert_eq!(g.number("aff4://s", "size"), Some(5));
        assert!(g.is_a("aff4://s", "Map") && g.is_a("aff4://s", "Image"));
        assert_eq!(
            g.attr("aff4://s", "stored").map(Obj::text),
            Some("aff4://v")
        );
        assert_eq!(g.objects("aff4://t", &format!("{NS}hash")).len(), 2);
        assert_eq!(g.attr("aff4://t", "size").map(Obj::text), Some("1.5"));
    }

    #[test]
    fn snappy_copies_may_overlap() {
        // "ab" then a copy of 6 bytes from 2 back: "abababab".
        let packed = [8u8, 1 << 2, b'a', b'b', ((6 - 1) << 2) | 2, 2, 0];
        assert_eq!(snappy(&packed, 100).unwrap(), b"abababab");
        assert!(snappy(&packed, 4).is_none());
        assert!(snappy(&[8, ((6 - 1) << 2) | 2, 9, 0], 100).is_none());
    }

    #[test]
    fn what_is_not_a_disk_is_refused_by_name() {
        // A logical image: files, no data stream.
        let t = format!(
            "@base <{VOLUME}> .\n@prefix aff4: <http://aff4.org/Schema#> .\n<{IMAGE}> a aff4:FileImage .\n"
        );
        let e = open_bytes(&container(&t, |_| {}, false))
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("logique"), "{e}");
        // An unknown compression.
        let t = turtle(
            "",
            "    aff4:compressionMethod <http://example/zstd> ;\n",
            16,
            4,
            16,
            16,
        );
        let e = open_bytes(&container(&t, |_| {}, false))
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("compression"), "{e}");
        assert!(!is_container(b"PK\x03\x04................................"));
    }

    #[test]
    fn a_damaged_container_is_refused_or_read_never_panics() {
        let data = pattern(100);
        let good = container(
            &turtle("", "", 16, 4, 100, 100),
            |z| stream(z, &data, 16, 4, ""),
            true,
        );
        for cut in [
            0,
            10,
            30,
            100,
            good.len() / 2,
            good.len() - 30,
            good.len() - 1,
        ] {
            if let Ok(d) = open_bytes(&good[..cut]) {
                let _ = d.read_range(0..d.len());
            }
        }
        for step in [5usize, 11, 37] {
            let mut bad = good.clone();
            for i in (0..bad.len()).step_by(step) {
                bad[i] = bad[i].wrapping_add(0x6d);
            }
            if let Ok(d) = open_bytes(&bad) {
                let _ = d.read_range(0..d.len());
            }
        }
    }

    /// A real container: `FORENSICS_AFF4=<file>`. Hashes the image stream the
    /// way the container records it (the map's extents in order) and
    /// compares with the stored SHA-1 and MD5.
    #[test]
    #[ignore]
    fn real_aff4() {
        use md5::Digest;
        let Ok(path) = std::env::var("FORENSICS_AFF4") else {
            return;
        };
        let path = Path::new(&path);
        let t = std::time::Instant::now();
        let disk = open(path, 0).unwrap();
        eprintln!(
            "opened in {:?}: {} bytes {:?}",
            t.elapsed(),
            disk.len(),
            disk.metadata().platform_attributes
        );
        let file = FileDataSource::open(path).unwrap();
        let zip = read_zip(&file).unwrap();
        let turtle = zip.members.get("information.turtle").unwrap();
        let graph = parse_turtle(
            &String::from_utf8_lossy(&read_member(&file, turtle, MAX_TEXT).unwrap()),
            "",
        );
        let map_urn = graph
            .subjects()
            .into_iter()
            .find(|s| graph.is_a(s, "Map"))
            .expect("a map")
            .to_string();
        let map = read_member(
            &file,
            zip.members.get(&format!("{map_urn}/map")).unwrap(),
            MAX_MAP,
        )
        .unwrap();
        // The stream's own order is the target offset's, which is not the
        // image's (`FORENSICS_AFF4_ORDER=target`).
        let by_target = std::env::var("FORENSICS_AFF4_ORDER").is_ok_and(|o| o == "target");
        let mut entries: Vec<(u64, u64, u64)> = map
            .chunks_exact(28)
            .map(|r| {
                (
                    if by_target { le64(r, 16) } else { le64(r, 0) },
                    le64(r, 8),
                    le64(r, 0),
                )
            })
            .collect();
        entries.sort_unstable();
        let entries: Vec<(u64, u64)> = entries
            .into_iter()
            .map(|(_, len, start)| (start, len))
            .collect();
        let (mut sha1, mut md5) = (sha1::Sha1::new(), md5::Md5::new());
        let t = std::time::Instant::now();
        let mut total = 0u64;
        for (start, len) in entries {
            let mut at = start;
            while at < start + len {
                let n = (start + len - at).min(8 << 20);
                let b = disk.read_range(at..at + n).unwrap();
                assert_eq!(b.len() as u64, n);
                sha1.update(&b);
                md5.update(&b);
                at += n;
                total += n;
            }
        }
        eprintln!("hashed {total} bytes in {:?}", t.elapsed());
        eprintln!("sha1 {:x}\nmd5  {:x}", sha1.finalize(), md5.finalize());
        eprintln!("(stored hashes: see the details above)");
    }

    /// What the first blocks of a real container hold (`FORENSICS_AFF4`).
    #[test]
    #[ignore]
    fn real_aff4_probe() {
        let Ok(path) = std::env::var("FORENSICS_AFF4") else {
            return;
        };
        let disk = open(Path::new(&path), 0).unwrap();
        eprintln!("{:?}", disk.metadata().platform_attributes);
        let head = disk.read_range(0..4096).unwrap();
        eprintln!(
            "block 0: magic at 32 = {:?}, zeros = {}",
            &head[32..36],
            head.iter().all(|b| *b == 0)
        );
        let c = crate::apfs::read_container(&disk, 0);
        eprintln!(
            "apfs container: {:?}",
            c.map(|c| c
                .volumes
                .iter()
                .map(|v| (v.name.clone(), v.role))
                .collect::<Vec<_>>())
        );
        for at in [4096u64, 8192, 618496, 1531904] {
            let b = disk.read_range(at..at + 64).unwrap();
            eprintln!("{at}: {:02x?}", &b[..48]);
        }
    }

    /// The whole logical image (gaps as zeros) hashed in one pass: the other
    /// reading of a recorded hash (`FORENSICS_AFF4`).
    #[test]
    #[ignore]
    fn real_aff4_logical_hash() {
        use md5::Digest;
        let Ok(path) = std::env::var("FORENSICS_AFF4") else {
            return;
        };
        let disk = open(Path::new(&path), 0).unwrap();
        let (mut sha1, mut md5) = (sha1::Sha1::new(), md5::Md5::new());
        let mut at = 0;
        while at < disk.len() {
            let n = (disk.len() - at).min(8 << 20);
            let b = disk.read_range(at..at + n).unwrap();
            sha1.update(&b);
            md5.update(&b);
            at += n;
        }
        eprintln!(
            "logical sha1 {:x}\nlogical md5  {:x}",
            sha1.finalize(),
            md5.finalize()
        );
    }

    /// The stream opened on its own reads what the map says it holds
    /// (`FORENSICS_AFF4`): sampled extents, and the whole size.
    #[test]
    #[ignore]
    fn real_aff4_stream_matches_map() {
        let Ok(path) = std::env::var("FORENSICS_AFF4") else {
            return;
        };
        let path = Path::new(&path);
        let recorded = recorded_hashes(path).unwrap();
        eprintln!("recorded: {recorded:?}");
        let stream_rec = recorded.iter().find(|r| r.kind == "stream").unwrap();
        let stream = open_stream(path, &stream_rec.urn).unwrap();
        assert_eq!(stream.len(), stream_rec.size);
        let disk = open(path, 0).unwrap();
        let file = FileDataSource::open(path).unwrap();
        let zip = read_zip(&file).unwrap();
        let map_urn = recorded
            .iter()
            .find(|r| r.kind == "map")
            .map(|r| r.urn.clone())
            .or_else(|| {
                let turtle = zip.members.get("information.turtle")?;
                let g = parse_turtle(
                    &String::from_utf8_lossy(&read_member(&file, turtle, MAX_TEXT).ok()?),
                    "",
                );
                g.subjects()
                    .into_iter()
                    .find(|s| g.is_a(s, "Map"))
                    .map(str::to_string)
            })
            .unwrap();
        let map = read_member(
            &file,
            zip.members.get(&format!("{map_urn}/map")).unwrap(),
            MAX_MAP,
        )
        .unwrap();
        let entries: Vec<(u64, u64, u64)> = map
            .chunks_exact(28)
            .map(|r| (le64(r, 0), le64(r, 8), le64(r, 16)))
            .collect();
        let mut checked = 0;
        for (start, len, target) in entries.iter().step_by(entries.len() / 300) {
            let n = (*len).min(1 << 16);
            assert_eq!(
                stream.read_range(*target..*target + n).unwrap(),
                disk.read_range(*start..*start + n).unwrap(),
                "extent at {start}"
            );
            checked += 1;
        }
        eprintln!("{checked} sampled extents agree");
    }
}
