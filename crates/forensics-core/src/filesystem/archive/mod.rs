//! Archives and compressed files entered like a folder -- wired into
//! `ContainerFs` (any filesystem, any nesting depth), each format confirmed
//! by its own signature, never by name ([`looks_like_archive`] is only the
//! listing's `(?)` hint).
//!
//! **One shared shape** ([`ArchiveFs`]): a format only turns its headers into
//! [`Item`]s (path, sizes, dates, attributes, metadata, how to read the
//! content); the folder tree (explicit and implied folders), the rows,
//! addresses (`<prefix>:<index>` for an item, `<prefix>:d:<path>` for a
//! folder), path resolution and "Données brutes" live here once.
//!
//! **Compressed single files** (gz, bz2, xz, lzma, lzip, zstd) are a
//! one-item archive whose item is the decompressed content
//! ([`compressed`]); a `.tar.gz` is therefore a `.tar` inside a `.gz`, two
//! levels, the way 7-Zip shows it -- no format needs to know about another.
//!
//! **Decompression is lazy and bounded in memory** ([`StreamSource`]): one
//! decoder kept at its position -- sequential reads (hashing, the text view)
//! cost one pass, a read behind it restarts from the start. Never a whole
//! decompressed item in memory.

pub mod ar;
pub mod cab;
mod clbx;
pub mod compressed;
pub mod cpio;
pub mod iso;
pub mod lha;
mod lzw;
pub mod memdump;
pub mod rar;
pub mod rpm;
mod sequential;
pub mod sevenz;
pub mod tar;
pub mod xar;
pub mod zip;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver};
use std::sync::{Arc, Mutex};

use super::{
    path_segments, DirEntry, FileSystem, FsInfo, FsProperty, MetadataField, NameCompare, RawStream,
    RunFileSource, TimeBasis,
};
use crate::datasource::{BackendKind, DataSource, SourceMetadata};
pub(crate) use crate::dates::{text as unix_utc, text_of_filetime as filetime_utc};
use crate::error::ForensicsError;

fn fs_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::FileSystem(msg.into())
}

/// Opens `source` as whichever supported format its signature says, or
/// `None`. Cheapest checks first. `name`: the file's own name, when known
/// (a compressed file's item is named after it).
pub fn open(
    source: Arc<dyn DataSource>,
    name: Option<&str>,
) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
    // A format that seeks back and forth (a ZIP's directory is at its end)
    // is never read over a decompressed stream; TAR, CPIO, ar and compressed
    // files read forward and stay streamed (a `.tar.gz`'s TAR is not copied).
    let at_random = source.sequential() && reads_at_random(source.as_ref(), name);
    let source = if at_random {
        random_access(source)
    } else {
        source
    };
    // A stream neither starting nor named like a ZIP is probed for a ZIP's
    // directory last, when no other format took it: the probe reads the end,
    // which decoded the whole stream (a `.tar.gz`'s TAR was decoded once for
    // nothing before being listed).
    let zip_first = !source.sequential() || at_random;
    if zip_first {
        if let Some(fs) = zip::open(Arc::clone(&source))? {
            return Ok(Some(fs));
        }
    }
    if let Some(fs) = sevenz::open(Arc::clone(&source))? {
        return Ok(Some(fs));
    }
    if let Some(fs) = rar::open(Arc::clone(&source))? {
        return Ok(Some(fs));
    }
    if let Some(fs) = ar::open(Arc::clone(&source))? {
        return Ok(Some(fs));
    }
    if let Some(fs) = cpio::open(Arc::clone(&source))? {
        return Ok(Some(fs));
    }
    if let Some(fs) = cab::open(Arc::clone(&source))? {
        return Ok(Some(fs));
    }
    if let Some(fs) = xar::open(Arc::clone(&source))? {
        return Ok(Some(fs));
    }
    if let Some(fs) = rpm::open(Arc::clone(&source))? {
        return Ok(Some(fs));
    }
    if let Some(fs) = lha::open(Arc::clone(&source))? {
        return Ok(Some(fs));
    }
    if let Some(fs) = iso::open(Arc::clone(&source))? {
        return Ok(Some(fs));
    }
    if let Some(fs) = memdump::open(Arc::clone(&source))? {
        return Ok(Some(fs));
    }
    if let Some(fs) = compressed::open(Arc::clone(&source), name)? {
        return Ok(Some(fs));
    }
    if zip_first {
        return tar::open(source);
    }
    if let Some(fs) = tar::open(Arc::clone(&source))? {
        return Ok(Some(fs));
    }
    // A ZIP behind something else than a program, in a stream.
    zip::open(source)
}

/// `source` -- a whole source that *is* an archive (a ZIP added as a file:
/// a phone's file-system extraction) -- mounted as its volume, with what
/// the archive is as "Propriétés". ISO 9660 has its own, richer, volume
/// mount (`iso::open_volume`).
pub fn open_volume(
    source: Arc<dyn DataSource>,
) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
    let name = source.metadata().display_name.clone();
    let Some(inner) = open(Arc::clone(&source), Some(&name))? else {
        return Ok(None);
    };
    // A format with a volume's facts of its own (a memory image) says them.
    if inner.info().is_ok() {
        return Ok(Some(inner));
    }
    let prefix = inner.root_address();
    let label = match prefix.trim_end_matches(":d:") {
        "zip" => "ZIP",
        "7z" => "7z",
        "rar" => "RAR",
        "tar" => "TAR",
        "cpio" => "CPIO",
        "ar" => "ar",
        "cab" => "CAB",
        "xar" => "XAR",
        "rpm" => "RPM",
        "lzh" => "LHA",
        "iso" => "ISO 9660",
        "gz" => "gzip",
        "bz2" => "bzip2",
        "xz" => "xz",
        "zst" => "Zstandard",
        other => other,
    }
    .to_string();
    // Counted from the tree already in memory: no decompression.
    let (mut files, mut folders, mut unpacked) = (0u64, 0u64, 0u64);
    let mut stack = vec!["/".to_string()];
    while let Some(d) = stack.pop() {
        for e in inner.read_dir(&d).unwrap_or_default() {
            if e.is_dir {
                folders += 1;
                stack.push(if d == "/" {
                    format!("/{}", e.name)
                } else {
                    format!("{d}/{}", e.name)
                });
            } else {
                files += 1;
                unpacked += e.logical_size;
            }
        }
    }
    let mut properties = vec![
        FsProperty::number("archiveFiles", files),
        FsProperty::number("archiveFolders", folders),
        FsProperty::byte_count("archiveUnpacked", unpacked),
    ];
    // A UFED extraction: the `.ufd` beside its ZIP says the device, the tool, the phone's code.
    let path = source.metadata().origin_path.as_deref();
    if let Some(ufd) = path.and_then(super::ufed::beside) {
        properties.extend(ufd.properties());
    }
    let info = FsInfo {
        time_basis: TimeBasis::Utc,
        fs_type: format!("{label} archive"),
        label: None,
        total_bytes: source.len(),
        used_bytes: source.len(),
        free_bytes: 0,
        properties,
        created: None,
    };
    Ok(Some(Box::new(Volume { inner, info })))
}

/// An archive mounted as a source's volume: its own tree, plus volume
/// information for "Propriétés".
struct Volume {
    inner: Box<dyn FileSystem>,
    info: FsInfo,
}

impl FileSystem for Volume {
    fn info(&self) -> Result<FsInfo, ForensicsError> {
        Ok(self.info.clone())
    }
    fn attribute_names(&self) -> Vec<&'static str> {
        self.inner.attribute_names()
    }
    fn name_compare(&self) -> NameCompare {
        self.inner.name_compare()
    }
    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        self.inner.read_dir(path)
    }
    fn open_file(&self, path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
        self.inner.open_file(path)
    }
    fn open_entry(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        self.inner.open_entry(path, address)
    }
    fn root_address(&self) -> String {
        self.inner.root_address()
    }
    fn estimated_entries(&self) -> Option<u64> {
        self.inner.estimated_entries()
    }
    fn read_dir_raw(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<DirEntry>, ForensicsError> {
        self.inner.read_dir_raw(path, address)
    }
    fn raw_streams(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<RawStream>, ForensicsError> {
        self.inner.raw_streams(path, address)
    }
    fn extra_metadata(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<MetadataField>, ForensicsError> {
        self.inner.extra_metadata(path, address)
    }
}

/// [`open`] on the file at `address` of `fs` -- `None` when it can't be
/// read or is no archive.
pub fn open_by_address(
    fs: &dyn FileSystem,
    address: &str,
    name: Option<&str>,
) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
    let Ok(source) = fs.open_entry("/archive-probe", Some(address)) else {
        return Ok(None);
    };
    open(Arc::from(source), name)
}

/// Extensions hinted as an archive at listing time (`(?)`), lowercase --
/// confirmed only on entry.
const HINT_EXTENSIONS: &[&str] = &[
    // compressed single files
    "gz", "tgz", "bz2", "tbz", "tbz2", "xz", "txz", "lzma", "tlz", "lz", "zst", "tzst", "z", "taz",
    "lz4", // tar, 7z
    "tar", "7z", "rar", "cpio", "a", "ar", "deb", "iso", "cab", "xar", "pkg", "mpkg", "xip", "rpm",
    "lzh", "lha", // memory images: crash dumps, minidumps, LiME
    "dmp", "mdmp", "hdmp", "lime", "raw", "mem", "vmem",
];

/// ZIP and the formats built on it, for [`looks_like_archive`] and
/// [`reads_at_random`].
const ZIP_EXTENSIONS: &[&str] = &[
    "zip", "jar", "war", "ear", "apk", "aab", "ipa", "xpi", "epub", "docx", "docm", "xlsx", "xlsm",
    "pptx", "pptm", "vsdx", "odt", "ods", "odp", "odg", "kmz", "3mf", "nupkg", "whl", "xps",
];

/// `name`'s extension, lowercase, when it has a stem.
fn extension(name: &str) -> Option<String> {
    name.rsplit_once('.')
        .filter(|(stem, _)| !stem.is_empty())
        .map(|(_, ext)| ext.to_ascii_lowercase())
}

/// Whether `name`'s extension suggests an archive.
pub fn looks_like_archive(name: &str) -> bool {
    extension(name).is_some_and(|ext| {
        ZIP_EXTENSIONS.contains(&ext.as_str()) || HINT_EXTENSIONS.contains(&ext.as_str())
    })
}

/// Bytes [`sniff`] wants from the start of a file (TAR's magic is at 257).
pub const SNIFF_LEN: usize = 512;

/// Whether `head` (a file's first [`SNIFF_LEN`] bytes) carries the magic
/// number of a supported archive or compressed format -- cheap, no decoding;
/// what catches a renamed archive. [`open`] still confirms. (ISO 9660's
/// signature is at 32 KiB: found by its extension only.)
pub fn sniff(head: &[u8]) -> bool {
    let at = |o: usize, m: &[u8]| head.get(o..o + m.len()) == Some(m);
    at(0, b"PK\x03\x04")
        || at(0, b"PK\x05\x06")
        || at(0, b"7z\xbc\xaf\x27\x1c")
        || at(0, b"Rar!\x1a\x07")
        || at(0, &[0x1f, 0x8b])
        || at(0, &[0x1f, 0x9d])
        || at(0, b"BZh")
        || at(0, &[0xfd, b'7', b'z', b'X', b'Z', 0])
        || at(0, &[0x28, 0xb5, 0x2f, 0xfd])
        || at(0, &[0x04, 0x22, 0x4d, 0x18])
        || at(0, b"LZIP")
        || at(0, b"pbzx")
        || at(0, b"MSCF")
        || at(0, b"xar!")
        || at(0, &[0xed, 0xab, 0xee, 0xdb])
        || at(0, b"!<arch>\n")
        || at(0, b"07070")
        || at(0, &[0xc7, 0x71])
        || at(0, &[0x71, 0xc7])
        || (at(2, b"-l") && head.get(6) == Some(&b'-'))
        || at(257, b"ustar")
        || crate::memory::sniff(head)
}

/// How an item's content is read.
pub enum Content {
    /// Stored as-is: a byte range of the archive.
    Range(Arc<dyn DataSource>, u64, u64),
    /// Built on demand (decompression, or a header to read first).
    Lazy(Box<dyn Fn() -> Result<Box<dyn DataSource>, ForensicsError> + Send + Sync>),
    /// Listed but not readable, and why (encrypted, unsupported method...).
    Refused(String),
}

/// One entry of an archive, as its format describes it.
pub struct Item {
    /// Its path inside the archive, as recorded (`/` or `\` separated).
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    /// Bytes it occupies in the archive.
    pub stored_size: u64,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub accessed: Option<String>,
    pub time_basis: TimeBasis,
    pub attributes: Vec<&'static str>,
    pub metadata: Vec<MetadataField>,
    pub content: Content,
    /// The item's bytes *as stored*, when they differ from what it reads
    /// as (compressed) -- "Données brutes".
    pub raw: Option<(String, Content)>,
}

impl Item {
    /// A file or folder with nothing known but its path and size.
    pub fn new(path: String, is_dir: bool, size: u64, content: Content) -> Self {
        Self {
            path,
            is_dir,
            size,
            stored_size: size,
            created: None,
            modified: None,
            accessed: None,
            time_basis: TimeBasis::Utc,
            attributes: Vec::new(),
            metadata: Vec::new(),
            content,
            raw: None,
        }
    }
}

fn open_content(c: &Content, name: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
    match c {
        Content::Range(source, start, len) => Ok(Box::new(RunFileSource::new(
            Arc::clone(source),
            vec![(*start, *len)],
            *len,
            name.to_string(),
            None,
            None,
            None,
        ))),
        Content::Lazy(f) => f(),
        Content::Refused(why) => Err(fs_err(why.clone())),
    }
}

/// An item path as segments: `\` taken as `/`, empty and `.` segments
/// dropped, `..` kept as a visible name rather than climbing out.
fn segments(path: &str) -> Vec<String> {
    let mut segs: Vec<String> = path
        .replace('\\', "/")
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(|s| {
            if s == ".." {
                "[..]".to_string()
            } else {
                s.to_string()
            }
        })
        .collect();
    // Each level of a path is a folder whose whole path is kept: 32 000
    // levels in one 64 KiB name would be 2 GiB of them. Deeper than any real
    // archive goes, the middle levels are left out (the name is kept).
    if segs.len() > MAX_PATH_DEPTH {
        let name = segs.pop().unwrap_or_default();
        segs.truncate(MAX_PATH_DEPTH - 2);
        segs.push("[…]".to_string());
        segs.push(name);
    }
    segs
}

/// Levels of a path inside an archive at most (see [`segments`]).
const MAX_PATH_DEPTH: usize = 256;
/// Bytes the folders' whole paths take at most (a phone's 200 000 folders: about 50 MB): past it, an
/// entry is listed under one folder, by its name. Long paths, each of many levels, would take gigabytes.
const MAX_FOLDER_PATHS: usize = 1 << 30;

#[derive(Debug, Clone)]
enum Child {
    Item(usize),
    Dir(String),
}

/// What an archive says of its item number `usize` beyond its row.
pub type Details = Box<dyn Fn(usize) -> Result<Vec<MetadataField>, ForensicsError> + Send + Sync>;

/// See the module doc.
pub struct ArchiveFs {
    /// Address prefix (`zip`, `tar`, `gz`, ...).
    prefix: &'static str,
    items: Vec<Item>,
    /// Folder path (`""` = root, no leading/trailing `/`) -> its children.
    dirs: HashMap<String, Vec<Child>>,
    /// Folders the archive records itself (their dates and metadata).
    dir_items: HashMap<String, usize>,
    /// Set when the archive is mounted as a volume (an ISO image added as
    /// a disk image): what "Propriétés" shows.
    volume: Option<FsInfo>,
    /// Read for one item at a time (`extra_metadata`), never kept for all.
    details: Option<Details>,
}

/// The attribute of an entry that looks like a decompression bomb. Treatments
/// that read a file's whole content (hashing, extraction, archive and
/// embedded inclusion) leave such entries alone, and nested archives
/// inside them aren't followed.
pub const BOMB_ATTRIBUTE: &str = "possible zip bomb";

/// An entry this large is looked at...
const BOMB_MIN_SIZE: u64 = 1 << 30;
/// ...and is suspect when it claims at least this much per stored byte
/// (deflate's own ceiling is ~1032:1: a legitimate gigabyte of zeros sits
/// right at it, anything beyond is a crafted stream or a lying header).
const BOMB_RATIO: u64 = 1000;

/// Whether an entry of `size` bytes stored in `stored` looks like a bomb.
/// Only meaningful where the format records each entry's own stored size
/// (ZIP, 7z; a format that can't says `stored == size` or 0).
pub fn looks_like_bomb(size: u64, stored: u64) -> bool {
    stored > 0 && size >= BOMB_MIN_SIZE && size / stored >= BOMB_RATIO
}

impl ArchiveFs {
    pub fn new(prefix: &'static str, mut items: Vec<Item>) -> Self {
        for item in &mut items {
            if !item.is_dir
                && looks_like_bomb(item.size, item.stored_size)
                && !item.attributes.contains(&BOMB_ATTRIBUTE)
            {
                item.attributes.push(BOMB_ATTRIBUTE);
            }
        }
        let mut dirs: HashMap<String, Vec<Child>> = HashMap::from([(String::new(), Vec::new())]);
        let mut dir_items = HashMap::new();
        // Creates `path` and its ancestors as folders, each listed once in
        // its parent; `room` is what is left of their paths' bytes.
        fn ensure(dirs: &mut HashMap<String, Vec<Child>>, path: &[String], room: &mut usize) {
            for k in 1..=path.len() {
                let here = path[..k].join("/");
                if dirs.contains_key(&here) {
                    continue;
                }
                *room = room.saturating_sub(2 * here.len());
                dirs.insert(here.clone(), Vec::new());
                dirs.entry(path[..k - 1].join("/"))
                    .or_default()
                    .push(Child::Dir(here));
            }
        }
        let mut room = MAX_FOLDER_PATHS;
        for (i, item) in items.iter().enumerate() {
            let mut segs = segments(&item.path);
            if segs.is_empty() {
                continue;
            }
            if room == 0 {
                segs.drain(..segs.len() - 1);
                segs.insert(0, "[…]".to_string());
            }
            if item.is_dir {
                ensure(&mut dirs, &segs, &mut room);
                dir_items.insert(segs.join("/"), i);
            } else {
                ensure(&mut dirs, &segs[..segs.len() - 1], &mut room);
                dirs.entry(segs[..segs.len() - 1].join("/"))
                    .or_default()
                    .push(Child::Item(i));
            }
        }
        Self {
            prefix,
            items,
            dirs,
            dir_items,
            volume: None,
            details: None,
        }
    }

    /// The same, with what `details` says of an item when it is asked for.
    pub fn with_details(mut self, details: Details) -> Self {
        self.details = Some(details);
        self
    }

    /// The same, mounted as a volume with `info`.
    pub fn with_volume_info(mut self, info: FsInfo) -> Self {
        self.volume = Some(info);
        self
    }

    fn item_name(&self, i: usize) -> String {
        segments(&self.items[i].path).pop().unwrap_or_default()
    }

    fn row(
        &self,
        item: &Item,
        name: String,
        is_dir: bool,
        address: String,
        node_id: u64,
    ) -> DirEntry {
        DirEntry {
            children: None,
            name,
            is_dir,
            logical_size: if is_dir { 0 } else { item.size },
            physical_size: if is_dir { 0 } else { item.stored_size },
            created: item.created.clone(),
            modified: item.modified.clone(),
            accessed: item.accessed.clone(),
            attributes: item.attributes.clone(),
            node_id,
            clusters_used: 0,
            deleted: false,
            recovery_status: None,
            virtual_file: false,
            filesystem_metadata: item.metadata.clone(),
            extended_attributes: Vec::new(),
            address,
            time_basis: Some(item.time_basis),
        }
    }

    fn dir_row(&self, path: &str) -> DirEntry {
        let name = path.rsplit('/').next().unwrap_or(path).to_string();
        let address = format!("{}:d:{path}", self.prefix);
        match self.dir_items.get(path) {
            Some(&i) => self.row(&self.items[i], name, true, address, 0),
            None => {
                let empty = Item::new(String::new(), true, 0, Content::Refused(String::new()));
                let mut row = self.row(&empty, name, true, address, 0);
                row.time_basis = None;
                row
            }
        }
    }

    /// A file's address: its number; a phone's socket, which a ZIP has as a folder ([`clbx`]), keeps
    /// that folder's.
    fn item_address(&self, i: usize) -> String {
        let path = &self.items[i].path;
        if self.prefix == "zip" && path.ends_with('/') {
            return format!("zip:d:{}", segments(path).join("/"));
        }
        format!("{}:{i}", self.prefix)
    }

    /// The item a file `address` or `path` names.
    fn find(&self, path: &str, address: Option<&str>) -> Result<usize, ForensicsError> {
        let named = address
            .and_then(|a| a.strip_prefix(self.prefix))
            .and_then(|a| a.strip_prefix(':'));
        if let Some(i) = named.and_then(|n| n.parse::<usize>().ok()) {
            return if i < self.items.len() && !self.items[i].is_dir {
                Ok(i)
            } else {
                Err(fs_err(format!("no {} item {i}", self.prefix)))
            };
        }
        // See `item_address`.
        let path = named.and_then(|n| n.strip_prefix("d:")).unwrap_or(path);
        let segs: Vec<String> = path_segments(path).iter().map(|s| s.to_string()).collect();
        let (name, parent) = segs
            .split_last()
            .ok_or_else(|| fs_err("the archive's root is not a file"))?;
        self.dirs
            .get(&parent.join("/"))
            .and_then(|kids| {
                kids.iter().find_map(|c| match c {
                    Child::Item(i) if self.item_name(*i) == *name => Some(*i),
                    _ => None,
                })
            })
            .ok_or_else(|| fs_err(format!("no such archive entry: {path}")))
    }
}

impl FileSystem for ArchiveFs {
    /// The attributes its entries actually carry (every one is in memory).
    fn attribute_names(&self) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = Vec::new();
        for a in self.items.iter().flat_map(|i| &i.attributes) {
            if !out.contains(a) {
                out.push(a);
            }
        }
        out
    }

    fn info(&self) -> Result<FsInfo, ForensicsError> {
        self.volume
            .clone()
            .ok_or_else(|| fs_err("an archive has no volume information of its own"))
    }

    fn name_compare(&self) -> NameCompare {
        NameCompare::Sensitive
    }

    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        let key = path_segments(path).join("/");
        let kids = self
            .dirs
            .get(&key)
            .ok_or_else(|| fs_err(format!("no such archive folder: {path}")))?;
        Ok(kids
            .iter()
            .map(|c| match c {
                Child::Item(i) => self.row(
                    &self.items[*i],
                    self.item_name(*i),
                    false,
                    self.item_address(*i),
                    *i as u64,
                ),
                Child::Dir(p) => self.dir_row(p),
            })
            .collect())
    }

    fn open_file(&self, path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
        self.open_entry(path, None)
    }

    fn open_entry(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        // A folder (by its `<prefix>:d:` address, or a path naming one) has
        // no bytes of its own in an archive: it opens empty, the way the
        // browser's single-click preview opens every folder.
        let dir_key = match address.and_then(|a| a.strip_prefix(self.prefix)) {
            Some(rest) => rest.strip_prefix(":d:").map(str::to_string),
            None => Some(path_segments(path).join("/")),
        };
        if let Some(key) = dir_key.filter(|k| self.dirs.contains_key(k)) {
            let name = key.rsplit('/').next().unwrap_or("").to_string();
            return Ok(Box::new(RunFileSource::new(
                Arc::new(Empty(SourceMetadata {
                    display_name: name.clone(),
                    backend_kind: BackendKind::FsFile,
                    origin_path: None,
                    size: 0,
                    created: None,
                    modified: None,
                    accessed: None,
                    readonly_verified: true,
                    platform_attributes: Default::default(),
                })),
                Vec::new(),
                0,
                name,
                None,
                None,
                None,
            )));
        }
        let i = self.find(path, address)?;
        open_content(&self.items[i].content, &self.item_name(i))
    }

    fn root_address(&self) -> String {
        format!("{}:d:", self.prefix)
    }

    fn extra_metadata(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<MetadataField>, ForensicsError> {
        let Some(details) = &self.details else {
            return Ok(Vec::new());
        };
        let folder = match address.and_then(|a| a.strip_prefix(self.prefix)) {
            Some(rest) => rest.strip_prefix(":d:").map(str::to_string),
            None => Some(path_segments(path).join("/")),
        };
        // A folder the archive doesn't record itself has nothing to say.
        if let Some(key) = folder.filter(|k| self.dirs.contains_key(k)) {
            return self
                .dir_items
                .get(&key)
                .map_or(Ok(Vec::new()), |&i| details(i));
        }
        details(self.find(path, address)?)
    }

    /// Every item and folder: the volume inventory's progress total.
    fn estimated_entries(&self) -> Option<u64> {
        Some((self.items.len() + self.dirs.len()) as u64)
    }

    fn read_dir_raw(
        &self,
        path: &str,
        _address: Option<&str>,
    ) -> Result<Vec<DirEntry>, ForensicsError> {
        self.read_dir(path)
    }

    fn raw_streams(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<RawStream>, ForensicsError> {
        let i = self.find(path, address)?;
        let Some((label, content)) = &self.items[i].raw else {
            return Ok(Vec::new());
        };
        Ok(vec![RawStream {
            label: label.clone(),
            source: Arc::from(open_content(content, &self.item_name(i))?),
        }])
    }
}

/// Decoders one [`StreamSource`] keeps at once.
const STREAM_DECODERS: usize = 4;

/// No bytes at all (an archive's folder).
struct Empty(SourceMetadata);

impl DataSource for Empty {
    fn len(&self) -> u64 {
        0
    }
    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }
    fn metadata(&self) -> &SourceMetadata {
        &self.0
    }
}

/// Whether the archive in `source` is one whose reader seeks back and forth:
/// ZIP (and the formats on it, also by name: a ZIP may start with anything),
/// 7z, RAR, CAB, XAR, ISO 9660.
fn reads_at_random(source: &dyn DataSource, name: Option<&str>) -> bool {
    let head = source.read_range(0..8).unwrap_or_default();
    let ext = name.and_then(extension);
    head.starts_with(b"PK")
        || ext.as_deref().is_some_and(|e| ZIP_EXTENSIONS.contains(&e))
        || head.starts_with(&[b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C])
        || head.starts_with(b"Rar!")
        || head.starts_with(b"MSCF")
        || head.starts_with(b"xar!")
        || ext.as_deref() == Some("iso")
        // A self-extracting ZIP or RAR starts with a program.
        || head.starts_with(b"MZ")
}

/// Where a nested archive too large for memory is copied to be read (the
/// application's temporary folder, set from its settings); `None`: the
/// system's.
static TEMP_DIR: Mutex<Option<std::path::PathBuf>> = Mutex::new(None);

/// Sets [`TEMP_DIR`] -- the app calls this at startup and whenever the
/// setting changes.
pub fn set_temp_dir(dir: Option<std::path::PathBuf>) {
    *TEMP_DIR.lock().unwrap_or_else(|p| p.into_inner()) = dir;
}

/// An archive inside a decompressed stream (a ZIP inside a CAB, a `.jar`
/// inside a `.tar.gz`) read up to this size into memory.
/// Up to 64 cached containers may each hold one: kept small, the rest goes
/// to a temporary file.
const IN_MEMORY_MAX: u64 = 16 * 1024 * 1024;
/// Beyond [`IN_MEMORY_MAX`], up to this size, into a temporary file; larger
/// (or a size that is a decompression bomb's claim) stays streamed: slow,
/// but it never fills the disk.
const TEMP_FILE_MAX: u64 = 4 * 1024 * 1024 * 1024;

/// `source` as something read at random cheaply. A decompressed stream
/// (`DataSource::sequential`) is read once, in order, into memory or into a
/// temporary file (deleted when the last reader lets it go): read as is, an
/// archive inside it sent the decoder back to the start of the stream at
/// every seek backwards -- a 5 MB ZIP of 7 657 entries inside a 130 MB CAB
/// made treating a folder take ten hours. Anything else is returned as is,
/// and so is a stream that can't be copied (it is then read slowly).
pub fn random_access(source: Arc<dyn DataSource>) -> Arc<dyn DataSource> {
    if !source.sequential() {
        return source;
    }
    let len = source.len();
    if len <= IN_MEMORY_MAX {
        return match source.read_range(0..len) {
            Ok(bytes) if bytes.len() as u64 == len => {
                Arc::new(crate::datasource::memory::BytesSource::named(
                    bytes,
                    source.metadata().display_name.clone(),
                ))
            }
            _ => source,
        };
    }
    if len > TEMP_FILE_MAX {
        return source;
    }
    match spill(source.as_ref()) {
        Ok(copy) => copy,
        Err(e) => {
            tracing::warn!(
                stream = %source.metadata().display_name,
                len,
                "archive stream: not copied to a temporary file ({e}), read as a stream"
            );
            source
        }
    }
}

/// What a container's file is read through when both an archive reader and
/// the embedded-content reader may look at it (`ContainerFs`): one copy
/// shared by both -- each reading the stream on its own sent the second one
/// back to the stream's start. A format read at random gets
/// [`random_access`]; anything else is copied only when small, else streamed.
pub fn random_access_for_containers(
    source: Arc<dyn DataSource>,
    name: Option<&str>,
) -> Arc<dyn DataSource> {
    if !source.sequential() {
        return source;
    }
    if reads_at_random(source.as_ref(), name) {
        random_access(source)
    } else {
        in_memory_if_small(source)
    }
}

/// `source` read into memory when it is a stream of at most
/// [`IN_MEMORY_MAX`] bytes; as is otherwise.
pub(crate) fn in_memory_if_small(source: Arc<dyn DataSource>) -> Arc<dyn DataSource> {
    if !source.sequential() || source.len() > IN_MEMORY_MAX {
        return source;
    }
    random_access(source)
}

/// [`random_access`]'s temporary-file copy: an anonymous file in the
/// application's temporary folder, removed by the system once closed.
fn spill(source: &dyn DataSource) -> io::Result<Arc<dyn DataSource>> {
    use std::io::Write;
    let dir = TEMP_DIR.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let file = match dir {
        Some(d) => tempfile::tempfile_in(d)?,
        None => tempfile::tempfile()?,
    };
    let mut out = io::BufWriter::with_capacity(1 << 20, file);
    let mut buf = vec![0u8; 1 << 20];
    let mut at = 0u64;
    while at < source.len() {
        let n = source.read_at(at, &mut buf)?;
        if n == 0 {
            return Err(short_stream());
        }
        out.write_all(&buf[..n])?;
        at += n as u64;
    }
    let file = out.into_inner().map_err(|e| e.into_error())?;
    Ok(Arc::new(TempCopy {
        file: positioned_io::RandomAccessFile::try_new(file)?,
        metadata: SourceMetadata {
            size: at,
            ..source.metadata().clone()
        },
    }))
}

/// A temporary file a caller fills (a decryption's output, bigger than memory
/// should hold), then opened as a source: an anonymous file in the
/// application's temporary folder, removed by the system once closed.
pub struct TempSink {
    out: io::BufWriter<std::fs::File>,
    written: u64,
}

impl TempSink {
    pub fn new() -> io::Result<TempSink> {
        let dir = TEMP_DIR.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let file = match dir {
            Some(d) => tempfile::tempfile_in(d)?,
            None => tempfile::tempfile()?,
        };
        Ok(TempSink {
            out: io::BufWriter::with_capacity(1 << 20, file),
            written: 0,
        })
    }

    /// Bytes written so far.
    pub fn written(&self) -> u64 {
        self.written
    }

    /// The file as a source named `display_name`.
    pub fn finish(self, display_name: &str) -> io::Result<Arc<dyn DataSource>> {
        let file = self.out.into_inner().map_err(|e| e.into_error())?;
        Ok(Arc::new(TempCopy {
            file: positioned_io::RandomAccessFile::try_new(file)?,
            metadata: SourceMetadata {
                display_name: display_name.to_string(),
                backend_kind: crate::datasource::BackendKind::LocalFile,
                origin_path: None,
                size: self.written,
                created: None,
                modified: None,
                accessed: None,
                readonly_verified: true,
                platform_attributes: Default::default(),
            },
        }))
    }
}

impl io::Write for TempSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.out.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// A decompressed stream copied to a temporary file.
struct TempCopy {
    file: positioned_io::RandomAccessFile,
    metadata: SourceMetadata,
}

impl DataSource for TempCopy {
    fn len(&self) -> u64 {
        self.metadata.size
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        use positioned_io::ReadAt;
        let size = self.metadata.size;
        if offset >= size {
            return Ok(0);
        }
        let want = buf.len().min((size - offset) as usize);
        self.file.read_at(offset, &mut buf[..want])
    }
    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }
}

/// A decompressed stream as a `DataSource`: `open` makes a fresh decoder
/// reading from the stream's start. Up to [`STREAM_DECODERS`] are kept, each
/// at its own position, and a read uses the closest one before it -- so
/// several readers moving through one stream (a treatment's workers on the
/// files of one `.tar.gz`) don't each send the others back to the start.
pub struct StreamSource {
    open: Box<dyn Fn() -> io::Result<Box<dyn Read + Send>> + Send + Sync>,
    state: Mutex<Vec<(Box<dyn Read + Send>, u64)>>,
    metadata: SourceMetadata,
    /// Decoders opened so far (each starts at the stream's beginning): a
    /// count that keeps growing means readers are sending each other back.
    opened: AtomicU64,
    /// The bytes decoded last, `(offset of the first, bytes)`, up to
    /// [`RECENT_MAX`]: a read just behind a decoder (a file's head read,
    /// then the same file read whole to open it as an archive) is served
    /// from here instead of decoding the stream again from its start --
    /// 1.5 to 3 s each time in a 350 MB CAB.
    recent: Mutex<(u64, Vec<u8>)>,
}

/// What [`StreamSource::recent`] keeps.
const RECENT_MAX: usize = 4 * 1024 * 1024;

impl StreamSource {
    pub fn new(
        open: impl Fn() -> io::Result<Box<dyn Read + Send>> + Send + Sync + 'static,
        size: u64,
        name: String,
    ) -> Self {
        Self {
            open: Box::new(open),
            state: Mutex::new(Vec::new()),
            opened: AtomicU64::new(0),
            recent: Mutex::new((0, Vec::new())),
            metadata: SourceMetadata {
                display_name: name,
                backend_kind: BackendKind::FsFile,
                origin_path: None,
                size,
                created: None,
                modified: None,
                accessed: None,
                readonly_verified: true,
                platform_attributes: Default::default(),
            },
        }
    }
}

impl StreamSource {
    /// Copies into `buf` what [`Self::recent`] holds from `offset` on.
    fn copy_recent(&self, offset: u64, buf: &mut [u8]) -> usize {
        let recent = self.recent.lock().unwrap_or_else(|p| p.into_inner());
        let (start, bytes) = (&recent.0, &recent.1);
        if offset < *start || offset >= start + bytes.len() as u64 {
            return 0;
        }
        let at = (offset - start) as usize;
        let n = buf.len().min(bytes.len() - at);
        buf[..n].copy_from_slice(&bytes[at..at + n]);
        n
    }

    /// Keeps `bytes`, decoded at `at`, as the most recent ones.
    fn remember(&self, at: u64, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let mut recent = self.recent.lock().unwrap_or_else(|p| p.into_inner());
        let (start, kept) = &mut *recent;
        if bytes.len() >= RECENT_MAX {
            let cut = bytes.len() - RECENT_MAX;
            *start = at + cut as u64;
            kept.clear();
            kept.extend_from_slice(&bytes[cut..]);
            return;
        }
        if at != *start + kept.len() as u64 {
            *start = at;
            kept.clear();
        }
        kept.extend_from_slice(bytes);
        // Trimmed by halves: a drain per small read would move 4 MiB each time.
        if kept.len() > 2 * RECENT_MAX {
            let cut = kept.len() - RECENT_MAX;
            kept.drain(..cut);
            *start += cut as u64;
        }
    }
}

impl DataSource for StreamSource {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    fn sequential(&self) -> bool {
        true
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let size = self.metadata.size;
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        // What was just decoded first, then on from where it ends.
        let served = self.copy_recent(offset, buf);
        let want = buf.len().min((size - offset) as usize);
        if served >= want {
            return Ok(served);
        }
        match self.read_decoded(offset + served as u64, &mut buf[served..]) {
            Ok(n) => Ok(served + n),
            Err(_) if served > 0 => Ok(served),
            Err(e) => Err(e),
        }
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }
}

impl StreamSource {
    /// [`DataSource::read_at`] through a decoder.
    fn read_decoded(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let size = self.metadata.size;
        // A decoder is taken out of the shared list while it reads, so
        // readers at different places of the stream work in parallel.
        let taken = {
            let mut decoders = self.state.lock().unwrap_or_else(|p| p.into_inner());
            // The decoder furthest along without having passed `offset`.
            decoders
                .iter()
                .enumerate()
                .filter(|(_, (_, pos))| *pos <= offset)
                .max_by_key(|(_, (_, pos))| *pos)
                .map(|(i, _)| i)
                .map(|i| decoders.swap_remove(i))
        };
        let started = std::time::Instant::now();
        let mut skipped = 0u64;
        let reused = taken.is_some();
        let (mut decoder, mut pos) = match taken {
            Some(d) => d,
            None => {
                // A fresh decoder at 0 for a read further in: everything
                // before `offset` is decoded again. Logged at 1, 2, 4, 8...
                // so a stream that keeps restarting shows without flooding.
                let n = self.opened.fetch_add(1, Ordering::Relaxed) + 1;
                if offset > 0 && n.is_power_of_two() {
                    tracing::warn!(
                        stream = %self.metadata.display_name,
                        offset,
                        decoders_opened = n,
                        "archive stream: new decoder, reading again from the start"
                    );
                }
                ((self.open)()?, 0)
            }
        };
        let mut last_beat = started;
        let result = (|| {
            if pos < offset {
                let mut scratch = vec![0u8; 64 * 1024];
                while pos < offset {
                    let want = (offset - pos).min(scratch.len() as u64) as usize;
                    crate::job::check_cancelled()?;
                    let n = decoder.read(&mut scratch[..want])?;
                    if n == 0 {
                        return Err(short_stream());
                    }
                    self.remember(pos, &scratch[..n]);
                    pos += n as u64;
                    skipped += n as u64;
                    if last_beat.elapsed().as_secs() >= 30 {
                        last_beat = std::time::Instant::now();
                        tracing::warn!(
                            stream = %self.metadata.display_name,
                            at = pos,
                            target = offset,
                            elapsed_s = started.elapsed().as_secs(),
                            "archive stream: still decoding up to the requested offset"
                        );
                    }
                }
            }
            let want = buf.len().min((size - offset) as usize);
            let mut filled = 0;
            while filled < want {
                crate::job::check_cancelled()?;
                let n = decoder.read(&mut buf[filled..want])?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            self.remember(pos, &buf[..filled]);
            pos += filled as u64;
            if filled == 0 {
                return Err(short_stream());
            }
            Ok(filled)
        })();
        if started.elapsed().as_secs() >= 2 {
            tracing::warn!(
                stream = %self.metadata.display_name,
                offset,
                len = buf.len(),
                reused_decoder = reused,
                skipped_bytes = skipped,
                elapsed_s = started.elapsed().as_secs_f32(),
                ok = result.is_ok(),
                "archive stream: slow read"
            );
        }
        // Kept for the next read (a failed one is dropped); when all slots
        // are taken, it replaces the least advanced.
        if result.is_ok() {
            let mut decoders = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if decoders.len() < STREAM_DECODERS {
                decoders.push((decoder, pos));
            } else if let Some(lowest) = (0..decoders.len()).min_by_key(|&i| decoders[i].1) {
                if decoders[lowest].1 < pos {
                    decoders[lowest] = (decoder, pos);
                }
            }
        }
        result
    }
}

fn short_stream() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "compressed stream ends before its declared size",
    )
}

pub(crate) use crate::crypto::document_passwords::candidates as password_candidates;

pub struct SourceReader {
    pub source: Arc<dyn DataSource>,
    pub pos: u64,
    pub end: u64,
}

impl SourceReader {
    pub fn whole(source: Arc<dyn DataSource>) -> Self {
        let end = source.len();
        Self {
            source,
            pos: 0,
            end,
        }
    }
}

impl Seek for SourceReader {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let target = match to {
            SeekFrom::Start(p) => Some(p),
            SeekFrom::End(d) => self.end.checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        self.pos = target
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before start"))?;
        Ok(self.pos)
    }
}

impl Read for SourceReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let want = buf.len().min(self.end.saturating_sub(self.pos) as usize);
        if want == 0 {
            return Ok(0);
        }
        let n = self.source.read_at(self.pos, &mut buf[..want])?;
        self.pos += n as u64;
        Ok(n)
    }
}

struct Pumped {
    rx: Receiver<io::Result<Vec<u8>>>,
    chunk: Vec<u8>,
    at: usize,
}

impl Read for Pumped {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.at >= self.chunk.len() {
            match self.rx.recv() {
                Ok(Ok(c)) => {
                    self.chunk = c;
                    self.at = 0;
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(0), // producer done
            }
        }
        let n = buf.len().min(self.chunk.len() - self.at);
        buf[..n].copy_from_slice(&self.chunk[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

/// A channel-backed reader for a decoder that wants an owned `Write`
/// (a callback API): the producer side is the sender, the reader pulls.
pub(crate) fn channel_reader() -> (
    std::sync::mpsc::SyncSender<io::Result<Vec<u8>>>,
    Box<dyn Read + Send>,
) {
    let (tx, rx) = sync_channel::<io::Result<Vec<u8>>>(4);
    (
        tx,
        Box::new(Pumped {
            rx,
            chunk: Vec::new(),
            at: 0,
        }),
    )
}

pub(crate) fn le16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
pub(crate) fn le32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
pub(crate) fn le64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

/// Walks `fs`, reading every item (CRC-checked when the format records
/// one) and descending into nested archives -- the corpus probe's worker.
/// `(read, refused, errors, notes)`.
#[cfg(test)]
fn probe_walk(fs: &dyn FileSystem, depth: u32) -> (u64, u64, u64, String) {
    let (mut ok, mut refused, mut err) = (0u64, 0u64, 0u64);
    let mut notes = String::new();
    let mut stack = vec!["/".to_string()];
    let mut seen = 0;
    while let Some(d) = stack.pop() {
        for e in fs.read_dir(&d).unwrap_or_default() {
            seen += 1;
            if seen > 5000 {
                break;
            }
            let path = if d == "/" {
                format!("/{}", e.name)
            } else {
                format!("{d}/{}", e.name)
            };
            if e.is_dir {
                stack.push(path);
                continue;
            }
            let Ok(s) = fs.open_entry(&path, Some(&e.address)) else {
                refused += 1;
                continue;
            };
            match s.read_range(0..s.len().min(64 << 20)) {
                Ok(data) => {
                    ok += 1;
                    let want = e.filesystem_metadata.iter().find(|f| f.label == "CRC-32");
                    if let (Some(want), true) = (want, data.len() as u64 == s.len()) {
                        let mut h = crc32fast::Hasher::new();
                        h.update(&data);
                        if format!("{:08x}", h.finalize()) != want.value {
                            err += 1;
                            notes = format!("CRC mismatch {path}");
                        }
                    }
                    if depth < 3 {
                        if let Ok(Some(inner)) = open(Arc::from(s), Some(&e.name)) {
                            let (o, r, x, n) = probe_walk(inner.as_ref(), depth + 1);
                            ok += o;
                            refused += r;
                            err += x;
                            if !n.is_empty() {
                                notes = format!("{path} > {n}");
                            }
                        }
                    }
                }
                Err(x) => {
                    err += 1;
                    notes = format!("read {path}: {x}");
                }
            }
        }
    }
    (ok, refused, err, notes)
}

/// Appends `archive \t path \t length \t crc32` for every readable item
/// (top level only) to `out` -- compared against `bsdtar` by hand.
#[cfg(test)]
fn probe_dump(fs: &dyn FileSystem, archive: &str, out: &str) {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(out)
        .unwrap();
    let mut stack = vec!["/".to_string()];
    while let Some(d) = stack.pop() {
        for e in fs.read_dir(&d).unwrap_or_default() {
            let path = if d == "/" {
                e.name.clone()
            } else {
                format!("{}/{}", d.trim_start_matches('/'), e.name)
            };
            if e.is_dir {
                stack.push(format!("/{path}"));
                continue;
            }
            if let Ok(s) = fs.open_entry(&format!("/{path}"), Some(&e.address)) {
                if let Ok(data) = s.read_range(0..s.len().min(64 << 20)) {
                    let mut h = crc32fast::Hasher::new();
                    h.update(&data);
                    writeln!(f, "{archive}\t{path}\t{}\t{:08x}", data.len(), h.finalize()).unwrap();
                }
            }
        }
    }
}

/// Robustness/coverage run over a folder of real archives (libarchive's
/// test corpus): every file opened, walked and read through, nested
/// archives too -- never a panic, CRCs checked where recorded.
/// `FORENSICS_ARCHIVE_CORPUS=<dir>`.
#[cfg(test)]
#[test]
#[ignore]
fn archive_corpus_probe() {
    let Ok(dir) = std::env::var("FORENSICS_ARCHIVE_CORPUS") else {
        return;
    };
    let mut paths: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    paths.sort();
    let (mut opened, mut not_archive, mut open_err, mut read_ok, mut refused, mut read_err) =
        (0, 0, 0, 0, 0, 0);
    let mut panics = Vec::new();
    for p in paths {
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        let start = std::time::Instant::now();
        let result = std::panic::catch_unwind(|| {
            let src: Arc<dyn DataSource> =
                Arc::new(crate::datasource::file_source::FileDataSource::open(&p).unwrap());
            match open(src, Some(&name)) {
                Ok(Some(fs)) => {
                    if let Ok(dump) = std::env::var("ARCHIVE_DUMP") {
                        probe_dump(fs.as_ref(), &name, &dump);
                    }
                    let (o, r, e, n) = probe_walk(fs.as_ref(), 0);
                    (1, 0, 0, o, r, e, n)
                }
                Ok(None) => (0, 1, 0, 0, 0, 0, String::new()),
                Err(e) => (0, 0, 1, 0, 0, 0, format!("open: {e}")),
            }
        });
        let took = start.elapsed();
        match result {
            Ok((o, n, oe, ok, rf, er, notes)) => {
                opened += o;
                not_archive += n;
                open_err += oe;
                read_ok += ok;
                refused += rf;
                read_err += er;
                if oe > 0 || er > 0 || took.as_secs() > 5 {
                    eprintln!("{name}: {notes} ({took:?})");
                }
                if n > 0 && std::env::var("SHOW_UNOPENED").is_ok() {
                    eprintln!("not opened: {name}");
                }
            }
            Err(_) => panics.push(name),
        }
    }
    eprintln!(
        "opened {opened}, not an archive {not_archive}, open errors {open_err}; items read {read_ok}, refused {refused}, read errors {read_err}"
    );
    eprintln!("PANICS: {panics:?}");
}
