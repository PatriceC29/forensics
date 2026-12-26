//! Embedded content of OLE2 files: the pictures and objects of Word,
//! Excel and PowerPoint 97-2003 documents, and the thumbnails of a
//! `Thumbs.db`.
//!
//! **Pictures** are OfficeArt BLIP records (JPEG, PNG, DIB, TIFF, and the
//! metafile formats EMF/WMF/PICT, deflated): a PowerPoint keeps them in the
//! `Pictures` stream, Word in `Data` (behind each picture's header), Excel
//! in its drawing group records. They are found by record header -- type,
//! instance and a length that fits -- so a damaged stretch costs the
//! pictures in it, not the ones after.
//!
//! **Objects** live in storages (`ObjectPool/_<id>` for Word, `MBD…` for
//! Excel, compressed `ExOleObjStg` records for PowerPoint): the payload of
//! an `Ole10Native` stream is the embedded file itself, with the name and
//! the original and temporary paths it was packaged from; `Package` and
//! `CONTENTS` streams are the file as is.
//!
//! **`Thumbs.db`**: the `Catalog` stream lists the original files (name,
//! last write); each thumbnail is a stream named after its catalog index,
//! digits reversed.

use std::io::Read;
use std::sync::Arc;

use super::{element, field};
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;
use crate::filesystem::archive::{filetime_utc, le16, le32, le64, Content, Item};
use crate::filesystem::ole::{Cfb, STREAM};
use crate::filesystem::MetadataField;

/// Pictures looked for in one stream at most.
const MAX_PICTURES: usize = 100_000;
/// A decompressed object or picture at most.
const MAX_INFLATED: u64 = 256 << 20;

pub(super) fn items(source: Arc<dyn DataSource>, _name: Option<&str>) -> Vec<Item> {
    let Ok(cfb) = Cfb::open(source) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if cfb.find("/WordDocument").is_some() {
        let kind = "Word 97-2003 document";
        if let Some(data) = cfb.read("/Data") {
            pictures(data, "Data", kind, &mut out);
        }
        for e in &cfb.entries {
            let rest = e.path.strip_prefix("/ObjectPool/");
            if e.kind == crate::filesystem::ole::STORAGE
                && rest.is_some_and(|r| !r.is_empty() && !r.contains('/'))
            {
                let name = rest.unwrap_or_default();
                objects(&cfb, &e.path, &format!("ObjectPool/{name}"), kind, &mut out);
            }
        }
    } else if cfb.find("/Workbook").is_some() {
        let kind = "Excel 97-2003 workbook";
        if let Some(book) = cfb.read("/Workbook") {
            pictures(drawing_group(&book), "Workbook", kind, &mut out);
        }
        for e in &cfb.entries {
            let name = e.path.trim_start_matches('/');
            if e.kind == crate::filesystem::ole::STORAGE
                && name.starts_with("MBD")
                && !name.contains('/')
            {
                objects(&cfb, &e.path, name, kind, &mut out);
            }
        }
    } else if cfb.find("/PowerPoint Document").is_some() {
        let kind = "PowerPoint 97-2003 presentation";
        if let Some(data) = cfb.read("/Pictures") {
            pictures(data, "Pictures", kind, &mut out);
        }
        if let Some(doc) = cfb.read("/PowerPoint Document") {
            let mut n = 0;
            ppt_objects(&doc, kind, &mut n, &mut out, 0);
        }
    } else if cfb.find("/Catalog").is_some() {
        thumbs(&cfb, &mut out);
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

// ------------------------------------------------------------- pictures

/// BLIP record types by name: `(record type, extension, label)`.
fn blip_kind(ty: u16) -> Option<(&'static str, &'static str)> {
    Some(match ty {
        0xF01A => ("emf", "EMF"),
        0xF01B => ("wmf", "WMF"),
        0xF01C => ("pict", "PICT"),
        0xF01D | 0xF02A => ("jpg", "JPEG"),
        0xF01E => ("png", "PNG"),
        0xF01F => ("bmp", "DIB"),
        0xF029 => ("tif", "TIFF"),
        _ => return None,
    })
}

/// Whether a BLIP's `instance` is one its type uses, and whether it
/// carries a second 16-byte UID.
fn blip_instance(ty: u16, inst: u16) -> Option<bool> {
    let (one, two): (&[u16], &[u16]) = match ty {
        0xF01A => (&[0x3D4], &[0x3D5]),
        0xF01B => (&[0x216], &[0x217]),
        0xF01C => (&[0x542], &[0x543]),
        0xF01D | 0xF02A => (&[0x46A, 0x6E2], &[0x46B, 0x6E3]),
        0xF01E => (&[0x6E0], &[0x6E1]),
        0xF01F => (&[0x7A8], &[0x7A9]),
        0xF029 => (&[0x6E4], &[0x6E5]),
        _ => return None,
    };
    if one.contains(&inst) {
        Some(false)
    } else if two.contains(&inst) {
        Some(true)
    } else {
        None
    }
}

struct Blip {
    /// Offset of the record header.
    at: usize,
    ty: u16,
    two_uids: bool,
    len: usize,
}

fn scan_blips(d: &[u8]) -> Vec<Blip> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 8 <= d.len() && out.len() < MAX_PICTURES {
        // A BLIP's type is 0xF01A..0xF02A: high byte 0xF0, version 0.
        if d[i + 3] == 0xF0 && d[i] & 0x0F == 0 {
            let ty = le16(d, i + 2).unwrap_or(0);
            let inst = le16(d, i).unwrap_or(0) >> 4;
            if let Some(two) = blip_instance(ty, inst) {
                let len = le32(d, i + 4).unwrap_or(0) as usize;
                let header = if two { 32 } else { 16 };
                if len > header + 1 && i + 8 + len <= d.len() {
                    out.push(Blip {
                        at: i,
                        ty,
                        two_uids: two,
                        len,
                    });
                    i += 8 + len;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

/// A DIB (a bitmap without its file header) as a BMP file's start.
fn bmp_header(dib: &[u8]) -> Option<Vec<u8>> {
    let size = le32(dib, 0)? as usize;
    let bits = le16(dib, 14)? as u32;
    let compression = le32(dib, 16)?;
    let used = le32(dib, 32).unwrap_or(0);
    let palette = if bits <= 8 {
        (if used > 0 { used } else { 1 << bits }) as usize * 4
    } else if compression == 3 && size == 40 {
        12
    } else {
        0
    };
    let offset = 14 + size + palette;
    let total = 14 + dib.len();
    let mut h = Vec::with_capacity(14);
    h.extend_from_slice(b"BM");
    h.extend_from_slice(&(total as u32).to_le_bytes());
    h.extend_from_slice(&[0; 4]);
    h.extend_from_slice(&(offset as u32).to_le_bytes());
    Some(h)
}

fn inflate(data: &[u8], limit: u64) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::ZlibDecoder::new(data)
        .take(limit)
        .read_to_end(&mut out)?;
    Ok(out)
}

/// The pictures of `data` (stream `stream`) as elements.
fn pictures(data: Vec<u8>, stream: &str, kind: &str, out: &mut Vec<Item>) {
    let blips = scan_blips(&data);
    if blips.is_empty() {
        return;
    }
    let found: Vec<(Blip, Vec<u8>)> = blips
        .into_iter()
        .map(|b| {
            let uid = data[b.at + 8..b.at + 24]
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect();
            (b, uid)
        })
        .map(|(b, uid): (Blip, String)| (b, uid.into_bytes()))
        .collect();
    let source: Arc<dyn DataSource> = Arc::new(BytesSource::new(data.clone()));
    for (n, (b, uid)) in found.iter().enumerate() {
        let (ext, label) = blip_kind(b.ty).unwrap_or(("bin", "picture"));
        let uids = if b.two_uids { 32 } else { 16 };
        let body = b.at + 8 + uids;
        let end = b.at + 8 + b.len;
        let mut metadata: Vec<MetadataField> = vec![
            field("Embedded in", kind),
            field("Kind", "picture"),
            field("Picture format", label),
            field("Stream", stream),
            field("Offset in stream", format!("{} (0x{:X})", b.at, b.at)),
            field("Picture unique id (MD4)", String::from_utf8_lossy(uid)),
        ];
        let path = format!("{stream}/image{}.{ext}", n + 1);
        let (size, content) = match b.ty {
            // Bitmaps: one tag byte, then the file's own bytes.
            0xF01D | 0xF02A | 0xF01E | 0xF029 => {
                let (start, len) = (body + 1, end - body - 1);
                (
                    len as u64,
                    Content::Range(Arc::clone(&source), start as u64, len as u64),
                )
            }
            0xF01F => {
                let dib = data[body + 1..end].to_vec();
                match bmp_header(&dib) {
                    Some(h) => {
                        let total = (h.len() + dib.len()) as u64;
                        (
                            total,
                            Content::Lazy(Box::new(move || {
                                let mut bmp = h.clone();
                                bmp.extend_from_slice(&dib);
                                Ok(Box::new(BytesSource::new(bmp)) as Box<dyn DataSource>)
                            })),
                        )
                    }
                    None => {
                        let (start, len) = (body + 1, end - body - 1);
                        (
                            len as u64,
                            Content::Range(Arc::clone(&source), start as u64, len as u64),
                        )
                    }
                }
            }
            // Metafiles: a 34-byte header (size, bounds, ..., compression,
            // filter), then the data, deflated when the method is 0.
            _ => {
                let header = &data[body..(body + 34).min(end)];
                let original = le32(header, 0).unwrap_or(0) as u64;
                let compressed = header.get(32) == Some(&0);
                let (start, len) = (body + 34, end.saturating_sub(body + 34));
                metadata.push(field(
                    "Compression",
                    if compressed { "deflate" } else { "none" },
                ));
                if compressed {
                    let raw = data.get(start..start + len).unwrap_or(&[]).to_vec();
                    (
                        original,
                        Content::Lazy(Box::new(move || {
                            let bytes = inflate(&raw, MAX_INFLATED).map_err(|e| {
                                crate::error::ForensicsError::FileSystem(format!(
                                    "image compressée illisible : {e}"
                                ))
                            })?;
                            Ok(Box::new(BytesSource::new(bytes)) as Box<dyn DataSource>)
                        })),
                    )
                } else {
                    (
                        len as u64,
                        Content::Range(Arc::clone(&source), start as u64, len as u64),
                    )
                }
            }
        };
        out.push(element(path, size, content, metadata));
    }
}

/// Excel's drawing group: the data of every `MsoDrawingGroup` record (0xEB)
/// with its `CONTINUE`s (0x3C), concatenated.
fn drawing_group(book: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 0usize;
    let mut in_group = false;
    while let (Some(id), Some(len)) = (le16(book, at), le16(book, at + 2)) {
        let len = len as usize;
        let Some(body) = book.get(at + 4..at + 4 + len) else {
            break;
        };
        match id {
            0x00EB => {
                in_group = true;
                out.extend_from_slice(body);
            }
            0x003C if in_group => out.extend_from_slice(body),
            _ => in_group = false,
        }
        at += 4 + len;
    }
    out
}

// -------------------------------------------------------------- objects

/// The text of a NUL-terminated ANSI string at `*at`, `*at` moved past it.
fn cstr(d: &[u8], at: &mut usize) -> String {
    let rest = d.get(*at..).unwrap_or(&[]);
    let n = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    *at += n + 1;
    encoding_rs::WINDOWS_1252.decode(&rest[..n]).0.into_owned()
}

struct Native {
    label: String,
    source: String,
    temp: String,
    data: (usize, usize),
}

/// An `Ole10Native` stream: size, type, file name, source path, temp path,
/// then the file.
fn ole10native(d: &[u8]) -> Option<Native> {
    let mut at = 6;
    let label = cstr(d, &mut at);
    let source = cstr(d, &mut at);
    at += 4;
    let temp_len = le32(d, at)? as usize;
    at += 4;
    let temp = {
        let mut p = at;
        let s = cstr(&d[..(at + temp_len).min(d.len())], &mut p);
        at += temp_len;
        s
    };
    let len = le32(d, at)? as usize;
    at += 4;
    (at.checked_add(len)? <= d.len()).then_some(Native {
        label,
        source,
        temp,
        data: (at, len),
    })
}

/// A file extension for `bytes`, from their start.
fn sniff_extension(b: &[u8]) -> &'static str {
    if b.starts_with(b"%PDF") {
        "pdf"
    } else if b.starts_with(b"PK\x03\x04") {
        "zip"
    } else if b.starts_with(&crate::filesystem::ole::SIGNATURE) {
        "ole"
    } else if b.starts_with(&[0xFF, 0xD8]) {
        "jpg"
    } else if b.starts_with(b"\x89PNG") {
        "png"
    } else if b.starts_with(b"GIF8") {
        "gif"
    } else {
        "bin"
    }
}

/// The user type and ProgID in a `CompObj` stream.
fn comp_obj(d: &[u8]) -> (Option<String>, Option<String>) {
    let mut at = 28;
    let user = le32(d, at).and_then(|n| {
        let n = n as usize;
        at += 4;
        let s = d.get(at..at + n)?;
        at += n;
        Some(
            encoding_rs::WINDOWS_1252
                .decode(s.split(|&b| b == 0).next()?)
                .0
                .into_owned(),
        )
    });
    // The clipboard format: 0 (none), -1/-2 + a value, or a length + name.
    let clip = le32(d, at).unwrap_or(0);
    at += 4;
    if clip != 0 {
        at += if clip >= 0xFFFF_FFF0 {
            4
        } else {
            clip as usize
        };
    }
    let prog = le32(d, at).and_then(|n| {
        let s = d.get(at + 4..at + 4 + n as usize)?;
        Some(
            encoding_rs::WINDOWS_1252
                .decode(s.split(|&b| b == 0).next()?)
                .0
                .into_owned(),
        )
    });
    (
        user.filter(|s| !s.is_empty()),
        prog.filter(|s| !s.is_empty()),
    )
}

/// The embedded file(s) of the object stored at `root` of `cfb`, filed
/// under `label`.
fn objects(cfb: &Cfb, root: &str, label: &str, kind: &str, out: &mut Vec<Item>) {
    let streams: Vec<(String, u64)> = cfb
        .entries
        .iter()
        .filter(|e| e.kind == STREAM)
        .filter_map(|e| {
            let rest = if root == "/" {
                e.path.strip_prefix('/')?
            } else {
                e.path.strip_prefix(root)?.strip_prefix('/')?
            };
            (!rest.contains('/')).then(|| (rest.to_string(), e.size))
        })
        .collect();
    let read = |name: &str| {
        let path = if root == "/" {
            format!("/{name}")
        } else {
            format!("{root}/{name}")
        };
        cfb.read(&path)
    };
    let (user_type, prog_id) = read("\u{1}CompObj").map_or((None, None), |c| comp_obj(&c));
    let modified = cfb.find(root).and_then(|e| e.modified.clone());
    let mut common = vec![field("Embedded in", kind), field("Kind", "embedded object")];
    if let Some(t) = user_type {
        common.push(field("Object type", t));
    }
    if let Some(p) = prog_id {
        common.push(field("ProgID", p));
    }
    common.push(field("Object storage", root.trim_start_matches('/')));
    let mut found = false;
    for (name, _) in &streams {
        let (stream_path, is_native) =
            (name.as_str(), name.eq_ignore_ascii_case("\u{1}Ole10Native"));
        let packaged = is_native
            || stream_path.eq_ignore_ascii_case("Package")
            || stream_path.eq_ignore_ascii_case("CONTENTS");
        if !packaged {
            continue;
        }
        let Some(data) = read(name) else { continue };
        let mut metadata = common.clone();
        let (file_name, range) = if is_native {
            match ole10native(&data) {
                Some(n) => {
                    metadata.push(field("Packaged file name", n.label.clone()));
                    metadata.push(field("Original path", n.source));
                    metadata.push(field("Temporary path", n.temp));
                    let file_name = n.label.rsplit(['\\', '/']).next().unwrap_or("").to_string();
                    (file_name, n.data)
                }
                None => ("object.bin".to_string(), (0, data.len())),
            }
        } else {
            let ext = sniff_extension(&data);
            (
                format!("{}.{ext}", stream_path.to_ascii_lowercase()),
                (0, data.len()),
            )
        };
        let file_name = if file_name.is_empty() {
            "object.bin".to_string()
        } else {
            file_name
        };
        metadata.push(field("Stream", stream_path.replace('\u{1}', "")));
        let (start, len) = range;
        let source: Arc<dyn DataSource> = Arc::new(BytesSource::new(data));
        let mut item = element(
            format!("{label}/{file_name}"),
            len as u64,
            Content::Range(source, start as u64, len as u64),
            metadata,
        );
        item.modified = modified.clone();
        out.push(item);
        found = true;
    }
    // An object that is itself an Office document (an embedded worksheet):
    // its streams, as they are.
    if !found {
        for (name, size) in &streams {
            let first = name.chars().next().unwrap_or(' ');
            if first.is_control() || *size == 0 {
                continue;
            }
            let Some(data) = read(name) else { continue };
            let mut metadata = common.clone();
            metadata.push(field("Stream", name.clone()));
            let len = data.len() as u64;
            let source: Arc<dyn DataSource> = Arc::new(BytesSource::new(data));
            let mut item = element(
                format!("{label}/{name}"),
                len,
                Content::Range(source, 0, len),
                metadata,
            );
            item.modified = modified.clone();
            out.push(item);
        }
    }
}

/// PowerPoint's `ExOleObjStg` records (0x1011) anywhere in the document
/// stream: a storage, deflated when the instance is 1 (a 4-byte size
/// first).
fn ppt_objects(d: &[u8], kind: &str, n: &mut usize, out: &mut Vec<Item>, depth: usize) {
    let mut at = 0usize;
    while let (Some(head), Some(ty), Some(len)) = (le16(d, at), le16(d, at + 2), le32(d, at + 4)) {
        let Some(body) = d.get(at + 8..at + 8 + len as usize) else {
            break;
        };
        at += 8 + len as usize;
        if head & 0xF == 0xF && depth < 16 {
            ppt_objects(body, kind, n, out, depth + 1);
        } else if ty == 0x1011 {
            let bytes = if head >> 4 == 1 {
                body.get(4..).and_then(|z| inflate(z, MAX_INFLATED).ok())
            } else {
                Some(body.to_vec())
            };
            let Some(bytes) = bytes else { continue };
            let Ok(cfb) = Cfb::open(Arc::new(BytesSource::new(bytes))) else {
                continue;
            };
            *n += 1;
            objects(&cfb, "/", &format!("Object{n}"), kind, out);
        }
    }
}

// ------------------------------------------------------------ Thumbs.db

fn thumbs(cfb: &Cfb, out: &mut Vec<Item>) {
    let kind = "Thumbs.db (Windows thumbnail cache)";
    let Some(catalog) = cfb.read("/Catalog") else {
        return;
    };
    // Header: size, version, count, thumbnail width, height.
    let header = le16(&catalog, 0).unwrap_or(16) as usize;
    let (width, height) = (
        le32(&catalog, 8).unwrap_or(0),
        le32(&catalog, 12).unwrap_or(0),
    );
    let mut named: std::collections::BTreeMap<u32, (String, Option<String>)> = Default::default();
    let mut at = header;
    while let Some(size) = le32(&catalog, at) {
        let size = size as usize;
        if size < 20 {
            break;
        }
        let (Some(id), Some(ft)) = (le32(&catalog, at + 4), le64(&catalog, at + 8)) else {
            break;
        };
        let end = (at + size).min(catalog.len());
        let units: Vec<u16> = (at + 16..end.saturating_sub(1))
            .step_by(2)
            .filter_map(|p| le16(&catalog, p))
            .take_while(|&u| u != 0)
            .collect();
        named.insert(id, (String::from_utf16_lossy(&units), filetime_utc(ft)));
        at += size;
    }
    let mut used = std::collections::HashSet::new();
    let mut add = |stream: &str, name: Option<&(String, Option<String>)>, id: Option<u32>| {
        let Some(data) = cfb.read(&format!("/{stream}")) else {
            return;
        };
        // Thumbnail header: size (12), version, data size.
        let skip = (le32(&data, 0).unwrap_or(12) as usize).min(data.len());
        let body = &data[skip..];
        let ext = sniff_extension(body);
        let path = match name {
            Some((n, _)) => format!("{n} (thumbnail).{}", if ext == "bin" { "bin" } else { ext }),
            None => format!("thumbnail-{stream}.{ext}"),
        };
        let mut metadata = vec![
            field("Embedded in", kind),
            field("Kind", "thumbnail"),
            field("Stream", stream),
        ];
        match name {
            Some((n, modified)) => {
                metadata.push(field("Original file name", n.clone()));
                if let Some(m) = modified {
                    metadata.push(MetadataField::timestamp("Original last write", m.clone()));
                }
                metadata.push(field("Catalog index", id.unwrap_or(0).to_string()));
                if width > 0 {
                    metadata.push(field(
                        "Thumbnail size (catalog)",
                        format!("{width} × {height}"),
                    ));
                }
            }
            None => metadata.push(field("Catalog", "no entry for this thumbnail")),
        }
        let len = body.len() as u64;
        let source: Arc<dyn DataSource> = Arc::new(BytesSource::new(data.clone()));
        let mut item = element(
            path,
            len,
            Content::Range(source, skip as u64, len),
            metadata,
        );
        item.modified = name.and_then(|(_, m)| m.clone());
        out.push(item);
    };
    for (id, entry) in &named {
        // The stream is named after the index, its digits reversed.
        let stream: String = id.to_string().chars().rev().collect();
        used.insert(stream.clone());
        add(&stream, Some(entry), Some(*id));
    }
    let others: Vec<String> = cfb
        .entries
        .iter()
        .filter(|e| e.kind == STREAM)
        .filter_map(|e| e.path.strip_prefix('/').map(str::to_string))
        .filter(|n| n != "Catalog" && !used.contains(n) && n.chars().all(|c| c.is_ascii_digit()))
        .collect();
    for stream in others {
        add(&stream, None, None);
    }
}
