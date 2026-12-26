//! What a picture file carries besides its picture: the thumbnail of the
//! EXIF block, the other images of a Multi-Picture file (MPF), the video
//! trailing a "motion photo", the JPEG previews of a TIFF or a camera RAW
//! (reduced-size images and thumbnails in their IFDs), the thumbnail of a
//! Photoshop file, the sizes of an icon, the thumbnails and Exif block of a
//! HEIC or AVIF photo.
//!
//! Each is listed with where it was found (the IFD, the offset) and what
//! its container says about it (size in pixels, compression). Found by
//! structure -- markers, IFD entries, resource blocks -- never by scanning
//! for JPEG signatures, except for the video of a motion photo (an MP4
//! `ftyp` box after the picture).

use std::sync::Arc;

use super::{element, field};
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;
use crate::filesystem::archive::{Content, Item};
use crate::filesystem::MetadataField;

/// A segment or table read at most.
const MAX_TABLE: u64 = 4 << 20;
/// IFDs visited at most in one file.
const MAX_IFDS: usize = 64;
/// Bytes of a motion photo's tail looked through for its video.
const SCAN_CHUNK: u64 = 4 << 20;

pub(super) fn items(source: Arc<dyn DataSource>, name: Option<&str>) -> Vec<Item> {
    let head = source.read_range(0..16).unwrap_or_default();
    let mut out = Vec::new();
    if head.starts_with(&[0xFF, 0xD8]) {
        jpeg(&source, &mut out);
    } else if head.starts_with(b"II*\0") || head.starts_with(b"MM\0*") {
        let kind = tiff_kind(name);
        tiff(&source, 0, kind, &mut out);
    } else if head.starts_with(b"8BPS") {
        psd(&source, &mut out);
    } else if head.starts_with(&[0, 0, 1, 0]) || head.starts_with(&[0, 0, 2, 0]) {
        icon(&source, &mut out);
    } else if is_heif(&head) {
        heif(&source, &mut out);
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// Whether `head` looks like a picture container this reads.
pub(super) fn sniff(head: &[u8]) -> bool {
    head.starts_with(&[0xFF, 0xD8])
        || head.starts_with(b"II*\0")
        || head.starts_with(b"MM\0*")
        || head.starts_with(b"8BPS")
        || head.starts_with(&[0, 0, 1, 0])
        || head.starts_with(&[0, 0, 2, 0])
        || is_heif(head)
}

/// An `ftyp` box with a still-picture brand: HEIC, AVIF, plain HEIF.
fn is_heif(head: &[u8]) -> bool {
    head.get(4..8) == Some(b"ftyp")
        && head.get(8..12).is_some_and(|b| {
            [
                &b"heic"[..],
                b"heix",
                b"hevc",
                b"hevx",
                b"heim",
                b"heis",
                b"mif1",
                b"msf1",
                b"avif",
                b"avis",
            ]
            .contains(&b)
        })
}

fn tiff_kind(name: Option<&str>) -> &'static str {
    let ext = name
        .and_then(|n| n.rsplit_once('.'))
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "cr2" | "nef" | "arw" | "dng" | "orf" | "rw2" | "pef" | "srw" | "raf" => "camera RAW file",
        _ => "TIFF image",
    }
}

fn be32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

fn read(src: &dyn DataSource, off: u64, len: u64) -> Vec<u8> {
    src.read_range(off..off.saturating_add(len.min(MAX_TABLE)))
        .unwrap_or_default()
}

/// A picture element: a range of the file, with what is known of it.
#[allow(clippy::too_many_arguments)]
fn picture(
    src: &Arc<dyn DataSource>,
    path: String,
    start: u64,
    len: u64,
    container: &str,
    kind: &str,
    place: String,
    extra: Vec<MetadataField>,
) -> Item {
    let mut metadata = vec![
        field("Embedded in", container),
        field("Kind", kind),
        field("Found in", place),
        field("Offset in file", format!("{start} (0x{start:X})")),
    ];
    metadata.extend(extra);
    element(
        path,
        len,
        Content::Range(Arc::clone(src), start, len),
        metadata,
    )
}

/// Whether the bytes at `off` start a JPEG.
fn is_jpeg_at(src: &dyn DataSource, off: u64) -> bool {
    read(src, off, 3) == [0xFF, 0xD8, 0xFF]
}

// ----------------------------------------------------------------- TIFF

#[derive(Clone, Copy)]
struct Tiff {
    /// Offset of the TIFF header in the file (an EXIF block sits inside a
    /// JPEG segment).
    base: u64,
    le: bool,
}

struct Entry {
    tag: u16,
    ty: u16,
    count: u32,
    /// Where the value is, in the file.
    at: u64,
}

impl Tiff {
    fn u16(&self, b: &[u8], o: usize) -> Option<u16> {
        let v: [u8; 2] = b.get(o..o + 2)?.try_into().ok()?;
        Some(if self.le {
            u16::from_le_bytes(v)
        } else {
            u16::from_be_bytes(v)
        })
    }

    fn u32(&self, b: &[u8], o: usize) -> Option<u32> {
        let v: [u8; 4] = b.get(o..o + 4)?.try_into().ok()?;
        Some(if self.le {
            u32::from_le_bytes(v)
        } else {
            u32::from_be_bytes(v)
        })
    }

    /// The TIFF header at `base`: byte order, offset of the first IFD.
    fn open(src: &dyn DataSource, base: u64) -> Option<(Tiff, u32)> {
        let h = read(src, base, 8);
        let le = match h.get(..4)? {
            b"II*\0" => true,
            b"MM\0*" => false,
            _ => return None,
        };
        let t = Tiff { base, le };
        let first = t.u32(&h, 4)?;
        Some((t, first))
    }

    /// The entries of the IFD at `off` (from the header) and the next
    /// IFD's offset.
    fn ifd(&self, src: &dyn DataSource, off: u32) -> Option<(Vec<Entry>, u32)> {
        let at = self.base + off as u64;
        let n = self.u16(&read(src, at, 2), 0)? as usize;
        let table = read(src, at + 2, n as u64 * 12 + 4);
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let o = i * 12;
            let (tag, ty, count) = (
                self.u16(&table, o)?,
                self.u16(&table, o + 2)?,
                self.u32(&table, o + 4)?,
            );
            let size = match ty {
                1 | 2 | 6 | 7 => 1u64,
                3 | 8 => 2,
                4 | 9 | 11 => 4,
                5 | 10 | 12 => 8,
                _ => 1,
            } * count as u64;
            let value_at = if size <= 4 {
                at + 2 + o as u64 + 8
            } else {
                self.base + self.u32(&table, o + 8)? as u64
            };
            out.push(Entry {
                tag,
                ty,
                count,
                at: value_at,
            });
        }
        let next = self.u32(&table, n * 12).unwrap_or(0);
        Some((out, next))
    }

    /// An entry's values as integers (SHORT or LONG), at most `max`.
    fn values(&self, src: &dyn DataSource, e: &Entry, max: usize) -> Vec<u32> {
        let count = (e.count as usize).min(max);
        match e.ty {
            3 => {
                let b = read(src, e.at, count as u64 * 2);
                (0..count)
                    .filter_map(|i| self.u16(&b, i * 2).map(u32::from))
                    .collect()
            }
            4 => {
                let b = read(src, e.at, count as u64 * 4);
                (0..count).filter_map(|i| self.u32(&b, i * 4)).collect()
            }
            _ => Vec::new(),
        }
    }
}

/// The JPEGs of the IFD chain starting at `first`: the thumbnail by
/// `JPEGInterchangeFormat`, reduced-size or thumbnail images stored as a
/// JPEG strip, SubIFDs followed.
fn tiff_images(
    src: &Arc<dyn DataSource>,
    t: Tiff,
    first: u32,
    container: &str,
    out: &mut Vec<Item>,
) {
    let mut pending: Vec<(u32, String)> = vec![(first, "IFD0".to_string())];
    let mut seen = std::collections::HashSet::new();
    let mut n = 0usize;
    let mut visited = 0usize;
    let mut chain_index = 0usize;
    while let Some((off, label)) = pending.pop() {
        if off == 0 || !seen.insert(off) || visited >= MAX_IFDS {
            continue;
        }
        visited += 1;
        let Some((entries, next)) = t.ifd(src.as_ref(), off) else {
            continue;
        };
        let get = |tag: u16| entries.iter().find(|e| e.tag == tag);
        let one = |tag: u16| get(tag).and_then(|e| t.values(src.as_ref(), e, 1).first().copied());
        let dims = match (one(0x0100), one(0x0101)) {
            (Some(w), Some(h)) => Some(format!("{w} × {h}")),
            _ => None,
        };
        let compression = one(0x0103);
        let reduced = one(0x00FE).is_some_and(|f| f & 1 != 0);
        let mut found: Option<(u64, u64, &str)> = None;
        if let (Some(o), Some(l)) = (one(0x0201), one(0x0202)) {
            found = Some((t.base + o as u64, l as u64, "thumbnail"));
        } else if matches!(compression, Some(6 | 7)) {
            // A single strip of JPEG data: a reduced-size image or a preview.
            let offs = get(0x0111)
                .map(|e| t.values(src.as_ref(), e, 2))
                .unwrap_or_default();
            let lens = get(0x0117)
                .map(|e| t.values(src.as_ref(), e, 2))
                .unwrap_or_default();
            if let ([o], [l]) = (offs.as_slice(), lens.as_slice()) {
                found = Some((
                    *o as u64,
                    *l as u64,
                    if reduced { "reduced image" } else { "preview" },
                ));
            }
        }
        if let Some((start, len, kind)) = found {
            if len > 0 && is_jpeg_at(src.as_ref(), start) {
                n += 1;
                let mut extra = Vec::new();
                if let Some(d) = &dims {
                    extra.push(field("Size in pixels (IFD)", d.clone()));
                }
                if let Some(c) = compression {
                    extra.push(field("TIFF compression", c.to_string()));
                }
                out.push(picture(
                    src,
                    format!("{kind}-{n}.jpg"),
                    start,
                    len,
                    container,
                    kind,
                    label.clone(),
                    extra,
                ));
            }
        }
        if let Some(e) = get(0x014A) {
            for (i, sub) in t.values(src.as_ref(), e, 16).into_iter().enumerate() {
                pending.push((sub, format!("SubIFD {}", i + 1)));
            }
        }
        chain_index += 1;
        if next != 0 {
            pending.push((next, format!("IFD{chain_index}")));
        }
    }
}

fn tiff(src: &Arc<dyn DataSource>, base: u64, container: &str, out: &mut Vec<Item>) {
    if let Some((t, first)) = Tiff::open(src.as_ref(), base) {
        tiff_images(src, t, first, container, out);
    }
}

// ----------------------------------------------------------------- JPEG

fn jpeg(src: &Arc<dyn DataSource>, out: &mut Vec<Item>) {
    let container = "JPEG image";
    // Marker segments up to the scan.
    let mut at = 2u64;
    let len = src.len();
    let mut mpf: Option<u64> = None;
    // Declared by the XMP of Google's and others' motion photos.
    let mut motion = false;
    for _ in 0..512 {
        let h = read(src.as_ref(), at, 4);
        if h.len() < 4 || h[0] != 0xFF {
            break;
        }
        let marker = h[1];
        if marker == 0xDA || marker == 0xD9 {
            break;
        }
        if (0xD0..=0xD8).contains(&marker) || marker == 0x01 {
            at += 2;
            continue;
        }
        let seg = u16::from_be_bytes([h[2], h[3]]) as u64;
        if seg < 2 {
            break;
        }
        let body = at + 4;
        let head = read(src.as_ref(), body, 32);
        match marker {
            0xE1 if head.starts_with(b"Exif\0\0") => {
                if let Some((t, first)) = Tiff::open(src.as_ref(), body + 6) {
                    // Only the thumbnail chain: IFD1 is the thumbnail's.
                    tiff_images(src, t, first, container, out);
                }
            }
            0xE1 if head.starts_with(b"http://ns.adobe.com/xap/1.0/\0") => {
                let xmp = read(src.as_ref(), body, (seg - 2).min(1 << 20));
                motion |= [&b"MotionPhoto"[..], b"MicroVideo"]
                    .iter()
                    .any(|k| xmp.windows(k.len()).any(|w| w == *k));
            }
            0xE2 if head.starts_with(b"MPF\0") => mpf = Some(body + 4),
            0xED if head.starts_with(b"Photoshop 3.0") => {
                photoshop_thumbnail(src, body, seg - 2, container, out)
            }
            _ => {}
        }
        at = body + seg - 2;
        if at >= len {
            break;
        }
    }
    if let Some(base) = mpf {
        mpf_images(src, base, container, out);
    }
    // Samsung's trailer ends with "SEFT".
    let samsung = len >= 8 && read(src.as_ref(), len - 4, 4) == b"SEFT";
    if motion || samsung {
        motion_video(src, container, out);
    }
}

/// Multi-Picture Format: the pictures listed in the MP entries (the first
/// is the file itself).
fn mpf_images(src: &Arc<dyn DataSource>, base: u64, container: &str, out: &mut Vec<Item>) {
    let Some((t, first)) = Tiff::open(src.as_ref(), base) else {
        return;
    };
    let Some((entries, _)) = t.ifd(src.as_ref(), first) else {
        return;
    };
    let Some(e) = entries.iter().find(|e| e.tag == 0xB002) else {
        return;
    };
    let table = read(src.as_ref(), e.at, (e.count as u64).min(16 * 64));
    for (i, rec) in table.chunks_exact(16).enumerate().skip(1) {
        let (Some(attr), Some(size), Some(off)) = (t.u32(rec, 0), t.u32(rec, 4), t.u32(rec, 8))
        else {
            break;
        };
        let start = base + off as u64;
        if size == 0 || !is_jpeg_at(src.as_ref(), start) {
            continue;
        }
        let role = match (attr >> 24) & 0x7 {
            0 => "undefined",
            _ => "multi-picture",
        };
        out.push(picture(
            src,
            format!("mpf-{}.jpg", i + 1),
            start,
            size as u64,
            container,
            "picture (MPF)",
            "Multi-Picture Format".into(),
            vec![field(
                "MP entry attributes",
                format!("0x{attr:08X} ({role})"),
            )],
        ));
    }
}

/// The thumbnail resource of a Photoshop APP13 block (0x040C, or the
/// older 0x0409): a 28-byte header, then a JPEG.
fn photoshop_thumbnail(
    src: &Arc<dyn DataSource>,
    start: u64,
    len: u64,
    container: &str,
    out: &mut Vec<Item>,
) {
    let b = read(src.as_ref(), start, len.min(MAX_TABLE));
    let mut at = 14; // "Photoshop 3.0\0"
    while b.get(at..at + 4) == Some(b"8BIM") {
        let id = u16::from_be_bytes([b[at + 4], b[at + 5]]);
        let name_len = *b.get(at + 6).unwrap_or(&0) as usize;
        let mut p = at + 6 + 1 + name_len;
        if (1 + name_len) % 2 == 1 {
            p += 1;
        }
        let Some(size) = be32(&b, p) else { break };
        let data = p + 4;
        if matches!(id, 0x0409 | 0x040C) && size > 28 {
            if let Some(h) = b.get(data..data + 28) {
                let (w, hh) = (be32(h, 4).unwrap_or(0), be32(h, 8).unwrap_or(0));
                out.push(picture(
                    src,
                    "thumbnail-photoshop.jpg".into(),
                    start + data as u64 + 28,
                    size as u64 - 28,
                    container,
                    "thumbnail",
                    "Photoshop resource block".into(),
                    vec![field("Size in pixels (resource)", format!("{w} × {hh}"))],
                ));
            }
        }
        at = data + size as usize + (size as usize & 1);
    }
}

/// A "motion photo": an MP4 stored after the picture, found by its `ftyp`
/// box (a size, `ftyp`, a known brand). Looked for in the tail of the file.
fn motion_video(src: &Arc<dyn DataSource>, container: &str, out: &mut Vec<Item>) {
    let len = src.len();
    // From the start of the entropy data on, in chunks (a 64-byte overlap).
    let mut at = 0u64;
    while at < len {
        let chunk = read(src.as_ref(), at, SCAN_CHUNK + 64);
        if chunk.len() < 12 {
            break;
        }
        let mut from = 0;
        while let Some(p) = chunk[from..].windows(4).position(|w| w == b"ftyp") {
            let pos = from + p;
            from = pos + 4;
            if pos < 4 {
                continue;
            }
            let size = be32(&chunk, pos - 4).unwrap_or(0);
            let brand = chunk.get(pos + 4..pos + 8).unwrap_or(&[]);
            let known = [&b"mp4"[..], b"iso", b"avc", b"M4V", b"qt ", b"3gp", b"MSNV"];
            if (16..=256).contains(&size) && known.iter().any(|k| brand.starts_with(k)) {
                let start = at + pos as u64 - 4;
                // After the JPEG's own data (never the picture's header).
                if start > 1024 {
                    out.push(picture(
                        src,
                        "motion-photo.mp4".into(),
                        start,
                        len - start,
                        container,
                        "motion video",
                        "data after the picture".into(),
                        vec![field("Brand", String::from_utf8_lossy(brand))],
                    ));
                    return;
                }
            }
        }
        if chunk.len() as u64 <= SCAN_CHUNK {
            break;
        }
        at += SCAN_CHUNK;
    }
}

// ------------------------------------------------------------------ PSD

/// A Photoshop file's image resources: the thumbnail (0x040C, JPEG).
fn psd(src: &Arc<dyn DataSource>, out: &mut Vec<Item>) {
    let h = read(src.as_ref(), 26, 8);
    let Some(color_len) = be32(&h, 0) else { return };
    let res_at = 26 + 4 + color_len as u64;
    let Some(res_len) = be32(&read(src.as_ref(), res_at, 4), 0) else {
        return;
    };
    let b = read(src.as_ref(), res_at + 4, res_len as u64);
    let mut at = 0usize;
    while b.get(at..at + 4) == Some(b"8BIM") {
        let id = u16::from_be_bytes([b[at + 4], b[at + 5]]);
        let name_len = *b.get(at + 6).unwrap_or(&0) as usize;
        let mut p = at + 6 + 1 + name_len;
        if (1 + name_len) % 2 == 1 {
            p += 1;
        }
        let Some(size) = be32(&b, p) else { break };
        let data = p + 4;
        if matches!(id, 0x0409 | 0x040C) && size > 28 {
            if let Some(t) = b.get(data..data + 28) {
                let (w, hh) = (be32(t, 4).unwrap_or(0), be32(t, 8).unwrap_or(0));
                out.push(picture(
                    src,
                    "thumbnail.jpg".into(),
                    res_at + 4 + data as u64 + 28,
                    size as u64 - 28,
                    "Photoshop file",
                    "thumbnail",
                    format!("image resource 0x{id:04X}"),
                    vec![field("Size in pixels (resource)", format!("{w} × {hh}"))],
                ));
            }
        }
        at = data + size as usize + (size as usize & 1);
    }
}

// ------------------------------------------------------------------ ICO

/// An icon's images, each as a file of its own: a PNG entry as is, a
/// bitmap entry as a one-image `.ico`.
fn icon(src: &Arc<dyn DataSource>, out: &mut Vec<Item>) {
    let h = read(src.as_ref(), 0, 6);
    let count = u16::from_le_bytes([h[4], h[5]]) as usize;
    let cursor = h[2] == 2;
    let dir = read(src.as_ref(), 6, count.min(256) as u64 * 16);
    for (i, e) in dir.chunks_exact(16).enumerate() {
        let (w, hh) = (
            if e[0] == 0 { 256 } else { e[0] as u32 },
            if e[1] == 0 { 256 } else { e[1] as u32 },
        );
        let planes = u16::from_le_bytes([e[4], e[5]]);
        let bits = u16::from_le_bytes([e[6], e[7]]);
        let size = u32::from_le_bytes([e[8], e[9], e[10], e[11]]) as u64;
        let off = u32::from_le_bytes([e[12], e[13], e[14], e[15]]) as u64;
        if size == 0 || off + size > src.len() {
            continue;
        }
        let png = read(src.as_ref(), off, 8) == *b"\x89PNG\r\n\x1a\n";
        let extra = vec![
            field("Size in pixels (directory)", format!("{w} × {hh}")),
            field("Bits per pixel", bits.to_string()),
            field("Planes / hotspot", planes.to_string()),
            field("Entry", (i + 1).to_string()),
        ];
        let container = if cursor { "cursor file" } else { "icon file" };
        if png {
            out.push(picture(
                src,
                format!("image-{w}x{hh}-{}.png", i + 1),
                off,
                size,
                container,
                "icon image",
                format!("directory entry {}", i + 1),
                extra,
            ));
        } else {
            // A one-entry icon: the header, the entry (offset 22), the data.
            let mut head = vec![0, 0, if cursor { 2 } else { 1 }, 0, 1, 0];
            let mut entry = e.to_vec();
            entry[12..16].copy_from_slice(&22u32.to_le_bytes());
            head.extend(entry);
            let source = Arc::clone(src);
            let total = head.len() as u64 + size;
            let mut metadata = vec![
                field("Embedded in", container),
                field("Kind", "icon image"),
                field("Found in", format!("directory entry {}", i + 1)),
                field("Offset in file", format!("{off} (0x{off:X})")),
            ];
            metadata.extend(extra);
            out.push(element(
                format!("image-{w}x{hh}-{}.ico", i + 1),
                total,
                Content::Lazy(Box::new(move || {
                    let mut bytes = head.clone();
                    bytes.extend(
                        source
                            .read_range(off..off + size)
                            .map_err(|e| crate::error::ForensicsError::FileSystem(e.to_string()))?,
                    );
                    Ok(Box::new(crate::datasource::memory::BytesSource::new(bytes))
                        as Box<dyn DataSource>)
                })),
                metadata,
            ));
        }
    }
}

// ----------------------------------------------------------------- HEIF

/// A HEIF file read at most.
const MAX_HEIF: u64 = 256 << 20;

/// The thumbnails of a HEIC or AVIF photo (`thmb` items, decoded to PNG:
/// they are coded bitstreams, no file of their own) and what its Exif item
/// holds (the TIFF block read like any other: its IFD1 thumbnail).
fn heif(src: &Arc<dyn DataSource>, out: &mut Vec<Item>) {
    let Ok(data) = src.read_range(0..src.len().min(MAX_HEIF)) else {
        return;
    };
    let Some((thumbnails, exif)) = crate::viewer::images::heif_extras(&data) else {
        return;
    };
    for (item, width, height, png) in thumbnails {
        let len = png.len() as u64;
        let png: Arc<dyn DataSource> = Arc::new(BytesSource::new(png));
        out.push(element(
            format!("thumbnail-heif-{item}.png"),
            len,
            Content::Range(png, 0, len),
            vec![
                field("Embedded in", "HEIF image"),
                field("Kind", "thumbnail"),
                field(
                    "Found in",
                    format!("thumbnail item {item} (`thmb`), decoded"),
                ),
                field("Size in pixels", format!("{width} × {height}")),
            ],
        ));
    }
    if let Some(block) = exif {
        let exif: Arc<dyn DataSource> = Arc::new(BytesSource::new(block));
        tiff(&exif, 0, "HEIF image (Exif item)", out);
    }
}
