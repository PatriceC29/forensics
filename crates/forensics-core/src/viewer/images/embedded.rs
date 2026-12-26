//! Previews stored inside a file whose own picture isn't decoded here: the
//! JPEG a camera RAW carries, an Illustrator/EPS XMP thumbnail, an EPS's
//! TIFF preview. Hand-written from the formats' public descriptions (JPEG
//! markers -- ITU T.81; XMP `xmpGImg`; Adobe's EPSF DOS binary header).

use std::ops::Range;

/// JPEG streams examined at most in one file.
const MAX_CANDIDATES: usize = 4096;

/// The largest JPEG stream inside `bytes` (by pixel count), from its
/// start-of-image to its end-of-image marker -- a stream at offset 0 (the
/// file itself) included.
pub(super) fn largest_jpeg(bytes: &[u8]) -> Option<Range<usize>> {
    let mut best: Option<(u64, Range<usize>)> = None;
    let finder = memchr::memmem::Finder::new(b"\xFF\xD8\xFF");
    for start in finder.find_iter(bytes).take(MAX_CANDIDATES) {
        let Some((width, height, end)) = scan_jpeg(bytes, start) else {
            continue;
        };
        let area = u64::from(width) * u64::from(height);
        if best.as_ref().is_none_or(|(a, _)| area > *a) {
            best = Some((area, start..end));
        }
    }
    best.map(|(_, range)| range)
}

/// Walks the JPEG stream starting at `start` (its SOI): its frame size and
/// where it ends (after its EOI, or the file's end if it has none).
/// `None` when it isn't a well-formed stream up to its first scan.
fn scan_jpeg(bytes: &[u8], start: usize) -> Option<(u16, u16, usize)> {
    let mut at = start + 2;
    let mut size = None;
    // Markers before the image data are few; a cap bounds a crafted loop.
    for _ in 0..10_000 {
        if *bytes.get(at)? != 0xFF {
            return None;
        }
        while bytes.get(at + 1) == Some(&0xFF) {
            at += 1;
        }
        let marker = *bytes.get(at + 1)?;
        at += 2;
        match marker {
            0xD9 => return size.map(|(w, h)| (w, h, at)),
            0x01 | 0xD0..=0xD7 => continue,
            _ => {}
        }
        let len = usize::from(u16::from_be_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]));
        if len < 2 {
            return None;
        }
        if matches!(marker, 0xC0..=0xCF) && !matches!(marker, 0xC4 | 0xC8 | 0xCC) {
            let h = u16::from_be_bytes([*bytes.get(at + 3)?, *bytes.get(at + 4)?]);
            let w = u16::from_be_bytes([*bytes.get(at + 5)?, *bytes.get(at + 6)?]);
            if w == 0 || h == 0 {
                return None;
            }
            size = Some((w, h));
        }
        at += len;
        if marker == 0xDA {
            // Entropy-coded data: up to the next marker that isn't a
            // stuffed byte or a restart.
            let (w, h) = size?;
            loop {
                // A stream cut in its data runs to the file's end: still
                // worth decoding (`recover::jpeg` keeps what's there).
                let Some(found) = memchr::memchr(0xFF, bytes.get(at..)?) else {
                    return Some((w, h, bytes.len()));
                };
                let next = at + found;
                match bytes.get(next + 1) {
                    Some(0x00) | Some(0xD0..=0xD7) | Some(0xFF) => at = next + 1,
                    Some(_) => {
                        at = next;
                        break;
                    }
                    None => return Some((w, h, bytes.len())),
                }
            }
        }
    }
    None
}

/// The JPEG thumbnail of an XMP packet (`xmpGImg:image`, base64), as
/// Illustrator, InDesign and many EPS writers store it.
pub(super) fn xmp_thumbnail(bytes: &[u8]) -> Option<Vec<u8>> {
    use base64::Engine;
    let key = b"xmpGImg:image";
    let mut largest: Option<Vec<u8>> = None;
    for found in memchr::memmem::find_iter(bytes, key).take(64) {
        let rest = &bytes[found + key.len()..];
        // `xmpGImg:image>BASE64<` (element) or `xmpGImg:image="BASE64"`.
        let (open, close) = match rest.first()? {
            b'>' => (1, b'<'),
            b'=' if rest.get(1) == Some(&b'"') => (2, b'"'),
            _ => continue,
        };
        let body = &rest[open..];
        let end = memchr::memchr(close, body)?;
        let text = String::from_utf8_lossy(&body[..end]).replace("&#xA;", "");
        let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        if let Ok(jpeg) = base64::engine::general_purpose::STANDARD.decode(cleaned) {
            if jpeg.starts_with(b"\xFF\xD8")
                && largest.as_ref().is_none_or(|l| jpeg.len() > l.len())
            {
                largest = Some(jpeg);
            }
        }
    }
    largest
}

/// The largest entry of an ICO/CUR directory, when it is stored as a PNG
/// (Vista and later): 6-byte header, then 16-byte entries (width, height --
/// `0` for 256 --, ..., size and offset of the data).
pub(super) fn largest_icon_png(bytes: &[u8]) -> Option<&[u8]> {
    let count = usize::from(u16::from_le_bytes([*bytes.get(4)?, *bytes.get(5)?]));
    let mut best: Option<(u32, &[u8])> = None;
    for i in 0..count.min(256) {
        let e = bytes.get(6 + i * 16..6 + (i + 1) * 16)?;
        let side = |b: u8| if b == 0 { 256 } else { u32::from(b) };
        let area = side(e[0]) * side(e[1]);
        let size = u32::from_le_bytes([e[8], e[9], e[10], e[11]]) as usize;
        let offset = u32::from_le_bytes([e[12], e[13], e[14], e[15]]) as usize;
        let Some(data) = bytes.get(offset..offset.saturating_add(size).min(bytes.len())) else {
            continue;
        };
        if data.starts_with(b"\x89PNG") && best.is_none_or(|(a, _)| area > a) {
            best = Some((area, data));
        }
    }
    best.map(|(_, data)| data)
}

/// The TIFF preview of an EPS file with the DOS binary header
/// (`C5 D0 D3 C6`, then the PostScript, WMF and TIFF sections' offsets and
/// lengths, little-endian).
pub(super) fn eps_tiff_preview(bytes: &[u8]) -> Option<&[u8]> {
    if !bytes.starts_with(b"\xC5\xD0\xD3\xC6") {
        return None;
    }
    let u32_at = |at: usize| -> Option<usize> {
        let b = bytes.get(at..at + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    let (offset, len) = (u32_at(20)?, u32_at(24)?);
    if offset == 0 || len == 0 {
        return None;
    }
    bytes.get(offset..offset.checked_add(len)?)
}
