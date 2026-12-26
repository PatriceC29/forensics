//! Media found in the bytes of a memory image: pictures, audio, video and
//! documents whose **structure can be followed to its end** -- a JPEG's segments
//! to its `EOI`, a PNG's chunks to `IEND`, a GIF's blocks to its trailer, a RIFF
//! file by its declared size, an MP4's boxes, a PDF to its `%%EOF`. A signature
//! alone is never enough (a `BM` or a `RIFF` is in every text): each format
//! checks its own header and walks its own structure, so what is returned is a
//! file that *parses*, not a guess. A file whose pages are not contiguous in the
//! image (a physical memory is fragmented) fails the walk and is not reported;
//! that is the limit of this carving, said in the documentation.
//!
//! Reading is random access on the image (`DataSource::read_at`), bounded: a
//! file is at most [`MAX_MEDIA`] bytes (an MP4 box walk only reads headers, and
//! may declare more), no loop counts past its cap, nothing is sized by the
//! bytes found.

use crate::datasource::DataSource;

/// The largest file carved (an MP4's boxes may declare up to 4 times this).
pub const MAX_MEDIA: u64 = 64 << 20;

/// A file found.
#[derive(Debug, Clone, PartialEq)]
pub struct Media {
    /// Where it starts (a physical address, or the offset in the file read).
    pub address: u64,
    pub size: u64,
    pub format: &'static str,
    /// `image`, `audio`, `video` or `document`.
    pub kind: &'static str,
    pub extension: &'static str,
    pub width: u32,
    pub height: u32,
    /// How many copies the memory holds.
    pub count: u64,
}

/// The signatures looked for, in the order of [`SIGNATURES`].
pub const SIGNATURES: &[&[u8]] = &[
    b"\xff\xd8\xff",
    b"\x89PNG\r\n\x1a\n",
    b"GIF87a",
    b"GIF89a",
    b"RIFF",
    b"ftyp",
    b"%PDF-",
    b"BM",
];

/// A reader of the image from one address.
struct Cur<'a> {
    source: &'a dyn DataSource,
    base: u64,
    /// The bytes after `base` the walk may use.
    limit: u64,
}

impl Cur<'_> {
    /// `n` bytes at `at` from the start, or nothing when short or past the limit.
    fn read(&self, at: u64, n: usize) -> Option<Vec<u8>> {
        if at.checked_add(n as u64)? > self.limit {
            return None;
        }
        let out = self
            .source
            .read_range(self.base + at..self.base + at + n as u64)
            .ok()?;
        (out.len() == n).then_some(out)
    }
}

fn be16(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from(u16::from_be_bytes(
        b.get(at..at + 2)?.try_into().ok()?,
    )))
}

fn be32(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from(u32::from_be_bytes(
        b.get(at..at + 4)?.try_into().ok()?,
    )))
}

fn le16(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from(u16::from_le_bytes(
        b.get(at..at + 2)?.try_into().ok()?,
    )))
}

fn le32(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from(u32::from_le_bytes(
        b.get(at..at + 4)?.try_into().ok()?,
    )))
}

fn media(
    address: u64,
    size: u64,
    format: &'static str,
    kind: &'static str,
    extension: &'static str,
    (width, height): (u32, u32),
) -> Media {
    Media {
        address,
        size,
        format,
        kind,
        extension,
        width,
        height,
        count: 1,
    }
}

/// The file that starts at `address` of `source`, if one does, given which
/// signature (an index of [`SIGNATURES`]) was found there. For `ftyp` the
/// address is the box's start, four bytes before the signature.
pub fn carve(source: &dyn DataSource, address: u64, signature: usize) -> Option<Media> {
    let len = source.len().checked_sub(address)?;
    let cur = |limit: u64| Cur {
        source,
        base: address,
        limit: limit.min(len),
    };
    match signature {
        0 => jpeg(&cur(MAX_MEDIA)).map(|(s, d)| media(address, s, "JPEG", "image", "jpg", d)),
        1 => png(&cur(MAX_MEDIA)).map(|(s, d)| media(address, s, "PNG", "image", "png", d)),
        2 | 3 => gif(&cur(MAX_MEDIA)).map(|(s, d)| media(address, s, "GIF", "image", "gif", d)),
        4 => riff(&cur(MAX_MEDIA)).map(|(s, f, k, e, d)| media(address, s, f, k, e, d)),
        5 => mp4(&cur(4 * MAX_MEDIA)).map(|(s, f, k, e)| media(address, s, f, k, e, (0, 0))),
        6 => pdf(&cur(MAX_MEDIA)).map(|s| media(address, s, "PDF", "document", "pdf", (0, 0))),
        7 => bmp(&cur(MAX_MEDIA)).map(|(s, d)| media(address, s, "BMP", "image", "bmp", d)),
        _ => None,
    }
}

fn plausible(w: u32, h: u32) -> bool {
    (1..=30_000).contains(&w) && (1..=30_000).contains(&h)
}

/// A JPEG's segments up to `EOI`: (size, (width, height)).
fn jpeg(c: &Cur) -> Option<(u64, (u32, u32))> {
    let head = c.read(0, 4)?;
    // SOI, then a segment: APPn, DQT, SOF0, DHT, COM, DRI.
    if head[..3] != [0xff, 0xd8, 0xff]
        || !matches!(head[3], 0xe0..=0xef | 0xdb | 0xc0 | 0xc4 | 0xfe | 0xdd)
    {
        return None;
    }
    let (mut pos, mut dims, mut scans) = (2u64, None, 0);
    for _ in 0..4096 {
        let b = c.read(pos, 2)?;
        if b[0] != 0xff {
            return None;
        }
        pos += 2;
        match b[1] {
            0xff => {
                // Fill byte: the marker is the next one.
                pos -= 1;
                continue;
            }
            0x00 => return None,
            0xd8 | 0x01 | 0xd0..=0xd7 => continue,
            0xd9 => {
                let (w, h) = dims?;
                return (scans > 0 && plausible(w, h) && pos >= 300).then_some((pos, (w, h)));
            }
            _ => {}
        }
        let len = u64::from(be16(&c.read(pos, 2)?, 0)?);
        if len < 2 {
            return None;
        }
        // A start-of-frame (not DHT, JPG, DAC) says the size.
        if matches!(b[1], 0xc0..=0xcf) && !matches!(b[1], 0xc4 | 0xc8 | 0xcc) {
            let s = c.read(pos + 2, 5)?;
            dims = Some((be16(&s, 3)?, be16(&s, 1)?));
        }
        pos += len;
        if b[1] == 0xda {
            scans += 1;
            pos = entropy_end(c, pos)?;
        }
    }
    None
}

/// From the start of entropy-coded data to the next marker (a `FF` that is not
/// followed by a stuffed zero, a restart or a fill byte).
fn entropy_end(c: &Cur, mut pos: u64) -> Option<u64> {
    const BLOCK: usize = 64 << 10;
    loop {
        let n = BLOCK.min(c.limit.checked_sub(pos)? as usize);
        if n < 2 {
            return None;
        }
        let block = c.read(pos, n)?;
        let mut i = 0;
        while let Some(f) = memchr::memchr(0xff, &block[i..]) {
            let at = i + f;
            match block.get(at + 1) {
                // Cut at the block's end: read again from this byte.
                None => break,
                Some(0x00 | 0xd0..=0xd7 | 0xff) => i = at + 1,
                Some(_) => return Some(pos + at as u64),
            }
            if i >= block.len() {
                break;
            }
        }
        // No marker in this block (its last byte may start one).
        pos += (block.len() - 1) as u64;
    }
}

/// A PNG's chunks up to `IEND`.
fn png(c: &Cur) -> Option<(u64, (u32, u32))> {
    let mut pos = 8u64;
    let mut dims = None;
    for n in 0..100_000 {
        let h = c.read(pos, 8)?;
        let len = be32(&h, 0)?;
        let kind = &h[4..8];
        if !kind.iter().all(u8::is_ascii_alphabetic) || len > MAX_MEDIA {
            return None;
        }
        if n == 0 {
            if kind != b"IHDR" || len != 13 {
                return None;
            }
            let d = c.read(pos + 8, 8)?;
            let (w, hh) = (be32(&d, 0)? as u32, be32(&d, 4)? as u32);
            if !plausible(w, hh) {
                return None;
            }
            dims = Some((w, hh));
        }
        pos += 12 + len;
        if kind == b"IEND" {
            return dims.map(|d| (pos, d));
        }
    }
    None
}

/// A GIF's blocks up to its trailer.
fn gif(c: &Cur) -> Option<(u64, (u32, u32))> {
    let h = c.read(0, 13)?;
    let (w, hh) = (le16(&h, 6)?, le16(&h, 8)?);
    if !plausible(w, hh) {
        return None;
    }
    let mut pos = 13u64;
    if h[10] & 0x80 != 0 {
        pos += 3 << ((h[10] & 7) + 1);
    }
    let sub_blocks = |mut pos: u64| -> Option<u64> {
        for _ in 0..1_000_000 {
            let n = c.read(pos, 1)?[0];
            pos += 1 + u64::from(n);
            if n == 0 {
                return Some(pos);
            }
        }
        None
    };
    let mut images = 0;
    for _ in 0..100_000 {
        match c.read(pos, 1)?[0] {
            0x3b => return (images > 0).then_some((pos + 1, (w, hh))),
            0x21 => pos = sub_blocks(pos + 2)?,
            0x2c => {
                let d = c.read(pos + 1, 9)?;
                pos += 10;
                if d[8] & 0x80 != 0 {
                    pos += 3 << ((d[8] & 7) + 1);
                }
                // The LZW minimum code size, then the data.
                pos = sub_blocks(pos + 1)?;
                images += 1;
            }
            _ => return None,
        }
    }
    None
}

/// A RIFF file (WebP, WAV, AVI) by its declared size, after checking its first
/// chunk.
/// (size, format, kind, extension, dimensions).
type Riff = (u64, &'static str, &'static str, &'static str, (u32, u32));

fn riff(c: &Cur) -> Option<Riff> {
    let h = c.read(0, 30)?;
    let total = le32(&h, 4)? + 8;
    if !(32..=MAX_MEDIA).contains(&total) {
        return None;
    }
    match &h[8..12] {
        b"WEBP" => {
            let dims = match &h[12..16] {
                b"VP8X" => (le24(&h, 24)? + 1, le24(&h, 27)? + 1),
                b"VP8L" if h[20] == 0x2f => (
                    1 + (u32::from(h[21]) | (u32::from(h[22]) & 0x3f) << 8),
                    1 + (u32::from(h[22]) >> 6
                        | u32::from(h[23]) << 2
                        | (u32::from(h[24]) & 0xf) << 10),
                ),
                b"VP8 " if h[23..26] == [0x9d, 0x01, 0x2a] => {
                    (le16(&h, 26)? & 0x3fff, le16(&h, 28)? & 0x3fff)
                }
                _ => return None,
            };
            plausible(dims.0, dims.1).then_some((total, "WebP", "image", "webp", dims))
        }
        b"WAVE" if &h[12..16] == b"fmt " => Some((total, "WAV", "audio", "wav", (0, 0))),
        b"AVI " if &h[12..16] == b"LIST" => Some((total, "AVI", "video", "avi", (0, 0))),
        _ => None,
    }
}

fn le24(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at + 3)?;
    Some(u32::from(s[0]) | u32::from(s[1]) << 8 | u32::from(s[2]) << 16)
}

/// An ISO base media file (MP4, MOV, M4A, 3GP) by its top-level boxes.
fn mp4(c: &Cur) -> Option<(u64, &'static str, &'static str, &'static str)> {
    const BOXES: &[&[u8; 4]] = &[
        b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"moof", b"mfra", b"styp", b"sidx",
        b"meta", b"uuid", b"pnot", b"udta",
    ];
    let first = c.read(0, 16)?;
    let brand = &first[8..12];
    let (format, kind, ext) = match brand {
        b"qt  " => ("MOV", "video", "mov"),
        b"M4A " | b"M4B " => ("M4A", "audio", "m4a"),
        [b'3', b'g', ..] => ("3GP", "video", "3gp"),
        _ => ("MP4", "video", "mp4"),
    };
    let (mut pos, mut content) = (0u64, false);
    for _ in 0..10_000 {
        let Some(h) = c.read(pos, 8) else {
            break;
        };
        let mut size = be32(&h, 0)?;
        let kind4: [u8; 4] = h[4..8].try_into().ok()?;
        if !BOXES.contains(&&kind4) {
            break;
        }
        let mut head = 8;
        if size == 1 {
            size = u64::from_be_bytes(c.read(pos + 8, 8)?.try_into().ok()?);
            head = 16;
        }
        if size < head || size > 4 * MAX_MEDIA {
            return None;
        }
        content |= &kind4 == b"moov" || &kind4 == b"mdat";
        pos += size;
    }
    (content && (1024..=4 * MAX_MEDIA).contains(&pos)).then_some((pos, format, kind, ext))
}

/// A PDF, up to its first end-of-file marker.
fn pdf(c: &Cur) -> Option<u64> {
    let head = c.read(0, 1024.min(c.limit as usize))?;
    let version = head.get(5)?;
    if !version.is_ascii_digit() || head.get(6) != Some(&b'.') {
        return None;
    }
    // A real one has objects early.
    memchr::memmem::find(&head, b" obj")?;
    const BLOCK: u64 = 256 << 10;
    let mut pos = 0u64;
    while pos < c.limit {
        let n = BLOCK.min(c.limit - pos) as usize;
        let block = c.read(pos, n)?;
        if let Some(at) = memchr::memmem::find(&block, b"%%EOF") {
            let mut end = pos + at as u64 + 5;
            // The line break that ends the file.
            if let Some(t) = c.read(end, 2) {
                end += match t.as_slice() {
                    [b'\r', b'\n'] => 2,
                    [b'\n', _] | [b'\r', _] => 1,
                    _ => 0,
                };
            }
            return (end >= 200).then_some(end);
        }
        // Overlap by the marker's length.
        pos += (n as u64).saturating_sub(4).max(1);
    }
    None
}

/// A bitmap: `BM`, its size, the pixel data's offset, a known header.
fn bmp(c: &Cur) -> Option<(u64, (u32, u32))> {
    let h = c.read(0, 54)?;
    let size = le32(&h, 2)?;
    let data = le32(&h, 10)?;
    let dib = le32(&h, 14)?;
    let (w, hh) = (le32(&h, 18)? as u32 as i32, le32(&h, 22)? as u32 as i32);
    let (planes, bits) = (le16(&h, 26)?, le16(&h, 28)?);
    let (w, hh) = (w.unsigned_abs(), hh.unsigned_abs());
    (h[6..10] == [0; 4]
        && matches!(dib, 40 | 52 | 56 | 108 | 124)
        && planes == 1
        && matches!(bits, 1 | 4 | 8 | 16 | 24 | 32)
        && plausible(w, hh)
        && data >= 14 + dib
        && size > data
        && size <= MAX_MEDIA
        && size >= u64::from(w) * u64::from(hh) * u64::from(bits) / 8 / 2)
        .then_some((size, (w, hh)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::memory::BytesSource;

    fn carved(bytes: Vec<u8>, at: usize, signature: usize) -> Option<Media> {
        carve(&BytesSource::new(bytes), at as u64, signature)
    }

    fn jpeg_bytes() -> Vec<u8> {
        let mut j = vec![0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10];
        j.extend(b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
        // SOF0: 8 bits, 480 x 640 (height, then width), 1 component.
        j.extend([
            0xff, 0xc0, 0x00, 0x0b, 8, 0x01, 0xe0, 0x02, 0x80, 1, 1, 0x11, 0,
        ]);
        // SOS and 400 bytes of entropy with a stuffed FF00 and a restart.
        j.extend([0xff, 0xda, 0x00, 0x08, 1, 1, 0, 0, 0x3f, 0]);
        for i in 0..400u32 {
            j.push((i % 200) as u8);
        }
        j.extend([0xff, 0x00, 0xff, 0xd0, 7, 7, 0xff, 0xd9]);
        j
    }

    #[test]
    fn a_jpeg_is_followed_to_its_end_and_not_beyond() {
        let mut m = vec![0u8; 100];
        m.extend(jpeg_bytes());
        let size = m.len() - 100;
        m.extend(vec![0xaa; 500]);
        let f = carved(m, 100, 0).expect("a jpeg");
        assert_eq!((f.size as usize, f.width, f.height), (size, 640, 480));
        assert_eq!((f.format, f.kind, f.extension), ("JPEG", "image", "jpg"));
        // Cut before its end: nothing.
        let mut cut = jpeg_bytes();
        cut.truncate(300);
        assert!(carved(cut, 0, 0).is_none());
        // Not a jpeg: the signature of one with random bytes after it.
        assert!(carved(vec![0xff, 0xd8, 0xff, 0xe0, 1, 2, 3, 4, 5, 6, 7, 8], 0, 0).is_none());
    }

    #[test]
    fn a_png_and_a_gif_are_walked_to_their_trailer() {
        let mut p = b"\x89PNG\r\n\x1a\n".to_vec();
        let chunk = |p: &mut Vec<u8>, kind: &[u8], data: &[u8]| {
            p.extend((data.len() as u32).to_be_bytes());
            p.extend(kind);
            p.extend(data);
            p.extend([0, 0, 0, 0]);
        };
        let mut ihdr = Vec::new();
        ihdr.extend(32u32.to_be_bytes());
        ihdr.extend(16u32.to_be_bytes());
        ihdr.extend([8, 2, 0, 0, 0]);
        chunk(&mut p, b"IHDR", &ihdr);
        chunk(&mut p, b"IDAT", &[1; 50]);
        chunk(&mut p, b"IEND", &[]);
        let size = p.len();
        p.extend([9; 40]);
        let f = carved(p, 0, 1).expect("a png");
        assert_eq!((f.size as usize, f.width, f.height), (size, 32, 16));

        // 4 x 3 GIF, no colour table, one image of one data block.
        let mut g = b"GIF89a".to_vec();
        g.extend([4, 0, 3, 0, 0, 0, 0]);
        g.extend([0x2c, 0, 0, 0, 0, 4, 0, 3, 0, 0, 2, 3, 1, 2, 3, 0, 0x3b]);
        let size = g.len();
        g.extend([5; 20]);
        let f = carved(g, 0, 3).expect("a gif");
        assert_eq!((f.size as usize, f.width, f.height), (size, 4, 3));
    }

    #[test]
    fn riff_files_mp4_pdf_and_bitmaps_are_told_by_their_structure() {
        // A WAV of 60 bytes.
        let mut w = b"RIFF".to_vec();
        w.extend(52u32.to_le_bytes());
        w.extend(b"WAVEfmt ");
        w.extend(vec![1; 44]);
        let f = carved(w, 0, 4).expect("a wav");
        assert_eq!((f.format, f.kind, f.size), ("WAV", "audio", 60));
        // A RIFF with another kind of data is not one of ours.
        let mut other = b"RIFF".to_vec();
        other.extend(52u32.to_le_bytes());
        other.extend(b"ZZZZfmt ");
        other.extend(vec![1; 44]);
        assert!(carved(other, 0, 4).is_none());

        // An MP4: ftyp (20), moov (600), mdat (500), then zeros.
        let mut m = Vec::new();
        m.extend(20u32.to_be_bytes());
        m.extend(b"ftypisom\0\0\0\0isom");
        m.extend(600u32.to_be_bytes());
        m.extend(b"moov");
        m.extend(vec![1; 592]);
        m.extend(500u32.to_be_bytes());
        m.extend(b"mdat");
        m.extend(vec![2; 492]);
        m.extend(vec![0; 64]);
        let f = carved(m, 0, 5).expect("an mp4");
        assert_eq!((f.format, f.kind, f.size), ("MP4", "video", 1120));

        // A PDF.
        let mut d = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n".to_vec();
        d.extend(vec![b' '; 300]);
        d.extend(b"\nstartxref\n0\n%%EOF\n");
        let size = d.len();
        d.extend(b"trailing");
        let f = carved(d, 0, 6).expect("a pdf");
        assert_eq!((f.format, f.size as usize), ("PDF", size));

        // A bitmap: 8 x 8, 24 bits, 54 + 192 bytes.
        let mut b = b"BM".to_vec();
        b.extend(246u32.to_le_bytes());
        b.extend([0; 4]);
        b.extend(54u32.to_le_bytes());
        b.extend(40u32.to_le_bytes());
        b.extend(8u32.to_le_bytes());
        b.extend(8u32.to_le_bytes());
        b.extend(1u16.to_le_bytes());
        b.extend(24u16.to_le_bytes());
        b.extend(vec![0; 24]);
        b.extend(vec![7; 192]);
        let f = carved(b, 0, 7).expect("a bitmap");
        assert_eq!((f.format, f.size, f.width), ("BMP", 246, 8));
        // The two letters of a text are no bitmap.
        assert!(carved(
            b"BM is a word in this sentence, nothing more here".to_vec(),
            0,
            7
        )
        .is_none());
    }
}
