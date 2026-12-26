use super::*;
use crate::datasource::memory::BytesSource;
use std::io::Write;

/// Deterministic noise with no header in it (a byte never `FF`/`1F`/`7F`/`PK`...
/// forms one: it stays in 0x20..0x7E without the letters the signatures start with).
fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut s = seed | 1;
    (0..n)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            // digits and lower-case letters other than the ones headers begin with
            b"0123456789abcdfgjklmnoqsuvwxyz"[(s % 30) as usize]
        })
        .collect()
}

fn jpeg_file() -> Vec<u8> {
    use image::codecs::jpeg::JpegEncoder;
    let img = image::RgbImage::from_fn(40, 30, |x, y| {
        image::Rgb([(x * 6) as u8, (y * 8) as u8, 99])
    });
    let mut out = Vec::new();
    JpegEncoder::new(&mut out)
        .encode_image(&image::DynamicImage::ImageRgb8(img))
        .unwrap();
    out
}

fn png_file() -> Vec<u8> {
    let img = image::RgbImage::from_fn(20, 20, |x, y| image::Rgb([x as u8 * 9, y as u8 * 9, 5]));
    let mut out = std::io::Cursor::new(Vec::new());
    img.write_to(&mut out, image::ImageFormat::Png).unwrap();
    out.into_inner()
}

fn gif_file() -> Vec<u8> {
    let img = image::RgbaImage::from_fn(16, 16, |x, y| {
        image::Rgba([x as u8 * 15, y as u8 * 15, 0, 255])
    });
    let mut out = std::io::Cursor::new(Vec::new());
    img.write_to(&mut out, image::ImageFormat::Gif).unwrap();
    out.into_inner()
}

fn bmp_file() -> Vec<u8> {
    let img = image::RgbImage::from_fn(10, 10, |x, y| image::Rgb([x as u8, y as u8, 7]));
    let mut out = std::io::Cursor::new(Vec::new());
    img.write_to(&mut out, image::ImageFormat::Bmp).unwrap();
    out.into_inner()
}

fn pdf_file() -> Vec<u8> {
    b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\nxref\n0 1\n0000000000 65535 f \ntrailer\n<< /Root 1 0 R >>\nstartxref\n9\n%%EOF\n".to_vec()
}

fn gzip_file() -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(&b"hello carving ".repeat(200)).unwrap();
    e.finish().unwrap()
}

fn tar_file() -> Vec<u8> {
    let mut h = vec![0u8; 512];
    h[..8].copy_from_slice(b"note.txt");
    h[100..107].copy_from_slice(b"0000644");
    h[124..135].copy_from_slice(b"00000000013");
    h[136..147].copy_from_slice(b"14000000000");
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    h[155] = b' ';
    let mut out = h;
    out.extend_from_slice(b"hello, tar!\n\0\0\0");
    out.resize(512 + 512, 0);
    out.resize(512 + 512 + 1024, 0);
    out
}

fn zip_file(first: &str, others: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    let mut count = 0u16;
    for (i, name) in std::iter::once(first)
        .chain(others.iter().copied())
        .enumerate()
    {
        let data: &[u8] = if i == 0 && name == "mimetype" {
            b"application/vnd.oasis.opendocument.text"
        } else {
            b"x"
        };
        let off = out.len() as u32;
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&0u32.to_le_bytes()); // crc (not checked)
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&[0u8; 12]);
        cd.extend_from_slice(&off.to_le_bytes());
        cd.extend_from_slice(name.as_bytes());
        count += 1;
    }
    let cd_off = out.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// A compound file of 3 sectors: the FAT, the directory, one stream's data.
fn ole_file(stream: &str) -> Vec<u8> {
    let mut f = vec![0u8; 512 * 4];
    f[..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    f[24..26].copy_from_slice(&0x3Eu16.to_le_bytes());
    f[26..28].copy_from_slice(&3u16.to_le_bytes());
    f[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
    f[30..32].copy_from_slice(&9u16.to_le_bytes());
    f[32..34].copy_from_slice(&6u16.to_le_bytes());
    f[44..48].copy_from_slice(&1u32.to_le_bytes()); // one FAT sector
    f[48..52].copy_from_slice(&1u32.to_le_bytes()); // directory at sector 1
    f[56..60].copy_from_slice(&0x1000u32.to_le_bytes());
    f[60..64].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    f[68..72].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    for i in 0..109 {
        let v = if i == 0 { 0u32 } else { 0xFFFF_FFFF };
        f[76 + 4 * i..80 + 4 * i].copy_from_slice(&v.to_le_bytes());
    }
    // FAT (sector 0): itself, the directory, the data, end of chain.
    let fat = 512;
    let entries = [0xFFFF_FFFDu32, 0xFFFF_FFFE, 0xFFFF_FFFE];
    for i in 0..128 {
        let v = entries.get(i).copied().unwrap_or(0xFFFF_FFFF);
        f[fat + 4 * i..fat + 4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    // Directory (sector 1): the root and one stream.
    let dir = 1024;
    for (slot, (name, kind)) in [("Root Entry", 5u8), (stream, 2u8)].iter().enumerate() {
        let e = dir + slot * 128;
        let units: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        f[e..e + units.len()].copy_from_slice(&units);
        f[e + 64..e + 66].copy_from_slice(&((units.len() + 2) as u16).to_le_bytes());
        f[e + 66] = *kind;
    }
    f
}

fn elf_file() -> Vec<u8> {
    // A 64-bit little-endian ELF: header, one program header, 16 bytes of content.
    let mut f = vec![0u8; 64 + 56 + 16];
    f[..4].copy_from_slice(b"\x7FELF");
    f[4] = 2;
    f[5] = 1;
    f[6] = 1;
    f[16..18].copy_from_slice(&2u16.to_le_bytes()); // executable
    f[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
    f[52..54].copy_from_slice(&64u16.to_le_bytes());
    f[54..56].copy_from_slice(&56u16.to_le_bytes());
    f[56..58].copy_from_slice(&1u16.to_le_bytes());
    f[58..60].copy_from_slice(&64u16.to_le_bytes());
    // p_offset 120, p_filesz 16
    f[64 + 8..64 + 16].copy_from_slice(&120u64.to_le_bytes());
    f[64 + 32..64 + 40].copy_from_slice(&16u64.to_le_bytes());
    f
}

fn ps_file() -> Vec<u8> {
    b"%!PS-Adobe-3.0\n%%Pages: 1\n%%EndComments\n/Helvetica findfont 12 scalefont setfont\n72 720 moveto (hello) show\nshowpage\n%%EOF\n".to_vec()
}

fn html_file() -> Vec<u8> {
    b"<html><head><title>t</title></head><body>hello</body></html>\n".to_vec()
}

fn rtf_file() -> Vec<u8> {
    b"{\\rtf1\\ansi{\\fonttbl{\\f0 Times;}}\\f0 Hello \\{carving\\} world.\\par}".to_vec()
}

fn riff_file() -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(b"RIFF");
    f.extend_from_slice(&60u32.to_le_bytes());
    f.extend_from_slice(b"WAVEfmt ");
    f.extend_from_slice(&[
        16, 0, 0, 0, 1, 0, 1, 0, 0x40, 0x1F, 0, 0, 0x80, 0x3E, 0, 0, 2, 0, 16, 0,
    ]);
    f.extend_from_slice(b"data");
    f.extend_from_slice(&24u32.to_le_bytes());
    f.extend_from_slice(&[0u8; 24]);
    f
}

fn au_file() -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(b".snd");
    for v in [24u32, 100, 1, 8000, 1] {
        f.extend_from_slice(&v.to_be_bytes());
    }
    f.extend_from_slice(&[0x7Fu8; 100]);
    f
}

fn raster_file() -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&[0x59, 0xA6, 0x6A, 0x95]);
    // 16 x 4, depth 8, length 64, type standard, no map
    for v in [16u32, 4, 8, 64, 1, 0, 0] {
        f.extend_from_slice(&v.to_be_bytes());
    }
    f.extend_from_slice(&[3u8; 64]);
    f
}

fn tiff_file() -> Vec<u8> {
    // Little endian: header, one IFD of 5 entries (width, length, strip offset,
    // rows per strip, strip byte count), then the strip.
    let mut f = vec![b'I', b'I', 42, 0, 8, 0, 0, 0];
    f.extend_from_slice(&5u16.to_le_bytes());
    for (tag, value) in [(256u16, 16u32), (257, 16), (273, 74), (278, 16), (279, 100)] {
        f.extend_from_slice(&tag.to_le_bytes());
        f.extend_from_slice(&4u16.to_le_bytes());
        f.extend_from_slice(&1u32.to_le_bytes());
        f.extend_from_slice(&value.to_le_bytes());
    }
    f.extend_from_slice(&0u32.to_le_bytes());
    f.extend_from_slice(&[0x55u8; 100]);
    f
}

fn mp3_file() -> Vec<u8> {
    // An empty ID3v2 tag, then 20 frames of 128 kbit/s at 44.1 kHz (417 bytes).
    let mut f = vec![b'I', b'D', b'3', 3, 0, 0, 0, 0, 0, 0];
    for _ in 0..20 {
        let mut frame = vec![0u8; 417];
        frame[..4].copy_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
        f.extend_from_slice(&frame);
    }
    f
}

fn mp4_box(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut b = ((body.len() + 8) as u32).to_be_bytes().to_vec();
    b.extend_from_slice(kind);
    b.extend_from_slice(body);
    b
}

fn mp4_file() -> Vec<u8> {
    let mut f = mp4_box(b"ftyp", b"isom\0\0\0\0isom");
    f.extend(mp4_box(b"moov", &[0u8; 8]));
    f.extend(mp4_box(b"mdat", &[7u8; 32]));
    f
}

fn mkv_file() -> Vec<u8> {
    let mut f = vec![0x1A, 0x45, 0xDF, 0xA3, 0x8B, 0x42, 0x82, 0x88];
    f.extend_from_slice(b"matroska");
    f.extend_from_slice(&[0x18, 0x53, 0x80, 0x67, 0x90]);
    f.extend_from_slice(&[0u8; 16]);
    f
}

fn ogg_page(kind: u8, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut p = b"OggS".to_vec();
    p.extend_from_slice(&[0, kind]);
    p.extend_from_slice(&0u64.to_le_bytes());
    p.extend_from_slice(&7u32.to_le_bytes());
    p.extend_from_slice(&seq.to_le_bytes());
    p.extend_from_slice(&[0; 4]);
    p.push(1);
    p.push(payload.len() as u8);
    p.extend_from_slice(payload);
    let crc = super::extra::ogg_crc(&p);
    p[22..26].copy_from_slice(&crc.to_le_bytes());
    p
}

fn ogg_file() -> Vec<u8> {
    let mut f = ogg_page(2, 0, &[1u8; 10]);
    f.extend(ogg_page(4, 1, &[2u8; 5]));
    f
}

fn pe_file() -> Vec<u8> {
    let mut f = vec![0u8; 0x400];
    f[..2].copy_from_slice(b"MZ");
    f[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    f[0x40..0x44].copy_from_slice(b"PE\0\0");
    f[0x46..0x48].copy_from_slice(&1u16.to_le_bytes()); // one section
    f[0x54..0x56].copy_from_slice(&224u16.to_le_bytes()); // optional header size
    f[0x56..0x58].copy_from_slice(&0x0102u16.to_le_bytes());
    f[0x58..0x5A].copy_from_slice(&0x10Bu16.to_le_bytes());
    f[0x58 + 60..0x58 + 64].copy_from_slice(&0x200u32.to_le_bytes());
    f[0x58 + 92..0x58 + 96].copy_from_slice(&16u32.to_le_bytes());
    let section = 0x58 + 224;
    f[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
    f[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
    f
}

fn sqlite_file() -> Vec<u8> {
    let mut f = vec![0u8; 8192];
    f[..16].copy_from_slice(b"SQLite format 3\0");
    f[16..18].copy_from_slice(&4096u16.to_be_bytes());
    f[18] = 1;
    f[19] = 1;
    f[21] = 64;
    f[22] = 32;
    f[23] = 32;
    f[24..28].copy_from_slice(&5u32.to_be_bytes());
    f[28..32].copy_from_slice(&2u32.to_be_bytes());
    f[92..96].copy_from_slice(&5u32.to_be_bytes());
    f
}

fn evtx_file() -> Vec<u8> {
    let mut f = vec![0u8; 4096 + 2 * 65536];
    f[..8].copy_from_slice(b"ElfFile\0");
    f[32..36].copy_from_slice(&128u32.to_le_bytes());
    f[36..38].copy_from_slice(&1u16.to_le_bytes());
    f[38..40].copy_from_slice(&3u16.to_le_bytes());
    f[40..42].copy_from_slice(&4096u16.to_le_bytes());
    f[42..44].copy_from_slice(&2u16.to_le_bytes());
    let crc = crc32fast::hash(&f[..120]);
    f[124..128].copy_from_slice(&crc.to_le_bytes());
    f[4096..4104].copy_from_slice(b"ElfChnk\0");
    f[4096 + 65536..4096 + 65536 + 8].copy_from_slice(b"ElfChnk\0");
    f
}

fn lnk_file() -> Vec<u8> {
    let mut f = vec![0u8; 76];
    f[..20].copy_from_slice(b"\x4C\0\0\0\x01\x14\x02\0\0\0\0\0\xC0\0\0\0\0\0\0\x46");
    // A target list, a relative path, strings in 16 bits.
    f[20..24].copy_from_slice(&(0x01u32 | 0x08 | 0x80).to_le_bytes());
    f[60] = 1;
    f.extend(4u16.to_le_bytes());
    f.extend([0u8; 4]);
    f.extend(3u16.to_le_bytes());
    f.extend("a.b".encode_utf16().flat_map(u16::to_le_bytes));
    // An extra-data block of 12 bytes, then the terminal one.
    f.extend(12u32.to_le_bytes());
    f.extend(0xA000_0003u32.to_le_bytes());
    f.extend([7u8; 4]);
    f.extend(0u32.to_le_bytes());
    f
}

fn regf_file() -> Vec<u8> {
    let mut f = vec![0u8; 8192];
    f[..4].copy_from_slice(b"regf");
    f[20..24].copy_from_slice(&1u32.to_le_bytes());
    f[24..28].copy_from_slice(&5u32.to_le_bytes());
    f[40..44].copy_from_slice(&4096u32.to_le_bytes());
    let sum = f[..508].chunks_exact(4).fold(0u32, |a, w| {
        a ^ u32::from_le_bytes([w[0], w[1], w[2], w[3]])
    });
    f[508..512].copy_from_slice(&sum.to_le_bytes());
    f[4096..4100].copy_from_slice(b"hbin");
    f
}

fn sevenzip_file() -> Vec<u8> {
    let mut f = vec![b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C, 0, 4, 0, 0, 0, 0];
    f.extend_from_slice(&0u64.to_le_bytes());
    f.extend_from_slice(&10u64.to_le_bytes());
    f.extend_from_slice(&0u32.to_le_bytes());
    let crc = crc32fast::hash(&f[12..32]);
    f[8..12].copy_from_slice(&crc.to_le_bytes());
    f.extend_from_slice(&[9u8; 10]);
    f
}

fn rar4_file() -> Vec<u8> {
    let mut f = b"Rar!\x1A\x07\x00".to_vec();
    // Main header (13 bytes), then the end of archive block (7).
    f.extend_from_slice(&[0, 0, 0x73, 0, 0, 13, 0]);
    f.extend_from_slice(&[0u8; 6]);
    f.extend_from_slice(&[0xC4, 0x3D, 0x7B, 0, 0x40, 7, 0]);
    f
}

fn rar5_block(kind: u8) -> Vec<u8> {
    let body = [3u8, kind, 0, 0];
    let mut b = crc32fast::hash(&body).to_le_bytes().to_vec();
    b.extend_from_slice(&body);
    b
}

fn rar5_file() -> Vec<u8> {
    let mut f = b"Rar!\x1A\x07\x01\x00".to_vec();
    f.extend(rar5_block(1));
    f.extend(rar5_block(5));
    f
}

/// Bits, most significant first, packed into bytes.
fn bits(values: &[(u64, u32)]) -> Vec<u8> {
    let (mut out, mut acc, mut n) = (Vec::new(), 0u8, 0);
    for &(v, width) in values {
        for i in (0..width).rev() {
            acc = (acc << 1) | ((v >> i) & 1) as u8;
            n += 1;
            if n == 8 {
                out.push(acc);
                acc = 0;
                n = 0;
            }
        }
    }
    if n > 0 {
        out.push(acc << (8 - n));
    }
    out
}

fn bz2_file() -> Vec<u8> {
    // "BZh9", the first block's mark, 13 bits of block, the end mark, a CRC.
    let mut f = b"BZh9".to_vec();
    f.extend(bits(&[
        (0x3141_5926_5359, 48),
        (0b1010_0110_1011, 13),
        (0x1772_4538_5090, 48),
        (0xDEAD_BEEF, 32),
    ]));
    f
}

fn xz_file() -> Vec<u8> {
    let flags = [0u8, 4];
    let mut f = vec![0xFD, b'7', b'z', b'X', b'Z', 0];
    f.extend_from_slice(&flags);
    f.extend_from_slice(&crc32fast::hash(&flags).to_le_bytes());
    f.extend_from_slice(&[0x33u8; 8]); // the blocks
    f.extend_from_slice(&[0, 0, 0, 0]); // the index
    let mut footer = 0u32.to_le_bytes().to_vec(); // backward size: one word
    footer.extend_from_slice(&flags);
    f.extend_from_slice(&crc32fast::hash(&footer).to_le_bytes());
    f.extend(footer);
    f.extend_from_slice(b"YZ");
    f
}

fn psd_file() -> Vec<u8> {
    let mut f = b"8BPS".to_vec();
    f.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0, 0, 3]);
    f.extend_from_slice(&4u32.to_be_bytes());
    f.extend_from_slice(&4u32.to_be_bytes());
    f.extend_from_slice(&[0, 8, 0, 3]);
    f.extend_from_slice(&[0u8; 12]);
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(&[0x66u8; 48]);
    f
}

fn ico_file() -> Vec<u8> {
    let png = png_file();
    let mut f = vec![0, 0, 1, 0, 1, 0, 20, 20, 0, 0, 1, 0, 32, 0];
    f.extend_from_slice(&(png.len() as u32).to_le_bytes());
    f.extend_from_slice(&22u32.to_le_bytes());
    f.extend(png);
    f
}

/// Every format, as `(file, folder, extension)`.
fn samples() -> Vec<(Vec<u8>, &'static str, &'static str)> {
    vec![
        (jpeg_file(), "jpeg", "jpg"),
        (png_file(), "png", "png"),
        (gif_file(), "gif", "gif"),
        (bmp_file(), "bmp", "bmp"),
        (pdf_file(), "pdf", "pdf"),
        (gzip_file(), "gz", "gz"),
        (tar_file(), "tar", "tar"),
        (zip_file("a.txt", &["b.txt"]), "zip", "zip"),
        (
            zip_file("[Content_Types].xml", &["word/document.xml"]),
            "docx",
            "docx",
        ),
        (zip_file("mimetype", &["content.xml"]), "odt", "odt"),
        (ole_file("WordDocument"), "doc", "doc"),
        (ole_file("Workbook"), "xls", "xls"),
        (elf_file(), "elf", "elf"),
        (ps_file(), "ps", "ps"),
        (html_file(), "html", "html"),
        (rtf_file(), "rtf", "rtf"),
        (riff_file(), "wav", "wav"),
        (au_file(), "au", "au"),
        (raster_file(), "ras", "ras"),
        (tiff_file(), "tiff", "tif"),
        (mp3_file(), "mp3", "mp3"),
        (mp4_file(), "mp4", "mp4"),
        (mkv_file(), "mkv", "mkv"),
        (ogg_file(), "ogg", "ogg"),
        (pe_file(), "exe", "exe"),
        (sqlite_file(), "sqlite", "sqlite"),
        (sevenzip_file(), "7z", "7z"),
        (rar4_file(), "rar", "rar"),
        (rar5_file(), "rar", "rar"),
        (bz2_file(), "bz2", "bz2"),
        (xz_file(), "xz", "xz"),
        (psd_file(), "psd", "psd"),
        (ico_file(), "ico", "ico"),
        (evtx_file(), "evtx", "evtx"),
        (lnk_file(), "lnk", "lnk"),
        (regf_file(), "hive", "hiv"),
    ]
}

fn carve(bytes: Vec<u8>) -> Vec<CarvedItem> {
    let source = BytesSource::named(bytes, "disk".into());
    scan(
        &source,
        0..source.len(),
        &Options::default(),
        &CancellationToken::new(),
        &|_| {},
    )
    .unwrap()
    .items
}

/// Noise around each sample, each placed at a sector boundary.
fn disk_with(samples: &[(Vec<u8>, &'static str, &'static str)]) -> (Vec<u8>, Vec<(u64, u64)>) {
    let mut disk = noise(512, 1);
    let mut at = Vec::new();
    for (i, (file, _, _)) in samples.iter().enumerate() {
        let pad = (512 - disk.len() % 512) % 512;
        disk.extend_from_slice(&noise(pad, 99));
        at.push((disk.len() as u64, file.len() as u64));
        disk.extend_from_slice(file);
        disk.extend_from_slice(&noise(1000 + i * 37, 7 + i as u64));
    }
    (disk, at)
}

#[test]
fn every_format_is_found_at_its_exact_place_and_size() {
    let samples = samples();
    let (disk, at) = disk_with(&samples);
    let items = carve(disk);
    for ((_, kind, ext), (offset, size)) in samples.iter().zip(&at) {
        let item = items
            .iter()
            .find(|i| i.offset == *offset)
            .unwrap_or_else(|| panic!("{kind} at {offset} not found in {items:?}"));
        assert_eq!(
            (item.size, item.kind.as_str(), item.extension.as_str()),
            (*size, *kind, *ext),
            "{kind}"
        );
    }
    assert_eq!(items.len(), samples.len(), "{items:?}");
}

/// A Zip64 archive (`testdata/zip_zip64.zip`: local headers with `0xFFFFFFFF` sizes and a
/// Zip64 extra field, a Zip64 end record, its locator and the ordinary end).
#[test]
fn a_zip64_archive_is_carved_whole() {
    let zip64 = include_bytes!("../../testdata/zip_zip64.zip").to_vec();
    let size = zip64.len() as u64;
    let (disk, at) = disk_with(&[(zip64.clone(), "zip", "zip")]);
    let items = carve(disk);
    let item = items.iter().find(|i| i.offset == at[0].0).expect("carved");
    assert_eq!((item.size, item.extension.as_str()), (size, "zip"));
    // Cut short, it is no longer one.
    let mut cut = noise(512, 3);
    cut.extend_from_slice(&zip64[..zip64.len() - 1]);
    assert!(carve(cut).iter().all(|i| i.kind != "zip"));
}

#[test]
fn a_file_cut_short_is_not_carved() {
    for (file, kind, _) in samples() {
        // Whole formats only: cut a byte off the end (tar and html tolerate the
        // end of their padding, a gzip member loses its trailer).
        if matches!(kind, "tar" | "html" | "ps" | "rtf" | "ras" | "au") {
            continue;
        }
        let mut cut = file.clone();
        cut.truncate(file.len() - 1);
        let mut disk = noise(512, 3);
        disk.extend_from_slice(&cut);
        let items = carve(disk);
        // A truncated end may still hold a shorter whole file (a ZIP never; a
        // BMP/ELF/WAV whose header says more than there is does not either).
        assert!(
            items
                .iter()
                .all(|i| i.kind != kind || i.size < file.len() as u64),
            "{kind}: {items:?}"
        );
    }
}

#[test]
fn what_lies_inside_a_carved_file_is_not_carved_again() {
    // A JPEG kept in a PDF's stream, and a ZIP's own later entries.
    let jpeg = jpeg_file();
    let mut pdf = b"%PDF-1.4\n1 0 obj\n<< /Length 0 >>\nstream\n".to_vec();
    pdf.extend_from_slice(&jpeg);
    pdf.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<<>>\nstartxref\n9\n%%EOF\n");
    let mut disk = noise(512, 2);
    disk.extend_from_slice(&pdf);
    disk.extend_from_slice(&noise(50, 3));
    let items = carve(disk);
    assert_eq!(items.len(), 1, "{items:?}");
    assert_eq!(items[0].kind, "pdf");
    assert_eq!(items[0].size, pdf.len() as u64);
}

#[test]
fn two_files_side_by_side_are_two_files() {
    // Back to back as a filesystem lays them: the second at the next sector.
    let (a, b) = (jpeg_file(), png_file());
    let mut disk = noise(512, 4);
    let first = disk.len() as u64;
    disk.extend_from_slice(&a);
    disk.resize(disk.len().next_multiple_of(512), 0);
    let second = disk.len() as u64;
    disk.extend_from_slice(&b);
    let items = carve(disk);
    assert_eq!(items.len(), 2, "{items:?}");
    assert_eq!((items[0].offset, items[0].size), (first, a.len() as u64));
    assert_eq!((items[1].offset, items[1].size), (second, b.len() as u64));
}

#[test]
fn a_header_across_a_slice_edge_is_found_once() {
    // The file starts a few bytes before an 8 MiB edge.
    let file = png_file();
    let mut disk = noise(SLICE as usize - 512, 9);
    let at = disk.len() as u64;
    disk.extend_from_slice(&file);
    disk.extend_from_slice(&noise(100, 10));
    let items = carve(disk);
    assert_eq!(items.len(), 1);
    assert_eq!((items[0].offset, items[0].size), (at, file.len() as u64));
}

#[test]
fn a_header_off_a_sector_boundary_is_chance_unless_asked_for() {
    let file = png_file();
    let mut disk = noise(515, 6);
    disk.extend_from_slice(&file);
    let source = BytesSource::named(disk, "d".into());
    let run = |align| {
        scan(
            &source,
            0..source.len(),
            &Options {
                align,
                ..Options::default()
            },
            &CancellationToken::new(),
            &|_| {},
        )
        .unwrap()
        .items
    };
    assert!(run(512).is_empty());
    assert_eq!(run(1).len(), 1);
}

#[test]
fn only_the_types_asked_for_are_looked_for() {
    let samples = samples();
    let (disk, _) = disk_with(&samples);
    let source = BytesSource::named(disk, "d".into());
    let run = |types: Option<Vec<&str>>| {
        scan(
            &source,
            0..source.len(),
            &Options {
                types: types.map(|t| t.into_iter().map(String::from).collect()),
                ..Options::default()
            },
            &CancellationToken::new(),
            &|_| {},
        )
        .unwrap()
        .items
    };
    let some = run(Some(vec!["png", "pdf"]));
    assert_eq!(some.len(), 2, "{some:?}");
    assert!(some
        .iter()
        .all(|i| matches!(i.kind.as_str(), "png" | "pdf")));
    // One type of a format that finds several (a ZIP's Office documents).
    let docx = run(Some(vec!["docx"]));
    assert_eq!(docx.len(), 1, "{docx:?}");
    assert_eq!(docx[0].kind, "docx");
    assert!(run(Some(Vec::new())).is_empty());
    assert_eq!(run(None).len(), samples.len());
    // Every type the validators report is one of the catalog's.
    for i in run(None) {
        assert!(types().iter().any(|t| t.kind == i.kind), "{}", i.kind);
    }
}

#[test]
fn a_zip_with_the_mimetype_first_is_an_open_document() {
    let items = carve(zip_file(
        "mimetype",
        &["content.xml", "META-INF/manifest.xml"],
    ));
    assert_eq!(items[0].kind, "odt");
}

#[test]
fn the_scan_can_be_cancelled_and_reports_its_progress() {
    let disk = noise(3 * SLICE as usize, 5);
    let source = BytesSource::named(disk, "d".into());
    let cancel = CancellationToken::new();
    cancel.cancel();
    assert!(matches!(
        scan(
            &source,
            0..source.len(),
            &Options::default(),
            &cancel,
            &|_| {}
        ),
        Err(ForensicsError::Cancelled)
    ));
    let seen = std::sync::atomic::AtomicU64::new(0);
    let report = scan(
        &source,
        0..source.len(),
        &Options::default(),
        &CancellationToken::new(),
        &|p| {
            if let Progress::Searching { done, .. } = p {
                seen.fetch_max(done, Ordering::Relaxed);
            }
        },
    )
    .unwrap();
    assert!(report.items.is_empty());
    assert_eq!(seen.load(Ordering::Relaxed), source.len());
}

#[test]
fn a_carved_disk_mounts_as_a_filesystem_that_reads_back_every_file() {
    use crate::filesystem::carved::{CarvedFile, CarvedFs};
    use crate::filesystem::FileSystem;
    let samples = samples();
    let (disk, _) = disk_with(&samples);
    let source: std::sync::Arc<dyn DataSource> =
        std::sync::Arc::new(BytesSource::named(disk.clone(), "disk".into()));
    let items = scan(
        source.as_ref(),
        0..source.len(),
        &Options::default(),
        &CancellationToken::new(),
        &|_| {},
    )
    .unwrap()
    .items;
    let fs = CarvedFs::new(
        std::sync::Arc::clone(&source),
        items.iter().map(CarvedFile::from).collect(),
    );
    // Every folder of the tree, every file of every folder, byte for byte.
    let mut files = 0;
    for kind in fs.read_dir("/[carving]").unwrap() {
        for entry in fs.read_dir(&format!("/[carving]/{}", kind.name)).unwrap() {
            let path = format!("/[carving]/{}/{}", kind.name, entry.name);
            let opened = fs.open_entry(&path, Some(&entry.address)).unwrap();
            let got = opened.read_range(0..opened.len()).unwrap();
            let item = items.iter().find(|i| i.offset == entry.node_id).unwrap();
            assert_eq!(
                got,
                disk[item.offset as usize..(item.offset + item.size) as usize]
            );
            assert_eq!(entry.logical_size, item.size);
            files += 1;
        }
    }
    assert_eq!(files, items.len());
    assert_eq!(files, samples.len());
}

#[test]
fn damaged_carving_input_never_panics() {
    let mut seed = 0xDEAD_BEEF_CAFE_F00Du64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let samples = samples();
    for round in 0..300 {
        let (mut disk, _) = disk_with(&samples);
        for _ in 0..(1 + round % 40) {
            let at = (next() as usize) % disk.len();
            disk[at] = next() as u8;
        }
        if round % 5 == 0 {
            disk.truncate((next() as usize % disk.len()).max(1));
        }
        let _ = carve(disk);
    }
}

/// A real disk (`FORENSICS_CARVE_IMG`): what is found, per type, how
/// long it took, and how many of the pictures and archives are really whole.
#[test]
#[ignore]
fn real_carving() {
    let Ok(path) = std::env::var("FORENSICS_CARVE_IMG") else {
        return;
    };
    let source =
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap();
    let started = std::time::Instant::now();
    let report = scan(
        &source,
        0..source.len(),
        &Options::default(),
        &CancellationToken::new(),
        &|_| {},
    )
    .unwrap();
    println!(
        "{} files in {:?}, {} unreadable",
        report.items.len(),
        started.elapsed(),
        report.unreadable
    );
    let mut by: std::collections::BTreeMap<&str, (usize, u64)> = Default::default();
    for i in &report.items {
        let e = by.entry(i.kind.as_str()).or_default();
        e.0 += 1;
        e.1 += i.size;
    }
    for (k, (n, bytes)) in &by {
        println!("  {k:6} {n:6} {bytes:>12} bytes");
    }
    // Pictures that decode: the proof a validator does not carve noise.
    let mut decoded: std::collections::BTreeMap<&str, (usize, usize)> = Default::default();
    for i in &report.items {
        let fmt = match i.kind.as_str() {
            "jpeg" => image::ImageFormat::Jpeg,
            "png" => image::ImageFormat::Png,
            "gif" => image::ImageFormat::Gif,
            "bmp" => image::ImageFormat::Bmp,
            _ => continue,
        };
        let bytes = source.read_range(i.offset..i.offset + i.size).unwrap();
        let e = decoded.entry(i.kind.as_str()).or_default();
        e.0 += 1;
        if image::load_from_memory_with_format(&bytes, fmt).is_ok() {
            e.1 += 1;
        }
    }
    for (k, (n, ok)) in decoded {
        println!("  {k}: {ok} of {n} decode");
    }
    if let Ok(dir) = std::env::var("FORENSICS_CARVE_OUT") {
        std::fs::create_dir_all(&dir).unwrap();
        for i in report.items.iter().take(5000) {
            let bytes = source.read_range(i.offset..i.offset + i.size).unwrap();
            let p = std::path::Path::new(&dir).join(format!("{:010x}.{}", i.offset, i.extension));
            std::fs::write(p, bytes).unwrap();
        }
    }
}

/// `FORENSICS_WINDOWS_DISK=<a Windows virtual disk>` (VDI, VMDK, VHD...): every event
/// log, shortcut and registry hive of its system volume is carved from its own bytes,
/// at offset 0 -- a shortcut to its exact size, an event log or a hive to the size its
/// header gives (never past the file). The refusals are printed.
#[test]
#[ignore]
fn real_windows_files_are_carved_whole() {
    use crate::datasource::partition_view::PartitionViewSource;
    use crate::datasource::DataSource;
    use std::sync::Arc;
    let Ok(path) = std::env::var("FORENSICS_WINDOWS_DISK") else {
        return;
    };
    let image: Arc<dyn DataSource> = Arc::new(
        crate::datasource::vdisk::open(std::path::Path::new(&path))
            .unwrap()
            .expect("a virtual disk"),
    );
    let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
        .identify(image.as_ref())
        .unwrap()
        .unwrap();
    let registry = crate::filesystem::FileSystemRegistry::with_defaults();
    for p in parts {
        let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
            image.clone(),
            p.start,
            p.size,
            "p".into(),
        ));
        let Ok(Some(fs)) = registry.mount(view) else {
            continue;
        };
        if fs.read_dir("/Windows").is_err() {
            continue;
        }
        // Every file the walk reaches, by kind.
        let mut stack = vec![
            ("/Windows/System32/winevt/Logs".to_string(), 0usize),
            ("/Windows/System32/config".to_string(), 0),
            ("/Users".to_string(), 0),
            ("/ProgramData/Microsoft/Windows/Start Menu".to_string(), 0),
        ];
        let mut per: std::collections::BTreeMap<&str, (usize, usize)> = Default::default();
        // Windows' junctions (`Application Data` -> `AppData`) make a loop: a
        // depth, the links left alone, and a count of folders read.
        let mut folders = 0usize;
        while let Some((dir, depth)) = stack.pop() {
            folders += 1;
            if folders > 20_000 {
                break;
            }
            for e in fs.read_dir(&dir).unwrap_or_default() {
                if e.name == "." || e.name == ".." {
                    continue;
                }
                let full = format!("{dir}/{}", e.name);
                if e.is_dir {
                    let link = e
                        .attributes
                        .iter()
                        .any(|a| a.contains("link") || a.contains("reparse"));
                    if depth < 9 && !link && !e.deleted {
                        stack.push((full, depth + 1));
                    }
                    continue;
                }
                let lower = e.name.to_lowercase();
                let (want, kind) = if lower.ends_with(".evtx") {
                    ("evtx", "evtx")
                } else if lower.ends_with(".lnk") {
                    ("lnk", "lnk")
                } else if matches!(
                    lower.as_str(),
                    "system"
                        | "software"
                        | "sam"
                        | "security"
                        | "default"
                        | "ntuser.dat"
                        | "usrclass.dat"
                ) {
                    ("hive", "hive")
                } else {
                    continue;
                };
                let Ok(f) = fs.open_entry(&full, Some(&e.address)) else {
                    continue;
                };
                if f.len() > 256 << 20 || f.len() < 76 {
                    continue;
                }
                let bytes = f.read_range(0..f.len()).unwrap();
                let items = carve(bytes.clone());
                // A hive file, and an event log, may be longer than what they hold (the
                // system allocates them by larger steps): the size is the header's.
                let whole = items.iter().any(|i| {
                    i.kind == want
                        && i.offset == 0
                        && if want != "lnk" {
                            i.size <= bytes.len() as u64
                        } else {
                            i.size == bytes.len() as u64
                        }
                });
                let c = per.entry(kind).or_default();
                c.0 += 1;
                c.1 += usize::from(whole);
                if !whole {
                    println!(
                        "  {full}: {} bytes, carved {:?}, flags {:#x}, head {:02x?}",
                        bytes.len(),
                        items,
                        u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
                        &bytes[..bytes.len().min(100)]
                    );
                }
            }
        }
        for (k, (n, ok)) in &per {
            println!("{k}: {ok} of {n} carved whole");
        }
    }
}
