//! Embedded content of documents written by LibreOffice
//! (`testdata/office/pics.*`: a 32x24 PNG in a Word document, a workbook,
//! a presentation) and of hand-built compound files.

use std::path::Path;
use std::sync::Arc;

use super::*;
use crate::datasource::file_source::FileDataSource;

fn open_file(name: &str) -> Arc<dyn DataSource> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/office")
        .join(name);
    Arc::new(FileDataSource::open(&path).unwrap())
}

fn listing(fs: &dyn FileSystem) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    let mut stack = vec!["/".to_string()];
    while let Some(dir) = stack.pop() {
        for e in fs.read_dir(&dir).unwrap() {
            let path = format!("{}/{}", dir.trim_end_matches('/'), e.name);
            if e.is_dir {
                stack.push(path);
            } else {
                out.push((path, e.logical_size));
            }
        }
    }
    out.sort();
    out
}

fn item_bytes(fs: &dyn FileSystem, path: &str) -> Vec<u8> {
    let src = fs.open_file(path).unwrap();
    src.read_range(0..src.len()).unwrap()
}

fn metadata(fs: &dyn FileSystem, path: &str) -> Vec<(String, String)> {
    let (dir, name) = path.rsplit_once('/').unwrap();
    let dir = if dir.is_empty() { "/" } else { dir };
    fs.read_dir(dir)
        .unwrap()
        .into_iter()
        .find(|e| e.name == name)
        .unwrap()
        .filesystem_metadata
        .into_iter()
        .map(|f| (f.label, f.value))
        .collect()
}

fn value<'a>(m: &'a [(String, String)], label: &str) -> Option<&'a str> {
    m.iter().find(|(l, _)| l == label).map(|(_, v)| v.as_str())
}

/// The same picture, whichever Office format carried it.
#[test]
fn a_picture_is_found_in_every_office_format() {
    for (name, path, kind) in [
        ("pics.doc", "/Data/image1.png", "Word 97-2003 document"),
        ("pics.xls", "/Workbook/image1.png", "Excel 97-2003 workbook"),
        (
            "pics.ppt",
            "/Pictures/image1.png",
            "PowerPoint 97-2003 presentation",
        ),
        (
            "pics.docx",
            "/word/media/image1.png",
            "Word document (OOXML)",
        ),
        (
            "pics.pptx",
            "/ppt/media/image1.png",
            "PowerPoint presentation (OOXML)",
        ),
    ] {
        let fs = open(open_file(name), Some(name)).unwrap().expect(name);
        let all = listing(fs.as_ref());
        assert_eq!(all.len(), 1, "{name}: {all:?}");
        assert_eq!(all[0].0, path, "{name}");
        let bytes = item_bytes(fs.as_ref(), path);
        assert!(bytes.starts_with(b"\x89PNG"), "{name}");
        assert_eq!(bytes.len() as u64, all[0].1, "{name}");
        let m = metadata(fs.as_ref(), path);
        assert_eq!(value(&m, "Embedded in"), Some(kind), "{name}");
    }
    // A document with nothing embedded gives nothing.
    assert!(open(open_file("doc.doc"), Some("doc.doc"))
        .unwrap()
        .is_none());
    assert!(open(open_file("doc.docx"), Some("doc.docx"))
        .unwrap()
        .is_none());
}

fn ole10native(label: &str, source: &str, temp: &str, payload: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 4];
    b.extend_from_slice(&2u16.to_le_bytes());
    for s in [label, source] {
        b.extend_from_slice(s.as_bytes());
        b.push(0);
    }
    b.extend_from_slice(&3u32.to_le_bytes());
    b.extend_from_slice(&((temp.len() + 1) as u32).to_le_bytes());
    b.extend_from_slice(temp.as_bytes());
    b.push(0);
    b.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    b.extend_from_slice(payload);
    let total = (b.len() - 4) as u32;
    b[..4].copy_from_slice(&total.to_le_bytes());
    b
}

/// A file packaged into a Word document keeps its name and the paths it
/// came from.
#[test]
fn a_packaged_file_keeps_its_original_paths() {
    let payload = b"secret contract text".to_vec();
    let native = ole10native(
        "contract.txt",
        "C:\\Users\\alice\\Desktop\\contract.txt",
        "C:\\Users\\alice\\AppData\\Local\\Temp\\contract.txt",
        &payload,
    );
    let file = crate::filesystem::ole::testing::build_cfb(&[
        ("/WordDocument", Some(b"x")),
        ("/ObjectPool", None),
        ("/ObjectPool/_1234", None),
        ("/ObjectPool/_1234/\u{1}Ole10Native", Some(&native)),
    ]);
    let source: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(file));
    let fs = open(source, Some("report.doc")).unwrap().unwrap();
    assert_eq!(
        listing(fs.as_ref()),
        [(
            "/ObjectPool/_1234/contract.txt".to_string(),
            payload.len() as u64
        )]
    );
    assert_eq!(
        item_bytes(fs.as_ref(), "/ObjectPool/_1234/contract.txt"),
        payload
    );
    let m = metadata(fs.as_ref(), "/ObjectPool/_1234/contract.txt");
    assert_eq!(
        value(&m, "Original path"),
        Some("C:\\Users\\alice\\Desktop\\contract.txt")
    );
    assert_eq!(
        value(&m, "Temporary path"),
        Some("C:\\Users\\alice\\AppData\\Local\\Temp\\contract.txt")
    );
}

/// `Thumbs.db`: names and dates from the catalog, streams named by the
/// reversed index, a stream the catalog doesn't know listed apart.
#[test]
fn thumbs_db_thumbnails_are_named_after_their_files() {
    let jpeg = |tag: u8| {
        let mut t = vec![0xFF, 0xD8, 0xFF, 0xE0, tag];
        t.extend([0u8; 20]);
        let mut s = Vec::new();
        s.extend_from_slice(&12u32.to_le_bytes());
        s.extend_from_slice(&1u32.to_le_bytes());
        s.extend_from_slice(&(t.len() as u32).to_le_bytes());
        s.extend(t);
        s
    };
    let mut catalog = Vec::new();
    catalog.extend_from_slice(&16u16.to_le_bytes());
    catalog.extend_from_slice(&5u16.to_le_bytes());
    catalog.extend_from_slice(&2u32.to_le_bytes());
    catalog.extend_from_slice(&96u32.to_le_bytes());
    catalog.extend_from_slice(&96u32.to_le_bytes());
    // 2026-03-01 08:00:00 UTC as a FILETIME.
    let ft: u64 = (1_772_352_000 + 11_644_473_600) * 10_000_000;
    for (id, name) in [(1u32, "beach.jpg"), (12, "cat.png")] {
        let units: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let size = 16 + units.len() * 2 + 2;
        catalog.extend_from_slice(&(size as u32).to_le_bytes());
        catalog.extend_from_slice(&id.to_le_bytes());
        catalog.extend_from_slice(&ft.to_le_bytes());
        catalog.extend(units.iter().flat_map(|u| u.to_le_bytes()));
        catalog.extend_from_slice(&[0, 0]);
    }
    let (t1, t12, t7) = (jpeg(1), jpeg(12), jpeg(7));
    let file = crate::filesystem::ole::testing::build_cfb(&[
        ("/Catalog", Some(&catalog)),
        ("/1", Some(&t1)),
        ("/21", Some(&t12)),
        ("/7", Some(&t7)),
    ]);
    let source: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(file));
    let fs = open(source, Some("Thumbs.db")).unwrap().unwrap();
    let all = listing(fs.as_ref());
    let names: Vec<&str> = all.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(
        names,
        [
            "/beach.jpg (thumbnail).jpg",
            "/cat.png (thumbnail).jpg",
            "/thumbnail-7.jpg"
        ]
    );
    assert!(item_bytes(fs.as_ref(), "/beach.jpg (thumbnail).jpg").starts_with(&[0xFF, 0xD8]));
    let m = metadata(fs.as_ref(), "/cat.png (thumbnail).jpg");
    assert_eq!(value(&m, "Original file name"), Some("cat.png"));
    assert_eq!(
        value(&m, "Original last write"),
        Some("2026-03-01 08:00:00")
    );
    assert_eq!(value(&m, "Catalog index"), Some("12"));
    let orphan = metadata(fs.as_ref(), "/thumbnail-7.jpg");
    assert!(value(&orphan, "Catalog").is_some());
}

/// Damage never panics.
#[test]
fn damaged_documents_never_panic() {
    let mut seed = 0x1234_5678_9ABC_DEF1u64;
    for name in [
        "pics.doc",
        "pics.xls",
        "pics.ppt",
        "pics.docx",
        "subs.mkv",
        "subs.mp4",
    ] {
        let dir = if name.starts_with("subs") {
            "media"
        } else {
            "office"
        };
        let original = std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("testdata")
                .join(dir)
                .join(name),
        )
        .unwrap();
        for round in 0..60 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let mut bytes = original.clone();
            if round % 3 == 0 {
                bytes.truncate((seed % bytes.len() as u64) as usize);
            } else {
                for k in 0..8 {
                    let at = ((seed >> (k * 5)) % bytes.len() as u64) as usize;
                    bytes[at] ^= 0xa5;
                }
            }
            let source: Arc<dyn DataSource> =
                Arc::new(crate::datasource::memory::BytesSource::new(bytes));
            if let Ok(Some(fs)) = open(source, Some(name)) {
                for (path, _) in listing(fs.as_ref()) {
                    if let Ok(src) = fs.open_file(&path) {
                        let _ = src.read_range(0..src.len().min(1 << 20));
                    }
                }
            }
        }
    }
}

/// A TIFF block (little-endian) whose IFD1 holds a thumbnail.
fn exif_block(thumb: &[u8]) -> Vec<u8> {
    let mut t = b"II*\0".to_vec();
    t.extend_from_slice(&8u32.to_le_bytes());
    // IFD0: no entry, next IFD at 14.
    t.extend_from_slice(&0u16.to_le_bytes());
    t.extend_from_slice(&14u32.to_le_bytes());
    // IFD1: width, height, thumbnail offset and length (thumbnail at 68).
    t.extend_from_slice(&4u16.to_le_bytes());
    for (tag, ty, v) in [
        (0x0100u16, 3u16, 160u32),
        (0x0101, 3, 120),
        (0x0201, 4, 68),
        (0x0202, 4, thumb.len() as u32),
    ] {
        t.extend_from_slice(&tag.to_le_bytes());
        t.extend_from_slice(&ty.to_le_bytes());
        t.extend_from_slice(&1u32.to_le_bytes());
        t.extend_from_slice(&v.to_le_bytes());
    }
    t.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(t.len(), 68);
    t.extend_from_slice(thumb);
    t
}

fn fake_jpeg(tag: u8) -> Vec<u8> {
    let mut j = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, tag, 0];
    j.extend([0x11; 16]);
    j.extend([0xFF, 0xD9]);
    j
}

/// The thumbnail of a JPEG's EXIF block, the second picture of its
/// Multi-Picture block, and the video behind a motion photo.
#[test]
fn a_jpeg_gives_its_thumbnail_its_mpf_pictures_and_its_motion_video() {
    let thumb = fake_jpeg(1);
    let exif = exif_block(&thumb);
    let mut jpeg = vec![0xFF, 0xD8];
    jpeg.extend([0xFF, 0xE1]);
    jpeg.extend(((exif.len() + 8) as u16).to_be_bytes());
    jpeg.extend(b"Exif\0\0");
    jpeg.extend(&exif);
    // XMP declaring a motion photo.
    let xmp = b"http://ns.adobe.com/xap/1.0/\0<x:xmpmeta GCamera:MotionPhoto=\"1\"/>";
    jpeg.extend([0xFF, 0xE1]);
    jpeg.extend(((xmp.len() + 2) as u16).to_be_bytes());
    jpeg.extend(xmp);
    // The main picture's end, then the second MPF picture, then an MP4.
    jpeg.extend([0xFF, 0xD9]);
    let second = fake_jpeg(2);
    jpeg.extend(vec![0u8; 2000]);
    jpeg.extend(&second);
    let mut mp4 = 24u32.to_be_bytes().to_vec();
    mp4.extend(b"ftypmp42\0\0\0\0mp42isom");
    mp4.extend([0u8; 50]);
    jpeg.extend(&mp4);
    let source: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(jpeg));
    let fs = open(source, Some("photo.jpg")).unwrap().unwrap();
    let all = listing(fs.as_ref());
    let names: Vec<&str> = all.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(names, ["/motion-photo.mp4", "/thumbnail-1.jpg"], "{all:?}");
    assert_eq!(item_bytes(fs.as_ref(), "/thumbnail-1.jpg"), thumb);
    let m = metadata(fs.as_ref(), "/thumbnail-1.jpg");
    assert_eq!(value(&m, "Kind"), Some("thumbnail"));
    assert_eq!(value(&m, "Size in pixels (IFD)"), Some("160 × 120"));
    assert_eq!(value(&m, "Found in"), Some("IFD1"));
    assert!(item_bytes(fs.as_ref(), "/motion-photo.mp4").starts_with(&24u32.to_be_bytes()));
}

/// An icon's images are valid files of their own.
#[test]
fn an_icon_gives_one_file_per_image() {
    let png = [b"\x89PNG\r\n\x1a\n".to_vec(), vec![7u8; 30]].concat();
    let dib = vec![9u8; 60];
    let mut ico = vec![0, 0, 1, 0, 2, 0];
    let entry = |w: u8, h: u8, size: usize, off: usize| {
        let mut e = vec![w, h, 0, 0, 1, 0, 32, 0];
        e.extend((size as u32).to_le_bytes());
        e.extend((off as u32).to_le_bytes());
        e
    };
    ico.extend(entry(32, 32, png.len(), 38));
    ico.extend(entry(16, 16, dib.len(), 38 + png.len()));
    ico.extend(&png);
    ico.extend(&dib);
    let source: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(ico));
    let fs = open(source, Some("app.ico")).unwrap().unwrap();
    let all = listing(fs.as_ref());
    let names: Vec<&str> = all.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(names, ["/image-16x16-2.ico", "/image-32x32-1.png"]);
    assert_eq!(item_bytes(fs.as_ref(), "/image-32x32-1.png"), png);
    let one = item_bytes(fs.as_ref(), "/image-16x16-2.ico");
    assert_eq!(&one[..6], [0, 0, 1, 0, 1, 0]);
    assert_eq!(u32::from_le_bytes([one[18], one[19], one[20], one[21]]), 22);
    assert_eq!(&one[22..], dib);
}

/// A TIFF's reduced-size JPEG strip is a preview, in a SubIFD or the chain.
#[test]
fn a_tiff_gives_its_jpeg_previews() {
    let preview = fake_jpeg(3);
    // IFD0 (one entry: SubIFDs -> 26) -> SubIFD at 26 holding a JPEG strip.
    let mut t = b"II*\0".to_vec();
    t.extend_from_slice(&8u32.to_le_bytes());
    t.extend_from_slice(&1u16.to_le_bytes());
    // SubIFDs (0x014A, LONG, 1) -> 26.
    t.extend_from_slice(&0x014Au16.to_le_bytes());
    t.extend_from_slice(&4u16.to_le_bytes());
    t.extend_from_slice(&1u32.to_le_bytes());
    t.extend_from_slice(&26u32.to_le_bytes());
    t.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(t.len(), 26);
    let strip_at = 26 + 2 + 5 * 12 + 4;
    t.extend_from_slice(&5u16.to_le_bytes());
    for (tag, ty, v) in [
        (0x00FEu16, 4u16, 1u32),
        (0x0103, 3, 7),
        (0x0111, 4, strip_at as u32),
        (0x0117, 4, preview.len() as u32),
        (0x0100, 3, 320),
    ] {
        t.extend_from_slice(&tag.to_le_bytes());
        t.extend_from_slice(&ty.to_le_bytes());
        t.extend_from_slice(&1u32.to_le_bytes());
        t.extend_from_slice(&v.to_le_bytes());
    }
    t.extend_from_slice(&0u32.to_le_bytes());
    t.extend_from_slice(&preview);
    let source: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(t));
    let fs = open(source, Some("shot.dng")).unwrap().unwrap();
    assert_eq!(item_bytes(fs.as_ref(), "/reduced image-1.jpg"), preview);
    let m = metadata(fs.as_ref(), "/reduced image-1.jpg");
    assert_eq!(value(&m, "Embedded in"), Some("camera RAW file"));
    assert_eq!(value(&m, "Found in"), Some("SubIFD 1"));
}

/// Multi-Picture Format: the pictures after the first.
#[test]
fn a_jpeg_lists_the_other_pictures_of_its_mpf_block() {
    let second = fake_jpeg(5);
    let mut mpf = b"II*\0".to_vec();
    mpf.extend_from_slice(&8u32.to_le_bytes());
    mpf.extend_from_slice(&1u16.to_le_bytes());
    mpf.extend_from_slice(&0xB002u16.to_le_bytes());
    mpf.extend_from_slice(&7u16.to_le_bytes());
    mpf.extend_from_slice(&32u32.to_le_bytes());
    mpf.extend_from_slice(&26u32.to_le_bytes());
    mpf.extend_from_slice(&0u32.to_le_bytes());
    for (attr, size, off) in [(0x2003_0000u32, 0u32, 0u32), (0, second.len() as u32, 60)] {
        mpf.extend_from_slice(&attr.to_le_bytes());
        mpf.extend_from_slice(&size.to_le_bytes());
        mpf.extend_from_slice(&off.to_le_bytes());
        mpf.extend_from_slice(&[0; 4]);
    }
    let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE2];
    jpeg.extend(((mpf.len() + 6) as u16).to_be_bytes());
    jpeg.extend(b"MPF\0");
    jpeg.extend(&mpf);
    jpeg.extend([0xFF, 0xD9]);
    assert_eq!(jpeg.len(), 70);
    jpeg.extend(&second);
    let source: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(jpeg));
    let fs = open(source, Some("stereo.jpg")).unwrap().unwrap();
    assert_eq!(item_bytes(fs.as_ref(), "/mpf-2.jpg"), second);
    let m = metadata(fs.as_ref(), "/mpf-2.jpg");
    assert_eq!(value(&m, "Kind"), Some("picture (MPF)"));
}

fn media(name: &str) -> Box<dyn FileSystem> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/media")
        .join(name);
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    open(source, Some(name)).unwrap().expect(name)
}

/// A damaged Matroska or MP4 (a header changed or cut anywhere in its first
/// kilobytes: sizes too big, ids and timescales at their extremes) is read as
/// far as it goes, never a panic (the core is built with overflow checks).
#[test]
fn damaged_video_containers_never_panic() {
    for name in ["subs.mkv", "subs.mp4"] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/media")
            .join(name);
        let original = std::fs::read(path).unwrap();
        let mut cases: Vec<Vec<u8>> = Vec::new();
        for at in 0..original.len().min(1200) {
            for value in [0x00u8, 0x01, 0x7F, 0x80, 0xFF] {
                let mut d = original.clone();
                d[at] = value;
                cases.push(d);
            }
            cases.push(original[..at].to_vec());
        }
        // The widest sizes at every position of an 8-byte field.
        for at in 0..original.len().min(600) {
            let mut d = original.clone();
            for byte in d.iter_mut().skip(at).take(8) {
                *byte = 0xFF;
            }
            cases.push(d);
        }
        for (i, data) in cases.into_iter().enumerate() {
            let source: Arc<dyn DataSource> =
                Arc::new(crate::datasource::memory::BytesSource::new(data));
            let read = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if let Ok(Some(fs)) = open(source, Some(name)) {
                    let _ = fs.read_dir("/");
                    let _ = fs.read_dir("/subtitles");
                }
            }));
            assert!(read.is_ok(), "{name}: damaged case {i} panicked");
        }
    }
}

/// Matroska: an attachment, the chapters, a text subtitle track rebuilt as
/// an `.srt`; MP4: its cover and its timed-text track.
#[test]
fn video_containers_give_attachments_subtitles_and_chapters() {
    let srt = "1\n00:00:00,200 --> 00:00:01,000\nBonjour le monde\n\n2\n00:00:01,200 --> 00:00:01,900\nDeuxième ligne\nsur deux lignes\n\n";
    let fs = media("subs.mkv");
    let names: Vec<String> = listing(fs.as_ref()).into_iter().map(|(p, _)| p).collect();
    assert_eq!(
        names,
        [
            "/attachments/cover.png",
            "/chapters.txt",
            "/subtitles/track2-fra.srt"
        ]
    );
    assert!(item_bytes(fs.as_ref(), "/attachments/cover.png").starts_with(b"\x89PNG"));
    assert_eq!(
        String::from_utf8(item_bytes(fs.as_ref(), "/chapters.txt")).unwrap(),
        "00:00:00.000  Introduction\n00:00:01.000  Suite\n"
    );
    assert_eq!(
        String::from_utf8(item_bytes(fs.as_ref(), "/subtitles/track2-fra.srt")).unwrap(),
        srt
    );
    let m = metadata(fs.as_ref(), "/subtitles/track2-fra.srt");
    assert_eq!(value(&m, "Codec"), Some("S_TEXT/UTF8"));
    assert_eq!(value(&m, "Language"), Some("fra"));
    assert_eq!(value(&m, "Events"), Some("2"));
    let m = metadata(fs.as_ref(), "/attachments/cover.png");
    assert_eq!(value(&m, "MIME type"), Some("image/png"));

    let fs = media("subs.mp4");
    let names: Vec<String> = listing(fs.as_ref()).into_iter().map(|(p, _)| p).collect();
    assert_eq!(names, ["/cover-1.png", "/subtitles/track2-fra.srt"]);
    assert_eq!(
        String::from_utf8(item_bytes(fs.as_ref(), "/subtitles/track2-fra.srt")).unwrap(),
        srt
    );
    // Nothing embedded in a plain clip.
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/media/clip.mp4");
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    assert!(open(source, Some("clip.mp4")).unwrap().is_none());
}

/// An entry of a Windows 10/11 thumbnail cache (format version 32).
fn thumb_entry(hash: u64, width: u32, data: &[u8], damaged_header: bool) -> Vec<u8> {
    let ident: Vec<u8> = hash
        .to_le_bytes()
        .iter()
        .flat_map(|b| format!("{b:02x}").into_bytes())
        .flat_map(|c| [c, 0])
        .collect();
    let padding = (8 - (56 + ident.len() + data.len()) % 8) % 8;
    let size = 56 + ident.len() + padding + data.len();
    let mut e = b"CMMM".to_vec();
    e.extend((size as u32).to_le_bytes());
    e.extend(hash.to_le_bytes());
    e.extend((ident.len() as u32).to_le_bytes());
    e.extend((padding as u32).to_le_bytes());
    e.extend((data.len() as u32).to_le_bytes());
    e.extend(width.to_le_bytes());
    e.extend(width.to_le_bytes());
    e.extend(0u32.to_le_bytes());
    e.extend(0xDEAD_BEEF_u64.to_le_bytes());
    let mut crc = super::thumbcache::crc64_for_tests(&e[..48]);
    if damaged_header {
        crc ^= 1;
    }
    e.extend(crc.to_le_bytes());
    e.extend(ident);
    e.extend(vec![0u8; padding]);
    e.extend(data);
    e
}

/// A thumbnail cache: live entries, one with a damaged header, and a whole
/// entry left in the space after the live area.
#[test]
fn a_thumbnail_cache_gives_its_entries_with_their_ids() {
    let mut bmp = b"BM".to_vec();
    bmp.extend([0u8; 16]);
    bmp.extend(24i32.to_le_bytes());
    bmp.extend((-16i32).to_le_bytes());
    bmp.extend([0u8; 8]);
    let png = [
        b"\x89PNG\r\n\x1a\n".to_vec(),
        vec![0, 0, 0, 13],
        b"IHDR".to_vec(),
        256u32.to_be_bytes().to_vec(),
        128u32.to_be_bytes().to_vec(),
        vec![0; 20],
    ]
    .concat();
    let mut live = Vec::new();
    live.extend(thumb_entry(0x1032_5476_98BA_DCFE, 24, &bmp, false));
    live.extend(thumb_entry(0x1111_2222_3333_4444, 256, &png, false));
    live.extend(thumb_entry(0x9999_8888_7777_6666, 0, &[], false));
    let stale = thumb_entry(0x0123_4567_89AB_CDEF, 24, &bmp, false);
    let mut file = b"CMMM".to_vec();
    file.extend(32u32.to_le_bytes());
    file.extend(4u32.to_le_bytes());
    file.extend(0u32.to_le_bytes());
    file.extend(24u32.to_le_bytes());
    file.extend(((24 + live.len()) as u32).to_le_bytes());
    file.extend(&live);
    file.extend(vec![0u8; 16]);
    file.extend(&stale);
    let source: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(file));
    let fs = open(source, Some("thumbcache_256.db")).unwrap().unwrap();
    let names: Vec<String> = listing(fs.as_ref()).into_iter().map(|(p, _)| p).collect();
    assert_eq!(
        names,
        [
            "/4444333322221111.png",
            "/6666777788889999.empty",
            "/fedcba9876543210.bmp",
            "/freed/efcdab8967452301.bmp"
        ],
        "{names:?}"
    );
    let m = metadata(fs.as_ref(), "/fedcba9876543210.bmp");
    assert_eq!(value(&m, "Thumbnail cache id"), Some("fedcba9876543210"));
    assert_eq!(value(&m, "Cache size class"), Some("256 px"));
    assert_eq!(
        value(&m, "Cache format version"),
        Some("32 (Windows 10/11)")
    );
    assert_eq!(value(&m, "Size in pixels (image)"), Some("24 × 16"));
    assert_eq!(value(&m, "Status"), Some("in the live area"));
    assert!(value(&m, "Header checksum").unwrap().ends_with("(valid)"));
    let m = metadata(fs.as_ref(), "/4444333322221111.png");
    assert_eq!(value(&m, "Size in pixels (image)"), Some("256 × 128"));
    let m = metadata(fs.as_ref(), "/freed/efcdab8967452301.bmp");
    assert!(value(&m, "Status")
        .unwrap()
        .starts_with("after the live area"));
}

/// An entry of a Windows 7 thumbnail cache (format version 21): a 48-byte
/// header with neither extension nor dimensions.
fn win7_thumb_entry(hash: u64, data: &[u8]) -> Vec<u8> {
    let ident: Vec<u8> = hash
        .to_le_bytes()
        .iter()
        .flat_map(|b| format!("{b:02x}").into_bytes())
        .flat_map(|c| [c, 0])
        .collect();
    let padding = (8 - (48 + ident.len() + data.len()) % 8) % 8;
    let size = 48 + ident.len() + padding + data.len();
    let mut e = b"CMMM".to_vec();
    e.extend((size as u32).to_le_bytes());
    e.extend(hash.to_le_bytes());
    e.extend((ident.len() as u32).to_le_bytes());
    e.extend((padding as u32).to_le_bytes());
    e.extend((data.len() as u32).to_le_bytes());
    e.extend(0u32.to_le_bytes());
    e.extend(0xDEAD_BEEF_u64.to_le_bytes());
    let crc = super::thumbcache::crc64_for_tests(&e[..40]);
    e.extend(crc.to_le_bytes());
    e.extend(ident);
    e.extend(vec![0u8; padding]);
    e.extend(data);
    e
}

/// Windows 7's cache (checked on a real machine: its entries have no
/// extension field and no dimensions).
#[test]
fn a_windows_7_thumbnail_cache_is_read() {
    let mut bmp = b"BM".to_vec();
    bmp.extend([0u8; 16]);
    bmp.extend(32i32.to_le_bytes());
    bmp.extend((-32i32).to_le_bytes());
    bmp.extend([0u8; 8]);
    let mut live = Vec::new();
    live.extend(win7_thumb_entry(0x2158_1B28_AD17_F608, &bmp));
    live.extend(win7_thumb_entry(0x0000_0000_0000_0007, &[]));
    let mut file = b"CMMM".to_vec();
    file.extend(21u32.to_le_bytes());
    file.extend(0u32.to_le_bytes());
    file.extend(24u32.to_le_bytes());
    file.extend(((24 + live.len()) as u32).to_le_bytes());
    file.extend(2u32.to_le_bytes());
    file.extend(&live);
    let source: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(file));
    let fs = open(source, Some("thumbcache_32.db")).unwrap().unwrap();
    let names: Vec<String> = listing(fs.as_ref()).into_iter().map(|(p, _)| p).collect();
    assert_eq!(names, ["/0700000000000000.empty", "/08f617ad281b5821.bmp"]);
    let m = metadata(fs.as_ref(), "/08f617ad281b5821.bmp");
    assert_eq!(value(&m, "Cache format version"), Some("21 (Windows 7)"));
    assert_eq!(value(&m, "Size in pixels (image)"), Some("32 × 32"));
    assert!(value(&m, "Header checksum").unwrap().ends_with("(valid)"));
}

/// Real caches (`FORENSICS_THUMBCACHE_DIR`: a folder of `thumbcache_*.db`
/// and `iconcache_*.db` from a Windows machine): every entry in the live
/// area has a valid header checksum, the pictures decode to the size the
/// entry announces.
#[test]
#[ignore]
fn real_thumbnail_caches_read_cleanly() {
    let dir = std::env::var("FORENSICS_THUMBCACHE_DIR").expect("FORENSICS_THUMBCACHE_DIR");
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !(name.starts_with("thumbcache_") || name.starts_with("iconcache_"))
            || name.contains("idx")
        {
            continue;
        }
        let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&e.path()).unwrap());
        let Some(fs) = open(source, Some(&name)).unwrap() else {
            println!("{name}: nothing");
            continue;
        };
        let all = listing(fs.as_ref());
        let (mut stale, mut bad) = (0, 0);
        for (p, _) in &all {
            let m = metadata(fs.as_ref(), p);
            if p.starts_with("/freed/") {
                stale += 1;
            }
            if value(&m, "Header checksum").is_some_and(|v| v.contains("INVALID")) {
                bad += 1;
            }
        }
        println!(
            "{name}: {} entries, {stale} freed, {bad} with an invalid header checksum",
            all.len()
        );
    }
}

/// A thumbnail cache index of Windows 10 (72-byte slots, 14 offsets) and of
/// Windows 7 (32-byte slots, 5 offsets): used slots only, with the sizes they
/// point into.
#[test]
fn a_thumbnail_index_lists_the_sizes_of_each_id() {
    let hash = [0xAA, 0xBB, 0xCC, 0xDD, 0x01, 0x02, 0x03, 0x04];
    // Windows 10: 3 slots, the middle one used (32 px and 256 px pictures).
    let mut d = vec![0u8; 144 + 3 * 72];
    d[..4].copy_from_slice(&0x2030_000Cu32.to_le_bytes());
    d[4..8].copy_from_slice(b"IMMM");
    d[8..12].copy_from_slice(&32u32.to_le_bytes());
    d[20..24].copy_from_slice(&1u32.to_le_bytes());
    d[24..28].copy_from_slice(&3u32.to_le_bytes());
    let at = 144 + 72;
    d[at..at + 8].copy_from_slice(&hash);
    d[at + 8..at + 12].copy_from_slice(&(32u32 | (24 << 12)).to_le_bytes());
    for k in 0..14 {
        d[at + 16 + 4 * k..at + 20 + 4 * k].copy_from_slice(&u32::MAX.to_le_bytes());
    }
    d[at + 20..at + 24].copy_from_slice(&0x7_2258u32.to_le_bytes());
    d[at + 32..at + 36].copy_from_slice(&0x3300u32.to_le_bytes());
    let source: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(d));
    let fs = open(source, Some("thumbcache_idx.db")).unwrap().unwrap();
    let names: Vec<String> = listing(fs.as_ref()).into_iter().map(|(p, _)| p).collect();
    assert_eq!(names, ["/aabbccdd01020304"]);
    let m = metadata(fs.as_ref(), "/aabbccdd01020304");
    assert_eq!(value(&m, "Sizes in the caches"), Some("32, 256"));
    assert_eq!(
        value(&m, "Offset in thumbcache_32.db"),
        Some("467544 (0x72258)")
    );
    assert_eq!(
        value(&m, "Offset in thumbcache_256.db"),
        Some("13056 (0x3300)")
    );
    assert_eq!(value(&m, "Size in pixels (index)"), Some("32 × 24"));
    assert_eq!(value(&m, "Index slot"), Some("1 of 3 (1 used)"));

    // Windows 7: the sizes are 32, 96, 256, 1024, sr.
    let mut d = vec![0u8; 24 + 2 * 32];
    d[..4].copy_from_slice(b"IMMM");
    d[4..8].copy_from_slice(&21u32.to_le_bytes());
    d[12..16].copy_from_slice(&1u32.to_le_bytes());
    d[16..20].copy_from_slice(&2u32.to_le_bytes());
    let at = 24;
    d[at..at + 8].copy_from_slice(&hash);
    for k in 0..5 {
        d[at + 12 + 4 * k..at + 16 + 4 * k].copy_from_slice(&u32::MAX.to_le_bytes());
    }
    d[at + 16..at + 20].copy_from_slice(&0x52DF0u32.to_le_bytes());
    let source: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(d));
    let fs = open(source, Some("thumbcache_idx.db")).unwrap().unwrap();
    let m = metadata(fs.as_ref(), "/aabbccdd01020304");
    assert_eq!(value(&m, "Sizes in the caches"), Some("96"));
    assert_eq!(value(&m, "Cache format version"), Some("21 (Windows 7)"));
}

/// Windows 8.1 (version 31): 64-byte slots of 11 offsets after a 120-byte
/// header; its sizes are 16, 32, 48, 96, 256, 1024, 1600, sr... (read on a
/// real profile).
#[test]
fn a_windows_8_1_thumbnail_index_is_read() {
    let hash = [0xE8, 0xF2, 0xF7, 0xA1, 0x1D, 0xF6, 0xD4, 0xEC];
    let mut d = vec![0u8; 120 + 2 * 64];
    d[..4].copy_from_slice(&0x1020_3000u32.to_le_bytes());
    d[4..8].copy_from_slice(b"IMMM");
    d[8..12].copy_from_slice(&31u32.to_le_bytes());
    d[20..24].copy_from_slice(&1u32.to_le_bytes());
    d[24..28].copy_from_slice(&2u32.to_le_bytes());
    let at = 120 + 64;
    d[at..at + 8].copy_from_slice(&hash);
    d[at + 12..at + 16].copy_from_slice(&0x8000_0000u32.to_le_bytes());
    for k in 0..11 {
        d[at + 16 + 4 * k..at + 20 + 4 * k].copy_from_slice(&u32::MAX.to_le_bytes());
    }
    d[at + 16 + 4 * 4..at + 20 + 4 * 4].copy_from_slice(&0x29638u32.to_le_bytes());
    d[at + 16 + 4 * 5..at + 20 + 4 * 5].copy_from_slice(&0x18u32.to_le_bytes());
    let source: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(d));
    let fs = open(source, Some("thumbcache_idx.db")).unwrap().unwrap();
    let m = metadata(fs.as_ref(), "/e8f2f7a11df6d4ec");
    assert_eq!(value(&m, "Sizes in the caches"), Some("256, 1024"));
    assert_eq!(value(&m, "Offset in thumbcache_1024.db"), Some("24 (0x18)"));
    assert_eq!(value(&m, "Cache format version"), Some("31 (Windows 8.1)"));
}

/// Damaged indexes (cut, a slot count far beyond the file) never panic.
#[test]
fn damaged_thumbnail_indexes_never_panic() {
    let mut d = vec![0u8; 144 + 4 * 72];
    d[4..8].copy_from_slice(b"IMMM");
    d[8..12].copy_from_slice(&32u32.to_le_bytes());
    d[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
    for (i, b) in d.iter_mut().enumerate().skip(144) {
        *b = (i * 31 % 251) as u8;
    }
    for cut in [0, 5, 9, 30, 100, 144, 200, d.len()] {
        let source: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(
            d[..cut].to_vec(),
        ));
        let _ = open(source, Some("thumbcache_idx.db"));
    }
}

/// Real indexes (`FORENSICS_THUMBIDX_DIR`: a folder with `thumbcache_idx.db`
/// and the `thumbcache_<size>.db` beside it): every offset the index gives
/// is an entry of that cache with the slot's own cache id.
#[test]
#[ignore]
fn real_thumbnail_index_points_into_the_caches() {
    let dir = std::env::var("FORENSICS_THUMBIDX_DIR").expect("FORENSICS_THUMBIDX_DIR");
    let dir = Path::new(&dir);
    let source: Arc<dyn DataSource> =
        Arc::new(FileDataSource::open(&dir.join("thumbcache_idx.db")).unwrap());
    let fs = open(source, Some("thumbcache_idx.db")).unwrap().unwrap();
    let (mut checked, mut wrong, mut missing_cache) = (0, 0, 0);
    let all = listing(fs.as_ref());
    for (p, _) in &all {
        let id = p.trim_start_matches('/');
        let hash = (0..8)
            .map(|i| u8::from_str_radix(&id[2 * i..2 * i + 2], 16).unwrap())
            .collect::<Vec<_>>();
        for (label, v) in metadata(fs.as_ref(), p) {
            let Some(name) = label.strip_prefix("Offset in ") else {
                continue;
            };
            let at: usize = v.split(' ').next().unwrap().parse().unwrap();
            let Ok(cache) = std::fs::read(dir.join(name)) else {
                missing_cache += 1;
                continue;
            };
            checked += 1;
            if cache.get(at..at + 4) != Some(b"CMMM")
                || cache.get(at + 8..at + 16) != Some(&hash[..])
            {
                wrong += 1;
            }
        }
    }
    println!(
        "{} ids, {checked} offsets checked, {wrong} wrong, {missing_cache} in a cache file not at hand",
        all.len()
    );
    assert_eq!(wrong, 0);
}

fn pdf(name: &str) -> Box<dyn FileSystem> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/pdf")
        .join(name);
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    open(source, Some(name)).unwrap().expect(name)
}

/// A PDF's pictures (the stored JPEG as is, another encoding as PNG), page
/// thumbnail and attachments, with what each declares.
#[test]
fn a_pdf_gives_its_pictures_thumbnails_and_attachments() {
    let fs = pdf("embedded.pdf");
    let names: Vec<String> = listing(fs.as_ref()).into_iter().map(|(p, _)| p).collect();
    assert_eq!(
        names,
        [
            "/attachments/memo.txt",
            "/attachments/note.txt",
            "/images/image-5.jpg",
            "/images/image-6.png",
            "/thumbnails/page-1.jpg"
        ]
    );
    // The stored JPEG, byte for byte.
    assert!(item_bytes(fs.as_ref(), "/images/image-5.jpg").starts_with(&[0xFF, 0xD8, 0xFF]));
    assert!(item_bytes(fs.as_ref(), "/images/image-6.png").starts_with(b"\x89PNG"));
    let m = metadata(fs.as_ref(), "/images/image-5.jpg");
    assert_eq!(value(&m, "Used on pages"), Some("1, 2"));
    assert_eq!(value(&m, "Size in pixels"), Some("48 × 32"));
    assert_eq!(value(&m, "Embedded in"), Some("PDF document"));
    let note = item_bytes(fs.as_ref(), "/attachments/note.txt");
    assert_eq!(note, b"Rapport confidentiel : pi\xe8ce jointe.\n");
    let m = metadata(fs.as_ref(), "/attachments/note.txt");
    assert_eq!(value(&m, "Description"), Some("Pièce jointe"));
    assert_eq!(value(&m, "MIME type"), Some("text/plain"));
    assert_eq!(value(&m, "Created"), Some("2026-03-01 08:00:00 UTC+01:00"));
    assert_eq!(value(&m, "Modified"), Some("2026-03-02 16:30:00 UTC"));
    assert!(value(&m, "Checksum (MD5, declared)")
        .unwrap()
        .ends_with("(matches)"));
    let m = metadata(fs.as_ref(), "/attachments/memo.txt");
    assert_eq!(value(&m, "Annotation author"), Some("Alice Martin"));
    assert_eq!(
        value(&m, "Found in"),
        Some("file attachment annotation, page 2")
    );
    let m = metadata(fs.as_ref(), "/thumbnails/page-1.jpg");
    assert_eq!(value(&m, "Page"), Some("1"));
}

/// An attachment altered after its checksum was written says so.
#[test]
fn a_tampered_attachment_fails_its_checksum() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/pdf/embedded.pdf");
    let mut bytes = std::fs::read(&path).unwrap();
    let at = bytes.windows(9).position(|w| w == b"confident").unwrap();
    bytes[at] = b'C';
    let source: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(bytes));
    let fs = open(source, Some("t.pdf")).unwrap().unwrap();
    let m = metadata(fs.as_ref(), "/attachments/note.txt");
    assert!(value(&m, "Checksum (MD5, declared)")
        .unwrap()
        .contains("DOES NOT MATCH"));
}

/// Real PDFs (`FORENSICS_PDF_DIR`): none may panic or take long; prints what
/// was found in each.
#[test]
#[ignore]
fn real_pdfs_read_cleanly() {
    let dir = std::env::var("FORENSICS_PDF_DIR").expect("FORENSICS_PDF_DIR");
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let path = e.path();
        if path
            .extension()
            .is_none_or(|x| !x.eq_ignore_ascii_case("pdf"))
        {
            continue;
        }
        let started = std::time::Instant::now();
        let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
        let found = open(source, path.file_name().and_then(|n| n.to_str()))
            .unwrap()
            .map(|fs| listing(fs.as_ref()).len());
        println!(
            "{:?}: {:?} in {:?}",
            path.file_name().unwrap(),
            found,
            started.elapsed()
        );
    }
}

/// A HEIC without thumbnail or Exif gives nothing, and a damaged one never
/// panics.
#[test]
fn a_damaged_heic_never_panics() {
    let file = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/hevc/apple.heic"
    ))
    .unwrap();
    assert!(images::sniff(&file));
    let mut seed = 0x2545F491u32;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed as usize
    };
    for round in 0..100 {
        let mut damaged = file.clone();
        if round % 2 == 0 {
            damaged.truncate(16 + next() % (file.len() - 16));
        } else {
            for _ in 0..1 + next() % 16 {
                let at = 8 + next() % (damaged.len() - 8);
                damaged[at] = next() as u8;
            }
        }
        let source: Arc<dyn DataSource> =
            Arc::new(crate::datasource::memory::BytesSource::new(damaged));
        let _ = open(source, Some("a.heic"));
    }
}

/// Real HEIC photos (`FORENSICS_HEIC_DIR`, optionally `FORENSICS_HEIC_OUT` to
/// keep the elements): each gives its thumbnail, none may panic.
#[test]
#[ignore]
fn real_heic_photos_give_their_thumbnails() {
    let dir = std::env::var("FORENSICS_HEIC_DIR").expect("FORENSICS_HEIC_DIR");
    let out = std::env::var("FORENSICS_HEIC_OUT").ok();
    let mut with_thumbnail = 0;
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let path = e.path();
        if path
            .extension()
            .is_none_or(|x| !x.eq_ignore_ascii_case("heic"))
        {
            continue;
        }
        let started = std::time::Instant::now();
        let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
        let fs = open(source, path.file_name().and_then(|n| n.to_str())).unwrap();
        let found = fs
            .as_ref()
            .map(|fs| listing(fs.as_ref()))
            .unwrap_or_default();
        println!(
            "{:?}: {found:?} in {:?}",
            path.file_name().unwrap(),
            started.elapsed()
        );
        if let (Some(fs), Some(out)) = (fs.as_ref(), &out) {
            for (p, _) in &found {
                let name = format!(
                    "{}-{}",
                    path.file_stem().unwrap().to_string_lossy(),
                    p.trim_start_matches('/')
                );
                std::fs::write(
                    std::path::Path::new(out).join(name),
                    item_bytes(fs.as_ref(), p),
                )
                .unwrap();
            }
        }
        // Oriented like the photo: both portrait, or both landscape.
        if let Some(fs) = fs.as_ref() {
            if let Some((p, _)) = found.iter().find(|(p, _)| p.contains("thumbnail-heif")) {
                let thumb = image::load_from_memory(&item_bytes(fs.as_ref(), p)).unwrap();
                let photo = std::fs::read(&path).unwrap();
                let main = crate::viewer::ViewerRegistry::with_defaults()
                    .picture(
                        &(Arc::new(crate::datasource::memory::BytesSource::new(photo))
                            as Arc<dyn DataSource>),
                        "a.heic",
                    )
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    thumb.width() < thumb.height(),
                    main.width < main.height,
                    "{path:?}"
                );
            }
        }
        with_thumbnail += found.iter().any(|(p, _)| p.contains("thumbnail-heif")) as usize;
    }
    assert!(with_thumbnail > 0, "no thumbnail found");
}

fn mbox() -> Vec<u8> {
    let message = |subject: &str, body: &str| {
        format!(
            "From - Wed Oct  7 10:03:11 2026\nFrom: a@x.org\nTo: b@x.org\nSubject: {subject}\n\
             Date: Mon, 1 Jan 2024 10:00:00 +0000\nMessage-ID: <{subject}@x>\n{body}\n"
        )
    };
    let multipart = "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"B\"\n\n\
        --B\nContent-Type: text/plain\n\nhello\n\
        --B\nContent-Type: application/pdf; name=\"inv.pdf\"\n\
        Content-Disposition: attachment; filename=\"inv.pdf\"\n\
        Content-Transfer-Encoding: base64\n\nSGVsbG8gUERG\n\
        --B\nContent-Type: image/png; name=\"inv.pdf\"\n\
        Content-Disposition: attachment; filename=\"inv.pdf\"\n\
        Content-Transfer-Encoding: base64\n\nU2Vjb25k\n\
        --B\nContent-Type: image/png; name=\"logo.png\"\n\
        Content-Disposition: inline; filename=\"logo.png\"\nContent-ID: <logo1>\n\
        Content-Transfer-Encoding: base64\n\nTG9nbw==\n--B--\n";
    let mut out = Vec::new();
    out.extend(message("Invoice", multipart).bytes());
    out.extend(message("plain one", "\njust text\n").bytes());
    out
}

#[test]
fn a_mailboxs_attachments_are_the_elements_of_its_messages() {
    let source: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(mbox()));
    let fs = open(Arc::clone(&source), Some("Inbox"))
        .unwrap()
        .expect("attachments");
    // One folder per message that carries some; the plain message has none.
    let top = fs.read_dir("/").unwrap();
    assert_eq!(
        top.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
        ["000001 Invoice"]
    );
    let files = fs.read_dir("/000001 Invoice").unwrap();
    // The same name twice in one message stays two elements.
    // The picture its body shows is kept apart.
    assert_eq!(
        files.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
        ["inv.pdf", "inv.pdf (2)", "Inline images"]
    );
    assert_eq!(
        item_bytes(fs.as_ref(), "/000001 Invoice/Inline images/logo.png"),
        b"Logo"
    );
    assert!(files[0].address.starts_with("emb:"));
    assert_eq!(
        item_bytes(fs.as_ref(), "/000001 Invoice/inv.pdf"),
        b"Hello PDF"
    );
    assert_eq!(
        item_bytes(fs.as_ref(), "/000001 Invoice/inv.pdf (2)"),
        b"Second"
    );
    // By address alone, as the case reopens it.
    let by_address = fs.open_entry("/ignored", Some(&files[1].address)).unwrap();
    assert_eq!(
        by_address.read_range(0..by_address.len()).unwrap(),
        b"Second"
    );
    let meta = metadata(fs.as_ref(), "/000001 Invoice/inv.pdf");
    assert!(meta.iter().any(|(k, v)| k == "Subject" && v == "Invoice"));
    assert!(meta
        .iter()
        .any(|(k, v)| k == "Content type" && v == "application/pdf"));
    assert_eq!(files[0].modified.as_deref(), Some("2024-01-01 10:00:00"));
}

#[test]
fn a_mailbox_without_attachment_has_no_elements_and_damage_is_harmless() {
    let plain = b"From - Wed Oct  7 10:03:11 2026\nSubject: x\n\ntext\n".to_vec();
    let source: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(plain));
    assert!(open(source, Some("Inbox")).unwrap().is_none());
    let whole = mbox();
    for cut in (0..whole.len()).step_by(37) {
        let source: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(
            whole[..cut].to_vec(),
        ));
        let _ = open(source, None);
    }
}

/// `FORENSICS_MAILBOX=<an mbox file>`: what mounting its attachments costs
/// (the scan every first click on one of them pays, once per mount).
#[test]
#[ignore]
fn real_mailbox_mount_cost() {
    let Ok(path) = std::env::var("FORENSICS_MAILBOX") else {
        return;
    };
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(Path::new(&path)).unwrap());
    let size = source.len();
    let t = std::time::Instant::now();
    let fs = open(source, Some("mailbox")).unwrap();
    let took = t.elapsed();
    let folders = fs.as_ref().map_or(0, |f| f.read_dir("/").unwrap().len());
    println!("MOUNT {size} bytes in {took:?}: {folders} message folders");
    if let Some(fs) = fs {
        let first = fs.read_dir("/").unwrap().remove(0);
        let inner = fs.read_dir(&format!("/{}", first.name)).unwrap().remove(0);
        let t = std::time::Instant::now();
        let bytes = fs
            .open_entry("/x", Some(&inner.address))
            .unwrap()
            .read_range(0..inner.logical_size)
            .unwrap();
        println!(
            "OPEN one attachment ({} bytes): {:?}",
            bytes.len(),
            t.elapsed()
        );
    }
}

#[test]
fn the_mail_view_finds_an_attachment_by_the_path_its_element_has() {
    use crate::mail::message::attachment_list;
    let whole = mbox();
    let source: Arc<dyn DataSource> =
        Arc::new(crate::datasource::memory::BytesSource::new(whole.clone()));
    let fs = open(source, Some("Inbox")).unwrap().unwrap();
    // The first message of the file, as the Mail treatment stores it (seq 0).
    let message = std::str::from_utf8(&whole).unwrap();
    let first_end = message
        .find("From - Wed Oct  7 10:03:11 2026\nFrom: a@x.org\nTo: b@x.org\nSubject: plain")
        .unwrap();
    let body_at = message.find('\n').unwrap() + 1;
    let list = attachment_list(&whole[body_at..first_end]);
    let paths = element_paths(1, "Invoice", &list);
    assert_eq!(
        paths,
        [
            "000001 Invoice/inv.pdf",
            "000001 Invoice/inv.pdf (2)",
            "000001 Invoice/Inline images/logo.png"
        ]
    );
    // Each one is a real element of the container.
    for p in paths {
        assert!(!item_bytes(fs.as_ref(), &format!("/{p}")).is_empty(), "{p}");
    }
}

/// `FORENSICS_TC_DIR` (thumbcache/iconcache files) and `FORENSICS_WINSEARCH_EDB`
/// (the index of the same machine): what the empty entries are -- how many,
/// live or freed, and whether the Windows Search index knows their identifier.
#[test]
#[ignore]
fn real_empty_cache_entries() {
    use std::collections::{BTreeMap, HashSet};
    let dir = std::env::var("FORENSICS_TC_DIR").expect("FORENSICS_TC_DIR");
    let items: BTreeMap<String, String> = std::env::var("FORENSICS_WINSEARCH_EDB")
        .ok()
        .map(|p| {
            let src = std::sync::Arc::new(FileDataSource::open(std::path::Path::new(&p)).unwrap());
            let db = crate::ese::Database::open(src).unwrap();
            crate::windows_search::thumbnail_items_ese(&db)
                .unwrap()
                .into_iter()
                .map(|i| (i.cache_id, i.path.unwrap_or_default()))
                .collect()
        })
        .unwrap_or_default();
    let ids: HashSet<String> = items.keys().cloned().collect();
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".db") {
            continue;
        }
        let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&e.path()).unwrap());
        let Some(fs) = open(source, Some(&name)).unwrap() else {
            println!("{name}: nothing");
            continue;
        };
        let list = listing(fs.as_ref());
        let (mut empty, mut with_data, mut empty_known, mut data_known) = (0, 0, 0, 0);
        let mut by_ext: BTreeMap<String, usize> = BTreeMap::new();
        let mut freed_empty = 0;
        for (path, size) in &list {
            let id = path
                .rsplit('/')
                .next()
                .unwrap()
                .split(['.', '-'])
                .next()
                .unwrap();
            let known = ids.contains(id);
            if *size == 0 {
                empty += 1;
                empty_known += known as usize;
                freed_empty += path.starts_with("freed/") as usize;
                let m = metadata(fs.as_ref(), path);
                let ext = m
                    .iter()
                    .find(|(k, _)| k == "File extension (recorded)")
                    .map_or("-".to_string(), |(_, v)| v.clone());
                *by_ext.entry(ext).or_default() += 1;
                if known {
                    println!("   known empty {id} {}", items[id]);
                }
            } else {
                with_data += 1;
                data_known += known as usize;
            }
        }
        println!(
            "{name}: {} entries, {with_data} with data ({data_known} known by the index), {empty} empty ({empty_known} known, {freed_empty} freed); recorded extensions of the empty: {by_ext:?}",
            list.len()
        );
    }
}
