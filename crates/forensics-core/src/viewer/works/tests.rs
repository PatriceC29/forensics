use super::*;
use crate::viewer::testing::{block_texts, MemorySource};

/// A Works 2 DOS file: the 0x100-byte header, then `text` and NUL padding.
fn works_dos(text: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8; 0x100];
    v[0] = 1;
    v[1] = 0xFE;
    let end = 0x100 + text.len() + 20;
    for (i, lim) in [(0usize, 0x100i32), (1, 0x100), (2, 0x102), (3, end as i32)] {
        v[0x1E + 4 * i..0x22 + 4 * i].copy_from_slice(&lim.to_le_bytes());
    }
    v.extend(text);
    v.extend([0u8; 20]);
    v
}

fn render(bytes: Vec<u8>) -> Option<ViewerOutput> {
    let source: Arc<dyn DataSource> = Arc::new(MemorySource::new(bytes));
    WorksViewer
        .render(&source, "a.wps", &ViewOptions::default())
        .unwrap()
}

fn blocks(out: &ViewerOutput) -> Vec<String> {
    match out.content.as_ref().unwrap() {
        ViewerContent::Document { blocks, .. } => block_texts(blocks),
        _ => panic!("not a document"),
    }
}

#[test]
fn a_works_dos_document_gives_its_paragraphs() {
    // "café" in code page 437 is 63 61 66 82.
    let bytes = works_dos(b"Hello\r\ncaf\x82 \x02\r\n\x0cNext\r\n");
    let out = render(bytes).unwrap();
    assert_eq!(blocks(&out), ["Hello", "café [page]", "---", "Next"]);
}

#[test]
fn a_windows_document_is_read_as_ansi_and_stops_at_the_padding() {
    let mut bytes = works_dos(b"caf\xe9\r\n");
    bytes[0] = 6; // Works 4 for Windows
    let out = render(bytes).unwrap();
    assert_eq!(blocks(&out), ["café"]);
}

#[test]
fn limits_that_make_no_sense_are_not_trusted() {
    let mut bytes = works_dos(b"Body\r\n");
    // A limit beyond the file: ignored, the padding still ends the text.
    bytes[0x2A..0x2E].copy_from_slice(&0x7fff_0000i32.to_le_bytes());
    assert_eq!(blocks(&render(bytes).unwrap())[0], "Body");
    // Garbage limits: never a panic.
    let mut bad = works_dos(b"x");
    bad[0x1E..0x2E].fill(0xFF);
    let _ = render(bad);
}

#[test]
fn the_works_8_index_finds_its_text_entries() {
    // CHNKWKS header; one table with two entries: TEXT id 1 and TEXT id 2.
    let main: Vec<u8> = "Bonjour\r\u{e9}t\u{e9}\r"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let note: Vec<u8> = "Note\r".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut data = vec![0u8; 0x18 + 8 + 2 * 0x18];
    data[..7].copy_from_slice(b"CHNKWKS");
    data[0x0C..0x0E].copy_from_slice(&2u16.to_le_bytes());
    data[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes()); // entries in this table
    data[0x1C..0x20].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let base = data.len();
    let entries = [(2u16, &note), (1u16, &main)]; // the index order is not the text order
    let mut offset = base;
    for (n, (id, text)) in entries.iter().enumerate() {
        let p = 0x20 + n * 0x18;
        data[p..p + 2].copy_from_slice(&0x18u16.to_le_bytes());
        data[p + 2..p + 6].copy_from_slice(b"TEXT");
        data[p + 6..p + 8].copy_from_slice(&id.to_le_bytes());
        data[p + 12..p + 16].copy_from_slice(b"TEXT");
        data[p + 16..p + 20].copy_from_slice(&(offset as u32).to_le_bytes());
        data[p + 20..p + 24].copy_from_slice(&(text.len() as u32).to_le_bytes());
        offset += text.len();
    }
    data.extend(&note);
    data.extend(&main);
    let out = layout8(&data, Vec::new()).unwrap();
    assert_eq!(blocks(&out), ["Bonjour", "été", "== Text 2", "Note"]);
}

#[test]
fn only_works_shaped_files_are_taken() {
    let ok = works_dos(b"x");
    assert!(WorksViewer.accepts(&ok, "a.wps"));
    assert!(!WorksViewer.accepts(&ok, "a.bin"));
    assert!(WorksViewer.accepts(&ole::SIGNATURE, "whatever"));
}

#[test]
fn damaged_documents_never_panic() {
    let good = works_dos(b"Some text\r\nmore\r\n");
    for n in 0..good.len() {
        let _ = render(good[..n].to_vec());
        let mut flipped = good.clone();
        flipped[n] ^= 0xff;
        let _ = render(flipped);
    }
    // And the index of Works 8, with absurd counts and offsets.
    let mut v = vec![0xFFu8; 0x80];
    v[..7].copy_from_slice(b"CHNKWKS");
    let _ = layout8(&v, Vec::new());
    for n in 0..v.len() {
        let _ = layout8(&v[..n], Vec::new());
    }
}

/// `FORENSICS_LEGACY_DIR`: real files; prints the text of each `.wps`.
#[test]
#[ignore]
fn real_documents_read() {
    let Ok(dir) = std::env::var("FORENSICS_LEGACY_DIR") else {
        return;
    };
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        let name = path.to_string_lossy().to_string();
        if !name.to_ascii_lowercase().ends_with(".wps") {
            continue;
        }
        let source: Arc<dyn DataSource> =
            Arc::new(crate::datasource::file_source::FileDataSource::open(&path).unwrap());
        let out = WorksViewer
            .render(&source, &name, &ViewOptions::default())
            .unwrap();
        println!("== {name}");
        match out {
            Some(o) => {
                if let Some(ViewerContent::Document {
                    properties, blocks, ..
                }) = &o.content
                {
                    println!("{:?}", properties.iter().take(4).collect::<Vec<_>>());
                    for b in block_texts(blocks) {
                        println!("  {b}");
                    }
                }
            }
            None => println!("  (declined)"),
        }
    }
}

#[test]
#[ignore]
fn probe_mn0() {
    let Ok(dir) = std::env::var("FORENSICS_LEGACY_DIR") else {
        return;
    };
    for name in [
        "testWORKSWordProcessor3.0.wps",
        "testWORKSWordProcessor4.0.wps",
    ] {
        let source: Arc<dyn DataSource> = Arc::new(
            crate::datasource::file_source::FileDataSource::open(
                &std::path::Path::new(&dir).join(name),
            )
            .unwrap(),
        );
        let cfb = Cfb::open(source).unwrap();
        let mn0 = cfb.read("/MN0").unwrap();
        println!("{name}: {} bytes", mn0.len());
        let limits: Vec<u32> = (0..5).map(|i| le32(&mn0, 0x1E + 4 * i).unwrap()).collect();
        println!("limits {limits:x?}");
        println!("head {:02x?}", &mn0[..0x40]);
        let end = limits[3] as usize;
        println!(
            "text {:?}",
            String::from_utf8_lossy(&mn0[0x100..end.min(mn0.len()).min(0x200)])
        );
    }
}

/// The registry sends each legacy format to its own viewer, by content (and
/// by name where the signature is weak), before the text viewer's fallback.
#[test]
fn the_registry_routes_the_legacy_formats() {
    use crate::viewer::ViewerRegistry;
    let registry = ViewerRegistry::with_defaults();
    let route = |bytes: Vec<u8>, name: &str| -> &'static str {
        let source: Arc<dyn DataSource> = Arc::new(MemorySource::new(bytes));
        registry
            .render(&source, name, &ViewOptions::default())
            .unwrap()
            .map_or("none", |o| o.viewer)
    };
    assert_eq!(route(works_dos(b"Hello\r\n"), "a.wps"), "works");
    let mut wk1 = vec![0, 0, 2, 0, 6, 4];
    wk1.extend([0x0F, 0, 8, 0, 0xF1, 0, 0, 0, 0, b'\'', b'a', 0]);
    wk1.extend([1, 0, 0, 0]);
    assert_eq!(route(wk1, "a.wk1"), "lotus");
    let mut wp = b"\xFFWPC".to_vec();
    wp.extend(16u32.to_le_bytes());
    wp.extend([1, 10, 0, 1, 0, 0, 0, 0]);
    wp.extend(b"Text");
    assert_eq!(route(wp, "a.wpd"), "wordperfect");
}

#[test]
fn the_index_takes_the_text_of_documents_and_sheets_not_of_binaries() {
    use crate::viewer::ViewerRegistry;
    let registry = ViewerRegistry::with_defaults();
    let text_of = |bytes: Vec<u8>, name: &str| {
        let source: Arc<dyn DataSource> = Arc::new(MemorySource::new(bytes));
        registry.indexable_text(&source, name, 1 << 20)
    };
    let t = text_of(works_dos(b"Hello world\r\nsecond line\r\n"), "a.wps").unwrap();
    assert!(t.contains("Hello world") && t.contains("second line"));
    assert!(text_of(b"plain notes about invoices".to_vec(), "n.txt")
        .unwrap()
        .contains("invoices"));
    // A binary file's strings, an empty file, a picture: nothing.
    let mut binary = vec![0u8; 4096];
    binary[100..110].copy_from_slice(b"some_ascii");
    assert!(text_of(binary, "x.bin").is_none());
    assert!(text_of(Vec::new(), "e.txt").is_none());
    assert!(text_of(b"\x89PNG\r\n\x1a\n".to_vec(), "p.png").is_none());
}
