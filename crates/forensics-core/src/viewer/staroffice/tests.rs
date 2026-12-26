use super::*;
use crate::viewer::testing::{block_texts, MemorySource};

/// A text node as StarWriter 5 writes it: `T`, `flags << 24 | size`, then
/// `03 00 fe ff`, the length and the text, with `extra` attribute bytes inside
/// the record's size.
fn text_node(text: &[u8], extra: usize) -> Vec<u8> {
    let size = 11 + text.len() + extra;
    let mut v = vec![b'T'];
    v.extend(((4u32 << 24) | size as u32).to_le_bytes());
    v.extend([0x03, 0x00, 0xFE, 0xFF]);
    v.extend((text.len() as u16).to_le_bytes());
    v.extend(text);
    v.extend(vec![0x53; extra]);
    v
}

fn stream() -> Vec<u8> {
    let mut v = b"SW5HDR\0. \x02\x01".to_vec();
    v.extend(vec![0u8; 40]);
    v.extend(b"(641n(Build:7796)(SV641)]D ");
    v.extend(b"Frameformat\xff\xffStandard");
    v.extend(text_node(b"Bonjour le monde", 15));
    v.extend(text_node(b"", 15));
    v.extend(text_node(b"caf\xe9 \x01 fin", 0));
    v.extend(b"Lexmark Optra S 1650 PS");
    v
}

#[test]
fn the_text_nodes_of_a_writer_stream_come_in_file_order() {
    let paragraphs = writer_paragraphs(&stream());
    assert_eq!(paragraphs, ["Bonjour le monde", "café \u{1} fin"]);
}

#[test]
fn the_build_is_read_from_the_header() {
    assert_eq!(build_of(&stream()).as_deref(), Some("build 7796 (SV641)"));
    assert_eq!(build_of(b"nothing here"), None);
}

#[test]
fn strings_skip_short_runs_and_repeats() {
    let s = strings(b"\0ab\0Standard\0Standard\0\x01Text body\0\x00123456\0");
    assert_eq!(s, ["Standard", "Text body"]);
}

#[test]
fn a_record_longer_than_the_data_is_not_a_node() {
    let mut v = text_node(b"Hello there", 0);
    v.truncate(v.len() - 3);
    assert!(writer_paragraphs(&v).is_empty());
    // A length beyond the record's own size.
    let mut w = text_node(b"Hello there", 0);
    w[1] = 12;
    assert!(writer_paragraphs(&w).is_empty());
}

#[test]
fn damaged_streams_never_panic() {
    let whole = stream();
    for cut in 0..whole.len() {
        let _ = writer_paragraphs(&whole[..cut]);
        let _ = strings(&whole[..cut]);
        let _ = build_of(&whole[..cut]);
    }
    let mut seed = 0x2545_F491u32;
    let mut noise = whole.clone();
    for b in noise.iter_mut() {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        if seed >> 28 == 0 {
            *b = (seed >> 8) as u8;
        }
    }
    let _ = writer_paragraphs(&noise);
}

#[test]
fn another_ole2_document_is_declined() {
    let mut bytes = ole::SIGNATURE.to_vec();
    bytes.resize(512, 0);
    let source: Arc<dyn DataSource> = Arc::new(MemorySource::new(bytes));
    let out = StarOfficeViewer
        .render(&source, "a.doc", &ViewOptions::default())
        .unwrap();
    assert!(out.is_none());
    let _ = block_texts;
}

/// `FORENSICS_STAROFFICE_DIR=<folder of .sdw/.sdc/... files>`: each one read.
#[test]
#[ignore]
fn real_staroffice_files_read() {
    let Ok(dir) = std::env::var("FORENSICS_STAROFFICE_DIR") else {
        return;
    };
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let bytes = std::fs::read(entry.path()).unwrap();
        let source: Arc<dyn DataSource> = Arc::new(MemorySource::new(bytes));
        let out = StarOfficeViewer
            .render(
                &source,
                &entry.file_name().to_string_lossy(),
                &ViewOptions::default(),
            )
            .unwrap();
        println!("== {}", entry.file_name().to_string_lossy());
        match out.and_then(|o| o.content) {
            Some(ViewerContent::Document {
                properties, blocks, ..
            }) => {
                println!("{properties:?}");
                for line in block_texts(&blocks).iter().take(12) {
                    println!("  {line}");
                }
            }
            _ => println!("  (declined)"),
        }
    }
}
