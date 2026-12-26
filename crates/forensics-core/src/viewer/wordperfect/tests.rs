use super::*;
use crate::viewer::testing::{block_texts, MemorySource};

/// A WordPerfect file: the 16-byte prefix (document area right after it) and `body`.
fn file(major: u8, minor: u8, encrypted: bool, body: &[u8]) -> Vec<u8> {
    let mut v = b"\xFFWPC".to_vec();
    v.extend(16u32.to_le_bytes());
    v.extend([1, 10, major, minor]);
    v.extend(u16::from(encrypted).to_le_bytes());
    v.extend([0, 0]);
    v.extend(body);
    v
}

fn render(bytes: Vec<u8>) -> Option<ViewerOutput> {
    let source: Arc<dyn DataSource> = Arc::new(MemorySource::new(bytes));
    WordPerfectViewer
        .render(&source, "a.wpd", &ViewOptions::default())
        .unwrap()
}

fn texts(out: &ViewerOutput) -> Vec<String> {
    match out.content.as_ref().unwrap() {
        ViewerContent::Document { blocks, .. } => block_texts(blocks),
        _ => panic!("not a document"),
    }
}

#[test]
fn wp5_text_functions_and_extended_characters() {
    let mut body = b"Caf".to_vec();
    body.extend([0xC0, 41, 0x01, 0xC0]); // set 1 (multinational) character 41: é
    body.extend(b" au lait");
    body.push(0x0A); // hard return
    body.extend(b"two");
    body.push(0x0D); // soft return: a space
    body.extend(b"words");
    // A tab-like fixed function of 9 bytes, then an attribute (3 bytes).
    body.extend([0xC1, 1, 2, 3, 4, 5, 6, 7, 0xC1]);
    body.extend([0xC3, 8, 0xC3]);
    // A variable-length function whose data holds text-looking bytes.
    body.extend([0xD1, 0x01, 0x05, 0x00, b'x', b'y', b'z', b'w', 0xD1]);
    body.push(0x0C); // hard page
    body.extend(b"end");
    let out = render(file(0, 1, false, &body)).unwrap();
    assert_eq!(texts(&out), ["Café au lait", "two words", "---", "end"]);
}

#[test]
fn wp6_deleted_text_is_kept_and_flagged() {
    let mut body = b"keep".to_vec();
    body.extend([241, 0, 0, 0, 241]); // undo starts: what follows is deleted text
    body.extend(b"gone");
    body.extend([241, 1, 0, 0, 241]); // undo ends
    body.extend(b"!");
    // End of line (variable function 0xD0, subgroup 5, 16 bytes in all).
    body.extend([0xD0, 5, 16, 0]);
    body.extend([0; 11]);
    body.push(0xD0);
    body.extend(b"next");
    let out = render(file(2, 0, false, &body)).unwrap();
    assert_eq!(texts(&out), ["keep-[gone]!", "next"]);
}

#[test]
fn an_encrypted_document_says_so() {
    let out = render(file(0, 1, true, b"secret")).unwrap();
    assert!(out.notes.contains(&ViewerNote::Encrypted));
    assert!(texts(&out).is_empty());
}

#[test]
fn only_wpc_documents_of_known_versions_are_taken() {
    assert!(WordPerfectViewer.accepts(&file(0, 1, false, b""), "a"));
    assert!(!WordPerfectViewer.accepts(b"PK\x03\x04", "a.wpd"));
    assert!(render(file(7, 0, false, b"x")).is_none());
}

#[test]
fn extended_sets_have_their_tables() {
    assert_eq!(extended(6, 1, 41), 'é');
    assert_eq!(extended(6, 4, 33), '–');
    assert_eq!(extended(5, 0, 0x41), 'A');
    assert_eq!(extended(6, 1, 255), ' ');
    assert_eq!(extended(6, 99, 1), ' ');
}

#[test]
fn damaged_documents_never_panic() {
    for major in [0u8, 2] {
        let mut body = b"Text".to_vec();
        body.extend([
            0xC0, 41, 0x01, 0xC0, 0xD1, 0x01, 0x04, 0x00, 1, 2, 3, 0xD1, 241, 0, 0, 0, 241,
        ]);
        body.extend(b"more\n");
        let good = file(major, 1, false, &body);
        for n in 0..good.len() {
            let _ = render(good[..n].to_vec());
            let mut flipped = good.clone();
            flipped[n] ^= 0xff;
            let _ = render(flipped);
        }
    }
}

/// `FORENSICS_LEGACY_DIR`: real documents; prints each one's text.
#[test]
#[ignore]
fn real_documents_read() {
    let Ok(dir) = std::env::var("FORENSICS_LEGACY_DIR") else {
        return;
    };
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        let source: Arc<dyn DataSource> =
            Arc::new(crate::datasource::file_source::FileDataSource::open(&path).unwrap());
        let head = source.read_range(0..16).unwrap();
        if !WordPerfectViewer.accepts(&head, "") {
            continue;
        }
        let out = WordPerfectViewer
            .render(&source, "", &ViewOptions::default())
            .unwrap();
        println!("== {}", path.display());
        if let Some(o) = out {
            for t in texts(&o).iter().take(12) {
                println!("  {}", t.chars().take(160).collect::<String>());
            }
            if let Ok(dump) = std::env::var("FORENSICS_DUMP_DIR") {
                // The text without the deleted runs, one paragraph a line.
                let Some(ViewerContent::Document { blocks, .. }) = &o.content else {
                    continue;
                };
                let mut out = String::new();
                for b in blocks {
                    if let Block::Paragraph { runs } = b {
                        out.extend(runs.iter().filter(|r| !r.deleted).map(|r| r.text.as_str()));
                        out.push('\n');
                    }
                }
                let name = path.file_stem().unwrap().to_string_lossy().to_string();
                std::fs::write(std::path::Path::new(&dump).join(format!("{name}.txt")), out)
                    .unwrap();
            }
        } else {
            println!("  (declined)");
        }
    }
}
