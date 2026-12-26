use std::path::Path;

use super::*;
use crate::datasource::file_source::FileDataSource;

fn open(name: &str) -> Arc<dyn DataSource> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/office")
        .join(name);
    Arc::new(FileDataSource::open(&path).unwrap())
}

fn view(name: &str, page: u32) -> ViewerOutput {
    let source = open(name);
    let head = source.read_range(0..512).unwrap();
    assert!(OldOfficeViewer.accepts(&head, name), "{name}");
    OldOfficeViewer
        .render(
            &source,
            name,
            &ViewOptions {
                page,
                encoding: None,
                ..Default::default()
            },
        )
        .unwrap_or_else(|e| panic!("{name}: {e}"))
        .unwrap_or_else(|| panic!("{name}: declined"))
}

/// The same report, workbook and slides as the OOXML and OpenDocument
/// fixtures, saved by LibreOffice as Word/Excel/PowerPoint 97: the same
/// content, the tracked change and the comment included.
#[test]
fn a_report_with_tracked_changes_and_a_comment() {
    let out = view("doc.doc", 0);
    let Some(ViewerContent::Document {
        properties, blocks, ..
    }) = out.content
    else {
        panic!("not a document");
    };
    assert_eq!(
        crate::viewer::testing::block_texts(&blocks),
        [
            "h1:Résumé".to_string(),
            "Texte *gras* et _italique_, virement de -[montant de 5000 euros]+[montant de 9000 euros] constaté.".into(),
            "h2:Détails & annexes".into(),
            "table:[[\"Date\", \"Montant\"], [\"02/03\", \"9000\"]]".into(),
            "== comments".into(),
            "*Alice Martin : *À vérifier avec la banque".into(),
        ]
    );
    let prop = |k: &str| {
        properties
            .iter()
            .find(|(c, _)| c == k)
            .map(|(_, v)| v.as_str())
    };
    assert_eq!(prop("creator"), Some("Alice Martin"));
    assert_eq!(prop("lastModifiedBy"), Some("Bob Durand"));
    assert_eq!(prop("title"), Some("Rapport d'enquête"));
    assert_eq!(prop("created"), Some("2026-03-01 08:00:00"));
}

#[test]
fn a_workbook_with_a_hidden_sheet() {
    let out = view("sheet.xls", 0);
    assert_eq!(out.pages, 2);
    let Some(ViewerContent::Sheet {
        sheet_names, rows, ..
    }) = out.content
    else {
        panic!("not a sheet");
    };
    assert_eq!(sheet_names, ["Comptes", "Secret [hidden]"]);
    assert_eq!(rows[0], ["Nom", "Solde", "Actif"]);
    assert_eq!(rows[1][0], "Dupont & fils");
    assert_eq!(rows[1][1], "1250.5");
    assert_eq!(rows[3][0], "Total");
    let Some(ViewerContent::Sheet { rows, .. }) = view("sheet.xls", 1).content else {
        panic!("sheet 2");
    };
    assert_eq!(rows, [["caché"]]);
}

#[test]
fn slides_with_speaker_notes() {
    let out = view("slides.ppt", 0);
    assert_eq!(out.pages, 2);
    let Some(ViewerContent::Document { blocks, .. }) = out.content else {
        panic!("not a document");
    };
    assert_eq!(
        crate::viewer::testing::block_texts(&blocks),
        [
            "Plan de l'opération",
            "Point de rendez-vous",
            "Heure : 22h",
            "== notes",
            "Ne pas montrer au client"
        ]
    );
}

#[test]
fn excel_dates_and_numbers() {
    assert_eq!(excel_date(1.0, false).as_deref(), Some("1900-01-01"));
    assert_eq!(excel_date(61.0, false).as_deref(), Some("1900-03-01"));
    assert_eq!(
        excel_date(45000.5, false).as_deref(),
        Some("2023-03-15 12:00:00")
    );
    assert_eq!(excel_date(0.25, false).as_deref(), Some("06:00:00"));
    assert_eq!(excel_date(0.0, true).as_deref(), Some("00:00:00"));
    assert_eq!(excel_date(1.0, true).as_deref(), Some("1904-01-02"));
    assert!(is_date_format(14, None));
    assert!(is_date_format(164, Some("yyyy-mm-dd hh:mm")));
    assert!(!is_date_format(164, Some("0.00\"s\"")));
    assert!(!is_date_format(164, Some("General")));
    assert!(!is_date_format(164, Some("[Red]0.00E+00")));
    assert_eq!(general_number(0.1 + 0.2), "0.3");
    assert_eq!(general_number(42.0), "42");
    assert_eq!(rk(0x66), 25.0);
    assert_eq!(rk(0x2713), 25.0);
}

/// A date cell reads as a date, whatever the format it was saved in.
#[test]
fn date_cells_are_dates() {
    for name in ["dates.xls", "dates.xlsx", "dates.ods"] {
        let source = open(name);
        let out = crate::viewer::ViewerRegistry::with_defaults()
            .render(&source, name, &ViewOptions::default())
            .unwrap()
            .unwrap();
        let Some(ViewerContent::Sheet { rows, .. }) = out.content else {
            panic!("{name}: not a sheet");
        };
        println!("{name}: {rows:?}");
        assert_eq!(rows[0][0], "2026-03-15", "{name}");
        assert!(rows[0][1].starts_with("2026-03-15 14:30"), "{name}");
        assert_eq!(rows[0][2].replace(',', "."), "1250.5", "{name}");
    }
}

/// Damage never panics.
#[test]
fn damaged_documents_never_panic() {
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    for name in ["doc.doc", "sheet.xls", "slides.ppt"] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/office")
            .join(name);
        let original = std::fs::read(&path).unwrap();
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
                Arc::new(crate::viewer::testing::MemorySource::new(bytes));
            let _ = crate::viewer::ViewerRegistry::with_defaults().render(
                &source,
                name,
                &ViewOptions::default(),
            );
        }
    }
}

#[test]
#[ignore]
fn dump() {
    for (name, pages) in [("doc.doc", 1), ("sheet.xls", 2), ("slides.ppt", 2)] {
        for p in 0..pages {
            let out = view(name, p);
            println!("== {name} page {p}/{} {:?}", out.pages, out.notes);
            println!("{:#?}", out.content);
        }
    }
}

/// A Word 6 / Word 95 file: a short FIB, the text in 8 bits from `fcMin`.
fn word6_file(text: &[u8], flags: u16) -> Vec<u8> {
    let mut wd = vec![0u8; 0x200];
    wd[0..2].copy_from_slice(&0xA5DCu16.to_le_bytes());
    wd[2..4].copy_from_slice(&0x65u16.to_le_bytes());
    wd[6..8].copy_from_slice(&0x040Cu16.to_le_bytes()); // French
    wd[0x0A..0x0C].copy_from_slice(&flags.to_le_bytes());
    wd[0x18..0x1C].copy_from_slice(&0x200u32.to_le_bytes());
    wd[0x34..0x38].copy_from_slice(&(text.len() as u32).to_le_bytes());
    wd.extend_from_slice(text);
    crate::filesystem::ole::testing::build_cfb(&[("WordDocument", Some(&wd))])
}

#[test]
fn a_word_6_document_is_read() {
    let file = word6_file(b"Titre\rCaf\xe9 \x92 \x80\r", 0);
    let source: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(file));
    let out = OldOfficeViewer
        .render(&source, "a.doc", &ViewOptions::default())
        .unwrap()
        .unwrap();
    let Some(ViewerContent::Document { blocks, .. }) = out.content else {
        panic!()
    };
    let text: Vec<String> = blocks
        .iter()
        .filter_map(|b| match b {
            Block::Paragraph { runs } => Some(runs.iter().map(|r| r.text.as_str()).collect()),
            _ => None,
        })
        .collect();
    assert_eq!(text, ["Titre", "Café \u{2019} \u{20AC}"]);
    // Encrypted: said so; fast-saved (pieces): left to the strings.
    let source: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(
        word6_file(b"x\r", 0x0100),
    ));
    let out = OldOfficeViewer
        .render(&source, "a.doc", &ViewOptions::default())
        .unwrap()
        .unwrap();
    assert!(out.notes.contains(&ViewerNote::Encrypted));
    let source: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(
        word6_file(b"x\r", 0x0004),
    ));
    assert!(OldOfficeViewer
        .render(&source, "a.doc", &ViewOptions::default())
        .unwrap()
        .is_none());
}

/// `FORENSICS_PPT=<a .ppt>`: its persist chain and slide containers.
#[test]
#[ignore]
fn real_ppt_persist() {
    let Ok(path) = std::env::var("FORENSICS_PPT") else {
        return;
    };
    let src: Arc<dyn DataSource> = Arc::new(FileDataSource::open(Path::new(&path)).unwrap());
    let cfb = Cfb::open(src).unwrap();
    let data = cfb.read("/PowerPoint Document").unwrap();
    let persist = ppt_persist(&cfb, &data);
    println!(
        "persist: {:?}",
        persist.as_ref().map(|(m, d)| (m.len(), *d))
    );
    if let Some((m, _)) = &persist {
        let mut v: Vec<_> = m.iter().collect();
        v.sort();
        println!("map {v:?}");
    }
    fn tree(d: &[u8], depth: usize) {
        for r in ppt_records(d) {
            println!(
                "{}type {} inst {} ver {} len {}",
                "  ".repeat(depth),
                r.ty,
                r.inst,
                r.ver,
                r.body.len()
            );
            if r.ver == 0xF && depth < 8 {
                tree(r.body, depth + 1);
            }
        }
    }
    for r in ppt_records(&data).filter(|r| r.ty == 1006) {
        tree(r.body, 1);
    }
    for r in ppt_records(&data) {
        let mut texts = Vec::new();
        if r.ty == 1006 || r.ty == 1008 {
            ppt_texts(r.body, &mut 4, &mut texts, 0);
        }
        println!(
            "record type {} at {} len {} {:?}",
            r.ty,
            r.at,
            r.body.len(),
            texts.first()
        );
    }
}

/// A document saved with a password: the real document once a password of
/// the case opens it, said so; without one, only that it is encrypted.
#[test]
fn a_password_protected_document_opens_with_a_password_of_the_case() {
    let _guard = crate::crypto::document_passwords::test_guard();
    crate::crypto::document_passwords::set(Vec::new());
    let closed = view("encrypted/example_password.docx", 0);
    assert_eq!(closed.notes, vec![ViewerNote::Encrypted]);
    crate::crypto::document_passwords::set(vec!["Password1234_".into()]);
    let open = view("encrypted/example_password.docx", 0);
    crate::crypto::document_passwords::set(Vec::new());
    assert_eq!(open.notes.first(), Some(&ViewerNote::Decrypted));
    assert!(format!("{:?}", open.content).contains("Lorem ipsum"));
}

/// Word and Excel 97-2003 documents saved with a password (msoffcrypto-tool's
/// samples, RC4 CryptoAPI): shown decrypted with a password of the case, and
/// what the unencrypted copies show.
#[test]
fn binary_documents_saved_with_a_password_open_with_one_of_the_case() {
    let _guard = crate::crypto::document_passwords::test_guard();
    for (enc, plain) in [
        (
            "encrypted/rc4cryptoapi_password.doc",
            "encrypted/rc4cryptoapi_password_plain.doc",
        ),
        (
            "encrypted/rc4cryptoapi_password.xls",
            "encrypted/rc4cryptoapi_password_plain.xls",
        ),
    ] {
        crate::crypto::document_passwords::set(Vec::new());
        assert_eq!(view(enc, 0).notes, vec![ViewerNote::Encrypted], "{enc}");
        crate::crypto::document_passwords::set(vec!["Password1234_".into()]);
        let open = view(enc, 0);
        assert_eq!(open.notes.first(), Some(&ViewerNote::Decrypted), "{enc}");
        assert_eq!(
            format!("{:?}", open.content),
            format!("{:?}", view(plain, 0).content),
            "{enc}"
        );
    }
    crate::crypto::document_passwords::set(Vec::new());
}
