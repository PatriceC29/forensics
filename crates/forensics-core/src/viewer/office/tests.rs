//! Documents written by LibreOffice (`testdata/office/`, converted with
//! `soffice --headless --convert-to` from the hand-written flat ODF files
//! beside them): a report with tracked changes, a comment, bold/italic,
//! headings and a table; a workbook with a hidden sheet; two slides with
//! speaker notes -- each in its OOXML and OpenDocument form.

use std::path::Path;
use std::sync::Arc;

use super::*;
use crate::datasource::file_source::FileDataSource;

pub(super) fn view(name: &str, page: u32) -> ViewerOutput {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/office")
        .join(name);
    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
    let head = source.read_range(0..65536).unwrap();
    assert!(OfficeViewer.accepts(&head, name), "{name}");
    OfficeViewer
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

fn texts(blocks: &[Block]) -> Vec<String> {
    crate::viewer::testing::block_texts(blocks)
}

/// The same report from Word's and OpenDocument's format reads the same:
/// headings, formatting, the tracked deletion and insertion where they
/// were, the table, the comment with its author and date, the properties.
#[test]
fn a_report_with_tracked_changes_and_a_comment() {
    for (name, comment_date) in [
        ("doc.docx", "2026-03-01T10:00:00Z"),
        ("doc.odt", "2026-03-01T10:00:00"),
    ] {
        let out = view(name, 0);
        let Some(ViewerContent::Document {
            properties, blocks, ..
        }) = out.content
        else {
            panic!("{name}: not a document");
        };
        assert_eq!(
            texts(&blocks),
            [
                "h1:Résumé".to_string(),
                "Texte *gras* et _italique_, virement de -[montant de 5000 euros]+[montant de 9000 euros] constaté.".into(),
                "h2:Détails & annexes".into(),
                "table:[[\"Date\", \"Montant\"], [\"02/03\", \"9000\"]]".into(),
                "== comments".into(),
                format!("*Alice Martin ({comment_date}) : *À vérifier avec la banque"),
            ],
            "{name}"
        );
        let prop = |k: &str| {
            properties
                .iter()
                .find(|(c, _)| c == k)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(prop("creator"), Some("Alice Martin"), "{name}");
        assert_eq!(prop("lastModifiedBy"), Some("Bob Durand"), "{name}");
        assert_eq!(prop("title"), Some("Rapport d'enquête"), "{name}");
    }
}

/// A workbook: its sheets as pages, the hidden one said so, cells by row.
#[test]
fn a_workbook_with_a_hidden_sheet() {
    for name in ["sheet.xlsx", "sheet.ods"] {
        let out = view(name, 0);
        assert_eq!(out.pages, 2, "{name}");
        let Some(ViewerContent::Sheet {
            sheet_names, rows, ..
        }) = out.content
        else {
            panic!("{name}: not a sheet");
        };
        assert_eq!(sheet_names, ["Comptes", "Secret [hidden]"], "{name}");
        assert_eq!(rows[0], ["Nom", "Solde", "Actif"], "{name}");
        assert_eq!(rows[1][0], "Dupont & fils", "{name}");
        assert_eq!(rows[3][0], "Total", "{name}");
        let Some(ViewerContent::Sheet { rows, .. }) = view(name, 1).content else {
            panic!("{name}: sheet 2");
        };
        assert_eq!(rows, [["caché"]], "{name}");
    }
}

/// Slides as pages, with their speaker notes.
#[test]
fn slides_with_speaker_notes() {
    for name in ["slides.pptx", "slides.odp"] {
        let out = view(name, 0);
        assert_eq!(out.pages, 2, "{name}");
        let Some(ViewerContent::Document { blocks, .. }) = out.content else {
            panic!("{name}: not a document");
        };
        assert_eq!(
            texts(&blocks),
            [
                "Plan de l'opération",
                "Point de rendez-vous",
                "Heure : 22h",
                "== notes",
                "Ne pas montrer au client"
            ],
            "{name}"
        );
    }
}

/// A title placeholder (`<p:ph type="title"/>`, PowerPoint's) is the
/// slide's heading.
#[test]
fn a_slide_title_placeholder_is_a_heading() {
    let slide = xml::parse(
        br#"<p:sld xmlns:p="p" xmlns:a="a"><p:cSld><p:spTree><p:sp><p:nvSpPr><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr><p:txBody><a:p><a:r><a:rPr b="1"/><a:t>Titre</a:t></a:r></a:p></p:txBody></p:sp><p:sp><p:txBody><a:p><a:r><a:t>Corps</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#,
    )
    .unwrap();
    let mut blocks = Vec::new();
    drawing_blocks(&slide, &mut blocks);
    assert_eq!(texts(&blocks), ["h1:Titre", "Corps"]);
}

/// Damage never panics: truncated or flipped, an error, a refusal or a
/// partial rendering.
#[test]
fn damaged_documents_never_panic() {
    let mut seed = 0x2545_F491_4F6C_DD1Du64;
    for name in [
        "doc.docx",
        "sheet.xlsx",
        "slides.pptx",
        "doc.odt",
        "sheet.ods",
        "slides.odp",
    ] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/office")
            .join(name);
        let original = std::fs::read(&path).unwrap();
        for round in 0..40 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let mut bytes = original.clone();
            if round % 2 == 0 {
                bytes.truncate((seed % bytes.len() as u64) as usize);
            } else {
                for k in 0..6 {
                    let at = ((seed >> (k * 7)) % bytes.len() as u64) as usize;
                    bytes[at] ^= 0x5a;
                }
            }
            let dir = tempfile::tempdir().unwrap();
            let p = dir.path().join(name);
            std::fs::write(&p, &bytes).unwrap();
            let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&p).unwrap());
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
    for (n, p) in [
        ("doc.docx", 0),
        ("doc.odt", 0),
        ("sheet.xlsx", 0),
        ("sheet.xlsx", 1),
        ("sheet.ods", 0),
        ("sheet.ods", 1),
        ("slides.pptx", 0),
        ("slides.odp", 0),
        ("slides.pptx", 1),
    ] {
        let out = view(n, p);
        println!(
            "== {n} p{p}/{} {:?}\n{}",
            out.pages,
            out.notes,
            serde_json::to_string(&out.content).unwrap()
        );
    }
}
