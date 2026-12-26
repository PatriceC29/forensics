//! ZIP-based Office documents (OOXML, OpenDocument): the parts that are
//! content, not structure.

use std::sync::Arc;

use super::{element, field};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::archive::{self, Content, Item};
use crate::filesystem::FileSystem;

/// What a part is, when it's embedded content: `(kind, label)`.
fn classify(path: &str) -> Option<&'static str> {
    let p = path.to_ascii_lowercase();
    let p = p.trim_start_matches('/');
    let under = |dirs: &[&str]| dirs.iter().any(|d| p.starts_with(d));
    if under(&[
        "word/media/",
        "xl/media/",
        "ppt/media/",
        "visio/media/",
        "pictures/",
    ]) {
        Some("picture")
    } else if under(&["word/embeddings/", "xl/embeddings/", "ppt/embeddings/"]) {
        Some("embedded object")
    } else if under(&["word/activex/", "xl/activex/", "ppt/activex/"]) {
        Some("ActiveX control")
    } else if p.starts_with("docprops/thumbnail") || p.starts_with("thumbnails/") {
        Some("document thumbnail")
    } else if under(&["objectreplacements/"]) {
        Some("object preview")
    } else if p.ends_with("vbaproject.bin") || p.ends_with("vbadata.xml") {
        Some("macros")
    } else {
        None
    }
}

fn document_kind(fs: &dyn FileSystem) -> Option<&'static str> {
    if fs.open_file("/word/document.xml").is_ok() {
        Some("Word document (OOXML)")
    } else if fs.open_file("/xl/workbook.xml").is_ok() {
        Some("Excel workbook (OOXML)")
    } else if fs.open_file("/ppt/presentation.xml").is_ok() {
        Some("PowerPoint presentation (OOXML)")
    } else if fs.open_file("/visio/document.xml").is_ok() {
        Some("Visio drawing (OOXML)")
    } else if let Ok(m) = fs.open_file("/mimetype") {
        let head = m.read_range(0..80).unwrap_or_default();
        head.starts_with(b"application/vnd.oasis.opendocument")
            .then_some("OpenDocument file")
    } else {
        None
    }
}

pub(super) fn items(
    source: Arc<dyn DataSource>,
    name: Option<&str>,
) -> Result<Vec<Item>, ForensicsError> {
    let Some(fs) = archive::open(source, name)? else {
        return Ok(Vec::new());
    };
    let Some(kind) = document_kind(fs.as_ref()) else {
        return Ok(Vec::new());
    };
    let fs: Arc<dyn FileSystem> = Arc::from(fs);
    let mut out = Vec::new();
    let mut stack = vec!["/".to_string()];
    while let Some(dir) = stack.pop() {
        for e in fs.read_dir(&dir).unwrap_or_default() {
            let path = if dir == "/" {
                format!("/{}", e.name)
            } else {
                format!("{dir}/{}", e.name)
            };
            if e.is_dir {
                stack.push(path);
                continue;
            }
            let Some(label) = classify(&path) else {
                continue;
            };
            let part = path.trim_start_matches('/').to_string();
            let mut metadata = vec![
                field("Embedded in", kind),
                field("Kind", label),
                field("Part", part.clone()),
            ];
            if let Some(m) = &e.modified {
                metadata.push(field("Part modified", m.clone()));
            }
            let (open_fs, open_path) = (Arc::clone(&fs), path.clone());
            let mut item = element(
                part,
                e.logical_size,
                Content::Lazy(Box::new(move || open_fs.open_file(&open_path))),
                metadata,
            );
            item.modified = e.modified.clone();
            out.push(item);
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}
