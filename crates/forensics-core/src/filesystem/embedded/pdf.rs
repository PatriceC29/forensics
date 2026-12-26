//! A PDF's pictures, page thumbnails and attached files (the parts are
//! produced by the PDF engine, `viewer::images::pdf`, which alone reads the
//! file structure).

use std::sync::Arc;

use super::{element, field};
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;
use crate::filesystem::archive::{Content, Item};

/// A PDF read at most.
const MAX_PDF: u64 = 512 << 20;

pub(super) fn sniff(head: &[u8]) -> bool {
    head.windows(5).take(1024).any(|w| w == b"%PDF-")
}

pub(super) fn items(source: Arc<dyn DataSource>, _name: Option<&str>) -> Vec<Item> {
    let Ok(data) = source.read_range(0..source.len().min(MAX_PDF)) else {
        return Vec::new();
    };
    // The engine reads from the header: a PDF may start with some junk.
    let start = data
        .windows(5)
        .take(1024)
        .position(|w| w == b"%PDF-")
        .unwrap_or(0);
    let parts = std::panic::catch_unwind(|| crate::viewer::images::pdf_parts(&data[start..]));
    let Ok(parts) = parts else {
        return Vec::new();
    };
    parts
        .into_iter()
        .map(|p| {
            let len = p.data.len() as u64;
            let source: Arc<dyn DataSource> = Arc::new(BytesSource::new(p.data));
            let mut metadata = Vec::new();
            for (k, v) in p.meta {
                metadata.push(field(&k, v));
            }
            // The lead lines first, whichever order the engine gave them.
            let lead = ["Embedded in", "Kind", "Found in"];
            metadata.sort_by_key(|f| {
                lead.iter()
                    .position(|l| *l == f.label)
                    .unwrap_or(lead.len())
            });
            if !metadata.iter().any(|f| f.label == "Embedded in") {
                metadata.insert(0, field("Embedded in", "PDF document"));
            }
            element(p.path, len, Content::Range(source, 0, len), metadata)
        })
        .collect()
}
