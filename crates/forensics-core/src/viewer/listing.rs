//! An archive's contents (§12): every entry of a ZIP, 7z, RAR, TAR, CAB,
//! ISO... (and of a compressed file: its one member) listed with its size,
//! date and attributes -- read through the same archive readers as
//! browsing, by signature, whatever the name. Only the listing: nothing is
//! extracted, and the case isn't touched (browsing an archive's contents
//! stays "Inclure le contenu des archives"' job).

use std::sync::Arc;

use super::{ListingEntry, ViewOptions, ViewerContent, ViewerNote, ViewerOutput, ViewerProvider};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::archive;

/// Entries listed at most.
const MAX_ENTRIES: usize = 50_000;

pub struct ListingViewer;

impl ViewerProvider for ListingViewer {
    fn name(&self) -> &'static str {
        "listing"
    }

    fn accepts(&self, head: &[u8], _name: &str) -> bool {
        archive::sniff(head)
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        name: &str,
        _options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        let Some(fs) = archive::open(Arc::clone(source), Some(name))? else {
            return Ok(None);
        };
        // The archive's own basis, unless an entry says its own.
        let basis = fs
            .info()
            .map(|i| i.time_basis)
            .unwrap_or(crate::filesystem::TimeBasis::Local);
        let mut entries = Vec::new();
        let mut notes = Vec::new();
        let mut dirs = vec!["/".to_string()];
        while let Some(dir) = dirs.pop() {
            let Ok(list) = fs.read_dir(&dir) else {
                if !notes.contains(&ViewerNote::Partial) {
                    notes.push(ViewerNote::Partial);
                }
                continue;
            };
            for e in list {
                if e.name == "." || e.name == ".." {
                    continue;
                }
                if entries.len() >= MAX_ENTRIES {
                    notes.push(ViewerNote::Truncated);
                    dirs.clear();
                    break;
                }
                let path = format!("{}/{}", dir.trim_end_matches('/'), e.name);
                if e.is_dir {
                    dirs.push(path.clone());
                }
                entries.push(ListingEntry {
                    path,
                    is_dir: e.is_dir,
                    size: e.logical_size,
                    modified: e.modified,
                    time_basis: e.time_basis.unwrap_or(basis),
                    attributes: e.attributes,
                });
            }
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(Some(ViewerOutput::content(
            "listing",
            ViewerContent::Listing { entries },
            0,
            1,
            notes,
        )))
    }
}
