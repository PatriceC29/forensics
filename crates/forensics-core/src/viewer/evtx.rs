//! Windows event logs (`.evtx`, Vista and later) in the file viewer: the
//! events as a sheet, one page per group of chunks (a log is tens of
//! thousands of events), each with its time, id, level, provider, channel,
//! computer and the fields of its data. Read by `crate::evtx`, the parser
//! the "Windows Event Logs" artefact uses too.

use std::sync::Arc;

use super::{ViewOptions, ViewerContent, ViewerOutput, ViewerProvider};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::evtx::Evtx;

/// Chunks (64 KiB, a few hundred events) in a page.
const CHUNKS_PER_PAGE: usize = 8;
/// Characters of the data fields shown per event.
const MAX_DETAILS: usize = 600;

pub struct EvtxViewer;

impl ViewerProvider for EvtxViewer {
    fn name(&self) -> &'static str {
        "evtx"
    }

    fn accepts(&self, head: &[u8], _name: &str) -> bool {
        head.starts_with(b"ElfFile\0")
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        _name: &str,
        options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        let Ok(log) = Evtx::open(source.clone()) else {
            return Ok(None);
        };
        let pages = log.chunks.div_ceil(CHUNKS_PER_PAGE).max(1);
        let page = (options.page as usize).min(pages - 1);
        let range = page * CHUNKS_PER_PAGE..((page + 1) * CHUNKS_PER_PAGE).min(log.chunks);

        // A page is named by the record numbers its first and last chunks
        // give (two header reads a page, whatever the log's size).
        let names: Vec<String> = (0..pages)
            .map(|p| {
                let first = log.chunk_ids(p * CHUNKS_PER_PAGE);
                let last = log.chunk_ids(
                    ((p + 1) * CHUNKS_PER_PAGE)
                        .min(log.chunks)
                        .saturating_sub(1),
                );
                match (first, last) {
                    (Some((a, _)), Some((_, b))) => format!("{a}–{b}"),
                    _ => (p + 1).to_string(),
                }
            })
            .collect();

        let mut rows = vec![[
            "record", "time", "id", "level", "provider", "channel", "computer", "data",
        ]
        .map(String::from)
        .to_vec()];
        let skipped = log.records_in(range, &mut |record| {
            let ev = record.event();
            let mut details = ev
                .data
                .iter()
                .map(|(k, v)| {
                    if k.is_empty() {
                        v.clone()
                    } else {
                        format!("{k}={v}")
                    }
                })
                .collect::<Vec<_>>()
                .join(" ; ");
            if details.chars().count() > MAX_DETAILS {
                details = details.chars().take(MAX_DETAILS).collect::<String>() + "…";
            }
            rows.push(vec![
                record.record_id.to_string(),
                ev.time.or(record.written).unwrap_or_default(),
                ev.event_id.to_string(),
                ev.level.map(|l| l.to_string()).unwrap_or_default(),
                ev.provider,
                ev.channel,
                ev.computer,
                details,
            ]);
            true
        });
        if skipped > 0 {
            rows.push(vec![format!("… {skipped} damaged record(s) not read")]);
        }
        Ok(Some(ViewerOutput::content(
            "evtx",
            ViewerContent::Sheet {
                properties: Vec::new(),
                sheet_names: names,
                rows,
            },
            page as u32,
            pages as u32,
            Vec::new(),
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_is_a_sheet_of_its_events() {
        let src: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(
            crate::evtx::tests::log(),
        ));
        let out = EvtxViewer
            .render(&src, "Security.evtx", &ViewOptions::default())
            .unwrap()
            .unwrap();
        let ViewerContent::Sheet {
            rows, sheet_names, ..
        } = out.content.unwrap()
        else {
            panic!("not a sheet")
        };
        assert_eq!(sheet_names, ["77–77"]);
        assert_eq!(rows[0][0], "record");
        assert_eq!(rows[1][..3], ["77", "2023-11-14 22:13:20.1234567", "4624"]);
        assert!(rows[1][7].contains("TargetUserName=alice"));

        // A log with a header only: one empty page, no panic.
        let mut bare = crate::evtx::tests::log();
        bare.truncate(4096);
        let bare: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(bare));
        let out = EvtxViewer
            .render(&bare, "x.evtx", &ViewOptions::default())
            .unwrap()
            .unwrap();
        assert_eq!(out.pages, 1);
    }
}
