//! Helpers for the viewers' tests.

use super::Block;

pub(crate) use crate::datasource::memory::BytesSource as MemorySource;

/// Blocks as one line each (`*bold*`, `_italic_`, `-[deleted]`,
/// `+[inserted]`, `h1:` headings), for comparing documents.
pub(crate) fn block_texts(blocks: &[Block]) -> Vec<String> {
    blocks
        .iter()
        .map(|b| match b {
            Block::Heading { level, runs } => {
                format!("h{level}:{}", super::office::runs_text(runs))
            }
            Block::Paragraph { runs } => runs
                .iter()
                .map(|r| {
                    let mut t = r.text.clone();
                    if r.bold {
                        t = format!("*{t}*");
                    }
                    if r.italic {
                        t = format!("_{t}_");
                    }
                    if r.deleted {
                        t = format!("-[{t}]");
                    }
                    if r.inserted {
                        t = format!("+[{t}]");
                    }
                    t
                })
                .collect(),
            Block::Table { rows } => format!("table:{rows:?}"),
            Block::Section { title } => format!("== {title}"),
            Block::PageBreak => "---".into(),
        })
        .filter(|t| !t.is_empty())
        .collect()
}
