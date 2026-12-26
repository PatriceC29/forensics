//! LiME (Linux Memory Extractor) images -- `EMiL`: what `insmod lime.ko` and AVML
//! write. A sequence of *segments*, each a header of 32 bytes then the memory
//! of one physical range:
//!
//! ```text
//! magic 'EMiL' (u32) | version (u32) | first physical address (u64) |
//! last physical address, inclusive (u64) | reserved (8) | the bytes
//! ```
//!
//! A file cut short (the acquisition stopped, the disk filled) keeps the segments
//! that are in it and the part of the last one that is.

use std::sync::Arc;

use super::{read, u32le, u64le, Format, Image, Incomplete, Run, Value};
use crate::datasource::DataSource;

const HEADER: u64 = 32;
/// Segments read at most.
const MAX_SEGMENTS: usize = 1_000_000;

pub fn open(source: &Arc<dyn DataSource>) -> Image {
    let mut image = Image::new(Format::Lime);
    let len = source.len();
    let mut offset = 0u64;
    let mut cut = false;
    let mut declared = 0u64;
    let mut version = None;
    while offset + HEADER <= len && image.runs.len() < MAX_SEGMENTS {
        let h = read(source, offset, HEADER);
        if u32le(&h, 0) != Some(0x4c69_4d45) {
            image.warn(format!("A segment header is not where it should be (offset {offset:#x}): the rest is not read."));
            cut = true;
            break;
        }
        version = version.or(u32le(&h, 4));
        let (Some(first), Some(last)) = (u64le(&h, 8), u64le(&h, 16)) else {
            break;
        };
        // Its end (exclusive) must be an address too: `last` = 2^64-1 is not.
        let Some(size) = last
            .checked_sub(first)
            .and_then(|d| d.checked_add(1))
            .filter(|&n| first.checked_add(n).is_some())
        else {
            image.warn("A segment ends before it starts: the rest is not read.");
            cut = true;
            break;
        };
        let data = offset + HEADER;
        declared = declared.saturating_add(size);
        let held = len.saturating_sub(data).min(size);
        if held > 0 {
            image.runs.push(Run {
                address: first,
                len: held,
                offset: data,
            });
        }
        if held < size {
            cut = true;
            break;
        }
        offset = data + size;
    }
    image.runs.sort_by_key(|r| r.address);
    if let Some(v) = version {
        image.fact("memoryLimeVersion", "LiME version", Value::Number(v.into()));
    }
    image.fact(
        "memoryRuns",
        "Segments",
        Value::Number(image.runs.len() as u64),
    );
    image.fact(
        "memoryCaptured",
        "Memory in the file",
        Value::Bytes(image.captured()),
    );
    if !image.runs.is_empty() {
        image.fact("memoryTop", "Highest address", Value::Hex(image.top()));
    }
    if cut {
        let missing = declared.saturating_sub(image.captured()) / 4096;
        image.warn("Incomplete image: the file ends inside a segment (or a header is damaged).");
        image.incomplete = Some(Incomplete {
            percent: None,
            missing_pages: missing,
            written_until: None,
        });
    }
    image
}
