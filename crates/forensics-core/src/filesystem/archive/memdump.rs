//! Memory images (`crate::memory`) as a container: a dump added as a file is a
//! volume, one found in a volume (a `MEMORY.DMP`, the `.dmp` of a crashed
//! program) is a file with elements once its content is included -- the same
//! way as any other archive, so the browser, the viewers, the hashes, the raw
//! search and the tags work on it unchanged.
//!
//! - a **crash dump** or a **LiME** image: `Physical memory.bin`, the whole physical
//!   address space (an offset is a physical address; what the file does not hold
//!   reads as zeros), `Dump header.txt`, and, for a dump whose writing stopped,
//!   `Physical memory (written part).bin`, the pages that are certainly memory;
//! - a **minidump**: `Dump information.txt`, `Modules.txt`, `Threads.txt` and a
//!   `Memory` folder with a file per range, named by its virtual address.

use std::sync::Arc;

use super::{ArchiveFs, Content, Item};
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::{FileSystem, FsCreated, FsInfo, FsProperty, TimeBasis};
use crate::memory::{self, Format, Image, PhysicalMemory, Run, Value};

/// Memory files listed at most for a minidump.
const MAX_RANGE_FILES: usize = 200_000;

/// The attribute of what an incomplete dump holds.
pub const INCOMPLETE: &str = "incomplete dump";

pub fn open(source: Arc<dyn DataSource>) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
    let Some(image) = memory::open(&source) else {
        return Ok(None);
    };
    Ok(Some(Box::new(build(&source, &image))))
}

/// A memory image the examiner said a file is, when it has no signature: the file
/// as the address space ([`crate::memory::raw::open_unknown`]) -- or what it is, when
/// it does have one.
pub fn open_as_memory(source: Arc<dyn DataSource>) -> Box<dyn FileSystem> {
    let image = memory::open(&source).unwrap_or_else(|| memory::raw::open_unknown(&source));
    Box::new(build(&source, &image))
}

fn text_item(name: &str, text: String) -> Item {
    let bytes = text.into_bytes();
    let size = bytes.len() as u64;
    let shown = name.to_string();
    Item::new(
        name.to_string(),
        false,
        size,
        Content::Lazy(Box::new(move || {
            Ok(Box::new(BytesSource::named(bytes.clone(), shown.clone())))
        })),
    )
}

fn physical_item(
    name: &str,
    source: &Arc<dyn DataSource>,
    runs: Vec<Run>,
    incomplete: bool,
) -> Item {
    let size = runs.last().map_or(0, |r| r.address + r.len);
    let stored: u64 = runs.iter().map(|r| r.len).sum();
    let (source, runs, shown) = (Arc::clone(source), Arc::new(runs), name.to_string());
    let mut item = Item::new(
        name.to_string(),
        false,
        size,
        Content::Lazy(Box::new(move || {
            Ok(Box::new(PhysicalMemory::new(
                Arc::clone(&source),
                runs.to_vec(),
                &shown,
            )))
        })),
    );
    item.stored_size = stored;
    if incomplete {
        item.attributes.push(INCOMPLETE);
    }
    item
}

/// What the image says of itself, a line a fact, then what is wrong with it.
fn header_text(image: &Image) -> String {
    let mut out = format!("{}\n\n", image.format.name());
    for f in &image.facts {
        out.push_str(&format!("{}: {}\n", f.label, f.value.text()));
    }
    if !image.warnings.is_empty() {
        out.push('\n');
        for w in &image.warnings {
            out.push_str(&format!("! {w}\n"));
        }
    }
    out
}

fn build(source: &Arc<dyn DataSource>, image: &Image) -> ArchiveFs {
    let incomplete = image.incomplete.is_some();
    let mut items = Vec::new();
    match &image.minidump {
        None => {
            if !image.runs.is_empty() {
                items.push(physical_item(
                    "Physical memory.bin",
                    source,
                    image.runs.clone(),
                    incomplete,
                ));
            }
            if let Some(written) = image.written_runs().filter(|r| !r.is_empty()) {
                items.push(physical_item(
                    "Physical memory (written part).bin",
                    source,
                    written,
                    false,
                ));
            }
            items.push(text_item("Dump header.txt", header_text(image)));
        }
        Some(dump) => {
            items.push(text_item("Dump information.txt", header_text(image)));
            let mut modules = String::from("Base\tSize\tLinked\tVersion\tName\tPDB\tPDB key\n");
            for m in &dump.modules {
                modules.push_str(&format!(
                    "{:#018x}\t{:#x}\t{}\t{}\t{}\t{}\t{}\n",
                    m.base,
                    m.size,
                    m.timestamp.as_deref().unwrap_or(""),
                    m.version.as_deref().unwrap_or(""),
                    m.name,
                    m.pdb.as_ref().map_or("", |p| p.name.as_str()),
                    m.pdb.as_ref().map(|p| p.key()).unwrap_or_default(),
                ));
            }
            items.push(text_item("Modules.txt", modules));
            let mut threads = String::from(
                "Id\tCreated\tStart address\tInstruction\tStack pointer\tSuspend\tPriority class\tPriority\tTEB\tStack\tStack size\n",
            );
            let hex = |v: Option<u64>| v.map(|v| format!("{v:#x}")).unwrap_or_default();
            for t in &dump.threads {
                threads.push_str(&format!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{:#x}\t{:#x}\t{:#x}\n",
                    t.id,
                    t.created.as_deref().unwrap_or(""),
                    hex(t.start_address),
                    hex(t.instruction),
                    hex(t.stack_pointer),
                    t.suspend_count,
                    t.priority_class,
                    t.priority as i32,
                    t.teb,
                    t.stack_start,
                    t.stack_size
                ));
            }
            items.push(text_item("Threads.txt", threads));
            if !dump.unloaded.is_empty() {
                let mut t = String::from("Base\tSize\tLinked\tName\n");
                for u in &dump.unloaded {
                    t.push_str(&format!(
                        "{:#018x}\t{:#x}\t{}\t{}\n",
                        u.base,
                        u.size,
                        u.timestamp.as_deref().unwrap_or(""),
                        u.name
                    ));
                }
                items.push(text_item("Unloaded modules.txt", t));
            }
            if !dump.handles.is_empty() {
                let mut t = String::from("Handle\tType\tAccess\tName\n");
                for h in &dump.handles {
                    t.push_str(&format!(
                        "{:#x}\t{}\t{:#x}\t{}\n",
                        h.handle, h.kind, h.access, h.name
                    ));
                }
                items.push(text_item("Handles.txt", t));
            }
            if !dump.regions.is_empty() {
                let mut t =
                    String::from("Base\tSize\tState\tType\tProtection\tExecutable private\n");
                for r in &dump.regions {
                    t.push_str(&format!(
                        "{:#018x}\t{:#x}\t{}\t{}\t{}\t{}\n",
                        r.base,
                        r.size,
                        r.state_name(),
                        r.kind_name(),
                        r.protect_name(),
                        if r.executable_private() { "yes" } else { "" }
                    ));
                }
                items.push(text_item("Memory regions.txt", t));
            }
            for r in dump.ranges.iter().take(MAX_RANGE_FILES) {
                let mut item = Item::new(
                    format!("Memory/{:#018x}.bin", r.address),
                    false,
                    r.len,
                    Content::Range(Arc::clone(source), r.offset, r.len),
                );
                if incomplete {
                    item.attributes.push(INCOMPLETE);
                }
                items.push(item);
            }
        }
    }
    ArchiveFs::new("mem", items).with_volume_info(info(source, image))
}

fn info(source: &Arc<dyn DataSource>, image: &Image) -> FsInfo {
    let mut properties: Vec<FsProperty> = image
        .facts
        .iter()
        .map(|f| match &f.value {
            Value::Text(t) => FsProperty::text(f.key, t.clone()),
            Value::Number(n) => FsProperty::number(f.key, *n),
            Value::Hex(n) => FsProperty::text(f.key, format!("{n:#x}")),
            Value::Bytes(n) => FsProperty::byte_count(f.key, *n),
            Value::Time(t) => FsProperty::timestamp(f.key, t.clone()),
            Value::Flag(b) => FsProperty::flag(f.key, *b),
        })
        .collect();
    properties.push(FsProperty::flag(
        "memoryIncomplete",
        image.incomplete.is_some(),
    ));
    if let Some(inc) = &image.incomplete {
        if let Some(p) = inc.percent {
            properties.push(FsProperty::number("memoryWrittenPercent", p.into()));
        }
        if let Some(until) = inc.written_until {
            properties.push(FsProperty::text(
                "memoryWrittenUntil",
                format!("{until:#x}"),
            ));
        }
        if inc.missing_pages > 0 {
            properties.push(FsProperty::number("memoryMissingPages", inc.missing_pages));
        }
    }
    // One row, whatever their number: the rows of a volume's properties are keyed by label.
    if !image.warnings.is_empty() {
        properties.push(FsProperty::text("memoryWarning", image.warnings.join(" ")));
    }
    let created = image
        .facts
        .iter()
        .find(|f| matches!(f.key, "memorySystemTime" | "minidumpTime"))
        .and_then(|f| match &f.value {
            Value::Time(t) => Some(FsCreated {
                timestamp: t.clone(),
                source: "dump header".to_string(),
                basis: TimeBasis::Utc,
            }),
            _ => None,
        });
    let size = match image.format {
        Format::Minidump => source.len(),
        _ => image.top().max(source.len()),
    };
    FsInfo {
        time_basis: TimeBasis::Utc,
        fs_type: image.format.name().to_string(),
        label: None,
        total_bytes: size,
        used_bytes: source.len(),
        free_bytes: 0,
        properties,
        created,
    }
}
