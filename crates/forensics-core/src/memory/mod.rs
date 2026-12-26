//! Images of a computer's memory: what a crash, an acquisition tool or a virtual
//! machine's snapshot leaves, read as the **physical address space** (or, for a
//! process's minidump, as its virtual ranges) so that everything the application
//! does to a disk's bytes -- the hexadecimal view, the raw search, the signatures,
//! the hashes -- works on memory too.
//!
//! - **Windows crash dumps** (`MEMORY.DMP`, `PAGEDU64` / `PAGEDUMP`): the complete
//!   dump (the runs the header lists), the kernel and the complete *bitmap* dumps
//!   (a bitmap of the page frames, then the pages in order);
//! - **Windows minidumps** (`MDMP`: the dumps of a crashed program, Chrome's
//!   Crashpad reports, the kernel's own small dumps): the streams -- system, modules,
//!   threads, exception -- and the memory ranges;
//! - **LiME** (`EMiL`: what Linux acquisitions write): the segments.
//!
//! **A dump can be incomplete** -- the machine stopped while the file was written,
//! the disk was full, the file was cut by a copy -- and one is evidence all the
//! same. It is recognised and said (`Image::incomplete`): the progress the header
//! kept ("Dumping physical memory to disk: 55 %"), the pages the file does not
//! hold, and, for a dump whose writing stopped, the part that was written, the
//! rest being what the disk held before (stale data, not memory).
//!
//! The bytes are untrusted: every count read from a header is bounded, nothing is
//! sized by it, a damaged header gives a warning and what could be read.

pub mod carve;
pub mod kernel;
pub mod lime;
pub mod mft;
pub mod minidump;
pub mod network;
pub mod processes;
pub mod raw;
pub mod scan;
pub mod tables;
pub mod vm;
pub mod windows;

#[cfg(test)]
mod tests;

use std::sync::Arc;

use crate::datasource::{BackendKind, DataSource, SourceMetadata};

/// What is recognised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// `PAGEDU64`.
    WindowsCrash64,
    /// `PAGEDUMP`.
    WindowsCrash32,
    /// `MDMP`.
    Minidump,
    /// `EMiL`.
    Lime,
    /// No header: a Windows x64 machine's memory, the file being the address space.
    RawWindows,
    /// No header, no system told: a memory the examiner said is one.
    RawUnknown,
}

impl Format {
    /// The words a person says.
    pub fn name(self) -> &'static str {
        match self {
            Format::WindowsCrash64 => "Windows crash dump (64-bit)",
            Format::WindowsCrash32 => "Windows crash dump (32-bit)",
            Format::Minidump => "Windows minidump",
            Format::Lime => "LiME",
            Format::RawWindows => "Raw physical memory (Windows x64)",
            Format::RawUnknown => "Raw physical memory",
        }
    }
}

/// A fact the image says of itself, in its own order.
#[derive(Debug, Clone, PartialEq)]
pub struct Fact {
    /// What the interface translates.
    pub key: &'static str,
    /// What a text export says.
    pub label: &'static str,
    pub value: Value,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Text(String),
    Number(u64),
    /// An address or a code, shown in hexadecimal.
    Hex(u64),
    /// A size in bytes.
    Bytes(u64),
    /// A date, UTC.
    Time(String),
    Flag(bool),
}

impl Value {
    /// The value as a line of text.
    pub fn text(&self) -> String {
        match self {
            Value::Text(t) | Value::Time(t) => t.clone(),
            Value::Number(n) => n.to_string(),
            Value::Hex(n) => format!("{n:#x}"),
            Value::Bytes(n) => format!("{n} bytes"),
            Value::Flag(b) => if *b { "yes" } else { "no" }.to_string(),
        }
    }
}

/// A stretch of physical memory the file holds: `len` bytes at physical
/// `address`, stored at `offset` of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    pub address: u64,
    pub len: u64,
    pub offset: u64,
}

/// Why a dump is not whole.
#[derive(Debug, Clone, PartialEq)]
pub struct Incomplete {
    /// The progress its header kept, when it kept one (writing stopped there).
    pub percent: Option<u32>,
    /// Pages the header says exist and the file does not hold.
    pub missing_pages: u64,
    /// When writing stopped, the physical address up to which the pages are
    /// certainly memory: the share the header's last progress update gives (the
    /// writing went a little beyond it -- 55 % said, about 58 % written, on a real
    /// dump); what follows is, in the end, what the disk held before.
    pub written_until: Option<u64>,
}

/// A memory image, described.
#[derive(Debug, Clone)]
pub struct Image {
    pub format: Format,
    pub facts: Vec<Fact>,
    pub warnings: Vec<String>,
    /// The physical memory, by address, ascending and apart.
    pub runs: Vec<Run>,
    pub incomplete: Option<Incomplete>,
    /// A minidump's own streams and ranges.
    pub minidump: Option<minidump::Dump>,
}

impl Image {
    pub(crate) fn new(format: Format) -> Self {
        Self {
            format,
            facts: Vec::new(),
            warnings: Vec::new(),
            runs: Vec::new(),
            incomplete: None,
            minidump: None,
        }
    }

    pub(crate) fn fact(&mut self, key: &'static str, label: &'static str, value: Value) {
        self.facts.push(Fact { key, label, value });
    }

    pub(crate) fn warn(&mut self, text: impl Into<String>) {
        let text = text.into();
        if !self.warnings.contains(&text) {
            self.warnings.push(text);
        }
    }

    /// The highest physical address plus one: the length of the address space.
    pub fn top(&self) -> u64 {
        self.runs
            .iter()
            .map(|r| r.address.saturating_add(r.len))
            .max()
            .unwrap_or(0)
    }

    /// Bytes of memory the file holds.
    pub fn captured(&self) -> u64 {
        self.runs.iter().map(|r| r.len).sum()
    }

    /// The same image limited to the part that was written, for a dump whose
    /// writing stopped.
    pub fn written_runs(&self) -> Option<Vec<Run>> {
        let until = self.incomplete.as_ref()?.written_until?;
        Some(
            self.runs
                .iter()
                .filter(|r| r.address < until)
                .map(|r| Run {
                    len: r.len.min(until - r.address),
                    ..*r
                })
                .collect(),
        )
    }
}

/// Bytes read from the start of a file to tell what it is.
pub const SNIFF_LEN: usize = 16;

/// Whether `head` (a file's first bytes) is the signature of a memory image
/// this reads.
pub fn sniff(head: &[u8]) -> bool {
    head.starts_with(b"PAGEDU64")
        || head.starts_with(b"PAGEDUMP")
        || head.starts_with(b"MDMP")
        || head.starts_with(b"EMiL")
}

/// Reads `source` as a memory image, `None` when its signature is none of the
/// known ones. A damaged header still gives an image: what could be read, and
/// the warnings.
pub fn open(source: &Arc<dyn DataSource>) -> Option<Image> {
    let head = source.read_range(0..SNIFF_LEN as u64).ok()?;
    if head.starts_with(b"PAGEDU64") {
        Some(windows::open(source, true))
    } else if head.starts_with(b"PAGEDUMP") {
        Some(windows::open(source, false))
    } else if head.starts_with(b"MDMP") {
        Some(minidump::open(source))
    } else if head.starts_with(b"EMiL") {
        Some(lime::open(source))
    } else {
        // No signature: a raw image is told by the processor start block.
        raw::open(source)
    }
}

/// `len` bytes at `offset`, or what the source has when it is shorter.
pub(crate) fn read(source: &Arc<dyn DataSource>, offset: u64, len: u64) -> Vec<u8> {
    source
        .read_range(offset..offset.saturating_add(len))
        .unwrap_or_default()
}

pub(crate) fn u16le(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

pub(crate) fn u32le(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

pub(crate) fn u64le(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// A Windows `FILETIME` (100 ns since 1601) as `YYYY-MM-DD HH:MM:SS`, UTC.
pub(crate) fn filetime(value: u64) -> Option<String> {
    if value == 0 {
        return None;
    }
    let seconds = i64::try_from(value / 10_000_000).ok()? - 11_644_473_600;
    crate::util::unix_seconds_text(seconds)
}

/// The physical address space of an image: `runs` of `source`, a hole -- zeros,
/// never read from the file -- wherever no run is. Its length is the top
/// address, so an offset *is* a physical address.
pub struct PhysicalMemory {
    source: Arc<dyn DataSource>,
    runs: Vec<Run>,
    metadata: SourceMetadata,
}

impl PhysicalMemory {
    /// `runs` must be ascending by address and apart (every reader makes them so).
    pub fn new(source: Arc<dyn DataSource>, runs: Vec<Run>, name: &str) -> Self {
        let size = runs.last().map_or(0, |r| r.address + r.len);
        let metadata = SourceMetadata {
            display_name: name.to_string(),
            backend_kind: BackendKind::FsFile,
            origin_path: None,
            size,
            created: None,
            modified: None,
            accessed: None,
            readonly_verified: source.metadata().readonly_verified,
            platform_attributes: Default::default(),
        };
        Self {
            source,
            runs,
            metadata,
        }
    }
}

impl DataSource for PhysicalMemory {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let size = self.metadata.size;
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(size - offset) as usize;
        let mut filled = 0usize;
        // The first run that ends after the position (binary search: a dump has
        // hundreds of thousands of runs and a hash reads it all, a block at a time).
        let mut i = self.runs.partition_point(|r| r.address + r.len <= offset);
        while filled < want {
            let pos = offset + filled as u64;
            let Some(run) = self.runs.get(i) else {
                buf[filled..want].fill(0);
                filled = want;
                break;
            };
            if pos < run.address {
                // A hole up to the run (or what is asked, if less).
                let n = ((run.address - pos) as usize).min(want - filled);
                buf[filled..filled + n].fill(0);
                filled += n;
                continue;
            }
            let within = pos - run.address;
            let n = ((run.len - within) as usize).min(want - filled);
            let got = self
                .source
                .read_at(run.offset + within, &mut buf[filled..filled + n])?;
            if got == 0 {
                // The file ends short of what its header says: zeros, not an error.
                buf[filled..filled + n].fill(0);
                filled += n;
            } else {
                filled += got;
            }
            if filled as u64 + offset >= run.address + run.len {
                i += 1;
            }
        }
        Ok(filled)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }
}
