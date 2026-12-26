//! Windows crash dumps (`MEMORY.DMP`, `Minidump\*.dmp` of the kernel): a header of
//! one page (32-bit, `PAGEDUMP`) or two (64-bit, `PAGEDU64`), then the memory.
//! Layout: Microsoft's `DUMP_HEADER`/`DUMP_HEADER64` and the bitmap dump header
//! (checked on a real Windows 11 kernel dump).
//!
//! ```text
//! 64-bit header (8 KiB)                          bitmap dump header, at 0x2000
//! 0x000 'PAGE' 'DU64'                            0x00 'SDMP' | 'FDMP', 'DUMP'
//! 0x008 major (0xF free build) | 0x00c build     0x20 first page's offset in the file
//! 0x010 directory table base | 0x018 PFN db      0x28 pages present
//! 0x020 PsLoadedModuleList | 0x028 PsActiveProc  0x30 bits in the bitmap
//! 0x030 machine | 0x034 processors | 0x038 bugcheck  0x38 the bitmap (a bit a page frame)
//! 0x040 four bugcheck parameters (u64)
//! 0x080 KdDebuggerDataBlock
//! 0x088 PHYSICAL_MEMORY_DESCRIPTOR: runs u32, pages u64 at 0x90, runs at 0x98 (u64 base page, u64 pages)
//! 0xf98 dump type | 0xfa0 required space | 0xfa8 system time (FILETIME) | 0x1030 uptime (100 ns)
//! ```
//!
//! Dump types: 1 complete (the runs, the pages one after the other from 0x2000),
//! 5 complete bitmap and 6 kernel bitmap (the pages whose frame has a bit, in
//! order, from the first page's offset), the others (2 summary, 3 header, 4 triage)
//! only described.
//!
//! **Interrupted writing**: Windows keeps the progress of the write in the
//! header's free space ("Dumping physical memory to disk:  55%"). A dump with a
//! lower figure holds real memory for that share of its pages -- the file having
//! been sized for all of them -- and, after, what the disk held before. Said as
//! such, and the written part made available apart.

use std::sync::Arc;

use super::{filetime, read, u32le, u64le, Format, Image, Incomplete, Run, Value};
use crate::datasource::DataSource;

const PAGE: u64 = 4096;
/// A 64-bit header, then the memory of a complete dump.
const HEADER64: u64 = 0x2000;
/// A 32-bit header.
const HEADER32: u64 = 0x1000;
/// Runs a header holds (`PHYSICAL_MEMORY_DESCRIPTOR` has room for 42 of 16 bytes).
const MAX_RUNS64: u32 = 42;
const MAX_RUNS32: u32 = 85;
/// Bytes of bitmap read at most (a bit a 4 KiB page: 32 MiB is a terabyte of memory).
const MAX_BITMAP: u64 = 64 << 20;
/// Where, in a header, the progress text is looked for.
const PROGRESS: &str = "Dumping physical memory to disk:";

/// `DumpType`.
fn dump_type_name(t: u32) -> &'static str {
    match t {
        1 => "complete",
        2 => "summary",
        3 => "header",
        4 => "triage",
        5 => "complete (bitmap)",
        6 => "kernel (bitmap)",
        7 => "automatic",
        _ => "unknown",
    }
}

fn machine_name(m: u32) -> &'static str {
    match m {
        0x8664 => "AMD64",
        0x14c => "x86",
        0xaa64 => "ARM64",
        0x1c4 => "ARM",
        0x200 => "IA-64",
        _ => "unknown",
    }
}

/// `PAGEDU64` (`wide`) or `PAGEDUMP`.
pub fn open(source: &Arc<dyn DataSource>, wide: bool) -> Image {
    let mut image = Image::new(if wide {
        Format::WindowsCrash64
    } else {
        Format::WindowsCrash32
    });
    let file_len = source.len();
    let header_len = if wide { HEADER64 } else { HEADER32 };
    let head = read(source, 0, header_len);
    if (head.len() as u64) < header_len {
        image.warn("The file is shorter than the dump's header: only part of it is described.");
    }
    // 64-bit and 32-bit headers do not share offsets for the same fields.
    let word = |at: usize| -> Option<u64> {
        if wide {
            u64le(&head, at)
        } else {
            u32le(&head, at).map(u64::from)
        }
    };
    let (build_at, dtb_at, machine_at, bug_at) = if wide {
        (0x0c, 0x10, 0x30, 0x38)
    } else {
        (0x0c, 0x10, 0x20, 0x28)
    };
    if let Some(build) = u32le(&head, build_at) {
        image.fact("memoryBuild", "Windows build", Value::Number(build.into()));
    }
    if let Some(major) = u32le(&head, 0x08) {
        image.fact(
            "memoryBuildKind",
            "Build type",
            Value::Text(if major == 0xf { "free" } else { "checked" }.into()),
        );
    }
    if let Some(m) = u32le(&head, machine_at) {
        image.fact(
            "memoryArchitecture",
            "Architecture",
            Value::Text(machine_name(m).into()),
        );
    }
    if let Some(n) = u32le(&head, machine_at + 4) {
        image.fact("memoryProcessors", "Processors", Value::Number(n.into()));
    }
    if let Some(dtb) = word(dtb_at) {
        image.fact(
            "memoryDirectoryBase",
            "Directory table base",
            Value::Hex(dtb),
        );
    }
    let (loaded_at, active_at, kd_at) = if wide {
        (0x20, 0x28, 0x80)
    } else {
        (0x18, 0x1c, 0x60)
    };
    for (key, label, at) in [
        ("memoryLoadedModules", "PsLoadedModuleList", loaded_at),
        ("memoryActiveProcesses", "PsActiveProcessHead", active_at),
        ("memoryKdDebugger", "KdDebuggerDataBlock", kd_at),
    ] {
        if let Some(v) = word(at).filter(|v| *v != 0) {
            image.fact(key, label, Value::Hex(v));
        }
    }
    if let Some(code) = u32le(&head, bug_at) {
        image.fact("memoryBugcheck", "Bugcheck code", Value::Hex(code.into()));
        let params: Vec<String> = (0..4)
            .filter_map(|i| {
                let at = bug_at + if wide { 8 + 8 * i } else { 4 + 4 * i };
                word(at).map(|p| format!("{p:#x}"))
            })
            .collect();
        if !params.is_empty() {
            image.fact(
                "memoryBugcheckParameters",
                "Bugcheck parameters",
                Value::Text(params.join(", ")),
            );
        }
    }
    let (type_at, space_at, time_at, up_at) = if wide {
        (0xf98, 0xfa0, 0xfa8, Some(0x1030))
    } else {
        (0xf88, 0xf90, 0xfa0, None)
    };
    let dump_type = u32le(&head, type_at).unwrap_or(0);
    image.fact(
        "memoryDumpType",
        "Dump type",
        Value::Text(format!("{} ({dump_type})", dump_type_name(dump_type))),
    );
    // The space the dump needed, when the field is believable (a header whose free
    // space is not filled in reads as noise).
    let required = u64le(&head, space_at).filter(|r| *r < 1 << 50).unwrap_or(0);
    if let Some(t) = u64le(&head, time_at).and_then(filetime) {
        image.fact("memorySystemTime", "Dump time", Value::Time(t));
    }
    if let Some(up) = up_at.and_then(|at| u64le(&head, at)).filter(|u| *u > 0) {
        image.fact(
            "memoryUptime",
            "Uptime (seconds)",
            Value::Number(up / 10_000_000),
        );
    }
    let progress = progress_of(&head);

    let mut pages_expected = 0u64;
    let mut runs = match dump_type {
        1 => complete_runs(
            &mut image,
            &head,
            wide,
            header_len,
            file_len,
            &mut pages_expected,
        ),
        5 | 6 if wide => bitmap_runs(source, &mut image, file_len, &mut pages_expected),
        _ => {
            image.warn(format!(
                "A {} dump (type {dump_type}) is described, its memory is not read.",
                dump_type_name(dump_type)
            ));
            Vec::new()
        }
    };
    runs.sort_by_key(|r| r.address);
    image.runs = runs;

    let present: u64 = image.runs.iter().map(|r| r.len / PAGE).sum();
    image.fact("memoryPages", "Pages in the file", Value::Number(present));
    image.fact(
        "memoryCaptured",
        "Memory in the file",
        Value::Bytes(present * PAGE),
    );
    if !image.runs.is_empty() {
        image.fact("memoryRuns", "Runs", Value::Number(image.runs.len() as u64));
        image.fact("memoryTop", "Highest address", Value::Hex(image.top()));
    }
    if let Some(p) = progress {
        image.fact(
            "memoryProgress",
            "Writing progress",
            Value::Text(format!("{p} %")),
        );
    }

    // Not whole: what the header said it would hold and the file does not, and a
    // writing that stopped before its end.
    let missing = pages_expected.saturating_sub(present);
    let stopped = progress.filter(|p| *p < 100);
    let short = required > 0 && file_len < required;
    if missing > 0 || stopped.is_some() || short {
        let written_until = stopped.and_then(|p| written_until(&image.runs, p));
        let mut why = Vec::new();
        if let Some(p) = stopped {
            why.push(format!(
                "its header says the writing stopped at {p} % (its last progress update: the writing may have gone a little further); the pages after that share are what the disk held before, not memory, and the first {p} % are in \"Physical memory (written part).bin\""
            ));
        }
        if missing > 0 {
            why.push(format!(
                "{missing} pages the header lists are not in the file"
            ));
        }
        if short {
            why.push(format!(
                "the file ({file_len} bytes) is shorter than the {required} bytes the dump needed"
            ));
        }
        image.warn(format!("Incomplete dump: {}.", why.join("; ")));
        image.incomplete = Some(Incomplete {
            percent: stopped,
            missing_pages: missing,
            written_until,
        });
    }
    image
}

/// The progress the header kept, when it kept one.
fn progress_of(head: &[u8]) -> Option<u32> {
    let area = head.get(0x1000..)?;
    let at = area
        .windows(PROGRESS.len())
        .position(|w| w == PROGRESS.as_bytes())?;
    let digits: String = area[at + PROGRESS.len()..]
        .iter()
        .take(12)
        .take_while(|b| **b != b'%')
        .filter(|b| b.is_ascii_digit())
        .map(|b| char::from(*b))
        .collect();
    digits.parse().ok().filter(|p| *p <= 100)
}

/// The physical address after the last page that was written, when writing stopped
/// at `percent` of the pages (the pages are written in ascending order).
fn written_until(runs: &[Run], percent: u32) -> Option<u64> {
    let total: u64 = runs.iter().map(|r| r.len / PAGE).sum();
    let mut left = total * u64::from(percent) / 100;
    for r in runs {
        let pages = r.len / PAGE;
        if left <= pages {
            return Some(r.address + left * PAGE);
        }
        left -= pages;
    }
    runs.last().map(|r| r.address + r.len)
}

/// The runs of a complete dump: the header's list, the pages following the header.
fn complete_runs(
    image: &mut Image,
    head: &[u8],
    wide: bool,
    header_len: u64,
    file_len: u64,
    pages_expected: &mut u64,
) -> Vec<Run> {
    let (at, entry, max) = if wide {
        (0x88usize, 16usize, MAX_RUNS64)
    } else {
        (0x64usize, 8usize, MAX_RUNS32)
    };
    let Some(n) = u32le(head, at) else {
        return Vec::new();
    };
    if n == 0 || n > max {
        image.warn(format!("The header lists {n} memory runs: not believed."));
        return Vec::new();
    }
    let start = at + if wide { 16 } else { 8 };
    let mut runs = Vec::new();
    let mut offset = header_len;
    for i in 0..n as usize {
        let base = at_word(head, start + i * entry, wide);
        let pages = at_word(head, start + i * entry + entry / 2, wide);
        let (Some(base), Some(pages)) = (base, pages) else {
            image.warn("The list of memory runs is cut by the end of the header.");
            break;
        };
        let (Some(address), Some(len)) = (base.checked_mul(PAGE), pages.checked_mul(PAGE)) else {
            image.warn("A memory run does not fit in 64 bits: not believed.");
            break;
        };
        if address.checked_add(len).is_none() {
            break;
        }
        *pages_expected += pages;
        // What the file holds of this run.
        let held = file_len.saturating_sub(offset).min(len) / PAGE * PAGE;
        if held > 0 {
            runs.push(Run {
                address,
                len: held,
                offset,
            });
        }
        offset = offset.saturating_add(len);
    }
    runs
}

fn at_word(b: &[u8], at: usize, wide: bool) -> Option<u64> {
    if wide {
        u64le(b, at)
    } else {
        u32le(b, at).map(u64::from)
    }
}

/// The runs of a bitmap dump (types 5 and 6): the pages whose frame has a bit,
/// in order, from the first page's offset.
fn bitmap_runs(
    source: &Arc<dyn DataSource>,
    image: &mut Image,
    file_len: u64,
    pages_expected: &mut u64,
) -> Vec<Run> {
    // The bitmap's own header follows the dump header, outside what was read.
    let bitmap_head = read(source, HEADER64, 0x38);
    let h = &bitmap_head[..];
    if !(h.starts_with(b"SDMP") || h.starts_with(b"FDMP")) || h.get(4..8) != Some(b"DUMP") {
        image.warn("The bitmap header (SDMP/FDMP + DUMP) is not where it should be.");
        return Vec::new();
    }
    let (Some(first), Some(present), Some(bits)) = (u64le(h, 0x20), u64le(h, 0x28), u64le(h, 0x30))
    else {
        return Vec::new();
    };
    *pages_expected = present;
    image.fact(
        "memoryBitmapPages",
        "Frames in the bitmap",
        Value::Number(bits),
    );
    let bytes = bits.div_ceil(8);
    if bytes > MAX_BITMAP {
        image.warn(format!("A bitmap of {bytes} bytes is not believed."));
        return Vec::new();
    }
    let bitmap = read(source, HEADER64 + 0x38, bytes);
    if (bitmap.len() as u64) < bytes {
        image.warn("The file ends inside the bitmap of page frames.");
    }
    // Consecutive frames are consecutive pages of the file: one run is one stretch
    // of set bits, cut where the file ends.
    let mut runs: Vec<Run> = Vec::new();
    let mut rank = 0u64;
    let mut frame = 0u64;
    let limit = bits.min(bitmap.len() as u64 * 8);
    while frame < limit {
        let byte = bitmap[(frame / 8) as usize];
        if frame.is_multiple_of(8) && byte == 0 {
            frame += 8;
            continue;
        }
        if (byte >> (frame % 8)) & 1 == 0 {
            frame += 1;
            continue;
        }
        let start = frame;
        while frame < limit && (bitmap[(frame / 8) as usize] >> (frame % 8)) & 1 == 1 {
            frame += 1;
        }
        let pages = frame - start;
        let offset = first.saturating_add(rank * PAGE);
        // Only what the file holds, whole pages.
        let held = file_len.saturating_sub(offset).min(pages * PAGE) / PAGE * PAGE;
        if held > 0 {
            runs.push(Run {
                address: start * PAGE,
                len: held,
                offset,
            });
        }
        rank += pages;
    }
    runs
}
