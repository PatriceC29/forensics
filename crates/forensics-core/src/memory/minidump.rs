//! Windows minidumps (`MDMP`): what a program leaves when it crashes
//! (`%LOCALAPPDATA%\CrashDumps`, WER, Chrome's Crashpad `reports`) and what the
//! kernel keeps in `C:\Windows\Minidump`. A header and a directory of *streams*
//! (system, modules, threads, exception, the memory ranges) -- Microsoft's
//! `MINIDUMP_*` structures.
//!
//! ```text
//! header (32): 'MDMP', version, streams, directory RVA, checksum, time (Unix), flags (u64)
//! directory entry (12): stream type, size, RVA
//! types read: 3 threads, 4 modules (with the PDB's CodeView record), 5 memory
//!             ranges, 6 exception, 7 system, 9 memory ranges (64-bit sizes),
//!             10/11 comments, 12 handles, 14 unloaded modules, 15 miscellaneous
//!             (the process), 16 memory protections, 17 thread times
//! ```
//!
//! A minidump addresses *virtual* memory: its ranges are listed by the address
//! they had in the process, never as physical memory. A dump cut short -- the
//! process died while it was written -- gives the streams and ranges that are
//! entirely in the file, the others counted.

use std::sync::Arc;

use super::{filetime, read, u16le, u32le, u64le, Format, Image, Value};
use crate::datasource::DataSource;
use crate::util::unix_seconds_text;

/// Streams read at most.
const MAX_STREAMS: u32 = 4096;
/// Entries read at most of one list (modules, threads, ranges).
const MAX_ENTRIES: u64 = 1_000_000;
/// Bytes read of one stream at most.
const MAX_STREAM: u64 = 64 << 20;

const THREAD_LIST: u32 = 3;
const MODULE_LIST: u32 = 4;
const MEMORY_LIST: u32 = 5;
const EXCEPTION: u32 = 6;
const SYSTEM_INFO: u32 = 7;
const MEMORY64_LIST: u32 = 9;
const COMMENT_A: u32 = 10;
const COMMENT_W: u32 = 11;
const HANDLE_DATA: u32 = 12;
const UNLOADED_MODULES: u32 = 14;
const MISC_INFO: u32 = 15;
const MEMORY_INFO_LIST: u32 = 16;
const THREAD_INFO_LIST: u32 = 17;

#[derive(Debug, Clone, PartialEq)]
pub struct Module {
    pub base: u64,
    pub size: u32,
    /// The image's own link time (Unix seconds as text).
    pub timestamp: Option<String>,
    pub name: String,
    pub version: Option<String>,
    /// The CodeView record's PDB: its name, the GUID and the age that find it on a
    /// symbol server (`<GUID without dashes><age in hex>`).
    pub pdb: Option<Pdb>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Pdb {
    pub name: String,
    pub guid: String,
    pub age: u32,
}

impl Pdb {
    /// The symbol server's key: the GUID's hexadecimal digits, then the age.
    pub fn key(&self) -> String {
        format!("{}{:X}", self.guid.replace('-', ""), self.age)
    }
}

/// A module the process had unloaded.
#[derive(Debug, Clone, PartialEq)]
pub struct Unloaded {
    pub base: u64,
    pub size: u32,
    pub timestamp: Option<String>,
    pub name: String,
}

/// An open handle.
#[derive(Debug, Clone, PartialEq)]
pub struct Handle {
    pub handle: u64,
    pub kind: String,
    pub name: String,
    pub access: u32,
}

/// A region of the process's address space and what protects it
/// (`MINIDUMP_MEMORY_INFO`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    pub base: u64,
    pub size: u64,
    pub state: u32,
    pub protect: u32,
    pub kind: u32,
}

impl Region {
    /// Committed memory that is private to the process and executable: what
    /// malware injects its code into (and what a JIT legitimately makes).
    pub fn executable_private(&self) -> bool {
        self.state == 0x1000 && self.kind == 0x2_0000 && self.protect & 0xf0 != 0
    }

    pub fn state_name(&self) -> &'static str {
        match self.state {
            0x1000 => "commit",
            0x2000 => "reserve",
            0x1_0000 => "free",
            _ => "?",
        }
    }

    pub fn kind_name(&self) -> &'static str {
        match self.kind {
            0x100_0000 => "image",
            0x4_0000 => "mapped",
            0x2_0000 => "private",
            _ => "",
        }
    }

    /// The protection as `PAGE_*` says it (guard and no-cache modifiers dropped).
    pub fn protect_name(&self) -> &'static str {
        match self.protect & 0xff {
            0x01 => "no access",
            0x02 => "r",
            0x04 => "rw",
            0x08 => "rw (copy on write)",
            0x10 => "x",
            0x20 => "rx",
            0x40 => "rwx",
            0x80 => "rwx (copy on write)",
            _ => "",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Thread {
    pub id: u32,
    pub suspend_count: u32,
    pub priority_class: u32,
    pub priority: u32,
    pub teb: u64,
    pub stack_start: u64,
    pub stack_size: u32,
    /// The instruction and stack pointers of the thread's context.
    pub instruction: Option<u64>,
    pub stack_pointer: Option<u64>,
    /// From the thread-info stream, when the dump has one.
    pub created: Option<String>,
    pub start_address: Option<u64>,
}

/// A range of the process's virtual memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    pub address: u64,
    pub len: u64,
    /// Where its bytes are in the file.
    pub offset: u64,
}

/// What the streams say, in the order the list shows.
#[derive(Debug, Clone, Default)]
pub struct Dump {
    pub modules: Vec<Module>,
    pub threads: Vec<Thread>,
    pub ranges: Vec<Range>,
    /// Ranges the streams list and the file does not hold (cut by the end).
    pub missing_ranges: u64,
    pub unloaded: Vec<Unloaded>,
    pub handles: Vec<Handle>,
    pub regions: Vec<Region>,
    pub comments: Vec<String>,
}

fn utf16_string(source: &Arc<dyn DataSource>, rva: u32) -> Option<String> {
    // A MINIDUMP_STRING: the length in bytes, then UTF-16LE.
    let len = u32le(&read(source, rva.into(), 4), 0)?;
    if len == 0 || len > 1 << 16 {
        return None;
    }
    let bytes = read(source, u64::from(rva) + 4, len.into());
    if bytes.len() < len as usize {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

fn architecture(a: u16) -> &'static str {
    match a {
        0 => "x86",
        5 => "ARM",
        6 => "IA-64",
        9 => "AMD64",
        12 => "ARM64",
        _ => "unknown",
    }
}

fn product_type(t: u8) -> &'static str {
    match t {
        1 => "workstation",
        2 => "domain controller",
        3 => "server",
        _ => "unknown",
    }
}

pub fn open(source: &Arc<dyn DataSource>) -> Image {
    let mut image = Image::new(Format::Minidump);
    let len = source.len();
    let head = read(source, 0, 32);
    if head.len() < 32 {
        image.warn("The file is shorter than a minidump's header.");
        return image;
    }
    if let Some(version) = u32le(&head, 4) {
        image.fact(
            "minidumpVersion",
            "Format version",
            Value::Text(format!("{:#x}", version & 0xffff)),
        );
    }
    if let Some(t) = u32le(&head, 20).filter(|t| *t > 0) {
        if let Some(text) = unix_seconds_text(i64::from(t)) {
            image.fact("minidumpTime", "Dump time", Value::Time(text));
        }
    }
    if let Some(flags) = u64le(&head, 24) {
        image.fact("minidumpFlags", "Dump type flags", Value::Hex(flags));
    }
    let streams = u32le(&head, 8).unwrap_or(0).min(MAX_STREAMS);
    let directory = u64::from(u32le(&head, 12).unwrap_or(0));
    let table = read(source, directory, u64::from(streams) * 12);
    if (table.len() as u64) < u64::from(streams) * 12 {
        image.warn("The stream directory is cut by the end of the file.");
    }
    let mut dump = Dump::default();
    let mut unread = 0u32;
    let mut bodies: Vec<(u32, Vec<u8>)> = Vec::new();
    for entry in table.chunks_exact(12) {
        let (kind, size, rva) = (
            u32le(entry, 0).unwrap_or(0),
            u32le(entry, 4).unwrap_or(0),
            u32le(entry, 8).unwrap_or(0),
        );
        if !matches!(
            kind,
            THREAD_LIST
                | MODULE_LIST
                | MEMORY_LIST
                | EXCEPTION
                | SYSTEM_INFO
                | MEMORY64_LIST
                | MISC_INFO
                | COMMENT_A
                | COMMENT_W
                | HANDLE_DATA
                | UNLOADED_MODULES
                | MEMORY_INFO_LIST
                | THREAD_INFO_LIST
        ) {
            continue;
        }
        if u64::from(rva) + u64::from(size) > len {
            unread += 1;
            continue;
        }
        // One stream of each type (a dump has one): a directory repeating a
        // type thousands of times does not get as many copies held.
        if bodies.iter().any(|(k, _)| *k == kind) {
            continue;
        }
        bodies.push((
            kind,
            read(source, rva.into(), u64::from(size).min(MAX_STREAM)),
        ));
    }
    // The system stream first: the threads' contexts are read by its architecture.
    bodies.sort_by_key(|(kind, _)| *kind != SYSTEM_INFO);
    let mut arch = 0u16;
    for (kind, body) in &bodies {
        match *kind {
            SYSTEM_INFO => arch = system(&mut image, source, body),
            MISC_INFO => misc(&mut image, body),
            EXCEPTION => exception(&mut image, body),
            MODULE_LIST => modules(&mut dump, source, body),
            THREAD_LIST => threads(&mut dump, source, body, arch),
            MEMORY_LIST => ranges32(&mut dump, body, len),
            MEMORY64_LIST => ranges64(&mut dump, body, len),
            UNLOADED_MODULES => unloaded(&mut dump, source, body),
            HANDLE_DATA => handles(&mut dump, source, body),
            MEMORY_INFO_LIST => regions(&mut dump, body),
            COMMENT_A => comment(&mut dump, body, false),
            COMMENT_W => comment(&mut dump, body, true),
            _ => {}
        }
    }
    // Thread times come after the threads they complete.
    for (kind, body) in &bodies {
        if *kind == THREAD_INFO_LIST {
            thread_times(&mut dump, body);
        }
    }
    if unread > 0 {
        image.warn(format!(
            "{unread} streams are not entirely in the file: the dump was cut short."
        ));
    }
    if dump.missing_ranges > 0 {
        image.warn(format!(
            "{} memory ranges are not (entirely) in the file.",
            dump.missing_ranges
        ));
    }
    dump.ranges.sort_by_key(|r| r.address);
    image.fact(
        "minidumpModules",
        "Modules",
        Value::Number(dump.modules.len() as u64),
    );
    image.fact(
        "minidumpThreads",
        "Threads",
        Value::Number(dump.threads.len() as u64),
    );
    image.fact(
        "minidumpRanges",
        "Memory ranges",
        Value::Number(dump.ranges.len() as u64),
    );
    image.fact(
        "minidumpMemory",
        "Memory in the file",
        Value::Bytes(dump.ranges.iter().map(|r| r.len).sum()),
    );
    if !dump.unloaded.is_empty() {
        image.fact(
            "minidumpUnloaded",
            "Unloaded modules",
            Value::Number(dump.unloaded.len() as u64),
        );
    }
    if !dump.handles.is_empty() {
        image.fact(
            "minidumpHandles",
            "Handles",
            Value::Number(dump.handles.len() as u64),
        );
    }
    if !dump.regions.is_empty() {
        image.fact(
            "minidumpExecutablePrivate",
            "Executable private regions",
            Value::Number(
                dump.regions
                    .iter()
                    .filter(|r| r.executable_private())
                    .count() as u64,
            ),
        );
    }
    for c in &dump.comments {
        image.fact("minidumpComment", "Comment", Value::Text(c.clone()));
    }
    // Not whole: streams or ranges the header lists and the file lacks.
    if unread > 0 || dump.missing_ranges > 0 {
        image.incomplete = Some(super::Incomplete {
            percent: None,
            missing_pages: dump.missing_ranges,
            written_until: None,
        });
    }
    image.minidump = Some(dump);
    image
}

/// `MINIDUMP_SYSTEM_INFO`.
fn system(image: &mut Image, source: &Arc<dyn DataSource>, b: &[u8]) -> u16 {
    let arch = u16le(b, 0).unwrap_or(0);
    if let Some(a) = u16le(b, 0) {
        image.fact(
            "minidumpArchitecture",
            "Processor architecture",
            Value::Text(architecture(a).into()),
        );
    }
    if let Some(n) = b.get(6).copied() {
        image.fact("minidumpProcessors", "Processors", Value::Number(n.into()));
    }
    if let Some(t) = b.get(7).copied().filter(|t| *t > 0) {
        image.fact(
            "minidumpProduct",
            "Product type",
            Value::Text(product_type(t).into()),
        );
    }
    if let (Some(major), Some(minor), Some(build)) = (u32le(b, 8), u32le(b, 12), u32le(b, 16)) {
        image.fact(
            "minidumpWindows",
            "Windows version",
            Value::Text(format!("{major}.{minor}.{build}")),
        );
    }
    if let Some(service_pack) = u32le(b, 24)
        .filter(|rva| *rva != 0)
        .and_then(|rva| utf16_string(source, rva))
        .filter(|s| !s.trim().is_empty())
    {
        image.fact(
            "minidumpServicePack",
            "Service pack",
            Value::Text(service_pack.trim().to_string()),
        );
    }
    arch
}

/// `MINIDUMP_MISC_INFO`: the process.
fn misc(image: &mut Image, b: &[u8]) {
    let flags = u32le(b, 4).unwrap_or(0);
    if flags & 1 != 0 {
        if let Some(pid) = u32le(b, 8) {
            image.fact("minidumpProcessId", "Process", Value::Number(pid.into()));
        }
    }
    if flags & 2 != 0 {
        if let Some(t) = u32le(b, 12)
            .filter(|t| *t > 0)
            .and_then(|t| unix_seconds_text(i64::from(t)))
        {
            image.fact("minidumpProcessStart", "Process created", Value::Time(t));
        }
    }
}

/// `MINIDUMP_EXCEPTION_STREAM`.
fn exception(image: &mut Image, b: &[u8]) {
    if let Some(tid) = u32le(b, 0) {
        image.fact(
            "minidumpExceptionThread",
            "Thread of the exception",
            Value::Number(tid.into()),
        );
    }
    if let Some(code) = u32le(b, 8) {
        image.fact(
            "minidumpExceptionCode",
            "Exception code",
            Value::Hex(code.into()),
        );
    }
    if let Some(addr) = u64le(b, 24).filter(|a| *a != 0) {
        image.fact(
            "minidumpExceptionAddress",
            "Exception address",
            Value::Hex(addr),
        );
    }
}

/// `MINIDUMP_MODULE_LIST`: a count, then entries of 108 bytes.
fn modules(dump: &mut Dump, source: &Arc<dyn DataSource>, b: &[u8]) {
    let n = u64::from(u32le(b, 0).unwrap_or(0)).min(MAX_ENTRIES);
    for i in 0..n as usize {
        let at = 4 + i * 108;
        let Some(entry) = b.get(at..at + 108) else {
            break;
        };
        let name = u32le(entry, 20)
            .and_then(|rva| utf16_string(source, rva))
            .unwrap_or_default();
        // VS_FIXEDFILEINFO at 24: signature 0xFEEF04BD, struct version, then the
        // file version as two dwords.
        let version = (u32le(entry, 24) == Some(0xfeef_04bd))
            .then(|| (u32le(entry, 32), u32le(entry, 36)))
            .and_then(|(ms, ls)| Some((ms?, ls?)))
            .filter(|(ms, ls)| ms | ls != 0)
            .map(|(ms, ls)| format!("{}.{}.{}.{}", ms >> 16, ms & 0xffff, ls >> 16, ls & 0xffff));
        // The CodeView record (location at 76): `RSDS`, a GUID, an age, the PDB's name.
        let pdb = u32le(entry, 76)
            .zip(u32le(entry, 80))
            .filter(|(size, _)| (24..=1024).contains(size))
            .and_then(|(size, rva)| {
                let cv = read(source, rva.into(), size.into());
                (cv.get(..4) == Some(b"RSDS")).then_some(())?;
                let guid = format!(
                    "{:08X}-{:04X}-{:04X}-{}-{}",
                    u32le(&cv, 4)?,
                    u16le(&cv, 8)?,
                    u16le(&cv, 10)?,
                    cv.get(12..14)?
                        .iter()
                        .map(|b| format!("{b:02X}"))
                        .collect::<String>(),
                    cv.get(14..20)?
                        .iter()
                        .map(|b| format!("{b:02X}"))
                        .collect::<String>(),
                );
                let name = cv.get(24..)?.split(|b| *b == 0).next()?;
                Some(Pdb {
                    name: String::from_utf8_lossy(name).into_owned(),
                    guid,
                    age: u32le(&cv, 20)?,
                })
            });
        dump.modules.push(Module {
            base: u64le(entry, 0).unwrap_or(0),
            size: u32le(entry, 8).unwrap_or(0),
            timestamp: u32le(entry, 16)
                .filter(|t| *t > 0)
                .and_then(|t| unix_seconds_text(i64::from(t))),
            name,
            version,
            pdb,
        });
    }
}

/// `MINIDUMP_THREAD_LIST`: a count, then entries of 48 bytes.
fn threads(dump: &mut Dump, source: &Arc<dyn DataSource>, b: &[u8], arch: u16) {
    let n = u64::from(u32le(b, 0).unwrap_or(0)).min(MAX_ENTRIES);
    for i in 0..n as usize {
        let at = 4 + i * 48;
        let Some(e) = b.get(at..at + 48) else {
            break;
        };
        dump.threads.push(Thread {
            id: u32le(e, 0).unwrap_or(0),
            suspend_count: u32le(e, 4).unwrap_or(0),
            priority_class: u32le(e, 8).unwrap_or(0),
            priority: u32le(e, 12).unwrap_or(0),
            teb: u64le(e, 16).unwrap_or(0),
            stack_start: u64le(e, 24).unwrap_or(0),
            stack_size: u32le(e, 32).unwrap_or(0),
            instruction: None,
            stack_pointer: None,
            created: None,
            start_address: None,
        });
        // The context: the registers the architecture puts there (`CONTEXT` of x64,
        // of x86; ARM64's is not read).
        let (size, rva) = (u32le(e, 40).unwrap_or(0), u32le(e, 44).unwrap_or(0));
        let wanted = match arch {
            9 => 0x100,
            0 => 0xc8,
            _ => 0,
        };
        if wanted > 0 && size >= wanted {
            let ctx = read(source, rva.into(), wanted.into());
            let t = dump.threads.last_mut().expect("just pushed");
            match arch {
                9 => {
                    t.instruction = u64le(&ctx, 0xf8);
                    t.stack_pointer = u64le(&ctx, 0x98);
                }
                _ => {
                    t.instruction = u32le(&ctx, 0xb8).map(u64::from);
                    t.stack_pointer = u32le(&ctx, 0xc4).map(u64::from);
                }
            }
        }
    }
}

/// A MINIDUMP_STRING at `rva`, or nothing.
fn string_at(source: &Arc<dyn DataSource>, rva: u32) -> String {
    if rva == 0 {
        return String::new();
    }
    utf16_string(source, rva).unwrap_or_default()
}

/// `MINIDUMP_UNLOADED_MODULE_LIST`: a header (its size, an entry's size, a count),
/// then entries of 24 bytes.
fn unloaded(dump: &mut Dump, source: &Arc<dyn DataSource>, b: &[u8]) {
    let (head, entry) = (
        u32le(b, 0).unwrap_or(12) as usize,
        u32le(b, 4).unwrap_or(24) as usize,
    );
    let n = u64::from(u32le(b, 8).unwrap_or(0)).min(MAX_ENTRIES);
    if entry < 24 {
        return;
    }
    for i in 0..n as usize {
        let Some(e) = b.get(head + i * entry..head + i * entry + 24) else {
            break;
        };
        dump.unloaded.push(Unloaded {
            base: u64le(e, 0).unwrap_or(0),
            size: u32le(e, 8).unwrap_or(0),
            timestamp: u32le(e, 16)
                .filter(|t| *t > 0)
                .and_then(|t| unix_seconds_text(i64::from(t))),
            name: string_at(source, u32le(e, 20).unwrap_or(0)),
        });
    }
}

/// `MINIDUMP_HANDLE_DATA_STREAM`: a header (its size, a descriptor's size, a
/// count), then descriptors of 32 or 40 bytes.
fn handles(dump: &mut Dump, source: &Arc<dyn DataSource>, b: &[u8]) {
    let (head, entry) = (
        u32le(b, 0).unwrap_or(16) as usize,
        u32le(b, 4).unwrap_or(32) as usize,
    );
    let n = u64::from(u32le(b, 8).unwrap_or(0)).min(MAX_ENTRIES);
    if entry < 32 {
        return;
    }
    for i in 0..n as usize {
        let Some(e) = b.get(head + i * entry..head + i * entry + 32) else {
            break;
        };
        dump.handles.push(Handle {
            handle: u64le(e, 0).unwrap_or(0),
            kind: string_at(source, u32le(e, 8).unwrap_or(0)),
            name: string_at(source, u32le(e, 12).unwrap_or(0)),
            access: u32le(e, 20).unwrap_or(0),
        });
    }
}

/// `MINIDUMP_MEMORY_INFO_LIST`: a header (its size, an entry's size, a count of
/// 64 bits), then entries of 48 bytes.
fn regions(dump: &mut Dump, b: &[u8]) {
    let (head, entry) = (
        u32le(b, 0).unwrap_or(16) as usize,
        u32le(b, 4).unwrap_or(48) as usize,
    );
    let n = u64le(b, 8).unwrap_or(0).min(MAX_ENTRIES);
    if entry < 48 {
        return;
    }
    for i in 0..n as usize {
        let Some(e) = b.get(head + i * entry..head + i * entry + 48) else {
            break;
        };
        dump.regions.push(Region {
            base: u64le(e, 0).unwrap_or(0),
            size: u64le(e, 24).unwrap_or(0),
            state: u32le(e, 32).unwrap_or(0),
            protect: u32le(e, 36).unwrap_or(0),
            kind: u32le(e, 40).unwrap_or(0),
        });
    }
}

/// `MINIDUMP_THREAD_INFO_LIST`: a header (its size, an entry's size, a count), then
/// entries of 64 bytes: the thread's creation time and start address.
fn thread_times(dump: &mut Dump, b: &[u8]) {
    let (head, entry) = (
        u32le(b, 0).unwrap_or(12) as usize,
        u32le(b, 4).unwrap_or(64) as usize,
    );
    let n = u64::from(u32le(b, 8).unwrap_or(0)).min(MAX_ENTRIES);
    if entry < 64 {
        return;
    }
    for i in 0..n as usize {
        let Some(e) = b.get(head + i * entry..head + i * entry + 64) else {
            break;
        };
        let id = u32le(e, 0).unwrap_or(0);
        if let Some(t) = dump.threads.iter_mut().find(|t| t.id == id) {
            t.created = u64le(e, 16).and_then(filetime);
            t.start_address = u64le(e, 48).filter(|a| *a != 0);
        }
    }
}

/// A comment stream: text, ANSI or UTF-16.
fn comment(dump: &mut Dump, b: &[u8], wide: bool) {
    let text = if wide {
        let units: Vec<u16> = b
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(b).into_owned()
    };
    let text = text.trim_end_matches('\0').trim();
    if !text.is_empty() && dump.comments.len() < 16 {
        dump.comments.push(text.chars().take(1024).collect());
    }
}

/// `MINIDUMP_MEMORY_LIST`: a count, then entries of 16 bytes (address, size, RVA).
fn ranges32(dump: &mut Dump, b: &[u8], file_len: u64) {
    let n = u64::from(u32le(b, 0).unwrap_or(0)).min(MAX_ENTRIES);
    for i in 0..n as usize {
        let at = 4 + i * 16;
        let Some(e) = b.get(at..at + 16) else {
            break;
        };
        let (address, len, offset) = (
            u64le(e, 0).unwrap_or(0),
            u64::from(u32le(e, 8).unwrap_or(0)),
            u64::from(u32le(e, 12).unwrap_or(0)),
        );
        push_range(dump, address, len, offset, file_len);
    }
}

/// `MINIDUMP_MEMORY64_LIST`: a count (u64), the RVA of the first range's bytes,
/// then entries of 16 bytes (address, size); the bytes follow one another.
fn ranges64(dump: &mut Dump, b: &[u8], file_len: u64) {
    let n = u64le(b, 0).unwrap_or(0).min(MAX_ENTRIES);
    let mut offset = u64le(b, 8).unwrap_or(0);
    for i in 0..n as usize {
        let at = 16 + i * 16;
        let Some(e) = b.get(at..at + 16) else {
            break;
        };
        let (address, len) = (u64le(e, 0).unwrap_or(0), u64le(e, 8).unwrap_or(0));
        push_range(dump, address, len, offset, file_len);
        offset = offset.saturating_add(len);
    }
}

/// A range, cut to what the file holds.
fn push_range(dump: &mut Dump, address: u64, len: u64, offset: u64, file_len: u64) {
    if len == 0 || address.checked_add(len).is_none() {
        return;
    }
    let held = file_len.saturating_sub(offset).min(len);
    if held < len {
        dump.missing_ranges += 1;
    }
    if held > 0 {
        dump.ranges.push(Range {
            address,
            len: held,
            offset,
        });
    }
}
