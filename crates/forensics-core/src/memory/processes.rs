//! The processes a Windows (x64) memory image still holds, found **without the
//! kernel's symbols**: Volatility's `psscan` reads the layout of `_EPROCESS` from
//! the kernel's PDB, which changes with every build and which this application
//! never downloads. The shape that does not change is enough to find them:
//! `UniqueProcessId` is followed by `ActiveProcessLinks` (two kernel pointers),
//! and `ImageFileName` is a 15-byte name further on. Where the name sits from the
//! process number is learned from the image itself -- the well-known system
//! programs (`svchost.exe`, `csrss.exe`...) vote -- then every 8-aligned place of
//! the image that has this shape is a process; the parent, the creation and the
//! exit time are found the same way (the field that holds the number of another
//! process; the first that holds a date).
//!
//! What it gives is *what the memory holds*, as `psscan` does: a process whose
//! structure was freed but not overwritten shows up, with its exit time; nothing
//! says which are still running. Checked on the real dump of 2026-11-15
//! (Windows 11 22621: the offsets found are those of that build: 0x168, 0x100,
//! 0x28). A 32-bit image is not read.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::datasource::DataSource;

use super::filetime;

const CHUNK: u64 = 16 << 20;
const OVERLAP: u64 = 16 << 10;
/// The furthest `ImageFileName` is looked for from the process number.
const MAX_NAME_OFFSET: usize = 0x900;
/// How far from the process number the other fields are looked for.
const FIELDS: usize = 0x400;
/// Votes after which the layout is taken as learned.
const ENOUGH_VOTES: u64 = 3000;
/// Processes kept at most.
pub const CAP: usize = 100_000;
/// Names of programs that every Windows has: what the layout is learned from.
const ANCHORS: &[&[u8]] = &[
    b"svchost.exe\0",
    b"csrss.exe\0",
    b"smss.exe\0",
    b"services.exe\0",
    b"lsass.exe\0",
    b"wininit.exe\0",
    b"winlogon.exe\0",
    b"explorer.exe\0",
    b"System\0\0\0\0\0\0\0\0\0",
];

#[derive(Debug, Clone, PartialEq)]
pub struct Process {
    /// Physical address of the process-number field (the structure's own start
    /// is `layout` bytes before it, unknown here).
    pub address: u64,
    pub pid: u64,
    pub ppid: Option<u64>,
    pub name: String,
    pub created: Option<String>,
    pub exited: Option<String>,
}

/// Where the fields lie, from the process number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    pub name: usize,
    pub parent: Option<usize>,
    pub created: Option<usize>,
    pub exited: Option<usize>,
}

#[derive(Debug, Default)]
pub struct Found {
    pub processes: Vec<Process>,
    pub layout: Option<Layout>,
    pub cancelled: bool,
}

fn kernel_pointer(v: u64) -> bool {
    v >> 47 == 0x1ffff
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn plausible_pid(v: u64) -> bool {
    v > 0 && v < 1 << 22 && v.is_multiple_of(4)
}

/// The 15-byte `ImageFileName` at `at`: a name, then zeros.
fn image_name(b: &[u8], at: usize) -> Option<String> {
    let raw = b.get(at..at + 15)?;
    let len = raw.iter().position(|c| *c == 0).unwrap_or(15);
    if len == 0 || !raw[len..].iter().all(|c| *c == 0) {
        return None;
    }
    let name = &raw[..len];
    if !name[0].is_ascii_alphanumeric()
        || !name
            .iter()
            .all(|c| (0x20..0x7f).contains(c) && !b"<>:\"/\\|?*".contains(c))
    {
        return None;
    }
    Some(String::from_utf8_lossy(name).into_owned())
}

/// Calls `work(buf, lead, end, from)` for each chunk, in threads; `end` bounds
/// the positions that belong to the chunk (the buffer goes `OVERLAP` beyond).
pub(crate) fn for_each_chunk<T: Send>(
    source: &Arc<dyn DataSource>,
    cancel: &(dyn Fn() -> bool + Sync),
    progress: &(dyn Fn(u64) + Sync),
    work: &(dyn Fn(&[u8], usize, u64) -> T + Sync),
) -> (Vec<T>, bool) {
    let len = source.len();
    let chunks = len.div_ceil(CHUNK);
    let next = AtomicU64::new(0);
    let stopped = AtomicU64::new(0);
    let results: Mutex<Vec<T>> = Mutex::new(Vec::new());
    let threads = std::thread::available_parallelism()
        .map_or(2, |n| n.get())
        .clamp(1, 16)
        .min(chunks.max(1) as usize);
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                let mut buf = Vec::new();
                loop {
                    if cancel() {
                        stopped.store(1, Ordering::Relaxed);
                        break;
                    }
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    if index >= chunks {
                        break;
                    }
                    let start = index * CHUNK;
                    let to = (start + CHUNK + OVERLAP).min(len);
                    buf.clear();
                    buf.resize((to - start) as usize, 0);
                    let mut filled = 0usize;
                    while filled < buf.len() {
                        match source.read_at(start + filled as u64, &mut buf[filled..]) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => filled += n,
                        }
                    }
                    buf.truncate(filled);
                    let end = (CHUNK as usize).min(buf.len());
                    let out = work(&buf, end, start);
                    results
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(out);
                    progress((len - start).min(CHUNK));
                }
            });
        }
    });
    (
        results
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        stopped.load(Ordering::Relaxed) != 0,
    )
}

/// Where the name sits from the process number: the offset most anchor names
/// agree on, among those where a process number is followed by two kernel
/// pointers -- and whose numbers differ from one process to the next (a counter
/// that happens to have the same shape repeats its values).
fn learn_name_offset(
    source: &Arc<dyn DataSource>,
    cancel: &(dyn Fn() -> bool + Sync),
    progress: &(dyn Fn(u64) + Sync),
) -> (Option<usize>, bool) {
    // The layout is the same all over the image: once enough anchors have voted the
    // search stops, instead of reading the whole of a 30 GB file for what a few
    // megabytes say.
    let seen = AtomicU64::new(0);
    let stop = || cancel() || seen.load(Ordering::Relaxed) >= ENOUGH_VOTES;
    let (votes, _) = for_each_chunk(source, &stop, progress, &|buf, end, _| {
        let mut out: Vec<(usize, u64)> = Vec::new();
        for anchor in ANCHORS {
            for p in memchr::memmem::find_iter(&buf[..buf.len().min(end + 64)], anchor) {
                if p >= end || out.len() >= 5000 {
                    continue;
                }
                let mut q = p.saturating_sub(MAX_NAME_OFFSET).next_multiple_of(8);
                while q + 24 <= p {
                    if let (Some(pid), Some(a), Some(b)) =
                        (u64_at(buf, q), u64_at(buf, q + 8), u64_at(buf, q + 16))
                    {
                        if plausible_pid(pid)
                            && kernel_pointer(a)
                            && kernel_pointer(b)
                            && a & 7 == 0
                        {
                            out.push((p - q, pid));
                        }
                    }
                    q += 8;
                }
            }
        }
        seen.fetch_add(out.len() as u64, Ordering::Relaxed);
        out
    });
    let cancelled = cancel();
    let mut by_offset: HashMap<usize, (u64, HashSet<u64>)> = HashMap::new();
    for (offset, pid) in votes.into_iter().flatten() {
        let e = by_offset.entry(offset).or_default();
        e.0 += 1;
        e.1.insert(pid);
    }
    let best = by_offset
        .into_iter()
        // Several processes, each with its own number.
        .filter(|(_, (n, pids))| *n >= 3 && pids.len() as u64 * 10 >= *n * 7)
        .max_by_key(|(offset, (n, _))| (*n, std::cmp::Reverse(*offset)))
        .map(|(offset, _)| offset);
    (best, cancelled)
}

/// Searches `source` (a physical memory).
pub fn find(
    source: &Arc<dyn DataSource>,
    cancel: &(dyn Fn() -> bool + Sync),
    progress: &(dyn Fn(u64) + Sync),
) -> Found {
    let (name_at, cancelled) = learn_name_offset(source, cancel, &|_| {});
    let Some(name_at) = name_at.filter(|_| !cancelled) else {
        return Found {
            cancelled,
            ..Default::default()
        };
    };
    // Every place that has the shape: a number, two kernel pointers, a name.
    let (parts, cancelled) = for_each_chunk(source, cancel, progress, &|buf, end, from| {
        let mut out: Vec<(Process, Vec<u8>)> = Vec::new();
        let mut q = 0usize;
        while q < end {
            if let (Some(pid), Some(a), Some(b)) =
                (u64_at(buf, q), u64_at(buf, q + 8), u64_at(buf, q + 16))
            {
                if plausible_pid(pid) && kernel_pointer(a) && kernel_pointer(b) && a & 7 == 0 {
                    if let Some(name) = image_name(buf, q + name_at) {
                        let window = buf[q..buf.len().min(q + FIELDS)].to_vec();
                        out.push((
                            Process {
                                address: from + q as u64,
                                pid,
                                ppid: None,
                                name,
                                created: None,
                                exited: None,
                            },
                            window,
                        ));
                    }
                }
            }
            q += 8;
        }
        out
    });
    let mut all: Vec<(Process, Vec<u8>)> = parts.into_iter().flatten().collect();
    all.sort_by_key(|(p, _)| p.address);
    all.truncate(CAP);
    let layout = learn_fields(&all, name_at);
    // A process was created: an image where no field holds a date for most of what
    // has the shape (a Linux memory, say) holds no Windows process, only coincidences.
    if layout.created.is_none() {
        return Found {
            cancelled,
            ..Default::default()
        };
    }
    for (p, window) in &mut all {
        if let Some(o) = layout.parent {
            p.ppid = u64_at(window, o).filter(|v| plausible_pid(*v) && *v != p.pid);
        }
        if let Some(o) = layout.created {
            p.created = u64_at(window, o)
                .filter(|v| in_range(*v))
                .and_then(filetime);
        }
        if let Some(o) = layout.exited {
            p.exited = u64_at(window, o)
                .filter(|v| in_range(*v))
                .and_then(filetime);
        }
    }
    // A process was created: where the image shows when, a record without a date
    // is a coincidence of bytes, like a name of one repeated letter.
    all.retain(|(p, _)| {
        let first = p.name.chars().next().unwrap_or(' ');
        p.name.chars().count() >= 3
            && !p.name.chars().all(|c| c == first)
            && (layout.created.is_none() || p.created.is_some())
    });
    Found {
        processes: all.into_iter().map(|(p, _)| p).collect(),
        layout: Some(layout),
        cancelled,
    }
}

/// 2005-01-01 .. 2045-01-01 as a `FILETIME`.
fn in_range(v: u64) -> bool {
    (127_000_000_000_000_000..143_000_000_000_000_000).contains(&v)
}

/// The parent, the creation and the exit time among the fields that follow the
/// number: the parent is the field that holds another process's number most of
/// the time, the creation time the first that holds a date, the exit time the
/// field after it when it holds a date or zero.
fn learn_fields(all: &[(Process, Vec<u8>)], name: usize) -> Layout {
    // Programs with a name of an executable: coincidences of bytes rarely have one.
    let mut sample: Vec<&(Process, Vec<u8>)> = all
        .iter()
        .filter(|(p, _)| p.name.to_ascii_lowercase().ends_with(".exe"))
        .collect();
    if sample.len() < 5 {
        sample = all.iter().collect();
    }
    sample.truncate(5000);
    let known: HashSet<u64> = sample.iter().map(|(p, _)| p.pid).collect();
    let ratio = |hits: usize| !sample.is_empty() && hits * 10 >= sample.len() * 7;
    let mut parent = None;
    let mut best = 0usize;
    let mut created = None;
    let mut o = 24usize;
    while o + 8 <= FIELDS.min(name) {
        let (mut pids, mut dates) = (0usize, 0usize);
        for (p, w) in &sample {
            if let Some(v) = u64_at(w, o) {
                if v != p.pid && known.contains(&v) {
                    pids += 1;
                }
                if in_range(v) {
                    dates += 1;
                }
            }
        }
        if ratio(pids) && pids > best {
            best = pids;
            parent = Some(o);
        }
        if created.is_none() && ratio(dates) {
            created = Some(o);
        }
        o += 8;
    }
    let exited = created.filter(|c| {
        let ok = sample
            .iter()
            .filter(|(_, w)| u64_at(w, c + 8).is_some_and(|v| v == 0 || in_range(v)))
            .count();
        ratio(ok)
    });
    Layout {
        name,
        parent,
        created,
        exited: exited.map(|c| c + 8),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::memory::BytesSource;

    /// A process record at `at`: number, links, other fields, name.
    fn record(m: &mut [u8], at: usize, pid: u64, ppid: u64, name: &str, created: u64, exited: u64) {
        let put = |m: &mut [u8], o: usize, v: u64| {
            m[at + o..at + o + 8].copy_from_slice(&v.to_le_bytes())
        };
        put(m, 0, pid);
        put(m, 8, 0xffff_a000_1234_0000 + pid * 16);
        put(m, 16, 0xffff_a000_1234_0008 + pid * 16);
        put(m, 0x28, created);
        put(m, 0x30, exited);
        put(m, 0x100, ppid);
        // A counter of the same shape that repeats its value (24) further up.
        put(m, 0x70, 24);
        put(m, 0x78, 0xffff_a000_0000_1000);
        put(m, 0x80, 0xffff_a000_0000_1008);
        m[at + 0x168..at + 0x168 + name.len()].copy_from_slice(name.as_bytes());
    }

    fn ft(unix: u64) -> u64 {
        (unix + 11_644_473_600) * 10_000_000
    }

    #[test]
    fn processes_are_found_with_the_layout_the_image_itself_shows() {
        let mut m = vec![0u8; 0x10000];
        record(&mut m, 0x1000, 100, 4, "smss.exe", ft(1_700_000_000), 0);
        record(&mut m, 0x2000, 200, 100, "csrss.exe", ft(1_700_000_100), 0);
        record(
            &mut m,
            0x3000,
            300,
            100,
            "svchost.exe",
            ft(1_700_000_200),
            0,
        );
        record(
            &mut m,
            0x4000,
            400,
            300,
            "svchost.exe",
            ft(1_700_000_300),
            0,
        );
        // One that exited, with a name the learning does not know.
        record(
            &mut m,
            0x5000,
            500,
            300,
            "tool.exe",
            ft(1_700_000_400),
            ft(1_700_000_450),
        );
        let source: Arc<dyn DataSource> = Arc::new(BytesSource::new(m));
        let found = find(&source, &|| false, &|_| {});
        let layout = found.layout.expect("layout learned");
        assert_eq!(
            layout,
            Layout {
                name: 0x168,
                parent: Some(0x100),
                created: Some(0x28),
                exited: Some(0x30),
            }
        );
        let names: Vec<(&str, u64, Option<u64>)> = found
            .processes
            .iter()
            .map(|p| (p.name.as_str(), p.pid, p.ppid))
            .collect();
        assert_eq!(
            names,
            vec![
                ("smss.exe", 100, Some(4)),
                ("csrss.exe", 200, Some(100)),
                ("svchost.exe", 300, Some(100)),
                ("svchost.exe", 400, Some(300)),
                ("tool.exe", 500, Some(300)),
            ]
        );
        let tool = &found.processes[4];
        assert_eq!(tool.created.as_deref(), Some("2023-11-14 22:20:00"));
        assert_eq!(tool.exited.as_deref(), Some("2023-11-14 22:20:50"));
        assert!(found.processes[0].exited.is_none());
        assert_eq!(found.processes[0].address, 0x1000);
    }

    #[test]
    fn records_with_no_creation_date_are_coincidences_not_processes() {
        let mut m = vec![0u8; 0x10000];
        for (i, name) in [
            "smss.exe",
            "csrss.exe",
            "svchost.exe",
            "lsass.exe",
            "tool.exe",
        ]
        .iter()
        .enumerate()
        {
            record(
                &mut m,
                0x1000 * (i + 1),
                100 + 100 * i as u64,
                4,
                name,
                0,
                0,
            );
        }
        let source: Arc<dyn DataSource> = Arc::new(BytesSource::new(m));
        let found = find(&source, &|| false, &|_| {});
        assert!(found.processes.is_empty() && found.layout.is_none());
    }

    #[test]
    fn an_image_without_known_programs_gives_nothing() {
        let mut m = vec![0u8; 0x4000];
        record(&mut m, 0x1000, 100, 4, "tool.exe", ft(1_700_000_000), 0);
        let source: Arc<dyn DataSource> = Arc::new(BytesSource::new(m));
        let found = find(&source, &|| false, &|_| {});
        assert!(found.layout.is_none() && found.processes.is_empty());
    }
}
