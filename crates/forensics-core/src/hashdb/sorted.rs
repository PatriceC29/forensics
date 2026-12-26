//! Files of fixed-size records kept sorted and unique -- what a hash base
//! is made of -- built by external sort (bounded memory, sequential I/O
//! only: sorted runs, then one k-way merge) and searched by binary search
//! with positional reads.

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

/// Records per block of a sorted file: its sparse index ("fence") keeps
/// the first record of each, so a lookup is a search in memory plus one
/// read of a single block.
const BLOCK: u64 = 512;
/// Bytes of records sorted in memory per run.
const RUN_BYTES: usize = 256 << 20;
/// Buffer per input of the merge.
const MERGE_BUF: usize = 1 << 20;

/// Reads exactly `buf.len()` bytes at `offset`.
pub(super) fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(buf, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut done = 0;
        while done < buf.len() {
            let n = file.seek_read(&mut buf[done..], offset + done as u64)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            done += n;
        }
        Ok(())
    }
}

/// Records of `rec` bytes fed in any order, written to `out` sorted and
/// without duplicates. Runs go to `tmp_dir` (removed after). Returns the
/// records written.
pub(super) struct SortedWriter {
    rec: usize,
    tmp_dir: PathBuf,
    /// Run files are `<name>-<n>.tmp`: several writers can share a folder.
    name: String,
    buf: Vec<u8>,
    runs: Vec<PathBuf>,
}

impl SortedWriter {
    pub(super) fn new(rec: usize, tmp_dir: &Path, name: &str) -> Self {
        Self {
            rec,
            tmp_dir: tmp_dir.to_path_buf(),
            name: name.to_string(),
            buf: Vec::new(),
            runs: Vec::new(),
        }
    }

    pub(super) fn push(&mut self, record: &[u8]) -> io::Result<()> {
        debug_assert_eq!(record.len(), self.rec);
        self.buf.extend_from_slice(record);
        if self.buf.len() >= RUN_BYTES {
            self.spill()?;
        }
        Ok(())
    }

    /// Sorts the buffered records and writes them as one run.
    fn spill(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let rec = self.rec;
        let n = self.buf.len() / rec;
        let mut order: Vec<u32> = (0..n as u32).collect();
        let buf = &self.buf;
        let at = |i: u32| &buf[i as usize * rec..(i as usize + 1) * rec];
        order.sort_unstable_by(|&a, &b| at(a).cmp(at(b)));
        let path = self
            .tmp_dir
            .join(format!("{}-{}.tmp", self.name, self.runs.len()));
        let mut w = BufWriter::with_capacity(MERGE_BUF, File::create(&path)?);
        let mut last: Option<u32> = None;
        for i in order {
            if last.is_some_and(|l| at(l) == at(i)) {
                continue;
            }
            w.write_all(at(i))?;
            last = Some(i);
        }
        w.flush()?;
        self.runs.push(path);
        self.buf.clear();
        Ok(())
    }

    /// Merges every run, and `sorted` -- files already sorted and unique
    /// (kept, never removed) -- into `out` (and its sparse index into
    /// [`fence_path`]`(out)`), calling `on_record` for each record written
    /// (in order). Returns how many were written.
    pub(super) fn finish(
        mut self,
        sorted: &[&Path],
        out: &Path,
        on_record: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<u64> {
        self.spill()?;
        let rec = self.rec;
        let result = (|| {
            let mut readers: Vec<BufReader<File>> = Vec::new();
            for p in self
                .runs
                .iter()
                .map(PathBuf::as_path)
                .chain(sorted.iter().copied())
            {
                match File::open(p) {
                    Ok(f) => readers.push(BufReader::with_capacity(MERGE_BUF, f)),
                    // A sorted input not created yet (an empty base).
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
            // Min-heap of (record, run).
            let mut heap = BinaryHeap::new();
            for (i, r) in readers.iter_mut().enumerate() {
                if let Some(record) = next_record(r, rec)? {
                    heap.push(Head(record, i));
                }
            }
            let mut w = BufWriter::with_capacity(MERGE_BUF, File::create(out)?);
            let mut fence = BufWriter::new(File::create(fence_path(out))?);
            // One buffer per input, recycled: the record popped is written,
            // remembered in `last` (copied, for duplicates), then refilled
            // with that input's next record -- no allocation per record.
            let mut last: Vec<u8> = Vec::with_capacity(rec);
            let mut written = 0u64;
            while let Some(Head(mut record, i)) = heap.pop() {
                if written == 0 || last != record {
                    w.write_all(&record)?;
                    if written.is_multiple_of(BLOCK) {
                        fence.write_all(&record)?;
                    }
                    on_record(&record)?;
                    written += 1;
                    last.clear();
                    last.extend_from_slice(&record);
                }
                if read_record_into(&mut readers[i], &mut record)? {
                    heap.push(Head(record, i));
                }
            }
            w.flush()?;
            fence.flush()?;
            Ok(written)
        })();
        for run in &self.runs {
            let _ = std::fs::remove_file(run);
        }
        result
    }
}

/// Fills `record` (already of the record size) with `r`'s next record;
/// `false` at the end.
fn read_record_into(r: &mut impl Read, record: &mut [u8]) -> io::Result<bool> {
    match r.read_exact(record) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

fn next_record(r: &mut impl Read, rec: usize) -> io::Result<Option<Vec<u8>>> {
    let mut record = vec![0u8; rec];
    match r.read_exact(&mut record) {
        Ok(()) => Ok(Some(record)),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(e),
    }
}

/// A merge head; ordered so `BinaryHeap` pops the smallest record first.
struct Head(Vec<u8>, usize);

impl PartialEq for Head {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
impl Eq for Head {}
impl PartialOrd for Head {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Head {
    fn cmp(&self, other: &Self) -> Ordering {
        other.0.cmp(&self.0)
    }
}

/// Every record of a sorted file, in order.
pub(super) fn for_each(
    path: &Path,
    rec: usize,
    f: &mut dyn FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let mut r = BufReader::with_capacity(MERGE_BUF, file);
    while let Some(record) = next_record(&mut r, rec)? {
        f(&record)?;
    }
    Ok(())
}

/// The sparse index beside sorted file `data` (`<data>.idx`).
pub(super) fn fence_path(data: &Path) -> PathBuf {
    let mut p = data.as_os_str().to_owned();
    p.push(".idx");
    PathBuf::from(p)
}

/// A sorted file open for lookups: its handle and its sparse index in
/// memory (rebuilt from the file when missing).
pub(super) struct SortedFile {
    file: Option<File>,
    rec: usize,
    records: u64,
    /// The first record of every [`BLOCK`]-record block.
    fence: Vec<u8>,
}

impl SortedFile {
    pub(super) fn open(path: &Path, rec: usize) -> io::Result<Self> {
        let file = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(Self {
                    file: None,
                    rec,
                    records: 0,
                    fence: Vec::new(),
                })
            }
            Err(e) => return Err(e),
        };
        let records = file.metadata()?.len() / rec as u64;
        let blocks = records.div_ceil(BLOCK);
        let fence = match std::fs::read(fence_path(path)) {
            Ok(f) if f.len() as u64 == blocks * rec as u64 => f,
            // Missing or stale: rebuilt (one read per block) and kept.
            _ => {
                let mut fence = vec![0u8; (blocks * rec as u64) as usize];
                for (b, slot) in fence.chunks_exact_mut(rec).enumerate() {
                    read_exact_at(&file, slot, b as u64 * BLOCK * rec as u64)?;
                }
                let _ = std::fs::write(fence_path(path), &fence);
                fence
            }
        };
        Ok(Self {
            file: Some(file),
            rec,
            records,
            fence,
        })
    }

    /// Whether a record starts with `prefix` (a whole record, or its first
    /// digest).
    pub(super) fn contains_prefix(&self, prefix: &[u8]) -> io::Result<bool> {
        let Some(file) = &self.file else {
            return Ok(false);
        };
        let rec = self.rec;
        let p = prefix.len();
        let fence = |i: usize| &self.fence[i * rec..i * rec + p];
        let blocks = self.fence.len() / rec;
        // The first block whose first record is not below `prefix`.
        let lo = partition(blocks, |i| fence(i) < prefix);
        if lo < blocks && fence(lo) == prefix {
            return Ok(true);
        }
        // Otherwise only the block before it can hold it.
        let Some(b) = lo.checked_sub(1) else {
            return Ok(false);
        };
        let start = b as u64 * BLOCK;
        let count = (self.records - start).min(BLOCK) as usize;
        let mut block = vec![0u8; count * rec];
        read_exact_at(file, &mut block, start * rec as u64)?;
        let record = |i: usize| &block[i * rec..i * rec + p];
        let i = partition(count, |i| record(i) < prefix);
        Ok(i < count && record(i) == prefix)
    }
}

/// The first of `0..n` for which `below` is false (`below` true then false).
fn partition(n: usize, below: impl Fn(usize) -> bool) -> usize {
    let (mut lo, mut hi) = (0, n);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if below(mid) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    lo
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_come_out_sorted_and_unique_across_runs() {
        let dir = tempfile::tempdir().unwrap();
        let kept = dir.path().join("kept.bin");
        std::fs::write(&kept, [0u8, 2, 0, 6]).unwrap();
        let mut w = SortedWriter::new(2, dir.path(), "t");
        for v in [5u16, 3, 9, 3, 1, 9, 7] {
            w.push(&v.to_be_bytes()).unwrap();
        }
        // Force several runs, duplicates spread over them.
        w.spill().unwrap();
        for v in [4u16, 9, 1, 8] {
            w.push(&v.to_be_bytes()).unwrap();
        }
        let out = dir.path().join("out.bin");
        let mut seen = Vec::new();
        let n = w
            .finish(&[&kept], &out, &mut |r| {
                seen.push(u16::from_be_bytes([r[0], r[1]]));
                Ok(())
            })
            .unwrap();
        assert_eq!(seen, [1, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(n, 9);
        let f = SortedFile::open(&out, 2).unwrap();
        assert!(f.contains_prefix(&7u16.to_be_bytes()).unwrap());
        assert!(!f.contains_prefix(&10u16.to_be_bytes()).unwrap());
        assert!(f.contains_prefix(&[0]).unwrap(), "prefix of 1..=9");
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            3,
            "runs removed, sorted inputs and the index kept"
        );
    }

    /// Lookups across many blocks, with and without the saved index.
    #[test]
    fn lookups_use_the_block_index_and_rebuild_it_when_missing() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = SortedWriter::new(4, dir.path(), "t");
        for v in (0..10_000u32).map(|v| v * 3) {
            w.push(&v.to_be_bytes()).unwrap();
        }
        let out = dir.path().join("data.bin");
        assert_eq!(w.finish(&[], &out, &mut |_| Ok(())).unwrap(), 10_000);
        for rebuild in [false, true] {
            if rebuild {
                std::fs::remove_file(fence_path(&out)).unwrap();
            }
            let f = SortedFile::open(&out, 4).unwrap();
            for v in [0u32, 3, 1533, 1536, 29_997] {
                assert!(f.contains_prefix(&v.to_be_bytes()).unwrap(), "{v}");
            }
            for v in [1u32, 1535, 29_998, 40_000] {
                assert!(!f.contains_prefix(&v.to_be_bytes()).unwrap(), "{v}");
            }
        }
        assert!(fence_path(&out).exists(), "rebuilt index kept");
    }
}
