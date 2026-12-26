//! Which file a byte of a volume belongs to: a raw search's hit is only an
//! offset, its file is found here. The map is made from the volume's file
//! table (the case's inventory), each file opened once and its stored
//! ranges taken (`DataSource::extents`), then searched by offset.
//!
//! Ranges overlap: a deleted file's clusters may since belong to a live
//! one, and the "Free space" virtual file covers every cluster no live file
//! holds. A live file or folder wins over a deleted one, which wins over a
//! virtual file. A file with no ranges (inline data, a file inside an
//! archive) is simply not in the map.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use crate::filesystem::{FileSystem, RUN_HOLE};
use crate::job::CancellationToken;

/// A file of the volume's table, as the map needs it.
#[derive(Debug, Clone)]
pub struct MapFile {
    pub id: i64,
    pub address: String,
    pub path: String,
    pub size: u64,
    pub deleted: bool,
    pub is_virtual: bool,
}

/// Where a byte of the volume lies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    pub file_id: i64,
    /// The byte's position in the file.
    pub file_offset: u64,
    /// Past the file's end, in the rest of its last cluster (slack).
    pub slack: bool,
    /// In the file's own record of the volume's table (NTFS: its record in
    /// `$MFT` -- its name, its small content); `file_offset` is then the
    /// position in the table.
    pub in_record: bool,
}

#[derive(Debug, Clone, Copy)]
struct Extent {
    start: u64,
    len: u64,
    /// Into `VolumeMap::files`.
    file: u32,
    file_offset: u64,
}

/// A stretch of the volume where one extent wins: the best ranked of those
/// covering it (on a tie, the one starting last).
#[derive(Debug, Clone, Copy)]
struct Segment {
    start: u64,
    end: u64,
    extent: u32,
}

pub struct VolumeMap {
    extents: Vec<Extent>,
    /// Disjoint, by `start`: an offset's owner is one binary search away,
    /// however the extents overlap.
    segments: Vec<Segment>,
    /// `(id, size, rank)`: rank 0 live, 1 deleted, 2 virtual.
    files: Vec<(i64, u64, u8)>,
    /// Each file's address, and the files by address (`record_owner`).
    addresses: Vec<String>,
    by_address: std::collections::BTreeMap<String, usize>,
}

/// Files opened at once to read their ranges.
const THREADS: usize = 4;

impl VolumeMap {
    /// The map of `fs` from its table `files`; `None` when `cancel` is set
    /// before it is whole (a partial map would give bytes to no file).
    pub fn build(
        fs: &dyn FileSystem,
        files: &[MapFile],
        cancel: &CancellationToken,
    ) -> Option<Self> {
        let threads = fs.preferred_read_concurrency().clamp(1, THREADS);
        let next = AtomicUsize::new(0);
        let found: Mutex<Vec<Extent>> = Mutex::new(Vec::new());
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| {
                    let mut local = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= files.len() || cancel.is_cancelled() {
                            break;
                        }
                        let f = &files[i];
                        // Inside a file (an archive member): not stored on
                        // the volume as such.
                        if f.address.contains('!') {
                            continue;
                        }
                        let Ok(source) = fs.open_entry(&f.path, Some(&f.address)) else {
                            continue;
                        };
                        let Some(runs) = source.extents() else {
                            continue;
                        };
                        let mut file_offset = 0u64;
                        for (start, len) in runs {
                            if start != RUN_HOLE && len > 0 {
                                local.push(Extent {
                                    start,
                                    len,
                                    file: i as u32,
                                    file_offset,
                                });
                            }
                            file_offset += len;
                        }
                    }
                    found
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .extend(local);
                });
            }
        });
        if cancel.is_cancelled() {
            return None;
        }
        let extents = found.into_inner().unwrap_or_else(|e| e.into_inner());
        let ranks = files
            .iter()
            .map(|f| {
                let rank = if f.is_virtual {
                    2
                } else if f.deleted {
                    1
                } else {
                    0
                };
                (f.id, f.size, rank)
            })
            .collect();
        let addresses = files.iter().map(|f| f.address.clone()).collect();
        Some(Self::assemble(extents, ranks, addresses))
    }

    fn assemble(extents: Vec<Extent>, files: Vec<(i64, u64, u8)>, addresses: Vec<String>) -> Self {
        let segments = segments(&extents, &files);
        let by_address = addresses
            .iter()
            .enumerate()
            .map(|(i, a)| (a.clone(), i))
            .collect();
        Self {
            extents,
            segments,
            files,
            addresses,
            by_address,
        }
    }

    /// Whether any file's ranges were found.
    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }

    /// The file holding byte `offset` of the volume `fs`, the best ranked
    /// when several do -- the file whose record it is, when it lies in a
    /// table of records.
    pub fn find(&self, fs: &dyn FileSystem, offset: u64) -> Option<Owner> {
        let (file, owner) = self.find_extent(offset)?;
        let holder = fs
            .record_owner(&self.addresses[file], owner.file_offset)
            .and_then(|prefix| {
                self.by_address
                    .range(prefix.clone()..)
                    .take_while(|(a, _)| a.starts_with(&prefix))
                    .map(|(_, &i)| i)
                    .next()
            });
        Some(match holder {
            Some(i) => Owner {
                file_id: self.files[i].0,
                in_record: true,
                slack: false,
                ..owner
            },
            None => owner,
        })
    }

    /// The best ranked file whose ranges hold `offset`, with its index.
    fn find_extent(&self, offset: u64) -> Option<(usize, Owner)> {
        let i = self.segments.partition_point(|s| s.start <= offset);
        let seg = self.segments.get(i.checked_sub(1)?)?;
        if offset >= seg.end {
            return None;
        }
        let e = self.extents[seg.extent as usize];
        let (file_id, size, _) = self.files[e.file as usize];
        let file_offset = e.file_offset + (offset - e.start);
        Some((
            e.file as usize,
            Owner {
                file_id,
                file_offset,
                slack: file_offset >= size,
                in_record: false,
            },
        ))
    }
}

/// The volume cut where extents start and end, each stretch given to the best
/// ranked extent covering it (a sweep over the boundaries, the extents
/// covering the current stretch kept ordered by rank, then latest start).
fn segments(extents: &[Extent], files: &[(i64, u64, u8)]) -> Vec<Segment> {
    use std::cmp::Reverse;
    use std::collections::BTreeSet;
    // (position, is a start, extent): ends before starts at one position.
    let mut events: Vec<(u64, bool, u32)> = Vec::with_capacity(extents.len() * 2);
    for (i, e) in extents.iter().enumerate() {
        events.push((e.start, true, i as u32));
        events.push((e.start.saturating_add(e.len), false, i as u32));
    }
    events.sort_unstable();
    let key = |i: u32| {
        let e = extents[i as usize];
        (files[e.file as usize].2, Reverse(e.start), i)
    };
    let mut active: BTreeSet<(u8, Reverse<u64>, u32)> = BTreeSet::new();
    let mut out: Vec<Segment> = Vec::new();
    let mut k = 0;
    while k < events.len() {
        let at = events[k].0;
        while k < events.len() && events[k].0 == at {
            let (_, start, i) = events[k];
            if start {
                active.insert(key(i));
            } else {
                active.remove(&key(i));
            }
            k += 1;
        }
        let (Some(&(_, _, best)), Some(&(next, _, _))) = (active.first(), events.get(k)) else {
            continue;
        };
        match out.last_mut() {
            // The same extent going on: one segment.
            Some(last) if last.extent == best && last.end == at => last.end = next,
            _ => out.push(Segment {
                start: at,
                end: next,
                extent: best,
            }),
        }
    }
    out
}

/// Checks `fs`'s map against `volume` (the source its files' ranges are
/// offsets of): for each live file, the first byte of its first stored range
/// must be found to belong to a file whose own byte there is the same. A
/// file whose stored bytes are not its content (compressed) is passed over.
/// Returns how many files were checked. For each filesystem's tests.
#[cfg(test)]
pub(crate) fn check_map(fs: &dyn FileSystem, volume: &dyn crate::datasource::DataSource) -> usize {
    let mut files: Vec<MapFile> = Vec::new();
    crate::filesystem::walk_dirs(fs, &mut |dir| {
        for e in dir.entries {
            if e.name == "." || e.name == ".." {
                continue;
            }
            files.push(MapFile {
                id: files.len() as i64,
                address: e.address.clone(),
                path: crate::filesystem::join_path(dir.path, &e.name),
                size: e.logical_size,
                deleted: e.deleted,
                is_virtual: e.virtual_file,
            });
        }
        true
    });
    let map = VolumeMap::build(fs, &files, &CancellationToken::new()).unwrap();
    let byte_of = |f: &MapFile, at: u64| {
        let mut b = [0u8; 1];
        let n = fs
            .open_entry(&f.path, Some(&f.address))
            .ok()?
            .read_at(at, &mut b)
            .ok()?;
        (n == 1).then_some(b[0])
    };
    let mut checked = 0;
    for f in &files {
        if f.deleted || f.is_virtual || f.size == 0 || f.address.contains('!') {
            continue;
        }
        let Some(runs) = fs
            .open_entry(&f.path, Some(&f.address))
            .ok()
            .and_then(|s| s.extents())
        else {
            continue;
        };
        let mut file_offset = 0;
        let Some(start) = runs.iter().find_map(|&(start, len)| {
            let found = (start != RUN_HOLE && len > 0).then_some(start);
            if found.is_none() {
                file_offset += len;
            }
            found
        }) else {
            continue;
        };
        if file_offset >= f.size {
            continue;
        }
        let mut on_volume = [0u8; 1];
        volume.read_at(start, &mut on_volume).unwrap();
        if byte_of(f, file_offset) != Some(on_volume[0]) {
            continue; // stored transformed (compressed)
        }
        let owner = map
            .find(fs, start)
            .unwrap_or_else(|| panic!("{}: no owner at {start}", f.path));
        let holder = &files[owner.file_id as usize];
        assert_eq!(
            byte_of(holder, owner.file_offset),
            Some(on_volume[0]),
            "{} at {start}: given to {}",
            f.path,
            holder.path
        );
        checked += 1;
    }
    checked
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::sync::Arc;

    use crate::datasource::memory::BytesSource;
    use crate::datasource::DataSource;

    fn gunzip(gz: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(gz)
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    fn check(bytes: Vec<u8>) -> usize {
        let volume: Arc<dyn DataSource> = Arc::new(BytesSource::new(bytes));
        let fs = crate::filesystem::FileSystemRegistry::with_defaults()
            .mount(Arc::clone(&volume))
            .unwrap()
            .unwrap();
        check_map(fs.as_ref(), volume.as_ref())
    }

    #[test]
    fn the_map_of_a_real_ntfs_volume_gives_each_byte_its_file() {
        let bytes = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/ntfs_basic.img"
        ))
        .unwrap();
        let checked = check(bytes);
        assert!(checked >= 3, "{checked}");
    }

    /// A small NTFS file is stored in its own `$MFT` record: its content,
    /// found anywhere in the volume, is given to it, not to the table.
    #[test]
    fn a_hit_in_an_ntfs_record_is_given_the_file_the_record_is() {
        let bytes = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/ntfs_basic.img"
        ))
        .unwrap();
        let volume: Arc<dyn DataSource> = Arc::new(BytesSource::new(bytes.clone()));
        let fs = crate::filesystem::FileSystemRegistry::with_defaults()
            .mount(Arc::clone(&volume))
            .unwrap()
            .unwrap();
        let mut files: Vec<MapFile> = Vec::new();
        crate::filesystem::walk_dirs(fs.as_ref(), &mut |dir| {
            for e in dir.entries {
                if e.name != "." && e.name != ".." {
                    files.push(MapFile {
                        id: files.len() as i64,
                        address: e.address.clone(),
                        path: crate::filesystem::join_path(dir.path, &e.name),
                        size: e.logical_size,
                        deleted: e.deleted,
                        is_virtual: e.virtual_file,
                    });
                }
            }
            true
        });
        let map = VolumeMap::build(fs.as_ref(), &files, &CancellationToken::new()).unwrap();
        let mut checked = 0;
        for f in &files {
            let Ok(source) = fs.open_entry(&f.path, Some(&f.address)) else {
                continue;
            };
            // Resident: no ranges of its own.
            if f.is_virtual || f.size == 0 || source.extents().is_some() {
                continue;
            }
            // Its bytes may be elsewhere too (the log): one of the places
            // must be its record.
            let content = source.read_range(0..f.size.min(32)).unwrap();
            let in_its_record = (0..bytes.len() - content.len())
                .filter(|&at| bytes[at..at + content.len()] == content[..])
                .filter_map(|at| map.find(fs.as_ref(), at as u64))
                .any(|o| o.in_record && files[o.file_id as usize].address == f.address);
            assert!(in_its_record, "{}", f.path);
            checked += 1;
        }
        assert!(checked >= 1, "{checked}");
    }

    #[test]
    fn the_map_of_a_real_hfsplus_volume_gives_each_byte_its_file() {
        let checked = check(gunzip(include_bytes!(
            "../../testdata/hfsplus_multileaf.img.gz"
        )));
        // Its 60 files are empty: one has content.
        assert!(checked >= 1, "{checked}");
    }

    fn map(extents: Vec<Extent>, files: Vec<(i64, u64, u8)>) -> VolumeMap {
        VolumeMap::assemble(extents, files, Vec::new())
    }

    #[test]
    fn a_live_file_wins_over_a_deleted_one_and_free_space_and_slack_is_said() {
        let m = map(
            vec![
                Extent {
                    start: 0,
                    len: 10_000,
                    file: 2,
                    file_offset: 0,
                }, // free space
                Extent {
                    start: 4096,
                    len: 4096,
                    file: 1,
                    file_offset: 0,
                }, // deleted
                Extent {
                    start: 4096,
                    len: 4096,
                    file: 0,
                    file_offset: 8192,
                }, // live
            ],
            vec![(10, 8192 + 100, 0), (11, 4096, 1), (12, 10_000, 2)],
        );
        assert_eq!(
            m.find_extent(4096 + 50).map(|(_, o)| o),
            Some(Owner {
                file_id: 10,
                file_offset: 8192 + 50,
                slack: false,
                in_record: false
            })
        );
        assert_eq!(
            m.find_extent(4096 + 200).map(|(_, o)| o),
            Some(Owner {
                file_id: 10,
                file_offset: 8192 + 200,
                slack: true,
                in_record: false
            })
        );
        assert_eq!(m.find_extent(100).map(|(_, o)| o.file_id), Some(12));
        assert_eq!(m.find_extent(8192).map(|(_, o)| o.file_id), Some(12));
        assert_eq!(m.find_extent(20_000).map(|(i, _)| i), None);
    }

    /// Many extents under one long one: each offset still finds its own,
    /// compared with the plain answer (every extent tried).
    #[test]
    fn overlapping_extents_give_the_same_owner_as_trying_them_all() {
        let mut extents = vec![Extent {
            start: 0,
            len: 1_000_000,
            file: 0,
            file_offset: 0,
        }];
        let mut files = vec![(100, 1_000_000, 1)]; // deleted, under everything
        for i in 0..500u64 {
            let start = (i * 7_919) % 990_000;
            extents.push(Extent {
                start,
                len: 1 + (i * 31) % 4_000,
                file: files.len() as u32,
                file_offset: i,
            });
            files.push((i as i64, 10_000, (i % 3) as u8));
        }
        let m = map(extents.clone(), files.clone());
        for offset in (0..1_000_100).step_by(997) {
            let plain = extents
                .iter()
                .filter(|e| offset >= e.start && offset < e.start + e.len)
                .min_by_key(|e| (files[e.file as usize].2, std::cmp::Reverse(e.start)))
                .map(|e| files[e.file as usize].0);
            assert_eq!(
                m.find_extent(offset).map(|(_, o)| o.file_id),
                plain,
                "{offset}"
            );
        }
    }
}
