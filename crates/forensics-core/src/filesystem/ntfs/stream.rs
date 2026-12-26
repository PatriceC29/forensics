//! Reading a file's data: `NtfsStreamSource` (resident, non-resident,
//! sparse, LZNT1-compressed units decoded on demand), CompactOS/WOF dispatch,
//! a deleted file's recovery status. Moved out of `mod.rs` as is.

use super::*;

/// [`NtfsFs::open_stream`] on the shared volume state alone, so a lazily
/// opened child (`open_container`) can carry it without borrowing the mount.
///
/// `decompress: false` reads a compressed stream **as stored** -- each
/// compression unit's LZNT1 bytes followed by its sparse (zero) tail, exactly
/// the layout on disk -- which is what "Données brutes" shows.
/// The key of [`SourceMetadata::platform_attributes`] an encrypted stream has.
pub(super) const ENCRYPTED: &str = "encrypted";

pub(super) fn open_stream_of(
    inner: &Arc<NtfsInner>,
    record: u64,
    stream: Option<&str>,
    decompress: bool,
) -> Result<Box<dyn DataSource>, ForensicsError> {
    let stream_name = stream.unwrap_or("").to_string();
    let opened = inner
        .with_reader(|fs| {
            let file = inner.ntfs.file(fs, record)?;
            let item = match file.data(fs, &stream_name) {
                Some(item) => item?,
                None if stream_name.is_empty() => return Ok(None),
                None => return Err(not_found(file.position(), NtfsAttributeType::Data)),
            };
            let attribute = item.to_attribute()?;
            let display_name = if stream_name.is_empty() {
                best_name(&file, fs)
                    .map(|n| n.name().to_string_lossy())
                    .unwrap_or_else(|| format!("record-{record}"))
            } else {
                format!("record-{record}:{stream_name}")
            };
            let compressed = attribute.flags().contains(NtfsAttributeFlags::COMPRESSED);
            let encrypted = attribute.flags().contains(NtfsAttributeFlags::ENCRYPTED);
            // Only the unnamed stream, and only when reading decompressed:
            // "Données brutes" shows the (sparse) stream as stored.
            let wof = if stream_name.is_empty() && decompress {
                wof_algorithm(&file, fs)
            } else {
                None
            };
            let resident = if attribute.is_resident() {
                match attribute.value(fs)? {
                    NtfsAttributeValue::Resident(r) => Some(r.data().to_vec()),
                    _ => None,
                }
            } else {
                None
            };
            Ok(Some((
                attribute.value_length(),
                display_name,
                compressed,
                resident,
                wof,
                encrypted,
            )))
        })
        .map_err(ntfs_err)?;

    let Some((size, name, compressed, resident_data, wof, encrypted)) = opened else {
        return Ok(Box::new(OwnedBytesSource::new(Vec::new(), String::new())));
    };

    // CompactOS/WOF: the unnamed stream is a sparse placeholder, the real
    // content is compressed in `WofCompressedData` (`wof.rs`). A file that
    // lost that stream (a damaged or half-deleted record) falls through to
    // its placeholder, as before.
    if let Some(algorithm) = wof {
        if let Ok(stored) = open_stream_of(inner, record, Some(wof::COMPRESSED_STREAM), true) {
            return Ok(Box::new(wof::WofSource::new(stored, algorithm, size, name)));
        }
    }

    // `$Boot`'s $DATA is the volume's first clusters (LCN 0) -- and the
    // `ntfs` crate reads a run at LCN 0 as *sparse*, i.e. all zeros.
    // No other file can start at LCN 0, so serve it straight off the
    // volume's own first `size` bytes.
    if record == KnownNtfsFileRecordNumber::Boot as u64
        && stream_name.is_empty()
        && resident_data.is_none()
    {
        return Ok(Box::new(crate::filesystem::RunFileSource::new(
            Arc::clone(&inner.source),
            vec![(0, size)],
            size,
            name,
            None,
            None,
            None,
        )));
    }

    if let Some(bytes) = resident_data {
        return Ok(Box::new(OwnedBytesSource::new(bytes, name)));
    }

    Ok(Box::new(NtfsStreamSource {
        inner: Arc::clone(inner),
        file_record: record,
        stream_name,
        compressed: compressed && decompress,
        metadata: SourceMetadata {
            display_name: name,
            backend_kind: BackendKind::FsFile,
            origin_path: None,
            size,
            created: None,
            modified: None,
            accessed: None,
            readonly_verified: true,
            // Told to `NtfsFs::open_stream`, which reads an EFS file
            // decrypted when it can (`efs.rs`).
            platform_attributes: if encrypted {
                [(ENCRYPTED.to_string(), "EFS".to_string())].into()
            } else {
                Default::default()
            },
        },
        unit_cache: Mutex::new(Vec::new()),
    }))
}

/// The WOF compression of `file` (`wof.rs`), from its `$REPARSE_POINT`.
/// Follows the `$ATTRIBUTE_LIST` when there is one: a file with several
/// hard links (common for CompactOS system files) keeps its reparse point
/// in an extension record -- ~950 files on a real Windows 11 volume read as
/// zeros when only the base record was searched. A record with no list
/// costs no extra read (its attributes are already in memory). Bounded,
/// like the metadata tab's own walk.
pub(super) fn wof_algorithm(
    file: &NtfsFile,
    fs: &mut DataSourceCursor<'static>,
) -> Option<wof::Algorithm> {
    let mut attrs = file.attributes();
    let mut inspected = 0usize;
    while let Some(item) = attrs.next(fs) {
        inspected += 1;
        if inspected > MAX_ATTRIBUTES_INSPECTED {
            return None;
        }
        let Ok(item) = item else { continue };
        let Ok(attribute) = item.to_attribute() else {
            continue;
        };
        if attribute.ty().ok() == Some(NtfsAttributeType::ReparsePoint) {
            return read_attribute_value(&attribute, fs).and_then(|d| wof::parse_reparse(&d));
        }
    }
    None
}

/// Best-effort recovery assessment for a deleted `file`'s own unnamed
/// $DATA (§24) -- cross-references every cluster its non-resident value
/// still claims (its data runs, straight off the MFT record, need no
/// content read at all) against `bitmap`'s *current* state. `None` when the
/// check can't be made at all: a directory (its "content" is its child
/// list, reconstructed separately by [`NtfsFs::children_of`], not a
/// $DATA stream), no readable $Bitmap, or no $DATA attribute. A resident
/// file is always [`RecoveryStatus::Intact`] outright -- its data lives
/// directly in this very MFT record, which, since it's still parseable as
/// this entry at all, hasn't been reused for anything else.
pub(super) fn recovery_status_for(
    file: &NtfsFile,
    fs: &mut DataSourceCursor<'static>,
    bitmap: Option<&[u8]>,
    cluster_size: u64,
) -> Option<RecoveryStatus> {
    if file.is_directory() {
        return None;
    }
    let bitmap = bitmap?;
    // A WOF-compressed file's unnamed $DATA is an all-sparse placeholder
    // (no cluster to lose): its content is the `WofCompressedData` stream,
    // which must be checked too -- it alone said "intact" for a file whose
    // compressed stream had been overwritten.
    let mut checked = false;
    for name in ["", wof::COMPRESSED_STREAM] {
        let Some(Ok(item)) = file.data(fs, name) else {
            continue;
        };
        let Ok(attribute) = item.to_attribute() else {
            continue;
        };
        checked = true;
        if attribute.is_resident() {
            continue;
        }
        // A stream whose runs can't be read whole was not checked: its state
        // is unknown, never "intact".
        let Ok(NtfsAttributeValue::NonResident(value)) = attribute.value(fs) else {
            return None;
        };
        for run in value.data_runs() {
            let Ok(run) = run else { return None };
            // A sparse run never actually occupied any cluster to begin with.
            let Some(byte_pos) = run.data_position().value() else {
                continue;
            };
            let cluster_start = byte_pos.get() / cluster_size;
            let cluster_count = run.allocated_size() / cluster_size;
            for c in cluster_start..cluster_start + cluster_count {
                let byte = bitmap.get((c / 8) as usize).copied().unwrap_or(0xFF);
                if byte & (1 << (c % 8)) != 0 {
                    return Some(RecoveryStatus::Overwritten);
                }
            }
        }
    }
    checked.then_some(RecoveryStatus::Intact)
}

/// The number of bytes of `attribute`'s non-resident value, starting at
/// `range_start` and up to `range_len`, that are backed by a real (not
/// sparse) Data Run -- per NTFS's own compressed-unit layout, a unit is
/// always either fully real (uncompressed unit) or one leading real run
/// followed by a sparse tail (compressed unit), so summing the real bytes
/// in order until a sparse run is hit gives exactly the stored length.
pub(super) fn real_bytes_in_range(
    fs: &mut DataSourceCursor<'static>,
    attribute: &NtfsAttribute,
    range_start: u64,
    range_len: usize,
) -> ntfs::Result<usize> {
    let NtfsAttributeValue::NonResident(value) = attribute.value(fs)? else {
        return Ok(0);
    };
    let mut logical_pos = 0u64;
    let mut real = 0usize;
    for run in value.data_runs() {
        let Ok(run) = run else { break };
        let run_len = run.allocated_size();
        let run_end = logical_pos + run_len;
        if run_end > range_start {
            let overlap_start = range_start.max(logical_pos);
            let overlap_end = (range_start + range_len as u64).min(run_end);
            if overlap_end > overlap_start {
                if run.data_position().value().is_some() {
                    real += (overlap_end - overlap_start) as usize;
                } else {
                    break; // sparse run reached: nothing stored past here
                }
            }
        }
        logical_pos = run_end;
        if logical_pos >= range_start + range_len as u64 {
            break;
        }
    }
    Ok(real)
}

/// A file's default (or named) $DATA stream, read lazily and on demand
/// through the shared [`NtfsInner`] -- large non-resident content is never
/// loaded upfront (matches `RunFileSource`'s own rationale for FAT/exFAT).
/// Compressed streams are decompressed one LZNT1 unit at a time, cached.
pub(super) struct NtfsStreamSource {
    inner: Arc<NtfsInner>,
    file_record: u64,
    stream_name: String,
    compressed: bool,
    metadata: SourceMetadata,
    /// LRU-ish cache of decompressed compression units: `(unit_index,
    /// bytes)`, most-recently-used last. Only ever populated when
    /// `compressed` -- an uncompressed stream reads straight through the
    /// crate's own non-resident reader, which needs no cache of ours.
    unit_cache: Mutex<Vec<(u64, Vec<u8>)>>,
}

impl NtfsStreamSource {
    fn with_attribute<R>(
        &self,
        f: impl FnOnce(&mut DataSourceCursor<'static>, &NtfsAttribute) -> ntfs::Result<R>,
    ) -> ntfs::Result<R> {
        self.inner.with_reader(|fs| {
            let file = self.inner.ntfs.file(fs, self.file_record)?;
            let item = file
                .data(fs, &self.stream_name)
                .ok_or_else(|| not_found(file.position(), NtfsAttributeType::Data))??;
            let attribute = item.to_attribute()?;
            f(fs, &attribute)
        })
    }

    fn read_uncompressed(&self, offset: u64, buf: &mut [u8]) -> ntfs::Result<usize> {
        self.with_attribute(|fs, attribute| {
            let mut value = attribute.value(fs)?;
            if let NtfsAttributeValue::Resident(r) = &value {
                let data = r.data();
                if offset >= data.len() as u64 {
                    return Ok(0);
                }
                let start = offset as usize;
                let n = buf.len().min(data.len() - start);
                buf[..n].copy_from_slice(&data[start..start + n]);
                return Ok(n);
            }
            value.seek(fs, io::SeekFrom::Start(offset))?;
            value.read(fs, buf)
        })
    }

    fn read_compressed(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        let cluster_size = self.inner.ntfs.cluster_size() as u64;
        let unit_bytes = cluster_size * COMPRESSION_UNIT_CLUSTERS;
        let total_len = self.metadata.size;
        if offset >= total_len || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(total_len - offset);
        let mut filled = 0u64;

        while filled < want {
            let pos = offset + filled;
            let unit_index = pos / unit_bytes;
            let unit_start = unit_index * unit_bytes;
            let unit_len = unit_bytes.min(total_len - unit_start) as usize;
            let unit = self.decompressed_unit(unit_index, unit_start, unit_len)?;

            let within = (pos - unit_start) as usize;
            let n = ((unit.len() - within) as u64).min(want - filled) as usize;
            if n == 0 {
                break;
            }
            buf[filled as usize..filled as usize + n].copy_from_slice(&unit[within..within + n]);
            filled += n as u64;
        }
        Ok(filled as usize)
    }

    fn decompressed_unit(
        &self,
        unit_index: u64,
        unit_start: u64,
        unit_len: usize,
    ) -> Result<Vec<u8>, String> {
        {
            let cache = self.unit_cache.lock().unwrap_or_else(|p| p.into_inner());
            if let Some((_, bytes)) = cache.iter().find(|(idx, _)| *idx == unit_index) {
                return Ok(bytes.clone());
            }
        }

        // The unit's real (non-sparse) stored bytes, measured over the *whole*
        // compression unit -- 16 clusters even for the last, shorter one of a
        // file: a 1 820-byte file is one unit of which a single cluster is
        // stored (compressed) and fifteen are sparse. Measured over the
        // truncated length it looked "fully real" and came back still LZNT1
        // (every small compressed file, e.g. Windows 7's `Report.wer`).
        let full_unit =
            (self.inner.ntfs.cluster_size() as u64 * COMPRESSION_UNIT_CLUSTERS) as usize;
        let stored_len = self
            .with_attribute(|fs, attribute| {
                real_bytes_in_range(fs, attribute, unit_start, full_unit)
            })
            .map_err(|e| e.to_string())?;

        let raw_unit = |this: &Self| -> Result<Vec<u8>, String> {
            let mut raw = vec![0u8; unit_len];
            this.read_uncompressed(unit_start, &mut raw)
                .map_err(|e| e.to_string())?;
            Ok(raw)
        };
        let unit = if stored_len >= full_unit {
            // Fully real, no sparse tail at all -- this unit was stored
            // uncompressed (its compressed form wouldn't have been smaller).
            raw_unit(self)?
        } else if stored_len == 0 {
            vec![0u8; unit_len] // fully sparse unit: all zeros, no LZNT1 involved
        } else {
            let mut stored = vec![0u8; stored_len];
            self.read_uncompressed(unit_start, &mut stored)
                .map_err(|e| e.to_string())?;
            // A unit with a sparse tail is compressed: bytes that do not decode are
            // damage, said as such -- never handed on as the file's content.
            lznt1::decompress_unit(&stored, unit_len)?
        };

        let mut cache = self.unit_cache.lock().unwrap_or_else(|p| p.into_inner());
        if cache.len() >= COMPRESSED_UNIT_CACHE_UNITS {
            cache.remove(0);
        }
        cache.push((unit_index, unit.clone()));
        Ok(unit)
    }
}

impl DataSource for NtfsStreamSource {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.metadata.size || buf.is_empty() {
            return Ok(0);
        }
        if self.compressed {
            self.read_compressed(offset, buf).map_err(io::Error::other)
        } else {
            let want = (buf.len() as u64).min(self.metadata.size - offset) as usize;
            self.read_uncompressed(offset, &mut buf[..want])
                .map_err(|e| io::Error::other(e.to_string()))
        }
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }

    fn extents(&self) -> Option<Vec<(u64, u64)>> {
        let cluster = self.inner.ntfs.cluster_size() as u64;
        self.with_attribute(|fs, attribute| {
            let mut value = attribute.value(fs)?;
            let runs = match &value {
                NtfsAttributeValue::Resident(_) => return Ok(None),
                NtfsAttributeValue::NonResident(v) => {
                    let mut out = Vec::new();
                    for run in v.data_runs() {
                        let run = run?;
                        let at = run
                            .data_position()
                            .value()
                            .map_or(crate::filesystem::RUN_HOLE, |p| p.get());
                        out.push((at, run.allocated_size()));
                        if out.len() >= MAX_EXTENTS {
                            break;
                        }
                    }
                    out
                }
                // Spread over several records: no run list of its own, so
                // the runs are found back from where each position reads.
                NtfsAttributeValue::AttributeListNonResident(_) => {
                    walk_runs(fs, &mut value, cluster)?
                }
            };
            Ok(Some(runs))
        })
        .ok()
        .flatten()
    }
}

/// A small, fully in-memory [`DataSource`] -- resident $DATA and a
/// directory's own $INDEX_ROOT/$INDEX_ALLOCATION bytes are both bounded
/// (resident data is capped well under one MFT record's size; a directory's
/// index is read whole exactly like FAT/exFAT already read a whole
/// directory's bytes), so there's no lazy-reading benefit to chasing here.
pub(super) struct OwnedBytesSource {
    data: Vec<u8>,
    metadata: SourceMetadata,
}

impl OwnedBytesSource {
    pub(super) fn new(data: Vec<u8>, name: String) -> Self {
        let metadata = SourceMetadata {
            display_name: name,
            backend_kind: BackendKind::FsFile,
            origin_path: None,
            size: data.len() as u64,
            created: None,
            modified: None,
            accessed: None,
            readonly_verified: true,
            platform_attributes: Default::default(),
        };
        Self { data, metadata }
    }
}

impl DataSource for OwnedBytesSource {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.data.len() as u64 || buf.is_empty() {
            return Ok(0);
        }
        let start = offset as usize;
        let n = buf.len().min(self.data.len() - start);
        buf[..n].copy_from_slice(&self.data[start..start + n]);
        Ok(n)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }
}

/// The most runs `extents` reports for one stream (a corrupt run list).
const MAX_EXTENTS: usize = 100_000;

/// Where position `pos` of `value` is stored on the volume
/// (`RUN_HOLE`: nowhere, a sparse gap).
fn stored_at(
    fs: &mut DataSourceCursor<'static>,
    value: &mut NtfsAttributeValue,
    pos: u64,
) -> ntfs::Result<u64> {
    value.seek(fs, io::SeekFrom::Start(pos))?;
    Ok(value
        .data_position()
        .value()
        .map_or(crate::filesystem::RUN_HOLE, |p| p.get()))
}

/// The runs of a value spread over several records, found from where its
/// positions read: from each run's start, the clusters that follow on are
/// counted by doubling steps, then halving -- a few seeks per run.
fn walk_runs(
    fs: &mut DataSourceCursor<'static>,
    value: &mut NtfsAttributeValue,
    cluster: u64,
) -> ntfs::Result<Vec<(u64, u64)>> {
    let len = value.len();
    let mut out = Vec::new();
    let mut pos = 0u64;
    while pos < len && out.len() < MAX_EXTENTS {
        let at = stored_at(fs, value, pos)?;
        let clusters = (len - pos).div_ceil(cluster);
        let mut follows = |k: u64| -> ntfs::Result<bool> {
            let p = stored_at(fs, value, pos + k * cluster)?;
            Ok(if at == crate::filesystem::RUN_HOLE {
                p == crate::filesystem::RUN_HOLE
            } else {
                p == at + k * cluster
            })
        };
        // `good` clusters known to follow on; the first that does not, `bad`.
        let mut good = 1u64;
        let mut bad = clusters;
        let mut step = 1u64;
        while good < bad {
            let probe = (good + step - 1).min(bad - 1);
            if follows(probe)? {
                good = probe + 1;
                step *= 2;
            } else {
                bad = probe;
                break;
            }
        }
        while good < bad {
            let mid = (good + bad) / 2;
            if follows(mid)? {
                good = mid + 1;
            } else {
                bad = mid;
            }
        }
        out.push((at, good * cluster));
        pos += good * cluster;
    }
    Ok(out)
}
