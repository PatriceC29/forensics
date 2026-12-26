use super::*;

// --- File hashing -------------------------------------------------------------

/// Read size per call while hashing a file.
pub(super) const HASH_BUFFER: usize = 1024 * 1024;

pub(super) struct FileHashing {
    pub(super) algorithms: Vec<Box<dyn HashAlgorithm>>,
    pub(super) free_space: bool,
    /// Files larger than this (bytes) are left alone: neither counted nor read.
    pub(super) max_size: Option<u64>,
}

/// A file's digests, or why it couldn't be read to the end.
pub(super) type HashOutcome = Result<Vec<(String, String)>, String>;

impl Treatment for FileHashing {
    fn reads_whole_content(&self) -> bool {
        true
    }
    type Out = HashOutcome;
    fn name(&self) -> &'static str {
        "file_hashing"
    }
    fn buffer_len(&self) -> usize {
        HASH_BUFFER
    }
    fn weight(&self, file: &FileForTreatment) -> u64 {
        file.size
    }
    fn process(
        &self,
        fs: &dyn FileSystem,
        file: &FileForTreatment,
        buf: &mut [u8],
        cancel: &CancellationToken,
        on_bytes: &mut dyn FnMut(u64),
    ) -> HashOutcome {
        // A root virtual file ("Free space") is found by its name on
        // FAT/exFAT/ext, not its address: its path is the root's, never stale.
        let path = if file.address.contains(":virtual:") {
            file.path.as_str()
        } else {
            BY_ADDRESS_ONLY
        };
        let source = fs
            .open_entry(path, Some(&file.address))
            .map_err(|e| e.to_string())?;
        // An empty file has no digest (the digest of empty input identifies
        // nothing). Checked on the opened content, not the listed size.
        if source.is_empty() {
            return Ok(Vec::new());
        }
        let algorithms: Vec<&dyn HashAlgorithm> =
            self.algorithms.iter().map(|a| a.as_ref()).collect();
        hash::hash_source(source.as_ref(), &algorithms, buf, cancel, on_bytes)
            .map_err(|e| e.to_string())
    }
    fn store(&self, case: &Case, file_id: i64, out: &HashOutcome) -> Result<(), CaseError> {
        // An unreadable file stores nothing: an empty cell, never a digest
        // of only the part that could be read.
        match out {
            Ok(digests) if digests.is_empty() => {
                for a in &self.algorithms {
                    file_hashes::clear_hash(case.connection(), file_id, a.name())?;
                }
            }
            Ok(digests) => {
                for (algorithm, digest) in digests {
                    file_hashes::store_hash(case.connection(), file_id, algorithm, digest)?;
                }
            }
            Err(_) => {}
        }
        Ok(())
    }
    fn tally(&self, out: &HashOutcome) -> String {
        match out {
            Ok(d) if d.is_empty() => "empty".into(),
            Ok(_) => "hashed".into(),
            Err(_) => "unreadable".into(),
        }
    }
    fn details(&self) -> serde_json::Value {
        serde_json::json!({
            "algorithms": self.algorithms.iter().map(|a| a.name()).collect::<Vec<_>>(),
            "free_space": self.free_space,
            "max_size": self.max_size,
        })
    }
    fn size_limit(&self) -> Option<u64> {
        self.max_size
    }
    fn free_space(&self) -> bool {
        self.free_space
    }
    fn done(
        &self,
        case: Parts,
        source_row: i64,
    ) -> Result<std::collections::HashSet<i64>, CaseError> {
        let names: Vec<&str> = self.algorithms.iter().map(|a| a.name()).collect();
        file_hashes::files_with_all(case, source_row, &names)
    }
}
