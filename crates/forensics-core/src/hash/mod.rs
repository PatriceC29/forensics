//! Centralized hashing service (spec §19). A single sequential scan of the
//! source updates every requested algorithm's running digest at once, so
//! asking for N algorithms costs one read pass, not N.

use digest::Digest;
use md5::Md5;
use sha1::Sha1;
use sha2::Sha256;

use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::job::CancellationToken;

pub trait RunningHash: Send {
    fn update(&mut self, data: &[u8]);
    fn finalize_hex(self: Box<Self>) -> String;
}

struct DigestRunner<D: Digest + Send>(D);

impl<D: Digest + Send> RunningHash for DigestRunner<D> {
    fn update(&mut self, data: &[u8]) {
        Digest::update(&mut self.0, data);
    }

    fn finalize_hex(self: Box<Self>) -> String {
        let result = self.0.finalize();
        result.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Extension point: RustCrypto's MD5/SHA-1/SHA-256 are wired up in Phase 1
/// (pure Rust, no system OpenSSL dependency across Windows/macOS/Linux);
/// other algorithms register the same way later without touching
/// `HashService`.
pub trait HashAlgorithm: Send + Sync {
    fn name(&self) -> &'static str;
    fn new_hasher(&self) -> Box<dyn RunningHash>;
}

pub struct Md5Algo;
impl HashAlgorithm for Md5Algo {
    fn name(&self) -> &'static str {
        "MD5"
    }
    fn new_hasher(&self) -> Box<dyn RunningHash> {
        Box::new(DigestRunner(Md5::new()))
    }
}

pub struct Sha1Algo;
impl HashAlgorithm for Sha1Algo {
    fn name(&self) -> &'static str {
        "SHA-1"
    }
    fn new_hasher(&self) -> Box<dyn RunningHash> {
        Box::new(DigestRunner(Sha1::new()))
    }
}

pub struct Sha256Algo;
impl HashAlgorithm for Sha256Algo {
    fn name(&self) -> &'static str {
        "SHA-256"
    }
    fn new_hasher(&self) -> Box<dyn RunningHash> {
        Box::new(DigestRunner(Sha256::new()))
    }
}

pub struct Sha512Algo;
impl HashAlgorithm for Sha512Algo {
    fn name(&self) -> &'static str {
        "SHA-512"
    }
    fn new_hasher(&self) -> Box<dyn RunningHash> {
        Box::new(DigestRunner(sha2::Sha512::new()))
    }
}

/// BLAKE2b-512 -- the "BLAKE2" of `b2sum` and most tools.
pub struct Blake2Algo;
impl HashAlgorithm for Blake2Algo {
    fn name(&self) -> &'static str {
        "BLAKE2"
    }
    fn new_hasher(&self) -> Box<dyn RunningHash> {
        Box::new(DigestRunner(blake2::Blake2b512::new()))
    }
}

pub struct Blake3Algo;
impl HashAlgorithm for Blake3Algo {
    fn name(&self) -> &'static str {
        "BLAKE3"
    }
    fn new_hasher(&self) -> Box<dyn RunningHash> {
        struct Runner(blake3::Hasher);
        impl RunningHash for Runner {
            fn update(&mut self, data: &[u8]) {
                self.0.update(data);
            }
            fn finalize_hex(self: Box<Self>) -> String {
                self.0.finalize().to_hex().to_string()
            }
        }
        Box::new(Runner(blake3::Hasher::new()))
    }
}

/// CRC-32 (IEEE 802.3, the zip/PNG one), shown as 8 hex digits, most
/// significant first -- how `crc32`/7-Zip/X-Ways print it.
pub struct Crc32Algo;
impl HashAlgorithm for Crc32Algo {
    fn name(&self) -> &'static str {
        "CRC-32"
    }
    fn new_hasher(&self) -> Box<dyn RunningHash> {
        struct Runner(crc32fast::Hasher);
        impl RunningHash for Runner {
            fn update(&mut self, data: &[u8]) {
                self.0.update(data);
            }
            fn finalize_hex(self: Box<Self>) -> String {
                format!("{:08x}", self.0.finalize())
            }
        }
        Box::new(Runner(crc32fast::Hasher::new()))
    }
}

/// eDonkey2000's hash: MD4 of each 9 728 000-byte chunk, then MD4 of those
/// chunk hashes concatenated -- or the single chunk's own MD4 when the data
/// fits one chunk. The "blue" variant (the corrected, current one): a size
/// that is an exact multiple of the chunk adds no extra empty-chunk hash, as
/// the original "red" variant did.
pub struct Ed2kAlgo;
const ED2K_CHUNK: usize = 9_728_000;
impl HashAlgorithm for Ed2kAlgo {
    fn name(&self) -> &'static str {
        "ed2k"
    }
    fn new_hasher(&self) -> Box<dyn RunningHash> {
        struct Runner {
            chunk: md4::Md4,
            in_chunk: usize,
            chunk_hashes: Vec<u8>,
        }
        impl RunningHash for Runner {
            fn update(&mut self, mut data: &[u8]) {
                while !data.is_empty() {
                    // A full chunk is only closed once more data follows it:
                    // the last chunk's hash alone is the result for data
                    // that fits exactly one chunk.
                    if self.in_chunk == ED2K_CHUNK {
                        let done = std::mem::take(&mut self.chunk).finalize();
                        self.chunk_hashes.extend_from_slice(&done);
                        self.in_chunk = 0;
                    }
                    let n = data.len().min(ED2K_CHUNK - self.in_chunk);
                    Digest::update(&mut self.chunk, &data[..n]);
                    self.in_chunk += n;
                    data = &data[n..];
                }
            }
            fn finalize_hex(self: Box<Self>) -> String {
                let last = self.chunk.finalize();
                let digest = if self.chunk_hashes.is_empty() {
                    last
                } else {
                    let mut all = md4::Md4::new();
                    Digest::update(&mut all, &self.chunk_hashes);
                    Digest::update(&mut all, last);
                    all.finalize()
                };
                digest.iter().map(|b| format!("{b:02x}")).collect()
            }
        }
        Box::new(Runner {
            chunk: md4::Md4::new(),
            in_chunk: 0,
            chunk_hashes: Vec::new(),
        })
    }
}

/// Every algorithm offered for "Hash 1"/"Hash 2" (Réglages), in display
/// order. Its `name()` is also what's stored with each digest.
pub fn all_algorithms() -> Vec<Box<dyn HashAlgorithm>> {
    vec![
        Box::new(Crc32Algo),
        Box::new(Md5Algo),
        Box::new(Sha1Algo),
        Box::new(Sha256Algo),
        Box::new(Sha512Algo),
        Box::new(Ed2kAlgo),
        Box::new(Blake2Algo),
        Box::new(Blake3Algo),
    ]
}

/// The algorithm stored/shown as `name`, if it's one of [`all_algorithms`].
pub fn algorithm(name: &str) -> Option<Box<dyn HashAlgorithm>> {
    all_algorithms().into_iter().find(|a| a.name() == name)
}

/// Hashes `source` with every one of `algorithms` in a single sequential
/// pass, reusing `buf` -- for many files hashed side by side, where the
/// parallelism is across files (one worker per file), not across the
/// algorithms of one file as [`HashService::compute`] does for a single
/// large source. `(name, hex digest)` in `algorithms`' order.
///
/// `on_read` gets each read's byte count as it happens -- a multi-GB file
/// (a volume-sized sparse `$BadClus:$Bad`, a hibernation file) must move a
/// progress bar while it's being hashed, not only once it's done.
pub fn hash_source(
    source: &dyn DataSource,
    algorithms: &[&dyn HashAlgorithm],
    buf: &mut [u8],
    cancel: &CancellationToken,
    on_read: &mut dyn FnMut(u64),
) -> Result<Vec<(String, String)>, ForensicsError> {
    let mut hashers: Vec<Box<dyn RunningHash>> =
        algorithms.iter().map(|a| a.new_hasher()).collect();
    let total = source.len();
    let mut offset = 0u64;
    while offset < total {
        if cancel.is_cancelled() {
            return Err(ForensicsError::Cancelled);
        }
        let n = source.read_at(offset, buf)?;
        if n == 0 {
            return Err(ForensicsError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("source ended at {offset} of {total} bytes"),
            )));
        }
        for h in hashers.iter_mut() {
            h.update(&buf[..n]);
        }
        offset += n as u64;
        on_read(n as u64);
    }
    Ok(algorithms
        .iter()
        .zip(hashers)
        .map(|(a, h)| (a.name().to_string(), h.finalize_hex()))
        .collect())
}

pub struct HashService {
    algorithms: Vec<Box<dyn HashAlgorithm>>,
}

impl Default for HashService {
    fn default() -> Self {
        Self {
            algorithms: all_algorithms(),
        }
    }
}

impl HashService {
    pub fn new(algorithms: Vec<Box<dyn HashAlgorithm>>) -> Self {
        Self { algorithms }
    }

    /// Computes every algorithm named in `algo_names` over `source`,
    /// reading it once in `chunk_size`-byte windows so memory use stays
    /// bounded regardless of source size (spec §26).
    pub fn compute(
        &self,
        source: &dyn DataSource,
        algo_names: &[&str],
        chunk_size: usize,
        progress: &dyn Fn(u64, u64),
        cancel: &CancellationToken,
    ) -> Result<Vec<(String, String)>, ForensicsError> {
        let mut hashers: Vec<(&'static str, Box<dyn RunningHash>)> = self
            .algorithms
            .iter()
            .filter(|a| algo_names.contains(&a.name()))
            .map(|a| (a.name(), a.new_hasher()))
            .collect();

        let total = source.len();
        let mut offset = 0u64;
        while offset < total {
            if cancel.is_cancelled() {
                return Err(ForensicsError::Cancelled);
            }
            let len = chunk_size.min((total - offset) as usize);
            let end = offset + len as u64;
            let chunk = source.read_range(offset..end)?;
            // A source shorter than it claims (a partition declared past its
            // image's end): the digest would be of other bytes than stated.
            if chunk.len() < len {
                return Err(ForensicsError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!(
                        "source ends at {} bytes, not {total} as it states",
                        offset + chunk.len() as u64
                    ),
                )));
            }

            // Each algorithm's `update` for this chunk is independent of
            // the others, so running them concurrently turns the
            // per-chunk CPU cost from the *sum* of every requested
            // algorithm's cost into just the slowest one's — worthwhile
            // since SHA-256 in particular is meaningfully slower than
            // MD5/SHA-1 in pure software, and computing all three
            // sequentially in one thread left multiple cores idle for the
            // whole hash (observable as high wall-clock time next to low
            // CPU *and* low disk activity in a system monitor).
            std::thread::scope(|scope| {
                for (_, hasher) in hashers.iter_mut() {
                    let chunk = &chunk;
                    scope.spawn(move || hasher.update(chunk));
                }
            });

            offset = end;
            progress(offset, total);
        }

        Ok(hashers
            .into_iter()
            .map(|(name, hasher)| (name.to_string(), hasher.finalize_hex()))
            .collect())
    }
}

#[cfg(test)]
mod tests;
