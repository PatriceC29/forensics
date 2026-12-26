//! EFS files read decrypted (`crypto::efs`): the volume finds its users'
//! private keys in their own profiles (`Users\<user>\AppData\Roaming\
//! Microsoft\Crypto\RSA\<SID>\`, unlocked through `Protect\<SID>\` with the
//! case's passwords), once per list of passwords, and a file whose `$EFS`
//! holds a FEK one of them opens is read decrypted -- the viewer, the
//! hashes, the extraction get the plain file. Without a key it reads as it
//! is stored, encrypted.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use ntfs::NtfsAttributeType;

use super::metadata::read_attribute_value;
use super::NtfsFs;
use crate::crypto::dpapi::{Blob, MasterKeyFile};
use crate::crypto::efs::{self, Fek};
use crate::crypto::x509::RsaPrivateKey;
use crate::datasource::{DataSource, SourceMetadata};
use crate::filesystem::{FileSystem, RunFileSource};

/// Profiles, key containers of one user at most.
const MAX_ENTRIES: usize = 1000;
/// A key container or master key file larger than this is not one.
const MAX_KEY_FILE: u64 = 1 << 16;
/// An `$EFS` stream larger than this is damage.
const MAX_EFS: usize = 1 << 20;
/// Encrypted FEKs of one file tried, keys kept, at most.
const MAX_FEKS: usize = 16;
const MAX_KEYS: usize = 64;
/// Attributes of one record looked at, at most.
const MAX_ATTRIBUTES: usize = 64;

/// The users' private keys found and the case's certificates' keys, with the
/// passwords they were looked for with and the generation of the case's keys.
pub(super) type KeyCache = Mutex<Option<(Vec<String>, u64, Arc<Vec<RsaPrivateKey>>)>>;

impl NtfsFs {
    /// The private keys the case's passwords open, found once per list, then the
    /// keys of the case's certificates (an exported `.pfx`, an iPhone's keychain).
    fn efs_keys(&self) -> Arc<Vec<RsaPrivateKey>> {
        let passwords = crate::crypto::document_passwords::candidates();
        let (generation, case_keys) = crate::crypto::case_keys::get();
        let mut cache = self.efs_keys.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((seen, seen_generation, keys)) = &*cache {
            if *seen == passwords && *seen_generation == generation {
                return Arc::clone(keys);
            }
        }
        let mut keys = find_keys(self, &passwords);
        keys.extend(case_keys.iter().map(|k| k.key.clone()));
        let keys = Arc::new(keys);
        *cache = Some((passwords, generation, Arc::clone(&keys)));
        keys
    }

    /// `record`'s `$EFS` stream, when it has one.
    fn efs_stream(&self, record: u64) -> Option<Vec<u8>> {
        self.inner
            .with_reader(|fs| {
                let file = self.inner.ntfs.file(fs, record)?;
                let mut attrs = file.attributes();
                let mut seen = 0;
                while let Some(item) = attrs.next(fs) {
                    seen += 1;
                    if seen > MAX_ATTRIBUTES {
                        break;
                    }
                    let Ok(item) = item else { continue };
                    let Ok(attribute) = item.to_attribute() else {
                        continue;
                    };
                    if attribute.ty().ok() == Some(NtfsAttributeType::LoggedUtilityStream)
                        && attribute
                            .name()
                            .is_ok_and(|n| n.to_string_lossy() == "$EFS")
                    {
                        return Ok(read_attribute_value(&attribute, fs));
                    }
                }
                Ok(None)
            })
            .ok()
            .flatten()
            .filter(|b| b.len() <= MAX_EFS)
    }

    /// `stored` (record `record`'s unnamed stream, as stored) read decrypted,
    /// when it is encrypted and a key of the volume's users opens it.
    pub(super) fn efs_decrypted(
        &self,
        record: u64,
        stored: &dyn DataSource,
    ) -> Option<Box<dyn DataSource>> {
        let efs = self.efs_stream(record)?;
        let feks = efs::encrypted_feks(&efs);
        if feks.is_empty() {
            return None;
        }
        let keys = self.efs_keys();
        // Each try is an RSA decryption: bounded, whatever the evidence holds.
        let fek = feks
            .iter()
            .take(MAX_FEKS)
            .find_map(|f| keys.iter().find_map(|k| efs::open_fek(k, f)))?;
        // The stream as stored, whole sectors: the last one goes past the
        // file's size, into its allocation.
        let runs = stored.extents()?;
        let allocated: u64 = runs.iter().map(|r| r.1).sum();
        let raw = RunFileSource::new(
            Arc::clone(&self.inner.source),
            runs,
            allocated,
            String::new(),
            None,
            None,
            None,
        );
        let mut metadata = stored.metadata().clone();
        metadata.size = stored.len();
        Some(Box::new(Decrypted { raw, fek, metadata }))
    }
}

/// Every private key of the volume's users the passwords open.
pub(super) fn find_keys(fs: &NtfsFs, passwords: &[String]) -> Vec<RsaPrivateKey> {
    let dirs = |path: &str| -> Vec<String> {
        fs.read_dir(path)
            .unwrap_or_default()
            .into_iter()
            .filter(|e| e.is_dir && e.name != "." && e.name != "..")
            .take(MAX_ENTRIES)
            .map(|e| e.name)
            .collect()
    };
    let read = |path: &str| -> Option<Vec<u8>> {
        let f = fs.open_file(path).ok()?;
        (f.len() <= MAX_KEY_FILE)
            .then(|| f.read_range(0..f.len()).ok())
            .flatten()
    };
    let mut keys = Vec::new();
    for profiles in ["/Users", "/Documents and Settings"] {
        for user in dirs(profiles) {
            for roaming in ["AppData/Roaming", "Application Data"] {
                let base = format!("{profiles}/{user}/{roaming}/Microsoft");
                for sid in dirs(&format!("{base}/Crypto/RSA")) {
                    let mut master_keys: HashMap<String, Option<Vec<u8>>> = HashMap::new();
                    let folder = format!("{base}/Crypto/RSA/{sid}");
                    let containers = fs.read_dir(&folder).unwrap_or_default();
                    for c in containers.iter().filter(|e| !e.is_dir).take(MAX_ENTRIES) {
                        let Some(bytes) = read(&format!("{folder}/{}", c.name)) else {
                            continue;
                        };
                        let Some(blob) =
                            efs::container_exchange_private(&bytes).and_then(Blob::parse)
                        else {
                            continue;
                        };
                        let master_key =
                            master_keys
                                .entry(blob.master_key.clone())
                                .or_insert_with(|| {
                                    let file =
                                        read(&format!("{base}/Protect/{sid}/{}", blob.master_key))?;
                                    let file = MasterKeyFile::parse(&file)?;
                                    passwords.iter().find_map(|p| file.unlock(&sid, p))
                                });
                        if let Some(key) = master_key
                            .as_deref()
                            .and_then(|mk| blob.decrypt(mk, None))
                            .and_then(|plain| efs::rsa_private_key(&plain))
                        {
                            keys.push(key);
                            if keys.len() >= MAX_KEYS {
                                return keys;
                            }
                        }
                    }
                }
            }
        }
    }
    keys
}

/// An EFS file read decrypted, a sector at a time.
struct Decrypted {
    raw: RunFileSource,
    fek: Fek,
    metadata: SourceMetadata,
}

impl DataSource for Decrypted {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let size = self.metadata.size;
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(size - offset);
        let start = offset / 512 * 512;
        let end = (offset + want).div_ceil(512) * 512;
        let mut sectors = self.raw.read_range(start..end)?;
        sectors.truncate(sectors.len() / 512 * 512);
        self.fek.decrypt(start, &mut sectors);
        let from = (offset - start) as usize;
        let n = (sectors.len().saturating_sub(from)).min(want as usize);
        buf[..n].copy_from_slice(&sectors[from..from + n]);
        Ok(n)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }
}
