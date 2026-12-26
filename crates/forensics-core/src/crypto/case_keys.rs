//! The private keys of the case's certificates (`case::certificates`), for what
//! decrypts with one (an EFS file, a PDF or an S/MIME message encrypted for a
//! certificate). Published like the passwords (`document_passwords`): whenever
//! the store changes and when a case opens or closes. The generation says a
//! reader's copy is stale.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use super::x509::RsaPrivateKey;

/// A key of the case's certificates, and the certificate it goes with.
#[derive(Debug, Clone)]
pub struct CaseKey {
    pub key: RsaPrivateKey,
    /// The certificate's subject and thumbprint (SHA-1, hexadecimal).
    pub subject: String,
    pub thumbprint: String,
}

impl AsRef<RsaPrivateKey> for CaseKey {
    fn as_ref(&self) -> &RsaPrivateKey {
        &self.key
    }
}

static KEYS: RwLock<Option<Arc<Vec<CaseKey>>>> = RwLock::new(None);
static GENERATION: AtomicU64 = AtomicU64::new(0);

/// Replaces the published keys.
pub fn set(keys: Vec<CaseKey>) {
    *KEYS.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(keys));
    GENERATION.fetch_add(1, Ordering::SeqCst);
}

/// The published keys and their generation.
pub fn get() -> (u64, Arc<Vec<CaseKey>>) {
    let generation = GENERATION.load(Ordering::SeqCst);
    let keys = KEYS
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .unwrap_or_default();
    (generation, keys)
}

/// A key alone, for the tests.
#[cfg(test)]
pub(crate) fn of(key: RsaPrivateKey) -> CaseKey {
    CaseKey {
        key,
        subject: String::new(),
        thumbprint: String::new(),
    }
}
