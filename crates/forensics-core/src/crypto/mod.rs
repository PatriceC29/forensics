//! Extension point for later phases (spec §15): BitLocker, LUKS, and other
//! volume encryption. `unlock` returns a new `Arc<dyn DataSource>` so
//! downstream partition/filesystem modules never need to know encryption
//! was involved — the decrypted volume is just another data source (§25).
//!
//! [`bitlocker`] is the first real implementation of this stub — hand-rolled
//! against `libyal/libbde` (no Rust crate for the FVE format clears this
//! project's maturity bar), same principle already applied to `vss`/`lvm`.
//! The stub's shape (`DecryptionProvider`/`EncryptionKind`/`Secret`) is
//! unchanged except `Secret` growing from a single opaque byte blob to an
//! opaque tagged one (`SecretKind`) — a BitLocker volume can be unlocked by
//! several different *kinds* of secret (password, recovery key, clear key,
//! external key file) that aren't interchangeable, so the unlock path needs
//! to know which one it was handed, not just its bytes.

pub mod attachment_keys;
pub mod bitlocker;
pub mod case_keys;
pub mod cms;
pub mod defender;
pub mod document_passwords;
pub mod dpapi;
pub mod efs;
pub mod keychain;
pub mod lsa;
pub mod luks;
pub mod office;
pub mod office_binary;
pub mod pkcs12;
pub mod ps4;
pub(crate) mod rc4;
pub mod sam;
pub mod x509;

use std::sync::Arc;

use crate::datasource::DataSource;
use crate::error::ForensicsError;

pub trait DecryptionProvider: Send + Sync {
    fn detect(&self, source: &dyn DataSource) -> Option<EncryptionKind>;
    fn unlock(
        &self,
        source: Arc<dyn DataSource>,
        secret: &Secret,
    ) -> Result<Arc<dyn DataSource>, ForensicsError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionKind {
    BitLocker,
    Luks,
}

/// Deliberately opaque: never `Debug`/`Display` (on itself or on
/// [`SecretKind`]), so a secret can't leak into a log line or panic message
/// by accident (spec §17 — protection of sensitive data in memory).
pub struct Secret {
    kind: SecretKind,
}

pub enum SecretKind {
    /// A human-entered password (BitLocker To Go's "user key", UTF-16LE +
    /// double-SHA256 stretch).
    Password(String),
    /// The 48-digit recovery password, digits only or dash-grouped as
    /// normally displayed (`"471207-278498-..."`).
    RecoveryKey(String),
    /// An unprotected ("clear key") VMK — nothing to derive, the volume
    /// itself carries the unwrapping key in the clear.
    ClearKey,
    /// Raw key bytes already extracted from a `{GUID}.BEK` startup-key
    /// file (see [`bitlocker::format::parse_bek_file`]).
    ExternalKey(Vec<u8>),
}

impl Secret {
    pub fn password(value: String) -> Self {
        Self {
            kind: SecretKind::Password(value),
        }
    }

    pub fn recovery_key(value: String) -> Self {
        Self {
            kind: SecretKind::RecoveryKey(value),
        }
    }

    pub fn clear_key() -> Self {
        Self {
            kind: SecretKind::ClearKey,
        }
    }

    pub fn external_key(bytes: Vec<u8>) -> Self {
        Self {
            kind: SecretKind::ExternalKey(bytes),
        }
    }

    pub(crate) fn kind(&self) -> &SecretKind {
        &self.kind
    }
}
