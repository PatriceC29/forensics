use forensics_device_protocol::ProtocolError;
use thiserror::Error;

use crate::case::CaseError;

#[derive(Debug, Error)]
pub enum ForensicsError {
    #[error("no case is open")]
    NoCaseOpen,
    #[error("case error: {0}")]
    Case(#[from] CaseError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("no source provider can handle this source")]
    NoProviderFor,
    #[error("source not found: {0}")]
    SourceNotFound(u64),
    #[error("job not found: {0}")]
    JobNotFound(u64),
    #[error("invalid search pattern: {0}")]
    InvalidPattern(String),
    #[error("operation cancelled")]
    Cancelled,
    #[error("unsupported operation: {0}")]
    Unsupported(String),
    #[error("device helper unavailable: {0}")]
    HelperUnavailable(String),
    #[error("device access was not authorized")]
    ElevationCancelled,
    #[error("device helper protocol mismatch: app={app} helper={helper}")]
    ProtocolVersionMismatch { app: u32, helper: u32 },
    #[error("device helper error: {0}")]
    Protocol(#[from] ProtocolError),
    /// Stringified rather than `#[from] ewf::EwfError` -- same convention as
    /// `Unsupported`/`HelperUnavailable` above: this enum doesn't otherwise
    /// depend on any single backend's own error type.
    #[error("E01 image error: {0}")]
    Ewf(String),
    /// Stringified rather than `#[from] dmg::DmgError`, same convention as
    /// `Ewf` above.
    #[error("DMG image error: {0}")]
    Dmg(String),
    /// Stringified rather than `#[from] ntfs::NtfsError`, same convention as
    /// `Ewf`/`Dmg` above.
    #[error("NTFS error: {0}")]
    Ntfs(String),
    /// An APFS container that couldn't be parsed (bad magic, checksum
    /// mismatch, truncated structure). The caller treats it as "no volumes
    /// to enumerate", not a hard failure -- the partition stays a leaf.
    #[error("APFS container error: {0}")]
    Apfs(String),
    /// A VSS catalog/store that couldn't be parsed, or a snapshot read that
    /// hit an unrecoverable structural inconsistency (a block descriptor
    /// chain that never resolves). Same "no volumes/snapshots to
    /// enumerate, not a hard failure" treatment as `Apfs` above -- a
    /// volume with no readable VSS metadata (most of them) just has no
    /// snapshots listed.
    #[error("VSS error: {0}")]
    Vss(String),
    /// An LVM physical volume/metadata that couldn't be parsed, or a
    /// logical volume whose segments can't be resolved into real bytes (an
    /// unsupported segment type, or one referencing a physical volume not
    /// present among this case's already-opened sources). Same "no logical
    /// volumes to enumerate, not a hard failure" treatment as `Apfs`/`Vss`
    /// above for enumeration; opening a specific LV surfaces this as a real
    /// error instead of silently reading wrong bytes.
    #[error("LVM error: {0}")]
    Lvm(String),
    /// A filesystem (§8) that couldn't be mounted or navigated -- unknown
    /// type, implausible geometry, truncated/damaged structure (§22). The
    /// caller degrades gracefully: `mount` returning this means the volume
    /// is shown without a browsable tree, a `read_dir`/`open_file` failure
    /// surfaces as an error in that view without taking the app down.
    #[error("filesystem error: {0}")]
    FileSystem(String),
    /// A BitLocker volume that couldn't be unlocked -- a format parsing
    /// failure (corrupt/unsupported FVE metadata), an unsupported
    /// encryption method (Elephant Diffuser, TPM-protected VMK), or a
    /// secret that doesn't unwrap any VMK on the volume. Always surfaced to
    /// the user as-is (never silently degraded, unlike `Apfs`/`Vss`/`Lvm`
    /// above): a locked volume with no readable content isn't "no volumes
    /// to enumerate", it's the whole point of the operation failing.
    #[error("BitLocker error: {0}")]
    BitLocker(String),
    /// A LUKS volume that could not be read or opened (unsupported cipher, damaged header).
    #[error("LUKS error: {0}")]
    Luks(String),
    /// An encrypted volume (APFS) that no secret of the case opens. Typed so
    /// the application asks for a secret, and asks again once one is added,
    /// without reading a message; the text is what the user is told (and what
    /// the interface, which only receives strings, recognizes it by).
    #[error("{0}")]
    VolumeLocked(String),
    /// A hash database (`hashdb`) that can't be created, read or changed,
    /// or a value it refuses.
    #[error("{0}")]
    HashDb(String),
    /// A file the viewer (`viewer`) can't show: no viewer for its content,
    /// or nothing of it decodable.
    #[error("{0}")]
    Viewer(String),
}

impl ForensicsError {
    /// Whether this is the refusal of a volume no secret opens.
    pub fn is_locked(&self) -> bool {
        matches!(self, ForensicsError::VolumeLocked(_))
    }
}
