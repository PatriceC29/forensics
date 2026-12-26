//! Wire contract between the Forensics host and third-party plugins.
//!
//! Plugins run sandboxed as WebAssembly guests (see the project's Phase-1
//! plan). A WASM guest cannot implement a host-side Rust trait object, so
//! this crate intentionally has zero dependency on `forensics-core`: it only
//! defines a flat, versioned, serde-serializable data schema. A future
//! `forensics-plugin-host` crate will translate between these DTOs and the
//! internal `forensics-core` traits (`SourceProvider`, `FileSystemParser`,
//! `ViewerProvider`, `SearchStrategy`, `CarvingEngine`, `Exporter`, ...).
//!
//! Nothing in this crate is wired to a runtime yet in Phase 1.

use serde::{Deserialize, Serialize};

/// Bumped on any breaking change to this schema. The host refuses to load a
/// plugin whose declared ABI version it does not understand, rather than
/// guessing at compatibility.
pub const PLUGIN_ABI_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub abi_version: u32,
    pub capabilities: Vec<PluginCapability>,
}

/// Each variant corresponds to one `forensics-core` extension point that a
/// future host-side adapter will bridge this plugin into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PluginCapability {
    /// Bridges to `forensics_core::datasource::SourceProvider`.
    SourceFormat,
    /// Bridges to `forensics_core::filesystem::FileSystemParser`.
    FileSystem,
    /// Bridges to `forensics_core::partition::PartitionScheme`.
    PartitionScheme,
    /// Bridges to `forensics_core::viewer::ViewerProvider`.
    Viewer,
    /// Bridges to `forensics_core::search::SearchStrategy`.
    SearchStrategy,
    /// Bridges to `forensics_core::carving::CarvingEngine`.
    Carving,
    /// Bridges to `forensics_core::crypto::DecryptionProvider`.
    Decryption,
    /// Bridges to `forensics_core::archive::ArchiveHandler`.
    Archive,
    /// Bridges to `forensics_core::export::Exporter`.
    Export,
    /// Bridges to `forensics_core::metadata::MetadataParser`.
    Metadata,
}

/// A guest-opaque handle onto a host-managed `DataSource`. Plugins never see
/// a real pointer or file descriptor — they request byte ranges from the
/// host by handle, and the host enforces read-only access underneath.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceHandle(pub u64);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadRangeRequest {
    pub source: SourceHandle,
    pub offset: u64,
    pub length: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadRangeResponse {
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PluginError {
    Unsupported,
    InvalidInput(String),
    HostReadFailed(String),
}
