//! Extension point for later phases (spec §15): archive formats (zip, 7z,
//! tar, ...), including detection of password-protected/encrypted entries.

use crate::datasource::DataSource;
use crate::error::ForensicsError;

pub trait ArchiveHandler: Send + Sync {
    fn name(&self) -> &'static str;
    fn detect(&self, source: &dyn DataSource) -> bool;
    fn list_entries(&self, source: &dyn DataSource) -> Result<Vec<ArchiveEntry>, ForensicsError>;
}

#[derive(Debug, Clone)]
pub struct ArchiveEntry {
    pub path: String,
    pub size: u64,
    pub encrypted: bool,
}
