//! Extension point for later phases: format-specific metadata parsers
//! (EXIF, document properties, ...) beyond the generic `SourceMetadata`
//! exposed by every `DataSource`.

use crate::datasource::DataSource;
use crate::error::ForensicsError;

pub trait MetadataParser: Send + Sync {
    fn name(&self) -> &'static str;
    fn supports(&self, source: &dyn DataSource) -> bool;
    fn parse(&self, source: &dyn DataSource) -> Result<Vec<(String, String)>, ForensicsError>;
}
