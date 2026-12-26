//! RAW/DD disk images (cahier des charges §5.3) — byte-for-byte identical
//! to a plain file (a raw sector-by-sector copy), so this backend is just
//! `FileDataSource` reporting a different `backend_kind`. Matched on
//! `OpenHint::Image` specifically, not a `Path` sniffed by extension: the
//! user picks "Ajouter une image disque…" (a separate menu entry from
//! "Ajouter un fichier…") to say a file is an image, rather than the app
//! guessing from its name — on demand, after extension-sniffing turned out
//! to be the wrong call for this project (a real disk image can arrive
//! with any extension, or none).
//!
//! Segmented RAW images (`.001`, `.002`, ...) are deliberately out of scope
//! here: picking the first segment opens only that segment, exactly like
//! an ordinary file would — stitching multiple segments into one virtual
//! source is a separate, later task.

use super::file_source::FileDataSource;
use super::provider::{OpenHint, SourceProvider};
use super::{BackendKind, DataSource};
use crate::error::ForensicsError;

pub struct RawImageProvider;

impl SourceProvider for RawImageProvider {
    fn can_handle(&self, hint: &OpenHint) -> bool {
        matches!(hint, OpenHint::Image(_))
    }

    fn open(&self, hint: &OpenHint) -> Result<Box<dyn DataSource>, ForensicsError> {
        let OpenHint::Image(path) = hint else {
            return Err(ForensicsError::Unsupported(
                "RawImageProvider received a non-image hint".into(),
            ));
        };
        let source = FileDataSource::open_with_kind(path, BackendKind::RawImage)?;
        // An encrypted DMG no password of the case opened (`DmgProvider` came
        // first): refused, never shown as its ciphertext -- recorded so, it
        // would change content once the password is known.
        if super::encrypted_dmg::detect(&source) {
            return Err(ForensicsError::Dmg(super::encrypted_dmg::LOCKED.into()));
        }
        Ok(Box::new(source))
    }

    fn kind(&self) -> BackendKind {
        BackendKind::RawImage
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn only_claims_the_image_hint() {
        let provider = RawImageProvider;
        assert!(provider.can_handle(&OpenHint::Image(Path::new("evidence.dd").to_path_buf())));
        assert!(!provider.can_handle(&OpenHint::Path(Path::new("evidence.dd").to_path_buf())));
        assert!(!provider.can_handle(&OpenHint::Device("disk0".into())));
    }

    #[test]
    fn opens_a_small_file_and_reports_raw_image_kind() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("evidence.dd");
        std::fs::write(&path, b"hello disk image").unwrap();

        let source = RawImageProvider.open(&OpenHint::Image(path)).unwrap();
        assert_eq!(source.metadata().backend_kind, BackendKind::RawImage);
        assert_eq!(source.len(), 16);
    }
}
