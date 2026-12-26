use std::path::PathBuf;
use std::sync::Arc;

use super::device::{HelperTransport, LazyHelperTransport, PhysicalDeviceProvider};
use super::dmg_image::DmgProvider;
use super::ewf_image::EwfProvider;
use super::file_source::FileDataSource;
use super::raw_image::RawImageProvider;
use super::vdisk::VirtualDiskProvider;
use super::{BackendKind, DataSource};
use crate::error::ForensicsError;

/// What the user asked to open. Phase 1 only had `Path`; Phase 2 adds a
/// physical-device identifier (from a prior `device_enum::list_devices`
/// call). `Image` (Phase 4, §5.3) is deliberately a separate variant from
/// `Path` rather than a `Path` sniffed by extension: "Ajouter une image
/// disque…" is its own menu entry, distinct from "Ajouter un fichier…", so
/// the backend_kind a file gets is exactly what the user asked for, not a
/// guess based on its name -- a mis-named `.dd` picked via "Ajouter un
/// fichier…" stays `local_file`, and any file picked via "Ajouter une
/// image disque…" becomes an image regardless of its extension.
pub enum OpenHint {
    Path(PathBuf),
    Device(String),
    Image(PathBuf),
}

/// Extension point for future source types (§25's "Source Providers" box).
/// A provider recognizes the hints it can handle and turns them into a
/// `DataSource`; the registry tries each registered provider in order.
pub trait SourceProvider: Send + Sync {
    fn can_handle(&self, hint: &OpenHint) -> bool;
    fn open(&self, hint: &OpenHint) -> Result<Box<dyn DataSource>, ForensicsError>;
    fn kind(&self) -> BackendKind;
}

#[derive(Default)]
pub struct SourceProviderRegistry(Vec<Box<dyn SourceProvider>>);

impl SourceProviderRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// The registry with the local-file provider (Phase 1) and the
    /// physical-device provider (Phase 2) both registered. `connector` is
    /// how `src-tauri` supplies OS-specific helper launch/elevation —
    /// wrapped in a `LazyHelperTransport` so registering the device
    /// provider here never itself launches or elevates anything; only an
    /// actual `open_device` call does.
    pub fn with_defaults<F>(device_helper_connector: F) -> Self
    where
        F: Fn() -> Result<Arc<dyn HelperTransport>, ForensicsError> + Send + Sync + 'static,
    {
        let mut registry = Self::new();
        // EwfProvider/DmgProvider first: each only claims its own extension,
        // but RawImageProvider claims *any* OpenHint::Image unconditionally,
        // so it must never run first or it would shadow them entirely. It's
        // also the fallback `open()` (below) falls through to when a
        // `.dmg`/`.E01` file's content doesn't actually match its
        // extension's format.
        registry.register(Box::new(EwfProvider));
        registry.register(Box::new(DmgProvider));
        // By content, whatever the name; declines anything else.
        registry.register(Box::new(VirtualDiskProvider));
        registry.register(Box::new(RawImageProvider));
        registry.register(Box::new(LocalFileProvider));
        registry.register(Box::new(PhysicalDeviceProvider::new(Arc::new(
            LazyHelperTransport::new(device_helper_connector),
        ))));
        registry
    }

    pub fn register(&mut self, provider: Box<dyn SourceProvider>) {
        self.0.push(provider);
    }

    /// Tries every provider that `can_handle`s `hint`, in registration
    /// order, moving on to the next on failure instead of committing to the
    /// first match — `can_handle` only means "plausible candidate" (an
    /// extension match for `EwfProvider`/`DmgProvider`), not "confirmed
    /// format". This matters concretely for `.dmg`: a `.dmg` file isn't
    /// always UDIF/sparse-bundle — `hdiutil` itself falls back to treating
    /// an unrecognized one as a plain raw disk image (`CRawDiskImage`,
    /// confirmed live against both a real `hdiutil create` default-format
    /// output and a real MBR+exFAT raw image saved with a `.dmg`
    /// extension — see `dmg_image.rs`'s own test doc comment) rather than
    /// refusing it outright, and so does this registry: `DmgProvider`
    /// failing to find a koly trailer falls through to `RawImageProvider`,
    /// which claims any `OpenHint::Image` unconditionally and so always
    /// succeeds, exactly mirroring that fallback. The last error is
    /// returned if every candidate fails (a real read/permission failure
    /// surfaces from `RawImageProvider` itself, more useful than an
    /// upstream format-specific "not a DMG").
    pub fn open(&self, hint: OpenHint) -> Result<Box<dyn DataSource>, ForensicsError> {
        let mut last_err = None;
        for provider in self.0.iter().filter(|p| p.can_handle(&hint)) {
            match provider.open(&hint) {
                Ok(source) => return Ok(source),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or(ForensicsError::NoProviderFor))
    }
}

pub struct LocalFileProvider;

impl SourceProvider for LocalFileProvider {
    fn can_handle(&self, hint: &OpenHint) -> bool {
        matches!(hint, OpenHint::Path(_))
    }

    fn open(&self, hint: &OpenHint) -> Result<Box<dyn DataSource>, ForensicsError> {
        let OpenHint::Path(path) = hint else {
            return Err(ForensicsError::Unsupported(
                "LocalFileProvider received a non-path hint".into(),
            ));
        };
        Ok(Box::new(FileDataSource::open(path)?))
    }

    fn kind(&self) -> BackendKind {
        BackendKind::LocalFile
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ForensicsError as FE;

    /// `can_handle` returning `true` is only ever "worth trying" -- a
    /// provider whose `open` fails must not stop the search. Doesn't need a
    /// real `SourceProviderRegistry::with_defaults` (which needs a device
    /// helper connector): two bare stub providers are enough to prove the
    /// fallthrough itself.
    struct AlwaysClaimsNeverOpens;
    impl SourceProvider for AlwaysClaimsNeverOpens {
        fn can_handle(&self, _hint: &OpenHint) -> bool {
            true
        }
        fn open(&self, _hint: &OpenHint) -> Result<Box<dyn DataSource>, ForensicsError> {
            Err(FE::Unsupported("nope".into()))
        }
        fn kind(&self) -> BackendKind {
            BackendKind::RawImage
        }
    }

    #[test]
    fn a_provider_that_fails_to_open_falls_through_to_the_next_candidate() {
        let mut registry = SourceProviderRegistry::new();
        registry.register(Box::new(AlwaysClaimsNeverOpens));
        registry.register(Box::new(LocalFileProvider));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("evidence.bin");
        std::fs::write(&path, b"hello").unwrap();
        let source = registry.open(OpenHint::Path(path)).unwrap();
        assert_eq!(source.len(), 5);
    }

    #[test]
    fn a_dmg_named_file_with_no_koly_trailer_falls_back_to_a_raw_image() {
        // Exactly the reported bug: a real MBR+exFAT raw disk image saved
        // with a `.dmg` extension (`hdiutil imageinfo` itself reports
        // "CRawDiskImage"/"UDRW" for such files, not a UDIF format) must
        // still open -- as a raw image, same as `hdiutil attach` falls back
        // to -- rather than erroring out on `DmgProvider`'s "missing koly
        // magic".
        let registry = SourceProviderRegistry::with_defaults(|| {
            Err(FE::Unsupported("no device helper in this test".into()))
                as Result<Arc<dyn super::super::device::HelperTransport>, ForensicsError>
        });
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("not_really_udif.dmg");
        std::fs::write(&path, vec![0u8; 4096]).unwrap();
        let source = registry.open(OpenHint::Image(path)).unwrap();
        assert_eq!(source.metadata().backend_kind, BackendKind::RawImage);
    }
}
