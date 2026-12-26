//! GrayKey extractions: a folder that holds the ZIP of the phone's files (`<id>-fs-full.zip`,
//! `<id>_files_full.zip`...) and, beside it, what the tool took apart from them -- for an iPhone the
//! keychain, decrypted (`<id>_keychain.plist`: `genp`/`inet`/`cert`/`keys` lists,
//! `messenger::ios_keychain`). `<id>` is the device's identifier (an iPhone's UDID).
//!
//! The ZIP is the volume; the files beside it that carry its identifier are listed in it under
//! [`DIR`] (`ufed::Grafted`), so that the inventory, the artefacts and the messengers find the
//! keychain with the files it opens.
//!
//! The pair is told by the names alone, `<id>_keychain.*` (`<id>_keystore.*`, for an Android: listed,
//! its content is not read) beside an archive whose name starts with the same `<id>`.

use std::path::Path;
use std::sync::Arc;

use super::host::HostFolderFs;
use super::ufed::{Graft, Grafted};
use super::{FileSystem, FsProperty};

/// Where the volume lists the files that were beside its ZIP.
pub const DIR: &str = "/_GrayKey";

/// Entries of a folder looked at.
const MAX_ENTRIES: usize = 100_000;

/// The files of one device in a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extraction {
    /// The device's identifier, as the names give it.
    pub id: String,
    /// Its ZIPs, by name.
    pub zips: Vec<String>,
    /// Its other files, by name: the keychain, the report...
    pub beside: Vec<String>,
}

/// The device's identifier in the name of a file of secrets.
fn id_of_secrets(name: &str) -> Option<&str> {
    let lower = name.to_ascii_lowercase();
    ["_keychain.", "_keystore."]
        .iter()
        .find_map(|s| lower.rfind(s))
        .filter(|at| *at > 0)
        .map(|at| &name[..at])
}

/// Whether `name` is an iPhone's keychain as GrayKey names it: `<UDID>_keychain.plist`.
pub fn is_keychain(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with("_keychain.plist")
        && id_of_secrets(name).is_some_and(|id| {
            id.len() >= 24 && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        })
}

fn is_zip(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".zip")
}

/// The extractions among the files `names` of a folder, and the files that belong to none.
fn sort(names: Vec<String>) -> (Vec<Extraction>, Vec<String>) {
    let mut found: Vec<Extraction> = Vec::new();
    for id in names.iter().filter_map(|n| id_of_secrets(n)) {
        if !found.iter().any(|e| e.id == id) {
            found.push(Extraction {
                id: id.to_string(),
                zips: Vec::new(),
                beside: Vec::new(),
            });
        }
    }
    // The longest identifier first: `<id>` never takes the files of `<id>-2`.
    found.sort_by(|a, b| b.id.len().cmp(&a.id.len()).then(a.id.cmp(&b.id)));
    let mut others = Vec::new();
    for name in names {
        let of = found.iter_mut().find(|e| {
            name.strip_prefix(e.id.as_str())
                .is_some_and(|rest| rest.starts_with(['-', '_', '.']))
        });
        match of {
            Some(e) if is_zip(&name) => e.zips.push(name),
            Some(e) => e.beside.push(name),
            None => others.push(name),
        }
    }
    // Secrets with no archive of the device: nothing to open them for.
    let (with, without): (Vec<_>, Vec<_>) = found.into_iter().partition(|e| !e.zips.is_empty());
    others.extend(without.into_iter().flat_map(|e| e.beside));
    others.sort();
    (with, others)
}

/// The extractions `folder` holds, and what else is in it (the system's own hidden files left out).
/// A link is not followed: it belongs to no extraction.
pub fn in_folder(folder: &Path) -> std::io::Result<(Vec<Extraction>, Vec<String>)> {
    let (mut files, mut not_files) = (Vec::new(), Vec::new());
    for e in std::fs::read_dir(folder)?.take(MAX_ENTRIES).flatten() {
        // A name that is not text can't carry the identifier.
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || ["desktop.ini", "Thumbs.db"].contains(&name.as_str()) {
            continue;
        }
        if e.file_type().is_ok_and(|t| t.is_file()) {
            files.push(name);
        } else {
            not_files.push(name);
        }
    }
    files.sort();
    let (found, mut others) = sort(files);
    others.extend(not_files);
    Ok((found, others))
}

/// The extraction the archive `zip` is of, when the files beside it say so.
pub fn of_zip(zip: &Path) -> Option<Extraction> {
    let name = zip.file_name()?.to_str()?;
    if !is_zip(name) {
        return None;
    }
    let (found, _) = in_folder(zip.parent()?).ok()?;
    found.into_iter().find(|e| e.zips.iter().any(|z| z == name))
}

/// `volume` (the ZIP at `zip`, mounted) with the files beside it under [`DIR`], when it is a GrayKey
/// extraction; as it is otherwise.
pub fn with_files_beside(volume: Box<dyn FileSystem>, zip: &Path) -> Box<dyn FileSystem> {
    let (Some(e), Some(folder), Ok(mut info)) = (of_zip(zip), zip.parent(), volume.info()) else {
        return volume;
    };
    info.properties
        .push(FsProperty::text("ufedTool", "GrayKey"));
    info.properties.push(FsProperty::text("backupUdid", &e.id));
    let graft = Graft {
        at: DIR.into(),
        fs: Arc::new(HostFolderFs::only(folder, e.beside)),
        dir: "/".into(),
    };
    Box::new(Grafted::new(Some(Arc::from(volume)), vec![graft], info))
}

#[cfg(test)]
mod tests;
