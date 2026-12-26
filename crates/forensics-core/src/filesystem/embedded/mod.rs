//! Embedded content (§12/§18): the files a document or a cache carries
//! inside itself -- the pictures, OLE objects and macros of an Office
//! document, the thumbnails of a `Thumbs.db` -- shown as the elements of
//! the file, like an archive's (`ArchiveFs`, address prefix `emb`), so that
//! browsing, the viewer, hashes, tags and extraction all reach them.
//!
//! Not archives: a ZIP-based Office document is *also* an archive (its
//! whole package tree is what "Inclure le contenu des archives" lists);
//! here only the parts that are someone's content are kept -- `media/`,
//! `embeddings/`, the document's own thumbnail, `vbaProject.bin`. The OLE2
//! formats (`.doc`, `.xls`, `.ppt`, `Thumbs.db`) are no archives at all:
//! their pictures live in OfficeArt records of a stream, their objects in
//! storages ([`compound`]).
//!
//! Each element says where it came from (`Embedded in`, the part or stream
//! and offset) and whatever its container knew about it (an OLE object's
//! original and temporary paths, a thumbnail's original file name and
//! date, a picture's unique id).

pub mod compound;
pub use mailbox::{element_paths, message_items, tree, MAX_ELEMENTS, MAX_MESSAGE_BYTES};
mod blocks;
mod cached;
pub mod gallery_vault;
mod images;
mod keepsafe;
pub mod local_storage;
mod mailbox;
mod media;
mod package;
mod pdf;
mod quarantine;
mod signal;
pub use signal::decrypted as decrypt_signal_attachment;
mod thumbcache;
mod thumbidx;

use std::sync::Arc;

use super::archive::{ArchiveFs, Content, Item};
use super::{FileSystem, MetadataField};
use crate::datasource::DataSource;
use crate::error::ForensicsError;

/// The address prefix of an embedded element: `<file>!emb:3`.
pub const PREFIX: &str = "emb";

/// Bytes [`sniff`] wants.
pub const SNIFF_LEN: usize = 16;

/// Extensions of files that may hold embedded content.
const HINT_EXTENSIONS: &[&str] = &[
    "doc", "dot", "xls", "xlt", "ppt", "pps", "pot", "docx", "docm", "dotx", "dotm", "xlsx",
    "xlsm", "xltx", "xltm", "pptx", "pptm", "potx", "potm", "ppsx", "odt", "ods", "odp", "ott",
    "ots", "db", "pdf", "mkv", "mka", "webm", "mp4", "m4v", "m4a", "mov", "3gp", "jpg", "jpeg",
    "jpe", "jfif", "tif", "tiff", "psd", "psb", "ico", "cur", "cr2", "nef", "arw", "dng", "orf",
    "rw2", "pef", "srw", "heic", "heif", "avif",
];

/// Whether `name`'s extension suggests embedded content.
pub fn looks_embedded(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(stem, ext)| {
        !stem.is_empty() && HINT_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
    })
}

/// Whether `head` (a file's first [`SNIFF_LEN`] bytes) is a container
/// that can hold some: a compound file or a ZIP.
pub fn sniff(head: &[u8]) -> bool {
    head.starts_with(&super::ole::SIGNATURE)
        || head.starts_with(b"PK\x03\x04")
        || images::sniff(head)
        || media::sniff(head)
        || thumbcache::sniff(head)
        || thumbidx::sniff(head)
        || pdf::sniff(head)
        || mailbox::sniff(head)
}

/// Whether the file named `name` starting with `head` is worth opening: a
/// compound file or a picture container by its signature, a ZIP only when
/// its name says it may be a document (opening every ZIP would cost).
///
/// A file the case holds the key of is one too, whatever its bytes look like: a Silent Phone SCloud
/// object (named by its locator; its key may come from another source of the case -- the messages of
/// the same account on another phone -- and no treatment of its own source lists it), a picture of
/// Private Photo Vault (its key is in an artefact's row, not a message's).
pub fn candidate(name: &str, head: &[u8]) -> bool {
    if crate::crypto::attachment_keys::get(name).is_some() {
        return true;
    }
    // A browser's local storage: the files its sites kept in it, by its name.
    if local_storage::candidate(name, head) {
        return true;
    }
    // A file Microsoft Defender quarantined.
    if quarantine::candidate(name, head) {
        return true;
    }
    // A response a site's service worker kept (Cache Storage).
    if cached::storage_candidate(name, head)
        || cached::morgue_candidate(name, head)
        || cached::firefox_candidate(name)
    {
        return true;
    }
    if head.starts_with(b"PK\x03\x04") {
        looks_embedded(name)
    } else {
        sniff(head)
    }
}

/// The embedded elements of `source` as a tree, or `None` when it has none
/// (or isn't a container this knows).
pub fn open(
    source: Arc<dyn DataSource>,
    name: Option<&str>,
) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
    // A messenger's attachment kept encrypted: its key is the case's, by name.
    // Entered by address, a file has no name given: its source's own is the
    // key of the case's table (the picture of a message opens that way).
    let own = source
        .metadata()
        .display_name
        .rsplit(['/', '\\'])
        .next()
        .filter(|n| !n.is_empty())
        .map(String::from);
    let keyed = name.or(own.as_deref());
    if let Some(items) = signal::items(&source, keyed)
        .or_else(|| keepsafe::items(&source, keyed))
        .or_else(|| cached::items(&source, keyed))
        .or_else(|| cached::storage_items(&source, keyed))
        .or_else(|| cached::morgue_items(&source, keyed))
        .or_else(|| cached::firefox_items(&source, keyed))
        .or_else(|| blocks::items(&source, keyed))
        .or_else(|| gallery_vault::items(&source))
        .or_else(|| local_storage::items(&source, keyed))
        .or_else(|| quarantine::items(&source, keyed))
    {
        return Ok(Some(Box::new(ArchiveFs::new(PREFIX, items))));
    }
    let head = source.read_range(0..SNIFF_LEN as u64).unwrap_or_default();
    // A compound file, a ZIP package, a PDF or a cache is read at random:
    // never over a decompressed stream (`archive::random_access`). A picture
    // or a video is read mostly from its start: copied only when small, a
    // multi-GB video inside an archive is never written to disk for this.
    let source = if head.starts_with(&super::ole::SIGNATURE)
        || head.starts_with(b"PK\x03\x04")
        || pdf::sniff(&head)
        || thumbcache::sniff(&head)
        || thumbidx::sniff(&head)
        || mailbox::sniff(&head)
    {
        super::archive::random_access(source)
    } else if sniff(&head) {
        super::archive::in_memory_if_small(source)
    } else {
        source
    };
    let items = if head.starts_with(&super::ole::SIGNATURE) {
        compound::items(source, name)
    } else if head.starts_with(b"PK\x03\x04") {
        package::items(source, name)?
    } else if pdf::sniff(&head) {
        pdf::items(source, name)
    } else if thumbcache::sniff(&head) {
        thumbcache::items(source, name)
    } else if thumbidx::sniff(&head) {
        thumbidx::items(source, name)
    } else if images::sniff(&head) {
        images::items(source, name)
    } else if media::sniff(&head) {
        media::items(source, name)
    } else if mailbox::sniff(&head) {
        mailbox::items(source, name)
    } else {
        Vec::new()
    };
    if items.is_empty() {
        return Ok(None);
    }
    Ok(Some(Box::new(ArchiveFs::new(PREFIX, items))))
}

/// [`open`] on the file at `address` of `fs`.
pub fn open_by_address(
    fs: &dyn FileSystem,
    address: &str,
    name: Option<&str>,
) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
    let Ok(source) = fs.open_entry("/embedded-probe", Some(address)) else {
        return Ok(None);
    };
    open(Arc::from(source), name)
}

/// The plain file listed under a messenger's attachment kept on disk the way
/// the case's key says (`crypto::attachment_keys`): encrypted (Signal Desktop)
/// or in the body of a Chromium cache entry (WhatsApp Desktop).
pub fn attachment_items(
    name: &str,
    entry: &crate::crypto::attachment_keys::Entry,
) -> Vec<super::archive::Item> {
    if entry.key.is_empty() {
        cached::listed_items(name, entry)
    } else {
        signal::listed_items(name, entry)
    }
}

/// The plain files listed under a block file of Chromium's cache: the bodies
/// the case's messages point into it (`entries`: this file's alone), in the
/// order the container gives them.
pub fn block_items(
    entries: &[(String, crate::crypto::attachment_keys::Entry)],
) -> Vec<super::archive::Item> {
    blocks::listed_items(entries)
}

/// A metadata line.
/// Whether `head` (the first bytes of a plain file, 16 at least) begins as a picture, a video or a document
/// a vault keeps: what tells a vault key that opens a file from one that only gives noise (a vault's
/// file has no MAC).
pub(crate) fn looks_like_vault_file(head: &[u8]) -> bool {
    head.starts_with(&[0xff, 0xd8, 0xff])
        || head.starts_with(b"\x89PNG")
        || head.starts_with(b"GIF8")
        || (head.starts_with(b"RIFF") && head.get(8..12) == Some(&b"WEBP"[..]))
        || head.get(4..8) == Some(&b"ftyp"[..])
        || head.starts_with(b"%PDF")
        || head.starts_with(b"II*\0")
        || head.starts_with(b"MM\0*")
        || head.starts_with(b"PK\x03\x04")
}

pub(crate) fn field(label: &str, value: impl Into<String>) -> MetadataField {
    MetadataField::new(label, value)
}

/// A file element with its metadata.
pub(crate) fn element(
    path: String,
    size: u64,
    content: Content,
    metadata: Vec<MetadataField>,
) -> Item {
    let mut item = Item::new(path, false, size, content);
    item.metadata = metadata;
    item
}

#[cfg(test)]
mod tests;
