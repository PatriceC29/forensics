//! A mailbox's attachments: each message of an mbox file (Thunderbird's
//! local folders, an exported `.mbox`) or a lone `.eml` that carries some is
//! a folder, `NNNNNN subject`, holding its attachments as embedded files --
//! hashable, typed, taggable, viewable like any other element. A message is
//! parsed only to list them (its bytes are read again, and the one
//! attachment decoded, when an element is opened), so a gigabyte mailbox is
//! never in memory.

use std::collections::HashSet;
use std::sync::Arc;

use super::{element, field};
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::archive::{Content, Item};
use crate::mail::{mbox, message};

/// A message read at most (the mail treatment's own cap).
const MAX_MESSAGE: u64 = 256 << 20;
/// Elements listed at most (the archive inclusion's cap).
const MAX_ITEMS: usize = 200_000;
/// Characters of a subject kept in a folder's name.
const SUBJECT_MAX: usize = 80;
/// The folder, inside a message's, of the pictures its body shows.
const INLINE_FOLDER: &str = "Inline images";
/// The start of a message read for its subject and date.
const HEAD: usize = 1 << 20;

/// Header names a message (or an mbox without envelope lines) may open with.
const HEADERS: &[&[u8]] = &[
    b"return-path:",
    b"received:",
    b"delivered-to:",
    b"from:",
    b"message-id:",
    b"mime-version:",
    b"x-mozilla-status",
    b"x-account-key:",
    b"x-uidl:",
];

/// Whether `head` (a file's first few bytes) may start a mailbox or message.
/// Only a hint: [`items`] confirms.
pub(super) fn sniff(head: &[u8]) -> bool {
    if head.starts_with(b"From ") {
        return true;
    }
    let lower = head.to_ascii_lowercase();
    HEADERS.iter().any(|h| {
        let n = h.len().min(lower.len());
        n >= 5 && lower[..n] == h[..n]
    })
}

/// A subject as a folder name: one line, no separator, bounded.
fn clean(subject: &str) -> String {
    let text: String = subject
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '/' | '\\') {
                ' '
            } else {
                c
            }
        })
        .collect();
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let text: String = text.chars().take(SUBJECT_MAX).collect();
    if text.is_empty() {
        "(no subject)".into()
    } else {
        text
    }
}

/// Whether the headers of `raw` say it may carry attachments -- the cheap
/// look that spares parsing every plain message.
fn may_carry_parts(raw: &[u8]) -> bool {
    let end = raw
        .windows(4)
        .take(64 * 1024)
        .position(|w| w == b"\r\n\r\n")
        .or_else(|| raw.windows(2).take(64 * 1024).position(|w| w == b"\n\n"))
        .unwrap_or_else(|| raw.len().min(64 * 1024));
    let head = raw[..end].to_ascii_lowercase();
    head.windows(10).any(|w| w == b"multipart/")
        || head.windows(25).any(|w| w == b"content-disposition: atta")
        || head.windows(14).any(|w| w == b"message/rfc822")
}

/// Where each attachment of message number `seq` (from 1, in the file)
/// sits in the mailbox's tree: `NNNNNN subject/name`, a picture its body
/// shows under `Inline images/`, a repeated name numbered. What the elements
/// are called, and what the Mail view looks them up by.
pub fn element_paths(seq: u32, subject: &str, list: &[message::Attachment]) -> Vec<String> {
    let folder = format!("{seq:06} {}", clean(subject));
    let mut used: HashSet<String> = HashSet::new();
    let mut used_inline: HashSet<String> = HashSet::new();
    list.iter()
        .map(|a| {
            let mut name = if a.name.trim().is_empty() {
                format!("attachment-{}", a.index + 1)
            } else {
                clean(&a.name)
            };
            // Two attachments of a message may share a name.
            let names = if a.inline {
                &mut used_inline
            } else {
                &mut used
            };
            while !names.insert(name.to_lowercase()) {
                name = format!("{} ({})", name, names.len() + 1);
            }
            if a.inline {
                format!("{folder}/{INLINE_FOLDER}/{name}")
            } else {
                format!("{folder}/{name}")
            }
        })
        .collect()
}

/// A message read at most (the mail treatment's own cap).
pub const MAX_MESSAGE_BYTES: u64 = MAX_MESSAGE;
/// Elements listed at most for one mailbox.
pub const MAX_ELEMENTS: usize = MAX_ITEMS;

/// The elements of message number `seq` (from 1) of the mailbox `source`, at
/// `body..end`, whose attachments are `list` (empty: none) and whose headers
/// say `summary`. What both the container and the Mail treatment (which
/// already has the message parsed) build their tree from.
pub fn message_items(
    source: &Arc<dyn DataSource>,
    seq: u32,
    (body, end): (u64, u64),
    summary: &message::Summary,
    list: Vec<message::Attachment>,
) -> Vec<Item> {
    let paths = element_paths(seq, &summary.subject, &list);
    let mut items = Vec::with_capacity(list.len());
    for (a, path) in list.into_iter().zip(paths) {
        let name = path.rsplit('/').next().unwrap_or_default().to_string();
        let index = a.index;
        let src = Arc::clone(source);
        let label = name.clone();
        let content = Content::Lazy(Box::new(move || {
            let raw = src
                .read_range(body..end)
                .map_err(|e| ForensicsError::FileSystem(e.to_string()))?;
            let (_, _, bytes) = message::attachment_bytes(&raw, index)
                .ok_or_else(|| ForensicsError::FileSystem("attachment not found".into()))?;
            Ok(Box::new(BytesSource::named(bytes, label.clone())) as Box<dyn DataSource>)
        }));
        let mut metadata = vec![
            field("Embedded in", "Mailbox message"),
            field("Message", format!("{seq}")),
            field("Subject", summary.subject.clone()),
            field("From", summary.from_addr.clone()),
            field("Content type", a.mime.clone()),
        ];
        if let Some(date) = &summary.date {
            metadata.push(field("Message date", format!("{date} UTC")));
        }
        if let Some(id) = &a.content_id {
            metadata.push(field("Content-ID", id.clone()));
        }
        if a.inline {
            metadata.push(field("Disposition", "inline"));
        }
        if a.is_message {
            metadata.push(field("Kind", "attached message"));
        }
        let mut item = element(path, a.size, content, metadata);
        item.modified = summary.date.clone();
        items.push(item);
    }
    items
}

/// `items` as a tree (`None`: no element).
pub fn tree(items: Vec<Item>) -> Option<Box<dyn crate::filesystem::FileSystem>> {
    (!items.is_empty()).then(|| {
        Box::new(crate::filesystem::archive::ArchiveFs::new(
            super::PREFIX,
            items,
        )) as Box<dyn crate::filesystem::FileSystem>
    })
}

pub(super) fn items(source: Arc<dyn DataSource>, _name: Option<&str>) -> Vec<Item> {
    if !mbox::looks_like_mbox(source.as_ref()) {
        return Vec::new();
    }
    let mut items: Vec<Item> = Vec::new();
    let mut seq = 0u32;
    mbox::scan(source.as_ref(), &mut |entry| {
        seq += 1;
        if entry.is_empty() || entry.len() > MAX_MESSAGE {
            return true;
        }
        let Ok(raw) = source.read_range(entry.body..entry.end) else {
            return true;
        };
        if !may_carry_parts(&raw) {
            return true;
        }
        let list = message::attachment_list(&raw);
        if list.is_empty() {
            return true;
        }
        let summary = message::summarize_head(&raw[..raw.len().min(HEAD)]);
        items.extend(message_items(
            &source,
            seq,
            (entry.body, entry.end),
            &summary,
            list,
        ));
        items.len() < MAX_ITEMS
    });
    items
}
