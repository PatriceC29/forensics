//! Windows 10's Mail and Calendar app ("Courrier et calendrier",
//! `microsoft.windowscommunicationsapps`), read the way the app keeps its data
//! in `%LOCALAPPDATA%\Comms`.
//!
//! **`UnistoreDB\store.vol`** is an ESE database ([`crate::ese`]) shared by
//! Mail, People and Calendar: `Store` (one row an account), `Folders` (the
//! tree, per store), `Message` (one row a message: subject, sender, times,
//! flags, parent folder -- columns named after the MAPI property they hold,
//! `0037001F` is the subject), `Recipient` (`0C15`: 0 from, 1 to, 2 cc) and
//! `Attachment`. A message's HTML body is a file of its own,
//! **`Unistore\data\<n>\<x>\<row id, 8 hex>000000031013.dat`** (UTF-16LE: the
//! property `1013`, `PR_HTML`), and an attachment's bytes
//! `<attachment row id, 8 hex>000000073701.dat` (`3701`, `PR_ATTACH_DATA_BIN`).
//! The app keeps a body only for what it displayed: the other messages are
//! known by their properties alone.
//!
//! The messages are stored as the Mail treatment stores every message -- a
//! file, an offset and a length -- pointing at the body file when there is one
//! (else at `store.vol`, length 0), with the summary taken from the database.
//! What the message viewer then reads is not a mail file: [`synthesize`]
//! builds the message from its summary and the body, so the whole pane works
//! as for any other client. **Not read yet**: the attachments' bytes (counted
//! in the list, not shown in the message), the contacts and calendar, the
//! transaction logs (`*.jtx`: a database shut down uncleanly is read as it
//! stands), and the content index of these messages.
//!
//! The attachments are rows of `Attachment` (`3704` name, `370E` type, `3712`
//! content id, `0E20` size, `20040013` the message's row); [`synthesize`] adds
//! each as a MIME part, with its bytes when the app kept them (`<attachment
//! row, 8 hex>000000073701.dat`) and none when it did not -- so the list, the
//! opening and the extraction of the message pane work unchanged.

use std::collections::{HashMap, HashSet};

use super::message::Summary;
use super::thunderbird::{Account, Identity};
use super::{Located, MailClient, Role};
use crate::ese::{Database, Value};

pub struct WindowsMail;

impl MailClient for WindowsMail {
    fn id(&self) -> &'static str {
        "windows_mail"
    }

    fn locate(&self, path: &str, _roots: &HashSet<String>) -> Option<Located> {
        let norm = path.replace('\\', "/");
        let comps: Vec<&str> = norm.split('/').filter(|c| !c.is_empty()).collect();
        let at = (0..comps.len().saturating_sub(2)).find(|&i| {
            comps[i].eq_ignore_ascii_case("comms")
                && comps[i + 1].eq_ignore_ascii_case("unistoredb")
        })?;
        (comps.len() == at + 3 && comps[at + 2].eq_ignore_ascii_case("store.vol")).then(|| {
            Located {
                client: "windows_mail",
                role: Role::UnistoreDb,
                profile_root: format!("/{}", comps[..=at].join("/")),
                server_dir: String::new(),
                folder: String::new(),
            }
        })
    }
}

/// The messages of a `store.vol`, with their accounts.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Unistore {
    pub accounts: Vec<Account>,
    pub messages: Vec<UnistoreMessage>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct UnistoreMessage {
    /// The `server_dir` of its account.
    pub account: String,
    /// `boîte de réception`, `Messages envoyés/Archives`...
    pub folder: String,
    /// Its row in the `Message` table: names its body file.
    pub row_id: i64,
    pub summary: Summary,
}

/// The first half of a data file's name, from its row: **not** the row in hex
/// -- the app spells a row `r` as the high nibble, six zeros, then the low
/// nibble (`0x1f` -> `1000000f`, `0x2e` -> `2000000e`; seen on rows up to
/// `0x2e`, identical to plain hex below 16). Above 255 the spelling is not
/// known: plain hex is tried.
fn object_id(row_id: i64) -> String {
    match u8::try_from(row_id) {
        Ok(r) => format!("{:x}000000{:x}", r >> 4, r & 0xf),
        Err(_) => format!("{:08x}", row_id.max(0)),
    }
}

/// The name of a message's HTML body file (UTF-16LE).
pub fn body_file_name(row_id: i64) -> String {
    format!("{}000000031013.dat", object_id(row_id))
}

/// The name of an attachment's data file.
pub fn attachment_file_name(row_id: i64) -> String {
    format!("{}000000073701.dat", object_id(row_id))
}

/// An attachment the database lists for a message.
#[derive(Debug, Clone, PartialEq)]
pub struct AttachmentInfo {
    /// Its row in `Attachment`: names its data file.
    pub row_id: i64,
    pub name: String,
    pub mime: String,
    pub content_id: String,
    pub size: i64,
    /// The app downloaded the attachment (`3701`, `PR_ATTACH_DATA_BIN`): an
    /// attachment of a message it never fetched in full (IMAP) has none.
    pub downloaded: bool,
}

/// The attachments of message `message_row` (its row in `Message`).
pub fn attachments_of(db: &Database, message_row: i64) -> Vec<AttachmentInfo> {
    rows(db, "Attachment")
        .iter()
        .filter(|r| int(r, "20040013") == Some(message_row))
        .filter_map(|r| {
            Some(AttachmentInfo {
                row_id: int(r, "00010003")?,
                name: text(r, "3704001f"),
                mime: text(r, "370e001f"),
                content_id: text(r, "3712001f"),
                size: int(r, "0e200013").unwrap_or(0),
                downloaded: int(r, "3701000b").is_some_and(|d| d != 0),
            })
        })
        .collect()
}

/// The MAPI type a property's column name ends with (`0E060040`: the low
/// 16 bits, `0x40` a FILETIME).
pub(crate) fn prop_type(name: &str) -> u32 {
    name.get(name.len().saturating_sub(4)..)
        .and_then(|t| u32::from_str_radix(t, 16).ok())
        .unwrap_or(0)
}

/// What a property is called, for the ones this has seen the meaning of (the
/// others are shown by their tag).
fn property_label(tag: &str) -> Option<&'static str> {
    Some(match &tag[..tag.len().min(4)] {
        "001a" => "Message-Class",
        "0e08" => "Size",
        "0e1b" => "Has-Attachments",
        "0e07" => "Message-Flags",
        "0e17" => "Message-Status",
        "0e09" => "Parent-Folder-Row",
        "0e06" => "Delivery-Time",
        "3008" => "Last-Modified",
        "3007" => "Created",
        "0039" => "Submit-Time",
        "0017" => "Importance",
        "0036" => "Sensitivity",
        "800c" => "IMAP-Location",
        "825f" => "Code-Page",
        "3002" => "Address-Type",
        "3a0b" => "Sender-Local-Part",
        "0c1f" => "Sender-Display",
        "3fda" => "Preview",
        "1090" => "Flag-Status",
        "1080" => "Icon-Index",
        "1081" => "Last-Verb",
        "1082" => "Last-Verb-Time",
        "007d" => "Transport-Headers",
        "1035" | "1030" | "1031" | "1032" => return None,
        _ => return None,
    })
}

/// `MSGFLAG_*` of `PR_MESSAGE_FLAGS`.
fn message_flags(flags: i64) -> String {
    const NAMES: [(i64, &str); 9] = [
        (0x1, "read"),
        (0x2, "unmodified"),
        (0x4, "submitted"),
        (0x8, "unsent"),
        (0x10, "has-attachments"),
        (0x20, "from-me"),
        (0x40, "associated"),
        (0x80, "resend"),
        (0x100, "rn-pending"),
    ];
    let set: Vec<&str> = NAMES
        .iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, n)| *n)
        .collect();
    let read = if flags & 0x1 == 0 { "unread" } else { "" };
    let all = [read].into_iter().chain(set).filter(|s| !s.is_empty());
    format!("{flags:#x} ({})", all.collect::<Vec<_>>().join(", "))
}

/// A property value as text, by the type its column name ends with.
pub(crate) fn render_property(name: &str, v: &Value) -> Option<String> {
    Some(match (prop_type(name), v) {
        (0x40, Value::Int(t)) => format!("{} UTC", filetime(*t)?),
        (0x0b, Value::Int(b)) => (*b != 0).to_string(),
        (_, Value::Int(n)) => n.to_string(),
        (_, Value::Real(f)) => f.to_string(),
        (_, Value::Text(t)) if t.trim().is_empty() => return None,
        (_, Value::Text(t)) => t.trim().chars().take(300).collect(),
        (_, Value::Bytes(b)) if b.is_empty() => return None,
        (_, Value::Bytes(b)) if b.len() <= 32 => b.iter().map(|x| format!("{x:02x}")).collect(),
        (_, Value::Bytes(b)) => format!("<{} bytes>", b.len()),
        // A multi-valued property: each value shown, set apart.
        (_, Value::List(l)) => {
            let shown: Vec<String> = l.iter().filter_map(|v| render_property(name, v)).collect();
            if shown.is_empty() {
                return None;
            }
            shown.join("; ")
        }
    })
}

/// IMAP's modified UTF-7 (`Messages envoy&AOk-s`) as text.
fn imap_utf7(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let tail = &rest[at + 1..];
        let Some(end) = tail.find('-') else {
            out.push_str(&rest[at..]);
            return out;
        };
        if end == 0 {
            out.push('&');
        } else {
            use base64::Engine;
            let b64 = tail[..end].replace(',', "/");
            let bytes = base64::engine::general_purpose::STANDARD_NO_PAD
                .decode(b64.trim_end_matches('='))
                .unwrap_or_default();
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            out.push_str(&String::from_utf16_lossy(&units));
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Every property the database holds of message `message_row`, as
/// `(label, value)` pairs for its headers: the ones this knows the meaning of
/// by name (flags decoded, the IMAP position split into its UID and folder
/// name), then the others by tag. What the message viewer's own fields already
/// show (subject, addresses, body, message ids) is left out.
pub fn message_properties(db: &Database, message_row: i64) -> Vec<(String, String)> {
    const SHOWN: [&str; 14] = [
        "0037001f", "003d001f", "0c1a001f", "8279001f", "0c1f001f", "3fda001f", "1030001f",
        "1031001f", "1032001f", "00010003", "00020003", "1013000b", "85080041", "80050041",
    ];
    let Some(row) = rows(db, "Message")
        .into_iter()
        .find(|r| int(r, "00010003") == Some(message_row))
    else {
        return Vec::new();
    };
    let mut known = Vec::new();
    let mut others = Vec::new();
    let mut tags: Vec<&String> = row.keys().collect();
    tags.sort();
    for tag in tags {
        if SHOWN.contains(&tag.as_str()) {
            continue;
        }
        let v = &row[tag];
        match (tag.as_str(), v) {
            ("0e070013", Value::Int(f)) => {
                known.push(("Message-Flags".to_string(), message_flags(*f)))
            }
            ("800c001f", Value::Text(t)) => {
                // `<uid>:<folder>:<name>`.
                let mut p = t.splitn(3, ':');
                match (p.next(), p.next(), p.next()) {
                    (Some(uid), Some(folder), Some(name)) => {
                        known.push(("IMAP-UID".to_string(), uid.to_string()));
                        known.push(("IMAP-Folder-Id".to_string(), folder.to_string()));
                        known.push(("IMAP-Folder".to_string(), imap_utf7(name)));
                    }
                    _ => known.push(("IMAP-Location".to_string(), t.clone())),
                }
            }
            _ => {
                let Some(text) = render_property(tag, v) else {
                    continue;
                };
                match property_label(tag) {
                    Some(label) => known.push((label.to_string(), text)),
                    None => others.push((format!("Property-{}", tag.to_ascii_uppercase()), text)),
                }
            }
        }
    }
    known.extend(others);
    known
}

/// A body file of the app's data, whatever its folder.
pub fn is_body_path(path: &str) -> bool {
    let p = path.replace('\\', "/").to_ascii_lowercase();
    p.contains("/unistore/data/") && p.ends_with("1013.dat")
}

/// The database a message with no body points at.
pub fn is_store_path(path: &str) -> bool {
    path.replace('\\', "/")
        .to_ascii_lowercase()
        .ends_with("/unistoredb/store.vol")
}

pub(crate) type Row = HashMap<String, Value>;

/// Every row of a table, columns keyed by their lower-case name, nulls left out.
pub(crate) fn rows(db: &Database, name: &str) -> Vec<Row> {
    let Some(table) = db.table(name) else {
        return Vec::new();
    };
    let names: Vec<String> = table
        .columns
        .iter()
        .map(|c| c.name.to_ascii_lowercase())
        .collect();
    let mut out = Vec::new();
    db.read(table, &mut |row| {
        out.push(
            names
                .iter()
                .zip(row)
                .filter_map(|(n, v)| v.clone().map(|v| (n.clone(), v)))
                .collect(),
        );
        crate::job::room(out.len(), 2_000_000, &table.name)
    });
    out
}

pub(crate) fn int(r: &Row, name: &str) -> Option<i64> {
    r.get(name).and_then(Value::as_int)
}

pub(crate) fn text(r: &Row, name: &str) -> String {
    r.get(name)
        .and_then(Value::as_text)
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// A FILETIME (100 ns since 1601) as UTC `YYYY-MM-DD HH:MM:SS`.
pub(crate) fn filetime(ticks: i64) -> Option<String> {
    let secs = (ticks > 0).then(|| ticks / 10_000_000 - 11_644_473_600)?;
    crate::dates::text(secs)
}

/// `"Name" <address>` into its name and address.
fn split_address(full: &str) -> (String, String) {
    match (full.find('<'), full.rfind('>')) {
        (Some(a), Some(b)) if a < b => (
            full[..a].trim().trim_matches('"').trim().to_string(),
            full[a + 1..b].trim().to_string(),
        ),
        _ => (String::new(), full.trim().to_string()),
    }
}

/// An address as `Name <addr>`.
fn address_text(name: &str, addr: &str) -> String {
    match (name.is_empty() || name == addr, addr.is_empty()) {
        (_, true) => name.to_string(),
        (true, _) => addr.to_string(),
        _ => format!("{name} <{addr}>"),
    }
}

/// The path of every folder (`Folders` row id), the names of its ancestors
/// joined by `/` without the roots (`\\`, `IPM.Root`).
pub(crate) fn folder_paths(db: &Database) -> HashMap<i64, String> {
    // id -> (name, parent).
    let folders: HashMap<i64, (String, Option<i64>)> = rows(db, "Folders")
        .iter()
        .filter_map(|r| {
            let parent = int(r, "0e090013").filter(|p| *p != 0xFFFF_FFFF);
            Some((int(r, "00010003")?, (text(r, "3001001f"), parent)))
        })
        .collect();
    folders
        .keys()
        .map(|&start| {
            let mut id = start;
            let mut names = Vec::new();
            for _ in 0..32 {
                let Some((name, parent)) = folders.get(&id) else {
                    break;
                };
                if !name.is_empty() && name != "\\" && !name.eq_ignore_ascii_case("IPM.Root") {
                    names.push(name.replace('/', "_"));
                }
                match parent {
                    Some(p) => id = *p,
                    None => break,
                }
            }
            names.reverse();
            (start, names.join("/"))
        })
        .collect()
}

/// Reads the accounts and messages of a `store.vol`.
pub fn read_unistore(db: &Database) -> Result<Unistore, String> {
    if db.table("Message").is_none() || db.table("Folders").is_none() {
        return Err("no Message or Folders table (not a Unistore database)".into());
    }
    let folder_paths = folder_paths(db);
    let folder_path = |id: i64| folder_paths.get(&id).cloned().unwrap_or_default();

    // Recipients and attachment counts by message.
    let mut recipients: HashMap<i64, [Vec<String>; 3]> = HashMap::new();
    let mut from: HashMap<i64, (String, String)> = HashMap::new();
    for r in rows(db, "Recipient") {
        let (Some(message), Some(kind)) = (int(&r, "20040013"), int(&r, "0c150013")) else {
            continue;
        };
        let (name, addr) = (text(&r, "3001001f"), text(&r, "3003001f"));
        match kind {
            0 => {
                from.entry(message).or_insert((name, addr));
            }
            1 | 2 => recipients.entry(message).or_default()[(kind - 1) as usize]
                .push(address_text(&name, &addr)),
            _ => {}
        }
    }
    let mut attachments: HashMap<i64, u32> = HashMap::new();
    for r in rows(db, "Attachment") {
        if let Some(m) = int(&r, "20040013") {
            *attachments.entry(m).or_default() += 1;
        }
    }

    let mut messages = Vec::new();
    let mut stores: Vec<i64> = Vec::new();
    for r in rows(db, "Message") {
        let (Some(row_id), Some(store)) = (int(&r, "00010003"), int(&r, "00020003")) else {
            continue;
        };
        // The prefix keeps its trailing space ("RE: ").
        let prefix = r
            .get("003d001f")
            .and_then(Value::as_text)
            .unwrap_or_default();
        let subject = format!("{prefix}{}", text(&r, "0037001f"));
        let (mut from_name, mut from_addr) = (text(&r, "0c1a001f"), text(&r, "8279001f"));
        if from_addr.is_empty() {
            from_addr = split_address(&text(&r, "0c1f001f")).1;
        }
        if from_name.is_empty() && from_addr.is_empty() {
            if let Some((n, a)) = from.get(&row_id) {
                (from_name, from_addr) = (n.clone(), a.clone());
            }
        }
        let to_cc = recipients.get(&row_id);
        let date = [
            int(&r, "0e060040"),
            int(&r, "00390040"),
            int(&r, "30080040"),
        ]
        .into_iter()
        .flatten()
        .find_map(filetime);
        let references = text(&r, "1032001f")
            .split_whitespace()
            .map(str::to_string)
            .collect();
        if !stores.contains(&store) {
            stores.push(store);
        }
        messages.push(UnistoreMessage {
            account: format!("\u{0}{store}"),
            folder: int(&r, "0e090013").map(folder_path).unwrap_or_default(),
            row_id,
            summary: Summary {
                subject,
                from_name,
                from_addr,
                to: to_cc.map(|t| t[0].join(", ")).unwrap_or_default(),
                cc: to_cc.map(|t| t[1].join(", ")).unwrap_or_default(),
                date,
                message_id: text(&r, "1030001f"),
                in_reply_to: text(&r, "1031001f"),
                references,
                attachments: attachments.get(&row_id).copied().unwrap_or(0),
                subject_clear: None,
                // MSGFLAG_READ is Mozilla's "read" bit too.
                status: (int(&r, "0e070013").unwrap_or(0) & 1) as u32,
                pgp: None,
            },
        });
    }

    // The accounts the messages are in, named by the `Store` table.
    let mut accounts: Vec<Account> = Vec::new();
    let mut names: HashMap<i64, String> = HashMap::new();
    for store in stores {
        let row = rows(db, "Store")
            .into_iter()
            .find(|r| int(r, "00010003") == Some(store));
        let (display, owner) = row
            .as_ref()
            .map(|r| (text(r, "3001001f"), split_address(&text(r, "3003001f"))))
            .unwrap_or_default();
        let mut name = if display.is_empty() {
            format!("Store {store}")
        } else {
            display
        };
        if names.values().any(|n| n.eq_ignore_ascii_case(&name)) {
            name = format!("{name} ({store})");
        }
        names.insert(store, name.clone());
        // Every property of the account's `Store` row, and what it holds.
        let mut settings = std::collections::BTreeMap::new();
        for (tag, v) in row.iter().flat_map(|r| r.iter()) {
            if ["00010003", "01060003", "3001001f", "3003001f"].contains(&tag.as_str()) {
                continue;
            }
            let Some(value) = render_property(tag, v) else {
                continue;
            };
            let label = match &tag[..4] {
                "3419" => "Provider",
                "8260" => "Account type",
                "0003" => "Connector",
                "380e" => "Last synchronisation",
                _ => "",
            };
            let key = if label.is_empty() {
                format!("Property {}", tag.to_ascii_uppercase())
            } else {
                label.to_string()
            };
            settings.insert(key, value);
        }
        settings.insert(
            "Database state".into(),
            match (db.clean(), db.replayed()) {
                (true, _) => "shut down cleanly".into(),
                (false, Some(r)) => format!(
                    "not shut down cleanly: {} transaction log(s) replayed in memory ({} operations applied, {} pages changed, {} not replayable)",
                    r.logs,
                    r.applied,
                    r.changed_pages,
                    r.stale_pages.len()
                ),
                (false, None) => "not shut down cleanly: no transaction log (.jtx) found to replay".into(),
            },
        );
        settings.insert(
            "Messages".into(),
            messages
                .iter()
                .filter(|m| m.account == format!("\u{0}{store}"))
                .count()
                .to_string(),
        );
        accounts.push(Account {
            key: format!("store{store}"),
            settings,
            name: name.clone(),
            kind: "windows_mail".into(),
            username: owner.1.clone(),
            server_dir: name,
            store: "unistore".into(),
            identities: vec![Identity {
                key: format!("id{store}"),
                email: owner.1,
                name: owner.0,
                ..Default::default()
            }],
            ..Default::default()
        });
    }
    for m in &mut messages {
        let store: i64 = m.account[1..].parse().unwrap_or_default();
        m.account = names.get(&store).cloned().unwrap_or_default();
    }
    Ok(Unistore { accounts, messages })
}

/// What a message's headers need.
pub struct Headers<'a> {
    pub subject: &'a str,
    pub from_name: &'a str,
    pub from_addr: &'a str,
    pub to: &'a str,
    pub cc: &'a str,
    /// UTC `YYYY-MM-DD HH:MM:SS`.
    pub date: Option<&'a str>,
    pub message_id: &'a str,
    /// More headers, `X-Unistore-<name>: value` (`message_properties`).
    pub extra: &'a [(String, String)],
}

/// An attachment as a MIME part: its description and its bytes (`None`: the
/// app kept no data file for it).
pub struct Part<'a> {
    pub info: &'a AttachmentInfo,
    pub data: Option<&'a [u8]>,
}

/// The message the viewer reads: headers built from the summary, then the
/// body (the app's UTF-16LE HTML, converted; a message with no body file
/// says so), then the attachments as parts. Headers are UTF-8 (RFC 6532),
/// whatever the subject holds.
pub fn synthesize(h: &Headers, body: &[u8], parts: &[Part]) -> Vec<u8> {
    build(h, body, parts, true)
}

/// [`synthesize`] for the content index: no attachment, and no note where the
/// body is missing (it would be indexed as if the message said it).
pub fn synthesize_indexed(h: &Headers, body: &[u8]) -> Vec<u8> {
    build(h, body, &[], false)
}

fn build(h: &Headers, body: &[u8], parts: &[Part], note: bool) -> Vec<u8> {
    let one_line = |s: &str| s.replace(['\r', '\n'], " ");
    let mut out = String::new();
    if !h.from_addr.is_empty() || !h.from_name.is_empty() {
        out.push_str(&format!(
            "From: {}\r\n",
            one_line(&address_text(h.from_name, h.from_addr))
        ));
    }
    for (name, value) in [("To", h.to), ("Cc", h.cc)] {
        if !value.is_empty() {
            out.push_str(&format!("{name}: {}\r\n", one_line(value)));
        }
    }
    if let Some(date) = h
        .date
        .and_then(crate::dates::secs_of)
        .and_then(crate::dates::mail_date)
    {
        out.push_str(&format!("Date: {date}\r\n"));
    }
    out.push_str(&format!("Subject: {}\r\n", one_line(h.subject)));
    if !h.message_id.is_empty() {
        out.push_str(&format!("Message-ID: {}\r\n", one_line(h.message_id)));
    }
    for (name, value) in h.extra {
        let name: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        if !name.is_empty() {
            out.push_str(&format!("X-Unistore-{name}: {}\r\n", one_line(value)));
        }
    }
    out.push_str("MIME-Version: 1.0\r\n");
    const BOUNDARY: &str = "=_unistore_7f3a9c51d2e84b06_=";
    if !parts.is_empty() {
        out.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=\"{BOUNDARY}\"\r\n\r\n--{BOUNDARY}\r\n"
        ));
    }
    let (kind, text) = match decode_body(body) {
        Some(t) => ("html", t),
        None if !note => ("plain", String::new()),
        None => (
            "plain",
            "[Body not kept in the application's cache / corps du message non conservé dans le cache de l'application]"
                .to_string(),
        ),
    };
    out.push_str(&format!(
        "Content-Type: text/{kind}; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
    ));
    out.push_str(&text);
    for p in parts {
        use base64::Engine;
        // What the app did not keep is said in the name the list shows.
        let kept = match (p.data.is_some_and(|d| !d.is_empty()), p.info.downloaded) {
            (true, _) => "",
            (false, false) => " (not downloaded / non téléchargée)",
            (false, true) => " (data file not found / fichier de données introuvable)",
        };
        let name = format!("{}{kept}", one_line(&p.info.name)).replace('"', "'");
        let mime = if p.info.mime.is_empty() || p.info.mime.contains(['\r', '\n', ';']) {
            "application/octet-stream".to_string()
        } else {
            p.info.mime.to_ascii_lowercase()
        };
        let inline = !p.info.content_id.is_empty();
        out.push_str(&format!(
            "\r\n--{BOUNDARY}\r\nContent-Type: {mime}; name=\"{name}\"\r\nContent-Disposition: {}; filename=\"{name}\"\r\n",
            if inline { "inline" } else { "attachment" }
        ));
        if inline {
            out.push_str(&format!("Content-ID: {}\r\n", one_line(&p.info.content_id)));
        }
        out.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
        let encoded = base64::engine::general_purpose::STANDARD.encode(p.data.unwrap_or_default());
        for line in encoded.as_bytes().chunks(76) {
            out.push_str(std::str::from_utf8(line).unwrap_or_default());
            out.push_str("\r\n");
        }
    }
    if !parts.is_empty() {
        out.push_str(&format!("\r\n--{BOUNDARY}--\r\n"));
    }
    out.into_bytes()
}

/// The body file's text: UTF-16LE (with or without a byte-order mark), else
/// UTF-8. `None` for an empty file.
fn decode_body(body: &[u8]) -> Option<String> {
    if body.is_empty() {
        return None;
    }
    let utf16 = body.starts_with(&[0xFF, 0xFE])
        || (body.len() >= 4 && body.len().is_multiple_of(2) && body[1] == 0 && body[3] == 0);
    Some(if utf16 {
        let units: Vec<u16> = body
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .skip(usize::from(body.starts_with(&[0xFF, 0xFE])))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(body).into_owned()
    })
}

#[cfg(test)]
mod tests;
