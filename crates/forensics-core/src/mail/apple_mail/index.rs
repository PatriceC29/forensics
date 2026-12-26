//! Apple Mail's `MailData/Envelope Index` (SQLite, with its `-wal`): the client's
//! own index, one row a message of every mailbox of the profile.
//!
//! The `.emlx` files hold the messages and what the client says of them
//! (`flags`, `date-received`); the index says the same flags (checked
//! message by message on two real profiles: the very same value) and adds what
//! the files do not: **when the user last opened the message**
//! (`date_last_viewed`), the start of its text (`snippet`), and -- for a
//! profile whose messages were not all downloaded or whose files were cleaned
//! -- the messages that **only the index knows**. They become the
//! `apple_mail.index` artefacts, one a message, each told whether the mailbox
//! holds the message ([`case::mail::reconcile_apple_index`]).
//!
//! Layout, from real V6 (macOS 10.14) and V8 (macOS 11) indexes -- `messages`
//! (`sender` and `subject` are rows of `addresses` and `subjects`, dates are Unix
//! seconds, `mailbox` a row of `mailboxes` whose `url` is
//! `imap://<account UUID>/<mailbox>`), `recipients` (`type` 0 for the recipients
//! the headers list first, then copies; one row a person, in `position`
//! order) and `attachments` (`message` in V8, `message_id` in V6).
//! An `.emlx` is named after its message's `ROWID`.

use std::collections::{BTreeMap, HashMap};

use serde_json::{json, Value as Json};

use crate::case::windows_artifacts::NewArtifact;
use crate::sqlite::rows::{int, table_rows_keyed, text};
use crate::sqlite::Database;

/// The artefact kind of an index's rows.
pub const KIND: &str = "apple_mail.index";

/// Messages read at most.
const MAX_MESSAGES: usize = 3_000_000;

/// The client's flag bits, as the `.emlx` keeps them.
const FLAGS: &[(u64, &str)] = &[
    (1, "read"),
    (1 << 1, "deleted"),
    (1 << 2, "answered"),
    (1 << 4, "flagged"),
    (1 << 6, "draft"),
    (1 << 8, "forwarded"),
];

/// Unix seconds as `YYYY-MM-DD HH:MM:SS`; 0 or less is no date.
fn when(seconds: Option<i64>) -> Option<String> {
    crate::dates::text(seconds.filter(|&s| s > 0)?)
}

/// A mailbox URL as its account and its path: `imap://<UUID>/INBOX` ->
/// (`<UUID>`, `INBOX`); `local://.../On%20My%20Mac/Sent` keeps the folders'
/// `/`. The account is what stands between `//` and the next `/`, without the
/// user name some old versions put before an `@`.
pub fn split_url(url: &str) -> (String, String) {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let account = authority.rsplit('@').next().unwrap_or(authority);
    (
        crate::util::percent_decode(account, false),
        crate::util::percent_decode(path, false),
    )
}

/// An address as `Name <address>`, or just the address.
fn person(addresses: &HashMap<i64, (String, Option<String>)>, id: Option<i64>) -> Option<String> {
    let (address, comment) = addresses.get(&id?)?;
    Some(
        match comment
            .as_deref()
            .filter(|c| !c.is_empty() && *c != address)
        {
            Some(name) => format!("{name} <{address}>"),
            None => address.clone(),
        },
    )
}

/// The messages of the index as artefacts. `state` is left as *indexed*: what
/// the mailbox holds is only known once the `.emlx` files are read.
pub fn artifacts(db: &Database) -> Vec<NewArtifact> {
    let mut out = Vec::new();
    artifacts_in_parts(db, usize::MAX, &mut |part| out.extend(part));
    out
}

/// [`artifacts`], handed on `part_rows` at a time as they are made (an index
/// holds hundreds of thousands of messages: written while the rest is made,
/// never held whole). The last call may be short, none is empty unless the
/// index has no message at all.
pub fn artifacts_in_parts(db: &Database, part_rows: usize, emit: &mut dyn FnMut(Vec<NewArtifact>)) {
    let addresses: HashMap<i64, (String, Option<String>)> =
        table_rows_keyed(db, "addresses", Some("ROWID"))
            .iter()
            .filter_map(|r| Some((int(r, "ROWID")?, (text(r, "address")?, text(r, "comment")))))
            .collect();
    let subjects: HashMap<i64, String> = table_rows_keyed(db, "subjects", Some("ROWID"))
        .iter()
        .filter_map(|r| Some((int(r, "ROWID")?, text(r, "subject")?)))
        .collect();
    let mailboxes: HashMap<i64, String> = table_rows_keyed(db, "mailboxes", Some("ROWID"))
        .iter()
        .filter_map(|r| Some((int(r, "ROWID")?, text(r, "url")?)))
        .collect();
    // The people of each message, in the order the client kept them.
    let mut people: HashMap<i64, Vec<(i64, i64, String)>> = HashMap::new();
    for r in table_rows_keyed(db, "recipients", None) {
        // `message_id`/`address_id` (V6, V8), `message`/`address` in later versions.
        let message = int(&r, "message_id").or_else(|| int(&r, "message"));
        let (Some(message), Some(kind)) = (message, int(&r, "type")) else {
            continue;
        };
        let address = int(&r, "address_id").or_else(|| int(&r, "address"));
        if let Some(p) = person(&addresses, address) {
            people
                .entry(message)
                .or_default()
                .push((kind, int(&r, "position").unwrap_or(0), p));
        }
    }
    let mut files: HashMap<i64, Vec<String>> = HashMap::new();
    for r in table_rows_keyed(db, "attachments", None) {
        let message = int(&r, "message").or_else(|| int(&r, "message_id"));
        if let (Some(m), Some(name)) = (message, text(&r, "name")) {
            files.entry(m).or_default().push(name);
        }
    }
    let mut out = Vec::new();
    let mut emitted = false;
    for r in table_rows_keyed(db, "messages", Some("ROWID"))
        .iter()
        .take(MAX_MESSAGES)
    {
        let Some(rowid) = int(r, "ROWID") else {
            continue;
        };
        let subject = {
            // As stored, with its space (`Re: `): `text` would trim it.
            let prefix = match r.get("subject_prefix") {
                Some(crate::sqlite::Value::Text(p)) => p.as_str(),
                _ => "",
            };
            let body = int(r, "subject")
                .and_then(|s| subjects.get(&s).cloned())
                .unwrap_or_default();
            format!("{prefix}{body}")
        };
        let url = int(r, "mailbox").and_then(|m| mailboxes.get(&m).cloned());
        let (account, folder) = url.as_deref().map(split_url).unwrap_or_default();
        let flags = int(r, "flags").map_or(0, |f| f.max(0) as u64);
        let mut crowd = people.remove(&rowid).unwrap_or_default();
        crowd.sort_by_key(|(kind, position, _)| (*kind, *position));
        let who = |kind: i64| -> String {
            crowd
                .iter()
                .filter(|(k, _, _)| *k == kind)
                .map(|(_, _, p)| p.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let sent = when(int(r, "date_sent"));
        let received = when(int(r, "date_received"));
        let mut a = NewArtifact {
            kind: KIND.into(),
            title: Some(subject.clone()).filter(|s| !s.trim().is_empty()),
            occurred: sent.clone().or_else(|| received.clone()),
            origin_locator: Some(format!("message {rowid}")),
            ..Default::default()
        };
        let d: &mut BTreeMap<String, Json> = &mut a.data;
        let mut put = |k: &str, v: Option<String>| {
            if let Some(v) = v.filter(|v| !v.trim().is_empty()) {
                d.insert(k.into(), Json::String(v));
            }
        };
        put("subject", Some(subject));
        put("from", person(&addresses, int(r, "sender")));
        put("to", Some(who(0)));
        put("cc", Some(who(1)));
        put("date", sent);
        put("received", received);
        put("last_viewed", when(int(r, "date_last_viewed")));
        put("state", Some("indexed".into()));
        put(
            "flag_names",
            Some(
                FLAGS
                    .iter()
                    .filter(|(bit, _)| flags & bit != 0)
                    .map(|(_, n)| *n)
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
        );
        put("snippet", text(r, "snippet"));
        put("account", Some(account).filter(|_| url.is_some()));
        put("folder", Some(folder).filter(|_| url.is_some()));
        put("mailbox", url);
        d.insert("rowid".into(), json!(rowid));
        if let Some(size) = int(r, "size").filter(|s| *s > 0) {
            d.insert("size".into(), json!(size));
        }
        if let Some(names) = files.remove(&rowid) {
            d.insert("attachments".into(), json!(names));
        }
        out.push(a);
        if out.len() >= part_rows {
            emitted = true;
            emit(std::mem::take(&mut out));
        }
    }
    if !out.is_empty() || !emitted {
        emit(out);
    }
}
