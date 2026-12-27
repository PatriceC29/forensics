//! The messengers' conversations in the case (`messenger_*`): what the
//! "Messageries" treatment read of an application's own store (`messenger`),
//! one account per store, its conversations, their people, and every message
//! with what it carries. Same conventions as `mail.rs`: free functions on
//! `&Connection`, derived results that a run soft-deletes and replaces
//! (`replace_source`), nothing destroyed (§4).

use std::collections::{HashMap, HashSet};

use rusqlite::{params, Connection, OptionalExtension};

use super::parts::{once, Parts};
use super::CaseError;
use crate::messenger::{Chat, Contact, Fact, Message};

/// Removes what an earlier run found in `source_id`: the next run writes it
/// again, never beside it. A superseded result is no history worth keeping (the
/// journal says a run was made; nothing reads the old rows): it is deleted, as
/// are the ones soft-deleted by earlier versions of the application.
pub fn replace_source(conn: &Connection, source_id: i64) -> Result<(), CaseError> {
    replace_source_of(conn, source_id, &[])
}

/// [`replace_source`] for the accounts of `apps` only (all of them when it is
/// empty): the Messageries run and the phone's own treatment write into the same
/// tables, and neither replaces what the other found.
pub fn replace_source_of(
    conn: &Connection,
    source_id: i64,
    apps: &[&str],
) -> Result<(), CaseError> {
    let accounts = accounts_of(apps);
    let chats = format!("SELECT id FROM messenger_chat WHERE account_id IN ({accounts})");
    let mut removed = 0;
    // Messages first, then the people and conversations they point at, then the
    // accounts (their pictures, with no history of their own, with them).
    for sql in [
        format!("DELETE FROM messenger_message WHERE chat_id IN ({chats})"),
        format!("DELETE FROM messenger_member WHERE chat_id IN ({chats})"),
        format!("DELETE FROM messenger_contact WHERE account_id IN ({accounts})"),
        format!("DELETE FROM messenger_picture WHERE account_id IN ({accounts})"),
        format!("DELETE FROM messenger_chat WHERE account_id IN ({accounts})"),
        format!("DELETE FROM messenger_account WHERE id IN ({accounts})"),
    ] {
        removed += conn.execute(&sql, params![source_id])?;
    }
    if removed == 0 {
        return Ok(());
    }
    super::timeline::build::changed(conn, source_id, super::timeline::Family::Messenger)?;
    // The content index keeps messages by id and knows how far it has been
    // through a source by the newest id ("ids only grow", `fulltext::heads`): the
    // new messages take ids again, so what it holds of the replaced ones goes and
    // the next indexing run starts over for this kind.
    super::fulltext::remove_kind(conn, source_id, super::fulltext::Kind::Messenger)
}

/// Removes some of what [`replace_source_of`] removes: whether there was any. A
/// step of [`super::parts::steps`], run before it.
pub fn clear_some(conn: &Connection, source_id: i64, apps: &[&str]) -> Result<bool, CaseError> {
    let accounts = accounts_of(apps);
    let sql = format!("SELECT EXISTS ({accounts})");
    if !conn.query_row(&sql, [source_id], |r| r.get::<_, bool>(0))? {
        return Ok(false);
    }
    super::timeline::build::changed(conn, source_id, super::timeline::Family::Messenger)?;
    let some = format!(
        "SELECT id FROM messenger_message WHERE chat_id IN
           (SELECT id FROM messenger_chat WHERE account_id IN ({accounts}))"
    );
    Ok(
        super::fulltext::clear_some(conn, source_id, super::fulltext::Kind::Messenger)?
            || super::parts::remove_some(conn, "messenger_message", &some, [source_id])?,
    )
}

/// The accounts of `apps` (all of them when it is empty) in the source `?1`: a query.
fn accounts_of(apps: &[&str]) -> String {
    // The names of applications are this crate's own constants.
    let only = if apps.is_empty() {
        String::new()
    } else {
        let list: Vec<String> = apps
            .iter()
            .map(|a| format!("'{}'", a.replace('\'', "")))
            .collect();
        format!(" AND app IN ({})", list.join(","))
    };
    format!("SELECT id FROM messenger_account WHERE source_id = ?1{only}")
}

/// The applications of `apps` whose container an iPhone backup (`source_id`) holds while no store of theirs was
/// read -- an application that keeps its data out of backups (Snapchat, Signal): an account each that says so
/// (`locked`: `notInBackup`), named by its container. Only a backup's containers are looked at (named by the
/// application's identifier there, never a file name that merely mentions it). How many were noted.
pub fn note_apps_without_store(
    conn: &Connection,
    source_id: i64,
    apps: &[&'static str],
) -> Result<usize, CaseError> {
    let kind: Option<String> = conn
        .query_row(
            "SELECT backend_kind FROM source WHERE id = ?1",
            [source_id],
            |r| r.get(0),
        )
        .optional()?;
    if kind.as_deref() != Some("ios_backup") {
        return Ok(0);
    }
    let read: std::collections::HashSet<String> = conn
        .prepare(
            "SELECT DISTINCT app FROM messenger_account WHERE source_id = ?1 AND deleted_on IS NULL",
        )?
        .query_map([source_id], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    let mut containers: Vec<(i64, String)> = conn
        .prepare(
            "SELECT id, path FROM file_ref WHERE source_id = ?1 AND is_dir = 1 AND deleted_on IS NULL
               AND (path LIKE '/private/var/mobile/Containers/Data/Application/%'
                 OR path LIKE '/private/var/mobile/Containers/Shared/AppGroup/%')",
        )?
        .query_map([source_id], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    // The containers themselves: `/private/var/mobile/Containers/<Data|Shared>/<kind>/<identifier>`.
    containers.retain(|(_, p)| p.split('/').filter(|s| !s.is_empty()).count() == 7);
    containers.sort_by(|a, b| a.1.cmp(&b.1));
    let mut noted = 0;
    for &app in apps {
        if read.contains(app) {
            continue;
        }
        // The marker's words that name a bundle or a group -- not a path, not a vendor's prefix
        // (`com.facebook.` is Facebook's family group too: Messenger is named by its own bundle).
        let mut words: Vec<&str> = crate::messenger::app_path_marker(app)
            .split('|')
            .filter(|w| !w.is_empty() && !w.contains('/') && !w.ends_with('.'))
            .collect();
        if app == "facebook_messenger" {
            words.push("com.facebook.messenger");
        }
        let Some((id, path)) = containers.iter().find(|(_, p)| {
            let name = p.rsplit('/').next().unwrap_or("").to_lowercase();
            words.iter().any(|w| name.contains(w))
        }) else {
            continue;
        };
        let account = crate::messenger::Account {
            app,
            id: None,
            name: Some(path.rsplit('/').next().unwrap_or(path).to_string()),
            facts: vec![
                crate::messenger::Fact {
                    key: "locked".into(),
                    value: "notInBackup".into(),
                },
                crate::messenger::Fact {
                    key: "container".into(),
                    value: path.clone(),
                },
            ],
        };
        add_account(conn, source_id, &account, *id, path)?;
        noted += 1;
    }
    Ok(noted)
}

/// A store's account: `root` is the folder in the volume a message's file path
/// is relative to, `file_id` the store's own row.
pub fn add_account(
    conn: &Connection,
    source_id: i64,
    account: &crate::messenger::Account,
    file_id: i64,
    root: &str,
) -> Result<i64, CaseError> {
    let details = (!account.facts.is_empty())
        .then(|| serde_json::to_string(&account.facts).ok())
        .flatten();
    conn.execute(
        "INSERT INTO messenger_account (source_id, app, identifier, name, file_id, root, details)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            source_id,
            account.app,
            account.id,
            account.name,
            file_id,
            root,
            details
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

/// The conversations of `account_id` and the people of each; the row of each
/// by its key, for the messages.
pub fn add_chats(
    conn: &Connection,
    account_id: i64,
    chats: &[Chat],
) -> Result<HashMap<String, i64>, CaseError> {
    let mut ids = HashMap::with_capacity(chats.len());
    let mut chat = conn.prepare_cached(
        "INSERT INTO messenger_chat
           (account_id, key, kind, name, archived, hidden, removed, unread, last_message, created, creator)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?;
    let mut member = conn.prepare_cached(
        "INSERT INTO messenger_member (chat_id, identifier, name, admin, active)
         VALUES (?1, ?2, ?3, ?4, ?5)",
    )?;
    for c in chats {
        chat.execute(params![
            account_id,
            c.key,
            c.kind.code(),
            c.name,
            c.archived,
            c.hidden,
            c.removed,
            c.unread,
            c.last_message,
            c.created,
            c.creator
        ])?;
        let id = conn.last_insert_rowid();
        ids.insert(c.key.clone(), id);
        for m in &c.members {
            member.execute(params![id, m.id, m.name, m.admin, m.active])?;
        }
    }
    Ok(ids)
}

/// A profile picture ready for the case: the miniature (`jpeg`) and the file
/// of the volume it was made from, when there was one.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredPicture {
    pub owner: crate::messenger::PictureOwner,
    pub key: String,
    pub path: Option<String>,
    pub jpeg: Option<Vec<u8>>,
}

/// The profile pictures of `account_id`.
pub fn add_pictures(
    conn: &Connection,
    account_id: i64,
    pictures: &[StoredPicture],
) -> Result<(), CaseError> {
    let mut stmt = conn.prepare_cached(
        // One owner may come twice (a person's number and their LID, a repeated
        // row): a miniature already made is never replaced by none.
        "INSERT INTO messenger_picture (account_id, owner, key, path, data)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (account_id, owner, key) DO UPDATE SET
           path = CASE WHEN excluded.data IS NOT NULL THEN excluded.path
                       ELSE COALESCE(path, excluded.path) END,
           data = COALESCE(excluded.data, data)",
    )?;
    for p in pictures {
        stmt.execute(params![account_id, p.owner.code(), p.key, p.path, p.jpeg])?;
    }
    Ok(())
}

/// An owner's miniature: `(account, owner, key, JPEG)`.
pub type AvatarFound = (i64, String, String, Vec<u8>);

/// The miniatures of the owners named -- those that have one.
pub fn pictures_of(
    conn: &Connection,
    wanted: &[(i64, String, String)],
) -> Result<Vec<AvatarFound>, CaseError> {
    let mut stmt = conn.prepare_cached(
        "SELECT data FROM messenger_picture
         WHERE account_id = ?1 AND owner = ?2 AND key = ?3 AND data IS NOT NULL",
    )?;
    let mut out = Vec::new();
    for (account, owner, key) in wanted {
        let found: Option<Vec<u8>> = stmt
            .query_row(params![account, owner, key], |r| r.get(0))
            .optional()?;
        if let Some(data) = found {
            out.push((*account, owner.clone(), key.clone(), data));
        }
    }
    Ok(out)
}

/// The people of `account_id`.
pub fn add_contacts(
    conn: &Connection,
    account_id: i64,
    contacts: &[Contact],
) -> Result<(), CaseError> {
    let mut stmt = conn.prepare_cached(
        "INSERT INTO messenger_contact
           (account_id, identifier, name, push_name, phone, phone_label, lid, about, about_date,
            address_book, chat_count, last_seen)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
    )?;
    for c in contacts {
        stmt.execute(params![
            account_id,
            c.id,
            c.name,
            c.push_name,
            c.phone,
            c.phone_label,
            c.lid,
            c.about,
            c.about_date,
            c.address_book,
            c.chats,
            c.last_seen
        ])?;
    }
    Ok(())
}

/// Writes `messages` (a conversation that is not in `chats` is skipped); how
/// many were written.
pub fn add_messages(
    conn: &Connection,
    chats: &HashMap<String, i64>,
    messages: &[Message],
) -> Result<usize, CaseError> {
    let mut stmt = conn.prepare_cached(
        "INSERT INTO messenger_message
           (chat_id, row_id, message_id, from_me, sender, sender_name, sent, kind, body, status,
            starred, event, att_path, att_thumb, att_url, att_title, att_size, att_duration,
            att_latitude, att_longitude, att_contact, att_key, quote, reactions, edits, receipts, forwarded,
            att_thumb_data)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28)",
    )?;
    let mut written = 0;
    for m in messages {
        let Some(&chat) = chats.get(&m.chat) else {
            continue;
        };
        let a = m.attachment.as_ref();
        stmt.execute(params![
            chat,
            m.row,
            m.id,
            m.from_me,
            m.sender,
            m.sender_name,
            m.sent,
            m.kind.code(),
            m.text,
            m.status,
            m.starred,
            m.event,
            a.and_then(|a| a.path.as_deref()),
            a.and_then(|a| a.thumbnail.as_deref()),
            a.and_then(|a| a.url.as_deref()),
            a.and_then(|a| a.title.as_deref()),
            a.and_then(|a| a.size).map(|s| s as i64),
            a.and_then(|a| a.duration_s).map(|s| s as i64),
            a.and_then(|a| a.latitude),
            a.and_then(|a| a.longitude),
            a.and_then(|a| a.contact.as_deref()),
            a.and_then(|a| a.key.as_deref()),
            m.quote,
            m.reactions,
            m.edits,
            m.receipts,
            m.forwarded,
            a.and_then(|a| a.thumbnail_data.as_deref()),
        ])?;
        written += 1;
    }
    Ok(written)
}

/// What a source's run is left with once every part is written: each
/// conversation's message count and, for a message with a file, the file of
/// the volume it names (`att_file_id`: the account's `root`, then the
/// message's own relative path). The case is given back between two steps.
pub fn finish_source(case: Parts, source_id: i64) -> Result<(), CaseError> {
    once(case, |conn| {
        conn.execute(
            "UPDATE messenger_chat SET message_count = (
               SELECT COUNT(*) FROM messenger_message m WHERE m.chat_id = messenger_chat.id AND m.deleted_on IS NULL)
             WHERE deleted_on IS NULL AND account_id IN (
               SELECT id FROM messenger_account WHERE source_id = ?1 AND deleted_on IS NULL)",
            params![source_id],
        )?;
        Ok(())
    })?;
    let accounts: Vec<(i64, String)> = once(case, |conn| {
        let mut stmt = conn.prepare(
            "SELECT id, root FROM messenger_account
             WHERE source_id = ?1 AND deleted_on IS NULL AND root IS NOT NULL",
        )?;
        let rows = stmt.query_map(params![source_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    })?;
    let links = [
        "UPDATE messenger_message SET att_file_id = (
           SELECT f.id FROM file_ref f
           WHERE f.source_id = ?1 AND f.deleted_on IS NULL
             AND f.path = CASE WHEN messenger_message.att_path LIKE '/%'
                               THEN messenger_message.att_path
                               ELSE ?2 || '/' || messenger_message.att_path END
           ORDER BY f.is_deleted LIMIT 1)
         WHERE att_path IS NOT NULL AND deleted_on IS NULL
           AND chat_id IN (SELECT id FROM messenger_chat WHERE account_id = ?3)",
        // The miniature the application kept beside a message that has no file
        // (never downloaded, or since deleted): it still draws something.
        "UPDATE messenger_message SET att_thumb_file_id = (
           SELECT f.id FROM file_ref f
           WHERE f.source_id = ?1 AND f.deleted_on IS NULL
             AND f.path = CASE WHEN messenger_message.att_thumb LIKE '/%'
                               THEN messenger_message.att_thumb
                               ELSE ?2 || '/' || messenger_message.att_thumb END
           ORDER BY f.is_deleted LIMIT 1)
         WHERE att_thumb IS NOT NULL AND deleted_on IS NULL
           AND chat_id IN (SELECT id FROM messenger_chat WHERE account_id = ?3)",
        "UPDATE messenger_picture SET file_id = (
           SELECT f.id FROM file_ref f
           WHERE f.source_id = ?1 AND f.deleted_on IS NULL
             AND f.path = CASE WHEN messenger_picture.path LIKE '/%'
                               THEN messenger_picture.path
                               ELSE ?2 || '/' || messenger_picture.path END
           LIMIT 1)
         WHERE path IS NOT NULL AND account_id = ?3",
    ];
    for (account, root) in accounts {
        let of = params![source_id, root.trim_end_matches('/'), account];
        for link in links {
            once(case, |conn| Ok(conn.execute(link, of)?))?;
        }
    }
    // A miniature kept for a message whose file (or the file of its
    // miniature) the volume has, live, is never drawn: that file is. Freed. One
    // whose file is a deleted entry (overwritten, emptied) stays: it may be the
    // only intact picture.
    once(case, |conn| {
        conn.execute(
            "UPDATE messenger_message SET att_thumb_data = NULL
             WHERE att_thumb_data IS NOT NULL AND deleted_on IS NULL
               AND (EXISTS (SELECT 1 FROM file_ref f WHERE f.id = att_file_id AND f.is_deleted = 0)
                    OR EXISTS (SELECT 1 FROM file_ref f WHERE f.id = att_thumb_file_id AND f.is_deleted = 0))
               AND chat_id IN (SELECT c.id FROM messenger_chat c JOIN messenger_account a ON a.id = c.account_id
                               WHERE a.source_id = ?1 AND a.deleted_on IS NULL)",
            params![source_id],
        )?;
        Ok(())
    })?;
    once(case, |conn| count_contact_chats(conn, source_id))?;
    once(case, |conn| link_by_name_and_size(conn, source_id))
}

/// Each contact's conversation count, by the rule that lists them
/// ([`contact_chats`]: a conversation keyed by either of their identifiers, or
/// one they are a member of): the figure beside a contact and the list in its
/// details are one answer, whatever the reader counted. Every conversation once,
/// not once for each contact: 3 000 of these and 1 500 conversations took 18 s.
fn count_contact_chats(conn: &Connection, source_id: i64) -> Result<(), CaseError> {
    let accounts = "(SELECT id FROM messenger_account WHERE source_id = ?1 AND deleted_on IS NULL)";
    let mut of: HashMap<(i64, String), HashSet<i64>> = HashMap::new();
    for (who, from) in [
        ("c.key", "messenger_chat c"),
        (
            "m.identifier",
            "messenger_chat c JOIN messenger_member m ON m.chat_id = c.id",
        ),
    ] {
        let mut stmt = conn.prepare(&format!(
            "SELECT c.account_id, {who}, c.id FROM {from}
             WHERE c.deleted_on IS NULL AND c.account_id IN {accounts}"
        ))?;
        let mut rows = stmt.query([source_id])?;
        while let Some(r) = rows.next()? {
            let who = (r.get(0)?, r.get(1)?);
            of.entry(who).or_default().insert(r.get(2)?);
        }
    }
    let mut contacts = conn.prepare(&format!(
        "SELECT id, account_id, identifier, COALESCE(lid, '') FROM messenger_contact
         WHERE deleted_on IS NULL AND account_id IN {accounts}"
    ))?;
    let contacts = contacts.query_map([source_id], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
    })?;
    let contacts: Vec<(i64, i64, String, String)> = contacts.collect::<Result<_, _>>()?;
    let mut set = conn.prepare("UPDATE messenger_contact SET chat_count = ?2 WHERE id = ?1")?;
    for (id, account, identifier, lid) in contacts {
        let chats: HashSet<i64> = [identifier, lid]
            .into_iter()
            .filter_map(|who| of.get(&(account, who)))
            .flatten()
            .copied()
            .collect();
        set.execute(params![id, chats.len() as i64])?;
    }
    Ok(())
}

/// A Skype message names its file and gives its size, nothing more (the
/// application keeps no copy beside its databases): the file of the volume
/// with that name and that size, the only one, is the message's -- a received
/// file the user saved, or opened from the app, anywhere on the volume.
fn link_by_name_and_size(conn: &Connection, source_id: i64) -> Result<(), CaseError> {
    let mut wanting: Vec<(i64, String, i64)> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT m.id, m.att_title, m.att_size FROM messenger_message m
             JOIN messenger_chat c ON c.id = m.chat_id
             JOIN messenger_account a ON a.id = c.account_id
             WHERE a.source_id = ?1 AND a.app = 'skype' AND a.deleted_on IS NULL
               AND m.deleted_on IS NULL AND m.att_file_id IS NULL
               AND m.att_title IS NOT NULL AND m.att_size > 0",
        )?;
        let rows = stmt.query_map(params![source_id], |r| {
            Ok((r.get(0)?, r.get::<_, String>(1)?, r.get(2)?))
        })?;
        for row in rows {
            wanting.push(row?);
        }
    }
    if wanting.is_empty() {
        return Ok(());
    }
    let sizes: HashSet<i64> = wanting.iter().map(|(_, _, s)| *s).collect();
    let mut found: HashMap<(String, i64), Vec<i64>> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT id, name, size_bytes FROM file_ref
             WHERE source_id = ?1 AND is_dir = 0 AND deleted_on IS NULL AND size_bytes > 0",
        )?;
        let rows = stmt.query_map(params![source_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        for row in rows {
            let (id, name, size) = row?;
            if sizes.contains(&size) {
                found
                    .entry((name.to_lowercase(), size))
                    .or_default()
                    .push(id);
            }
        }
    }
    let mut set = conn.prepare("UPDATE messenger_message SET att_file_id = ?2 WHERE id = ?1")?;
    for (message, title, size) in wanting {
        if let Some([file]) = found.get(&(title.to_lowercase(), size)).map(Vec::as_slice) {
            set.execute(params![message, file])?;
        }
    }
    Ok(())
}

/// A message's attachment file the application keeps encrypted: the file of
/// the volume it names, and the key (with the size and name) that opens it.
#[derive(Debug, Clone, PartialEq)]
pub struct KeyedAttachment {
    pub file_id: i64,
    pub address: String,
    pub path: String,
    /// The file's own name (a hash): what `crypto::attachment_keys` is keyed by.
    pub name: String,
    pub entry: crate::crypto::attachment_keys::Entry,
}

/// Every live message's keyed attachment, by file name -- once per file.
fn keyed_attachments(
    conn: &Connection,
    source_id: Option<i64>,
) -> Result<Vec<KeyedAttachment>, CaseError> {
    use base64::Engine;
    let mut stmt = conn.prepare(
        "SELECT m.att_path, m.att_key, m.att_size, m.att_title, f.id, f.address, f.path
         FROM messenger_message m
         JOIN messenger_chat c ON c.id = m.chat_id
         JOIN messenger_account a ON a.id = c.account_id
         LEFT JOIN file_ref e ON e.id = m.att_file_id
         LEFT JOIN file_ref f ON f.id = CASE WHEN e.address LIKE '%!emb:%'
                                             THEN e.parent_file_id ELSE e.id END
         WHERE m.deleted_on IS NULL AND m.att_key IS NOT NULL
           AND (m.att_path IS NOT NULL OR m.att_key LIKE 'scloud:%')
           AND a.deleted_on IS NULL AND (?1 IS NULL OR a.source_id = ?1)
         ORDER BY m.id",
    )?;
    let rows = stmt.query_map(params![source_id], |r| {
        Ok((
            r.get::<_, Option<String>>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<i64>>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, Option<i64>>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, Option<String>>(6)?,
        ))
    })?;
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for row in rows {
        let (att_path, key, size, title, file_id, address, path) = row?;
        // Silent Phone's SCloud objects: no file of the message's own, a key for each object, the
        // file named by its locator (in any source of the case).
        let objects = crate::messenger::silent_phone::parse_scloud_att_key(&key);
        if !objects.is_empty() {
            let count = objects.iter().filter(|(r, _, _)| r != "o").count();
            for (role, locator, k) in objects {
                if !seen.insert((locator.clone(), None)) {
                    continue;
                }
                let base = title.clone().unwrap_or_else(|| "attachment".into());
                let shown = match role.as_str() {
                    "o" => format!("{base} (metadata and segments)"),
                    _ if count == 1 => base,
                    n => format!(
                        "{base} (segment {} of {count})",
                        n.parse::<u64>().map_or(0, |n| n.saturating_add(1))
                    ),
                };
                out.push(KeyedAttachment {
                    file_id: 0,
                    address: String::new(),
                    path: String::new(),
                    name: locator,
                    entry: crate::crypto::attachment_keys::Entry {
                        key: k,
                        // Told by the object's own header when it is opened.
                        size: size.and_then(|s| u64::try_from(s).ok()).unwrap_or(0),
                        title: Some(shown),
                        block: None,
                        app: None,
                        encoding: None,
                    },
                });
            }
            continue;
        }
        let Some(att_path) = att_path else {
            continue;
        };
        let mut name = att_path.rsplit('/').next().unwrap_or_default().to_string();
        // `simple-cache`: no key, the file is the body of a Chromium cache
        // entry; `block:`: a body inside a block file of the cache.
        let block = crate::crypto::attachment_keys::parse_block_key(&key);
        let key = if key.trim() == crate::crypto::attachment_keys::IN_CACHE {
            Ok(Vec::new())
        } else if let Some((b, keys)) = &block {
            name = crate::crypto::attachment_keys::block_name(&name, b);
            Ok(keys.clone())
        } else {
            base64::engine::general_purpose::STANDARD.decode(key.trim())
        };
        let (Some(size), Ok(key)) = (size.filter(|s| *s > 0), key) else {
            continue;
        };
        // Signal's 64 bytes, WhatsApp's 80 (a media of its web view's cache), Snapchat's 48 (a memory),
        // Threema's 32 (Android: the master key).
        let known = matches!(key.len(), 0 | 64)
            || key.len() == crate::messenger::whatsapp_desktop::media::KEYS_LEN
            || key.len() == crate::messenger::snapchat_memories::KEY_LEN
            // Threema Android's master key.
            || key.len() == 32
            || key.len() == 33
            // Wire Android's asset key (`WIR` and 32 bytes).
            || key.len() == crate::messenger::wire_android::KEY_LEN;
        // (Silent Phone's SCloud objects are keyed above, by their locators.)
        if !known || !seen.insert((name.clone(), file_id)) {
            continue;
        }
        out.push(KeyedAttachment {
            file_id: file_id.unwrap_or_default(),
            address: address.unwrap_or_default(),
            path: path.unwrap_or_default(),
            name,
            entry: crate::crypto::attachment_keys::Entry {
                // A plain body in a block file is its own size (a cached
                // copy, not always the original the message describes).
                size: match &block {
                    Some((b, _)) if key.is_empty() => b.len,
                    _ => size as u64,
                },
                key,
                title,
                block: block.map(|(b, _)| b),
                app: None,
                encoding: None,
            },
        });
    }
    Ok(out)
}

/// Publishes the keys of the case's encrypted attachments
/// (`crypto::attachment_keys`), for the container reader of such a file.
pub fn publish_attachment_keys(conn: &Connection) {
    use crate::artifacts::{ios_keepsafe, ios_photo_vault};
    let mut table: Vec<(String, crate::crypto::attachment_keys::Entry)> =
        keyed_attachments(conn, None)
            .unwrap_or_default()
            .into_iter()
            .map(|a| (a.name, a.entry))
            .collect();
    // The encrypted-picture keys an iOS vault artefact holds, each published by its file's name -- and
    // marked as the vault's: two vaults of the case may have a file of the same name, both are kept,
    // the reader takes the one whose key gives a picture.
    table.extend(
        artifact_file_keys(
            conn,
            ios_photo_vault::KIND,
            ios_photo_vault::KEY_COLUMN,
            &ios_photo_vault::FILE_COLUMNS,
            32,
            "Private Photo Vault",
        )
        .unwrap_or_default(),
    );
    table.extend(
        artifact_file_keys(
            conn,
            ios_keepsafe::KIND,
            ios_keepsafe::KEY_COLUMN,
            &ios_keepsafe::FILE_COLUMNS,
            ios_keepsafe::KEY_LEN,
            "KeepSafe",
        )
        .unwrap_or_default(),
    );
    // The responses a browser's cache keeps inside its block files
    // ("Navigateurs web"): listed as those files' elements.
    table.extend(
        super::windows_artifacts::http_block_bodies(conn, None)
            .unwrap_or_default()
            .into_iter()
            .map(|b| (b.name, b.entry)),
    );
    crate::crypto::attachment_keys::set_all(table);
}

/// The keys of an iOS vault's pictures (Private Photo Vault, KeepSafe), by file name: the key an
/// artefact row holds (`key_column`, base64 or hexadecimal, of `key_len` bytes) for each of the row's
/// files (`file_columns`), so the browser opens them (`filesystem::embedded`).
fn artifact_file_keys(
    conn: &Connection,
    kind: &str,
    key_column: &str,
    file_columns: &[&str],
    key_len: usize,
    app: &'static str,
) -> Result<Vec<(String, crate::crypto::attachment_keys::Entry)>, CaseError> {
    use base64::Engine;
    let decode = |k: &str| -> Option<Vec<u8>> {
        let k = k.trim();
        let hex = (k.len() == key_len * 2 && k.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| {
                (0..k.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&k[i..i + 2], 16).ok())
                    .collect::<Option<Vec<u8>>>()
            })
            .flatten();
        hex.or_else(|| base64::engine::general_purpose::STANDARD.decode(k).ok())
            .filter(|k| k.len() == key_len)
    };
    let mut stmt = conn.prepare(
        "SELECT data FROM windows_artifact WHERE kind = ?1 AND deleted_on IS NULL
           AND json_extract(data, ?2) IS NOT NULL",
    )?;
    let rows = stmt.query_map(params![kind, format!("$.{key_column}")], |r| {
        r.get::<_, String>(0)
    })?;
    let mut out = Vec::new();
    for data in rows {
        let Ok(serde_json::Value::Object(d)) = serde_json::from_str(&data?) else {
            continue;
        };
        let Some(key) = d.get(key_column).and_then(|k| k.as_str()).and_then(decode) else {
            continue;
        };
        for column in file_columns {
            let Some(name) = d
                .get(*column)
                .and_then(|p| p.as_str())
                .and_then(|p| p.rsplit('/').next())
                .filter(|n| !n.is_empty())
            else {
                continue;
            };
            out.push((
                name.to_string(),
                crate::crypto::attachment_keys::Entry {
                    key: key.clone(),
                    // Told by the padding when the file is opened.
                    size: 0,
                    title: Some(name.to_string()),
                    block: None,
                    app: Some(app),
                    encoding: None,
                },
            ));
        }
    }
    Ok(out)
}

/// The encrypted attachment files of `source_id` that are in the volume (the
/// ones whose plain file can be listed under them).
pub fn encrypted_attachments(
    conn: &Connection,
    source_id: i64,
) -> Result<Vec<KeyedAttachment>, CaseError> {
    Ok(keyed_attachments(conn, Some(source_id))?
        .into_iter()
        .filter(|a| a.file_id != 0 && !a.address.is_empty())
        .collect())
}

/// Points each keyed attachment at the plain file under its encrypted one
/// (`<file>!emb:0`, written by the treatment) instead of at the encrypted file.
pub fn link_plain_attachments(conn: &Connection, source_id: i64) -> Result<(), CaseError> {
    link_block_attachments(conn, source_id)?;
    conn.execute(
        "UPDATE messenger_message SET att_file_id = (
           SELECT c.id FROM file_ref c
           WHERE c.parent_file_id = messenger_message.att_file_id
             AND c.address LIKE '%!emb:0' AND c.deleted_on IS NULL LIMIT 1)
         WHERE att_key IS NOT NULL AND att_file_id IS NOT NULL AND deleted_on IS NULL
           AND att_key NOT LIKE 'block:%'
           AND EXISTS (SELECT 1 FROM file_ref c WHERE c.parent_file_id = messenger_message.att_file_id
                         AND c.address LIKE '%!emb:0' AND c.deleted_on IS NULL)
           AND chat_id IN (SELECT c.id FROM messenger_chat c JOIN messenger_account a
                             ON a.id = c.account_id WHERE a.source_id = ?1)",
        params![source_id],
    )?;
    Ok(())
}

/// Points each message whose file is a body in a block file of Chromium's
/// cache at its element (`<block file>!emb:<n>`, `n` its rank among the
/// file's bodies in the order the container lists them).
fn link_block_attachments(conn: &Connection, source_id: i64) -> Result<(), CaseError> {
    let rows: Vec<(i64, String, String)> = {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT m.att_file_id, m.att_key, f.address
             FROM messenger_message m
             JOIN messenger_chat c ON c.id = m.chat_id
             JOIN messenger_account a ON a.id = c.account_id
             JOIN file_ref f ON f.id = m.att_file_id
             WHERE m.att_key LIKE 'block:%' AND m.deleted_on IS NULL
               AND a.source_id = ?1 AND a.deleted_on IS NULL",
        )?;
        let rows = stmt.query_map(params![source_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?;
        rows.collect::<Result<_, _>>()?
    };
    // Each file's bodies ranked as `embedded::block_items` lists them: by
    // place, then by the name the table keeps them under.
    let mut by_file: HashMap<i64, Vec<(u64, String, String, String)>> = HashMap::new();
    for (file_id, key, address) in rows {
        if let Some((block, _)) = crate::crypto::attachment_keys::parse_block_key(&key) {
            let name = crate::crypto::attachment_keys::block_name("", &block);
            by_file
                .entry(file_id)
                .or_default()
                .push((block.start, name, key, address));
        }
    }
    let mut update = conn.prepare(
        "UPDATE messenger_message SET att_file_id = (
           SELECT c.id FROM file_ref c
           WHERE c.parent_file_id = ?1 AND c.address = ?2 AND c.deleted_on IS NULL LIMIT 1)
         WHERE att_file_id = ?1 AND att_key = ?3 AND deleted_on IS NULL
           AND EXISTS (SELECT 1 FROM file_ref c WHERE c.parent_file_id = ?1 AND c.address = ?2
                         AND c.deleted_on IS NULL)",
    )?;
    for (file_id, mut ranked) in by_file {
        ranked.sort();
        // Two messages with the same body share its element.
        let mut n = 0usize;
        for i in 0..ranked.len() {
            if i > 0 && (ranked[i].0, &ranked[i].1) != (ranked[i - 1].0, &ranked[i - 1].1) {
                n += 1;
            }
            let (_, _, key, address) = &ranked[i];
            update.execute(params![file_id, format!("{address}!emb:{n}"), key])?;
        }
    }
    Ok(())
}

/// A conversation as the Artefacts tree lists it.
#[derive(Debug, Clone, PartialEq)]
pub struct ChatRow {
    pub id: i64,
    pub account_id: i64,
    pub source_id: i64,
    /// The name of the source the store was read from (a volume, a snapshot).
    pub source_name: String,
    pub app: String,
    /// The account's own identifier and name, when the store says them.
    pub account: Option<String>,
    pub key: String,
    pub kind: String,
    pub name: Option<String>,
    pub archived: bool,
    pub hidden: bool,
    pub removed: bool,
    pub unread: i64,
    pub last_message: Option<String>,
    pub created: Option<String>,
    pub creator: Option<String>,
    pub messages: i64,
    /// A profile picture is kept for it (its own, or its person's).
    pub picture: bool,
}

/// Every conversation of the case, the most recently active first.
pub fn chats(conn: &Connection) -> Result<Vec<ChatRow>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT c.id, a.id, a.source_id, s.display_name, a.app, COALESCE(a.name, a.identifier),
                c.key, c.kind, c.name, c.archived, c.hidden, c.removed, c.unread, c.last_message,
                c.created, c.creator, c.message_count,
                EXISTS (SELECT 1 FROM messenger_picture p
                        WHERE p.account_id = c.account_id AND p.data IS NOT NULL
                          AND p.owner IN ('chat', 'contact') AND p.key = c.key)
         FROM messenger_chat c JOIN messenger_account a ON a.id = c.account_id
         JOIN source s ON s.id = a.source_id AND s.deleted_on IS NULL
         WHERE c.deleted_on IS NULL AND a.deleted_on IS NULL
         ORDER BY c.last_message IS NULL, c.last_message DESC, c.id",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(ChatRow {
            id: r.get(0)?,
            account_id: r.get(1)?,
            source_id: r.get(2)?,
            source_name: r.get(3)?,
            app: r.get(4)?,
            account: r.get(5)?,
            key: r.get(6)?,
            kind: r.get(7)?,
            name: r.get(8)?,
            archived: r.get(9)?,
            hidden: r.get(10)?,
            removed: r.get(11)?,
            unread: r.get(12)?,
            last_message: r.get(13)?,
            created: r.get(14)?,
            creator: r.get(15)?,
            messages: r.get(16)?,
            picture: r.get(17)?,
        })
    })?;
    rows.collect::<Result<_, _>>().map_err(CaseError::from)
}

/// The volume's file a message carries.
#[derive(Debug, Clone, PartialEq)]
pub struct FileLink {
    pub file_id: i64,
    pub source_id: i64,
    pub path: String,
    pub address: Option<String>,
    pub size: Option<i64>,
}

/// A message as the conversation shows it.
#[derive(Debug, Clone, PartialEq)]
pub struct MessageRow {
    pub id: i64,
    pub row_id: i64,
    pub message_id: Option<String>,
    pub from_me: bool,
    pub sender: Option<String>,
    pub sender_name: Option<String>,
    pub sent: Option<String>,
    pub kind: String,
    pub body: Option<String>,
    pub status: Option<i64>,
    pub starred: bool,
    pub event: Option<i64>,
    pub att_path: Option<String>,
    pub att_url: Option<String>,
    pub att_title: Option<String>,
    pub att_size: Option<i64>,
    pub att_duration: Option<i64>,
    pub att_latitude: Option<f64>,
    pub att_longitude: Option<f64>,
    pub att_contact: Option<String>,
    pub quote: Option<String>,
    pub reactions: Option<String>,
    pub edits: Option<String>,
    pub receipts: Option<String>,
    pub forwarded: Option<i64>,
    pub file: Option<FileLink>,
    /// The miniature the application kept, when it is in the volume.
    pub thumb: Option<FileLink>,
    /// The miniature the store keeps in its own database (a link's preview, a
    /// place's map), reduced to a JPEG when it was stored -- only for a message
    /// whose file (or its miniature) the volume does not have: that one draws it.
    pub thumb_data: Option<Vec<u8>>,
}

/// The `file_ref` columns (id, source, path, address, size) from `at` on, when
/// there is a file.
fn file_link(r: &rusqlite::Row<'_>, at: usize) -> rusqlite::Result<Option<FileLink>> {
    Ok(match r.get::<_, Option<i64>>(at)? {
        Some(file_id) => Some(FileLink {
            file_id,
            source_id: r.get(at + 1)?,
            path: r.get::<_, Option<String>>(at + 2)?.unwrap_or_default(),
            address: r.get(at + 3)?,
            size: r.get(at + 4)?,
        }),
        None => None,
    })
}

/// How many messages a conversation has.
pub fn message_total(conn: &Connection, chat_id: i64) -> Result<i64, CaseError> {
    conn.query_row(
        "SELECT COUNT(*) FROM messenger_message WHERE chat_id = ?1 AND deleted_on IS NULL",
        [chat_id],
        |r| r.get(0),
    )
    .map_err(CaseError::from)
}

/// The columns of a message as the conversation shows it, with its file and
/// its miniature (`MessageRow`'s fields in this order).
const MESSAGE_SELECT: &str =
    "SELECT m.id, m.row_id, m.message_id, m.from_me, m.sender, m.sender_name, m.sent, m.kind,
            m.body, m.status, m.starred, m.event, m.att_path, m.att_url, m.att_title, m.att_size,
            m.att_duration, m.att_latitude, m.att_longitude, m.att_contact,
            f.id, f.source_id, f.path, f.address, f.size_bytes,
            t.id, t.source_id, t.path, t.address, t.size_bytes, m.quote, m.reactions, m.edits, m.receipts, m.forwarded,
            -- The kept miniature only for a message nothing live draws.
            CASE WHEN (f.id IS NULL OR f.is_deleted = 1) AND (t.id IS NULL OR t.is_deleted = 1)
                 THEN m.att_thumb_data END
     FROM messenger_message m LEFT JOIN file_ref f ON f.id = m.att_file_id
     LEFT JOIN file_ref t ON t.id = m.att_thumb_file_id";

fn message_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<MessageRow> {
    Ok(MessageRow {
        id: r.get(0)?,
        row_id: r.get(1)?,
        message_id: r.get(2)?,
        from_me: r.get(3)?,
        sender: r.get(4)?,
        sender_name: r.get(5)?,
        sent: r.get(6)?,
        kind: r.get(7)?,
        body: r.get(8)?,
        status: r.get(9)?,
        starred: r.get(10)?,
        event: r.get(11)?,
        att_path: r.get(12)?,
        att_url: r.get(13)?,
        att_title: r.get(14)?,
        att_size: r.get(15)?,
        att_duration: r.get(16)?,
        att_latitude: r.get(17)?,
        att_longitude: r.get(18)?,
        att_contact: r.get(19)?,
        file: file_link(r, 20)?,
        thumb: file_link(r, 25)?,
        quote: r.get(30)?,
        reactions: r.get(31)?,
        edits: r.get(32)?,
        receipts: r.get(33)?,
        forwarded: r.get(34)?,
        thumb_data: r.get(35)?,
    })
}

/// `limit` messages of a conversation from the `offset`th, oldest first.
pub fn messages(
    conn: &Connection,
    chat_id: i64,
    offset: i64,
    limit: i64,
) -> Result<Vec<MessageRow>, CaseError> {
    let mut stmt = conn.prepare(&format!(
        "{MESSAGE_SELECT}
         WHERE m.chat_id = ?1 AND m.deleted_on IS NULL
         ORDER BY m.sent IS NULL, m.sent, m.id
         LIMIT ?3 OFFSET ?2"
    ))?;
    let rows = stmt.query_map(
        params![chat_id, offset.max(0), limit.clamp(0, 5000)],
        message_row,
    )?;
    rows.collect::<Result<_, _>>().map_err(CaseError::from)
}

/// One message by its id, with the conversation it is in.
pub fn message_by_id(
    conn: &Connection,
    message_id: i64,
) -> Result<Option<(i64, MessageRow)>, CaseError> {
    let row = match conn.query_row(
        &format!("{MESSAGE_SELECT} WHERE m.id = ?1 AND m.deleted_on IS NULL"),
        [message_id],
        message_row,
    ) {
        Ok(row) => row,
        Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let chat: i64 = conn.query_row(
        "SELECT chat_id FROM messenger_message WHERE id = ?1",
        [message_id],
        |r| r.get(0),
    )?;
    Ok(Some((chat, row)))
}

/// Where message `message_id` sits in its conversation, oldest first -- the
/// order `messages` gives: `(conversation, how many messages come before it)`.
pub fn message_position(
    conn: &Connection,
    message_id: i64,
) -> Result<Option<(i64, i64)>, CaseError> {
    let Some((chat, sent)) = conn
        .query_row(
            "SELECT chat_id, sent FROM messenger_message WHERE id = ?1 AND deleted_on IS NULL",
            [message_id],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?)),
        )
        .ok()
    else {
        return Ok(None);
    };
    // `sent IS NULL` last, then by date, then by id (`messages`' own order).
    let before: i64 = match sent {
        Some(sent) => conn.query_row(
            "SELECT COUNT(*) FROM messenger_message
             WHERE chat_id = ?1 AND deleted_on IS NULL AND sent IS NOT NULL
               AND (sent < ?2 OR (sent = ?2 AND id < ?3))",
            params![chat, sent, message_id],
            |r| r.get(0),
        )?,
        None => conn.query_row(
            "SELECT COUNT(*) FROM messenger_message
             WHERE chat_id = ?1 AND deleted_on IS NULL
               AND (sent IS NOT NULL OR id < ?2)",
            params![chat, message_id],
            |r| r.get(0),
        )?,
    };
    Ok(Some((chat, before)))
}

/// A person of a conversation.
#[derive(Debug, Clone, PartialEq)]
pub struct MemberRow {
    pub identifier: String,
    pub name: Option<String>,
    pub admin: bool,
    pub active: bool,
}

pub fn members(conn: &Connection, chat_id: i64) -> Result<Vec<MemberRow>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT identifier, name, admin, active FROM messenger_member WHERE chat_id = ?1
         ORDER BY active DESC, admin DESC, name IS NULL, name, id",
    )?;
    let rows = stmt.query_map([chat_id], |r| {
        Ok(MemberRow {
            identifier: r.get(0)?,
            name: r.get(1)?,
            admin: r.get(2)?,
            active: r.get(3)?,
        })
    })?;
    rows.collect::<Result<_, _>>().map_err(CaseError::from)
}

/// A person of an application, as the Contacts node lists it.
#[derive(Debug, Clone, PartialEq)]
pub struct ContactRow {
    pub id: i64,
    pub account_id: i64,
    pub app: String,
    pub identifier: String,
    pub name: Option<String>,
    pub push_name: Option<String>,
    pub phone: Option<String>,
    pub phone_label: Option<String>,
    pub lid: Option<String>,
    pub about: Option<String>,
    pub about_date: Option<String>,
    pub last_seen: Option<String>,
    pub address_book: bool,
    pub chats: i64,
    pub picture: bool,
}

/// Rows of the biggest listings at most (a contact list is a few thousand).
const MAX_ROWS: i64 = 200_000;

/// Every contact of the case: the address book's first, by name.
pub fn contacts(conn: &Connection) -> Result<Vec<ContactRow>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT c.id, a.id, a.app, c.identifier, c.name, c.push_name, c.phone, c.phone_label, c.lid,
                c.about, c.about_date, c.address_book, c.chat_count,
                EXISTS (SELECT 1 FROM messenger_picture p
                        WHERE p.account_id = c.account_id AND p.owner = 'contact'
                          AND p.key = c.identifier AND p.data IS NOT NULL),
                c.last_seen
         FROM messenger_contact c JOIN messenger_account a ON a.id = c.account_id
         JOIN source s ON s.id = a.source_id AND s.deleted_on IS NULL
         WHERE c.deleted_on IS NULL AND a.deleted_on IS NULL
         ORDER BY c.address_book DESC, COALESCE(c.name, c.push_name) IS NULL,
                  COALESCE(c.name, c.push_name) COLLATE NOCASE, c.id
         LIMIT ?1",
    )?;
    let rows = stmt.query_map([MAX_ROWS], |r| {
        Ok(ContactRow {
            id: r.get(0)?,
            account_id: r.get(1)?,
            app: r.get(2)?,
            identifier: r.get(3)?,
            name: r.get(4)?,
            push_name: r.get(5)?,
            phone: r.get(6)?,
            phone_label: r.get(7)?,
            lid: r.get(8)?,
            about: r.get(9)?,
            about_date: r.get(10)?,
            address_book: r.get(11)?,
            chats: r.get(12)?,
            picture: r.get(13)?,
            last_seen: r.get(14)?,
        })
    })?;
    rows.collect::<Result<_, _>>().map_err(CaseError::from)
}

/// The conversations (their ids, the most recent first) a contact is in: their
/// own -- by either of their two identifiers -- and the groups they belong to.
pub fn contact_chats(conn: &Connection, contact_id: i64) -> Result<Vec<i64>, CaseError> {
    let Some((account, identifier, lid)) = conn
        .query_row(
            "SELECT account_id, identifier, lid FROM messenger_contact WHERE id = ?1",
            [contact_id],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            },
        )
        .ok()
    else {
        return Ok(Vec::new());
    };
    let mut stmt = conn.prepare(
        "SELECT c.id FROM messenger_chat c
         WHERE c.account_id = ?1 AND c.deleted_on IS NULL
           AND (c.key IN (?2, ?3) OR EXISTS (
                  SELECT 1 FROM messenger_member m WHERE m.chat_id = c.id AND m.identifier IN (?2, ?3)))
         ORDER BY c.last_message IS NULL, c.last_message DESC, c.id",
    )?;
    let rows = stmt.query_map(params![account, identifier, lid.unwrap_or_default()], |r| {
        r.get(0)
    })?;
    rows.collect::<Result<_, _>>().map_err(CaseError::from)
}

/// A file a message carries, as the Media node lists it.
#[derive(Debug, Clone, PartialEq)]
pub struct MediaRow {
    pub message_id: i64,
    pub account_id: i64,
    pub chat_id: i64,
    pub chat_name: Option<String>,
    pub chat_kind: String,
    pub app: String,
    pub sent: Option<String>,
    pub kind: String,
    pub from_me: bool,
    pub sender_name: Option<String>,
    pub title: Option<String>,
    /// The path the application recorded, relative to its media folder.
    pub path: String,
    pub size: Option<i64>,
    /// The file of the volume; none: the application names it but the
    /// acquisition doesn't have it.
    pub file: Option<FileLink>,
}

/// A page of the media (files) messages carry.
#[derive(Debug, Clone, PartialEq)]
pub struct MediaPage {
    /// How many match (`rows` holds at most `limit` of them).
    pub total: i64,
    pub rows: Vec<MediaRow>,
}

/// Which files: all, only those the acquisition has, or only those it lacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    All,
    Present,
    Absent,
}

/// The files messages of `account_id` name -- newest first -- that match
/// `search` (in their path, title, conversation or sender; none: all) and
/// `presence`.
pub fn media(
    conn: &Connection,
    account_id: i64,
    presence: Presence,
    search: &str,
    limit: i64,
) -> Result<MediaPage, CaseError> {
    let filter = "m.deleted_on IS NULL AND c.deleted_on IS NULL AND a.deleted_on IS NULL
         AND a.id = ?4 AND m.att_path IS NOT NULL
         AND (?1 = 0 OR (?1 = 1 AND m.att_file_id IS NOT NULL) OR (?1 = 2 AND m.att_file_id IS NULL))
         AND (?2 = '' OR instr(lower(m.att_path || ' ' || COALESCE(m.att_title, '') || ' '
                                     || COALESCE(c.name, c.key) || ' ' || COALESCE(m.sender_name, '')),
                               lower(?2)) > 0)";
    let presence = match presence {
        Presence::All => 0,
        Presence::Present => 1,
        Presence::Absent => 2,
    };
    let from = "FROM messenger_message m JOIN messenger_chat c ON c.id = m.chat_id
         JOIN messenger_account a ON a.id = c.account_id
         LEFT JOIN file_ref f ON f.id = m.att_file_id";
    let total: i64 = conn.query_row(
        &format!("SELECT COUNT(*) {from} WHERE {filter}"),
        params![presence, search, 0, account_id],
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(&format!(
        "SELECT m.id, a.id, c.id, c.name, c.kind, a.app, m.sent, m.kind, m.from_me, m.sender_name,
                m.att_title, m.att_path, m.att_size, f.id, f.source_id, f.path, f.address, f.size_bytes
         {from} WHERE {filter}
         ORDER BY m.sent IS NULL, m.sent DESC, m.id DESC
         LIMIT ?3"
    ))?;
    let rows = stmt.query_map(
        params![presence, search, limit.clamp(0, MAX_ROWS), account_id],
        |r| {
            Ok(MediaRow {
                message_id: r.get(0)?,
                account_id: r.get(1)?,
                chat_id: r.get(2)?,
                chat_name: r.get(3)?,
                chat_kind: r.get(4)?,
                app: r.get(5)?,
                sent: r.get(6)?,
                kind: r.get(7)?,
                from_me: r.get(8)?,
                sender_name: r.get(9)?,
                title: r.get(10)?,
                path: r.get(11)?,
                size: r.get(12)?,
                file: file_link(r, 13)?,
            })
        },
    )?;
    Ok(MediaPage {
        total,
        rows: rows.collect::<Result<_, _>>()?,
    })
}

/// A call of an account's log, as a line of its conversation.
#[derive(Debug, Clone, PartialEq)]
pub struct CallRow {
    pub message_id: i64,
    pub chat_id: i64,
    pub chat_name: Option<String>,
    pub chat_key: String,
    pub sent: Option<String>,
    pub from_me: bool,
    pub sender_name: Option<String>,
    /// What the application's log says (`call: voice, outgoing, 24 s`).
    pub text: Option<String>,
}

/// A page of the calls of an account.
#[derive(Debug, Clone, PartialEq)]
pub struct CallPage {
    /// How many match (`rows` holds at most `limit` of them).
    pub total: i64,
    pub rows: Vec<CallRow>,
}

/// The calls of account `account_id`, newest first; `search` filters on the
/// conversation, the person and the call's words.
pub fn calls(
    conn: &Connection,
    account_id: i64,
    search: &str,
    limit: i64,
) -> Result<CallPage, CaseError> {
    let from = "FROM messenger_message m JOIN messenger_chat c ON c.id = m.chat_id
         WHERE m.kind = 'call' AND m.deleted_on IS NULL AND c.deleted_on IS NULL
           AND c.account_id = ?1
           AND (?2 = '' OR instr(lower(COALESCE(c.name, '') || ' ' || c.key || ' '
                                       || COALESCE(m.sender_name, '') || ' ' || COALESCE(m.body, '')),
                                 lower(?2)) > 0)";
    let total: i64 = conn.query_row(
        &format!("SELECT COUNT(*) {from}"),
        params![account_id, search],
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(&format!(
        "SELECT m.id, c.id, c.name, c.key, m.sent, m.from_me, m.sender_name, m.body {from}
         ORDER BY m.sent IS NULL, m.sent DESC, m.id DESC LIMIT ?3"
    ))?;
    let rows = stmt.query_map(params![account_id, search, limit.clamp(0, MAX_ROWS)], |r| {
        Ok(CallRow {
            message_id: r.get(0)?,
            chat_id: r.get(1)?,
            chat_name: r.get(2)?,
            chat_key: r.get(3)?,
            sent: r.get(4)?,
            from_me: r.get(5)?,
            sender_name: r.get(6)?,
            text: r.get(7)?,
        })
    })?;
    Ok(CallPage {
        total,
        rows: rows.collect::<Result<_, _>>()?,
    })
}

/// What an application's account holds, for the Artefacts tree and its
/// overview.
#[derive(Debug, Clone, PartialEq)]
pub struct AccountSummary {
    pub account_id: i64,
    pub app: String,
    pub source_id: i64,
    /// The source the store was read from (a volume, a snapshot).
    pub source_name: String,
    /// Conversations other than statuses, and statuses.
    pub chats: i64,
    pub statuses: i64,
    pub messages: i64,
    pub contacts: i64,
    /// Files messages name that the acquisition has, and that it lacks.
    pub files_present: i64,
    pub files_absent: i64,
    /// Media messages with no file recorded (never downloaded, or deleted).
    pub media_without_file: i64,
    /// Calls the application's log holds.
    pub calls: i64,
    /// The databases read: the store, then the files beside it (the address book).
    pub databases: Vec<FileLink>,
}

/// One summary per account of the case.
pub fn summaries(conn: &Connection) -> Result<Vec<AccountSummary>, CaseError> {
    let accounts: Vec<(i64, String, i64, String, Option<i64>)> = {
        let mut stmt = conn.prepare(
            "SELECT a.id, a.app, a.source_id, s.display_name, a.file_id FROM messenger_account a
             JOIN source s ON s.id = a.source_id AND s.deleted_on IS NULL
             WHERE a.deleted_on IS NULL ORDER BY a.app, a.id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?;
        rows.collect::<Result<_, _>>()?
    };
    let one = |sql: &str, account: i64| -> Result<i64, CaseError> {
        conn.query_row(sql, [account], |r| r.get(0))
            .map_err(CaseError::from)
    };
    let mut out = Vec::new();
    for (account, app, source_id, source_name, store) in accounts {
        let chats = one(
            "SELECT COUNT(*) FROM messenger_chat WHERE account_id = ?1 AND deleted_on IS NULL AND kind <> 'status'",
            account,
        )?;
        let statuses = one(
            "SELECT COUNT(*) FROM messenger_chat WHERE account_id = ?1 AND deleted_on IS NULL AND kind = 'status'",
            account,
        )?;
        let messages = one(
            "SELECT COALESCE(SUM(message_count), 0) FROM messenger_chat WHERE account_id = ?1 AND deleted_on IS NULL",
            account,
        )?;
        let contacts = one(
            "SELECT COUNT(*) FROM messenger_contact WHERE account_id = ?1 AND deleted_on IS NULL",
            account,
        )?;
        let in_account = "FROM messenger_message m JOIN messenger_chat c ON c.id = m.chat_id
             WHERE c.account_id = ?1 AND m.deleted_on IS NULL AND c.deleted_on IS NULL";
        let files_present = one(
            &format!("SELECT COUNT(*) {in_account} AND m.att_file_id IS NOT NULL"),
            account,
        )?;
        let files_absent = one(
            &format!(
                "SELECT COUNT(*) {in_account} AND m.att_path IS NOT NULL AND m.att_file_id IS NULL"
            ),
            account,
        )?;
        let media_without_file = one(
            &format!(
                "SELECT COUNT(*) {in_account} AND m.att_path IS NULL
                   AND m.kind IN ('image', 'video', 'audio', 'document', 'gif', 'sticker')"
            ),
            account,
        )?;
        let calls = one(
            &format!("SELECT COUNT(*) {in_account} AND m.kind = 'call'"),
            account,
        )?;
        let mut databases = Vec::new();
        if let Some(store) = store {
            let mut stmt = conn.prepare(
                "SELECT s.id, s.source_id, s.path, s.address, s.size_bytes FROM file_ref s
                 WHERE s.id = ?1 AND s.deleted_on IS NULL
                 UNION ALL
                 SELECT f.id, f.source_id, f.path, f.address, f.size_bytes
                 FROM file_ref s JOIN file_ref f ON f.source_id = s.source_id
                   AND f.path = substr(s.path, 1, length(s.path) - length(?3)) || ?2
                 WHERE s.id = ?1 AND ?2 <> '' AND f.deleted_on IS NULL",
            )?;
            let (companion, store_name) = companion_files(&app);
            let rows = stmt.query_map(params![store, companion, store_name], |r| {
                file_link(r, 0).map(|l| l.expect("a selected file has an id"))
            })?;
            databases = rows.collect::<Result<_, _>>()?;
        }
        out.push(AccountSummary {
            account_id: account,
            app,
            source_id,
            source_name,
            chats,
            statuses,
            messages,
            contacts,
            files_present,
            files_absent,
            media_without_file,
            calls,
            databases,
        });
    }
    Ok(out)
}

/// A file of an application's own (a database), with what the volume says of
/// its dates.
#[derive(Debug, Clone, PartialEq)]
pub struct StoreFile {
    pub file: FileLink,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub accessed: Option<String>,
    pub time_basis: Option<String>,
}

/// The databases an account was read from: the store, then the files beside it
/// that a run also reads (the address book).
fn store_files(conn: &Connection, app: &str, store: i64) -> Result<Vec<StoreFile>, CaseError> {
    let (companion, store_name) = companion_files(app);
    let mut stmt = conn.prepare(
        "SELECT s.id, s.source_id, s.path, s.address, s.size_bytes,
                s.created, s.modified, s.accessed, s.time_basis FROM file_ref s
         WHERE s.id = ?1 AND s.deleted_on IS NULL
         UNION ALL
         SELECT f.id, f.source_id, f.path, f.address, f.size_bytes,
                f.created, f.modified, f.accessed, f.time_basis
         FROM file_ref s JOIN file_ref f ON f.source_id = s.source_id
           AND f.path = substr(s.path, 1, length(s.path) - length(?3)) || ?2
         WHERE s.id = ?1 AND ?2 <> '' AND f.deleted_on IS NULL",
    )?;
    let rows = stmt.query_map(params![store, companion, store_name], |r| {
        Ok(StoreFile {
            file: file_link(r, 0)?.expect("a selected file has an id"),
            created: r.get(5)?,
            modified: r.get(6)?,
            accessed: r.get(7)?,
            time_basis: r.get(8)?,
        })
    })?;
    rows.collect::<Result<_, _>>().map_err(CaseError::from)
}

/// What a store's messages say, counted.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AccountStats {
    pub messages: i64,
    pub sent: i64,
    pub received: i64,
    pub first_message: Option<String>,
    pub last_message: Option<String>,
    /// Conversations with one person, groups, other kinds (not statuses).
    pub direct: i64,
    pub groups: i64,
    pub other_chats: i64,
    pub archived: i64,
    pub hidden: i64,
    pub removed: i64,
    /// Groups the owner is an active administrator of.
    pub admin_of: i64,
    pub address_book: i64,
}

/// Everything the account page shows.
#[derive(Debug, Clone, PartialEq)]
pub struct AccountInfo {
    pub summary: AccountSummary,
    pub identifier: Option<String>,
    pub name: Option<String>,
    pub facts: Vec<Fact>,
    /// The owner's profile picture, when the volume has it.
    pub picture: Option<FileLink>,
    pub databases: Vec<StoreFile>,
    pub stats: AccountStats,
}

/// `LIKE` with `%`, `_` and `\` taken literally (escape `\`).
fn escape_like(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

/// One account's page: what the store says of its owner, what its databases
/// are, and its messages counted. `None` for an account the case doesn't have.
pub fn account_info(conn: &Connection, account_id: i64) -> Result<Option<AccountInfo>, CaseError> {
    let Some(summary) = summaries(conn)?
        .into_iter()
        .find(|s| s.account_id == account_id)
    else {
        return Ok(None);
    };
    let (identifier, name, details, root, store) = conn.query_row(
        "SELECT identifier, name, details, root, file_id FROM messenger_account WHERE id = ?1",
        [account_id],
        |r| {
            Ok((
                r.get::<_, Option<String>>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<i64>>(4)?,
            ))
        },
    )?;
    let facts: Vec<Fact> = details
        .and_then(|d| serde_json::from_str(&d).ok())
        .unwrap_or_default();
    let fact = |key: &str| {
        facts
            .iter()
            .find(|f| f.key == key)
            .map(|f| f.value.as_str())
    };

    let picture = match (fact("profilePicture"), root.as_deref()) {
        (Some(value), Some(root)) => {
            let pattern = format!(
                "{}/{}%",
                escape_like(root.trim_end_matches('/')),
                escape_like(value)
            );
            let mut stmt = conn.prepare(
                "SELECT f.id, f.source_id, f.path, f.address, f.size_bytes FROM file_ref f
                 WHERE f.source_id = ?1 AND f.is_dir = 0 AND f.deleted_on IS NULL
                   AND f.path LIKE ?2 ESCAPE '\\'
                 ORDER BY f.path LIKE '%.jpg' DESC, f.path LIMIT 1",
            )?;
            let mut rows =
                stmt.query_map(params![summary.source_id, pattern], |r| file_link(r, 0))?;
            rows.next().transpose()?.flatten()
        }
        _ => None,
    };
    let databases = match store {
        Some(store) => store_files(conn, &summary.app, store)?,
        None => Vec::new(),
    };

    let mut stats = AccountStats::default();
    (
        stats.messages,
        stats.sent,
        stats.received,
        stats.first_message,
        stats.last_message,
    ) = conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(m.from_me = 1), 0), COALESCE(SUM(m.from_me = 0), 0),
                MIN(m.sent), MAX(m.sent)
         FROM messenger_message m JOIN messenger_chat c ON c.id = m.chat_id
         WHERE c.account_id = ?1 AND m.deleted_on IS NULL AND c.deleted_on IS NULL",
        [account_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
    )?;
    (
        stats.direct,
        stats.groups,
        stats.other_chats,
        stats.archived,
        stats.hidden,
        stats.removed,
    ) = conn.query_row(
        "SELECT COALESCE(SUM(kind = 'direct'), 0), COALESCE(SUM(kind = 'group'), 0),
                COALESCE(SUM(kind NOT IN ('direct', 'group', 'status')), 0),
                COALESCE(SUM(archived), 0), COALESCE(SUM(hidden), 0), COALESCE(SUM(removed), 0)
         FROM messenger_chat WHERE account_id = ?1 AND deleted_on IS NULL",
        [account_id],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        },
    )?;
    stats.admin_of = conn.query_row(
        "SELECT COUNT(*) FROM messenger_member mem JOIN messenger_chat c ON c.id = mem.chat_id
         WHERE c.account_id = ?1 AND c.deleted_on IS NULL AND mem.admin = 1 AND mem.active = 1
           AND mem.identifier IN (?2, ?3)",
        params![
            account_id,
            identifier.as_deref().unwrap_or(""),
            fact("lid").unwrap_or("")
        ],
        |r| r.get(0),
    )?;
    stats.address_book = conn.query_row(
        "SELECT COUNT(*) FROM messenger_contact
         WHERE account_id = ?1 AND deleted_on IS NULL AND address_book = 1",
        [account_id],
        |r| r.get(0),
    )?;
    Ok(Some(AccountInfo {
        summary,
        identifier,
        name,
        facts,
        picture,
        databases,
        stats,
    }))
}

/// A file of an application's own, as the Files node lists it.
#[derive(Debug, Clone, PartialEq)]
pub struct AppFileRow {
    pub file: FileLink,
    /// One of `messenger::FILE_CATEGORIES`.
    pub category: &'static str,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub accessed: Option<String>,
    pub time_basis: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AppFilesPage {
    /// How many files match the search and the category (`rows` holds at
    /// most `limit` of them).
    pub total: i64,
    /// How many files each category has (the search applied, not the
    /// category), the categories that have some, in listing order.
    pub counts: Vec<(&'static str, i64)>,
    pub rows: Vec<AppFileRow>,
}

/// The files of `app` found in the sources it was read from -- its databases,
/// preferences, logs, notification extension, media, the application itself --
/// by category (`None`: all) and `search` (in the path), databases first.
pub fn app_files(
    conn: &Connection,
    app: &str,
    category: Option<&str>,
    search: &str,
    limit: i64,
) -> Result<AppFilesPage, CaseError> {
    let marker = crate::messenger::app_path_marker(app);
    // Up to five words, `|` apart: a path holding any of them is the app's.
    let mut words: Vec<&str> = marker.split('|').take(5).collect();
    while words.len() < 5 {
        words.push(words[0]);
    }
    let mut page = AppFilesPage {
        total: 0,
        counts: Vec::new(),
        rows: Vec::new(),
    };
    if marker.is_empty() {
        return Ok(page);
    }
    let sources: Vec<i64> = {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT source_id FROM messenger_account WHERE app = ?1 AND deleted_on IS NULL
               AND source_id IN (SELECT id FROM source WHERE deleted_on IS NULL)",
        )?;
        let rows = stmt.query_map([app], |r| r.get(0))?;
        rows.collect::<Result<_, _>>()?
    };
    let needle = search.trim().to_lowercase();
    let mut all: Vec<AppFileRow> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut stmt = conn.prepare(
        "SELECT f.id, f.source_id, f.path, f.address, f.size_bytes, f.created, f.modified,
                f.accessed, f.time_basis
         FROM file_ref f
         WHERE f.source_id = ?1 AND f.is_dir = 0 AND f.deleted_on IS NULL
           AND (instr(lower(f.path), ?2) > 0 OR instr(lower(f.path), ?4) > 0
                OR instr(lower(f.path), ?5) > 0 OR instr(lower(f.path), ?6) > 0
                OR instr(lower(f.path), ?7) > 0)
           AND f.path NOT LIKE '%/:rsrc'
         ORDER BY f.id
         LIMIT ?3",
    )?;
    for source in sources {
        let rows = stmt.query_map(
            params![source, words[0], MAX_ROWS, words[1], words[2], words[3], words[4]],
            |r| {
                let path: String = r.get::<_, Option<String>>(2)?.unwrap_or_default();
                Ok(AppFileRow {
                    category: crate::messenger::file_category(app, &path),
                    file: FileLink {
                        file_id: r.get(0)?,
                        source_id: r.get(1)?,
                        path,
                        address: r.get(3)?,
                        size: r.get(4)?,
                    },
                    created: r.get(5)?,
                    modified: r.get(6)?,
                    accessed: r.get(7)?,
                    time_basis: r.get(8)?,
                })
            },
        )?;
        for row in rows {
            let row = row?;
            // A path listed twice (the same file reached two ways) is one file.
            if seen.insert((row.file.source_id, row.file.path.clone()))
                && (needle.is_empty() || row.file.path.to_lowercase().contains(&needle))
            {
                all.push(row);
            }
        }
    }
    for c in crate::messenger::FILE_CATEGORIES {
        let n = all.iter().filter(|r| r.category == c).count() as i64;
        if n > 0 {
            page.counts.push((c, n));
        }
    }
    all.retain(|r| category.is_none_or(|c| r.category == c));
    let rank = |c: &str| {
        crate::messenger::FILE_CATEGORIES
            .iter()
            .position(|x| *x == c)
            .unwrap_or(usize::MAX)
    };
    all.sort_by(|a, b| {
        rank(a.category)
            .cmp(&rank(b.category))
            .then_with(|| a.file.path.cmp(&b.file.path))
    });
    page.total = all.len() as i64;
    all.truncate(limit.clamp(0, MAX_ROWS) as usize);
    page.rows = all;
    Ok(page)
}

/// The file beside an application's store that a run also reads (the address
/// book), and the store's own name: `("", "")` when there is none.
fn companion_files(app: &str) -> (&'static str, &'static str) {
    match app {
        "whatsapp" => ("ContactsV2.sqlite", "ChatStorage.sqlite"),
        // The key to its store, one folder up.
        "signal" => ("config.json", "sql/db.sqlite"),
        _ => ("", ""),
    }
}

#[cfg(test)]
mod tests;
