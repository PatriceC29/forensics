//! What the "Mail" treatment read out of a source's mail clients
//! (`mail_profile`, `mail_account`, `mail_folder`, `mail_message`,
//! `mail_file`): one profile per client profile folder, its accounts as the
//! client's settings describe them, the folders of each, and **one row per
//! message** -- its list fields, its flags, and *where its bytes are* (the
//! mailbox's `file_ref` row, an offset and a length). The raw message is
//! read back from the evidence when shown; it is never copied here.
//!
//! Derived data, replaced by each run like `windows_artifact`: a run
//! soft-deletes the live mail rows of the sources it covers
//! ([`replace_source`]) and writes anew.

use std::collections::HashMap;

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

use super::CaseError;
use crate::mail::message::Summary;
use crate::mail::nss;
use crate::mail::threads;
use crate::mail::thunderbird::{self, Account};

/// A message to store.
#[derive(Debug, Clone)]
pub struct NewMessage {
    pub offset: u64,
    pub length: u64,
    /// Its position in its file (0 for the first message of an mbox).
    pub seq: u32,
    pub summary: Summary,
    /// The client had deleted it (its bytes are still in the file).
    pub deleted: bool,
}

/// Removes the mail rows of `source_id`: what a run supersedes (a superseded
/// result is no history worth keeping; the rows earlier versions only marked
/// deleted go too). Messages first, then what they hang from.
pub fn replace_source(conn: &Connection, source_id: i64) -> Result<(), CaseError> {
    changed();
    let profiles = "SELECT id FROM mail_profile WHERE source_id = ?1";
    let accounts = format!("SELECT id FROM mail_account WHERE profile_id IN ({profiles})");
    for sql in [
        "DELETE FROM mail_message WHERE source_id = ?1".to_string(),
        format!("DELETE FROM mail_file WHERE profile_id IN ({profiles})"),
        format!("UPDATE mail_folder SET parent_id = NULL WHERE account_id IN ({accounts})"),
        format!("DELETE FROM mail_folder WHERE account_id IN ({accounts})"),
        format!("DELETE FROM mail_account WHERE profile_id IN ({profiles})"),
        "DELETE FROM mail_profile WHERE source_id = ?1".to_string(),
    ] {
        conn.execute(&sql, params![source_id])?;
    }
    drop_unused_recipient_lists(conn)?;
    super::timeline::build::changed(conn, source_id, super::timeline::Family::Mail)?;
    // The content index keeps mail by id and knows how far it has been by the
    // newest id ("ids only grow", `fulltext::heads`): the new messages take ids
    // again, so what it holds of the replaced ones goes, and the next indexing
    // run starts over for this kind.
    super::fulltext::remove_kind(conn, source_id, super::fulltext::Kind::Mail)
}

/// How many times messages were written, placed or removed since the application
/// started: what a list worked out from them is checked against. Their count and
/// newest id do not say it: a run gives the same ids again, and places the
/// discussions once the last message is there.
static CHANGES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn changes() -> u64 {
    CHANGES.load(std::sync::atomic::Ordering::SeqCst)
}

pub(super) fn changed() {
    CHANGES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

/// Removes some of what [`replace_source`] removes: whether there was any. A step
/// of [`super::parts::steps`], run before it.
pub fn clear_some(conn: &Connection, source_id: i64) -> Result<bool, CaseError> {
    changed();
    super::timeline::build::changed(conn, source_id, super::timeline::Family::Mail)?;
    Ok(
        super::fulltext::clear_some(conn, source_id, super::fulltext::Kind::Mail)?
            || super::parts::remove_some(
                conn,
                "mail_message",
                "SELECT id FROM mail_message INDEXED BY idx_mail_message_source
                 WHERE source_id = ?1",
                [source_id],
            )?,
    )
}

/// The profile of `client` rooted at `root` in `source_id`, made if need be.
pub fn ensure_profile(
    conn: &Connection,
    source_id: i64,
    client: &str,
    root: &str,
) -> Result<i64, CaseError> {
    if let Some(id) = conn
        .query_row(
            "SELECT id FROM mail_profile
             WHERE source_id = ?1 AND client = ?2 AND lower(root) = lower(?3) AND deleted_on IS NULL",
            params![source_id, client, root],
            |r| r.get(0),
        )
        .optional()?
    {
        return Ok(id);
    }
    let name = root.rsplit('/').next().unwrap_or(root);
    conn.execute(
        "INSERT INTO mail_profile (source_id, client, root, name, created_on)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![source_id, client, root, name, crate::dates::now()],
    )?;
    Ok(conn.last_insert_rowid())
}

/// The account of `profile_id` whose storage folder is `server_dir`.
pub fn ensure_account(
    conn: &Connection,
    profile_id: i64,
    server_dir: &str,
) -> Result<i64, CaseError> {
    if let Some(id) = conn
        .query_row(
            "SELECT id FROM mail_account
             WHERE profile_id = ?1 AND lower(server_dir) = lower(?2) AND deleted_on IS NULL",
            params![profile_id, server_dir],
            |r| r.get(0),
        )
        .optional()?
    {
        return Ok(id);
    }
    conn.execute(
        "INSERT INTO mail_account (profile_id, server_dir, name) VALUES (?1, ?2, ?2)",
        params![profile_id, server_dir],
    )?;
    Ok(conn.last_insert_rowid())
}

/// The folder at `path` (`Archives/2025`) of `account_id`, with the ones
/// above it.
pub fn ensure_folder(
    conn: &Connection,
    account_id: i64,
    path: &str,
    file_id: Option<i64>,
) -> Result<i64, CaseError> {
    let mut parent: Option<i64> = None;
    let mut so_far = String::new();
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let mut last = 0;
    for (i, name) in parts.iter().enumerate() {
        if !so_far.is_empty() {
            so_far.push('/');
        }
        so_far.push_str(name);
        let found: Option<i64> = conn
            .query_row(
                "SELECT id FROM mail_folder
                 WHERE account_id = ?1 AND lower(path) = lower(?2) AND deleted_on IS NULL",
                params![account_id, so_far],
                |r| r.get(0),
            )
            .optional()?;
        let id = match found {
            Some(id) => id,
            None => {
                conn.execute(
                    "INSERT INTO mail_folder (account_id, parent_id, name, path, special)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        account_id,
                        parent,
                        name,
                        so_far,
                        thunderbird::special_folder(name)
                    ],
                )?;
                conn.last_insert_rowid()
            }
        };
        if i + 1 == parts.len() {
            if let Some(f) = file_id {
                conn.execute(
                    "UPDATE mail_folder SET file_id = ?2 WHERE id = ?1 AND file_id IS NULL",
                    params![id, f],
                )?;
            }
        }
        parent = Some(id);
        last = id;
    }
    Ok(last)
}

/// Links a file of the file table to a profile (and an account) with the
/// part it played: `mailbox` or `config`.
pub fn link_file(
    conn: &Connection,
    profile_id: i64,
    account_id: Option<i64>,
    file_id: i64,
    role: &str,
) -> Result<(), CaseError> {
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM mail_file
         WHERE profile_id = ?1 AND account_id IS ?2 AND file_id = ?3 AND role = ?4
           AND deleted_on IS NULL)",
        params![profile_id, account_id, file_id, role],
        |r| r.get(0),
    )?;
    if !exists {
        conn.execute(
            "INSERT INTO mail_file (profile_id, account_id, file_id, role) VALUES (?1, ?2, ?3, ?4)",
            params![profile_id, account_id, file_id, role],
        )?;
    }
    Ok(())
}

/// Stores the accounts a profile's settings define, over the accounts the
/// folders already made (matched by their storage folder).
pub fn set_accounts(
    conn: &Connection,
    profile_id: i64,
    accounts: &[Account],
) -> Result<Vec<i64>, CaseError> {
    let mut ids = Vec::new();
    for a in accounts {
        let id = ensure_account(conn, profile_id, &a.server_dir)?;
        let email = a
            .identities
            .iter()
            .map(|i| i.email.as_str())
            .find(|e| !e.is_empty())
            .unwrap_or_default();
        let data = json!({
            "key": a.key,
            "serverKey": a.server_key,
            "port": a.port,
            "security": a.security,
            "identities": a.identities.iter().map(|i| json!({
                "key": i.key, "email": i.email, "name": i.name,
                "replyTo": i.reply_to, "organization": i.organization, "smtp": i.smtp,
                "smtpKey": i.smtp_key, "smtpSettings": i.smtp_settings,
            })).collect::<Vec<_>>(),
            "settings": a.settings,
        });
        conn.execute(
            "UPDATE mail_account SET name = ?2, email = ?3, kind = ?4, hostname = ?5,
                    username = ?6, store = ?7, data = ?8 WHERE id = ?1",
            params![
                id,
                if a.name.is_empty() {
                    &a.server_dir
                } else {
                    &a.name
                },
                email,
                a.kind,
                a.hostname,
                a.username,
                a.store,
                data.to_string()
            ],
        )?;
        ids.push(id);
    }
    Ok(ids)
}

/// Keeps the profile's saved logins (`logins.json`) in its data: where each
/// is used and when -- the connection history the client recorded.
pub fn set_profile_logins(
    conn: &Connection,
    profile_id: i64,
    logins: &[thunderbird::Login],
) -> Result<(), CaseError> {
    let data: String = conn.query_row(
        "SELECT data FROM mail_profile WHERE id = ?1",
        [profile_id],
        |r| r.get(0),
    )?;
    let mut data: Value = serde_json::from_str(&data).unwrap_or_else(|_| json!({}));
    data["logins"] = logins
        .iter()
        .map(|l| {
            json!({
                "hostname": l.hostname, "created": l.created, "lastUsed": l.last_used,
                "passwordChanged": l.password_changed, "timesUsed": l.times_used,
                "encryptedUsername": l.encrypted_username,
                "encryptedPassword": l.encrypted_password,
            })
        })
        .collect::<Vec<_>>()
        .into();
    conn.execute(
        "UPDATE mail_profile SET data = ?2 WHERE id = ?1",
        params![profile_id, data.to_string()],
    )?;
    Ok(())
}

/// Names the profiles `profiles.ini` lists: a profile whose folder ends
/// with the listed path takes its name.
pub fn name_profiles(
    conn: &Connection,
    source_id: i64,
    listed: &[thunderbird::ListedProfile],
) -> Result<Vec<i64>, CaseError> {
    let mut matched = Vec::new();
    for p in listed {
        // An absolute path (`C:/Users/x/Messagerie`, the profile as it was
        // on its own machine) is matched by its last folder alone.
        let absolute = p.path.starts_with('/') || p.path.contains(':');
        let tail = p.path.trim_matches('/');
        let tail = if absolute {
            tail.rsplit('/').next().unwrap_or(tail)
        } else {
            tail
        };
        let mut stmt = conn.prepare(
            "SELECT id FROM mail_profile
             WHERE source_id = ?1 AND client = 'thunderbird' AND deleted_on IS NULL
               AND lower(root) LIKE lower('%/' || ?2)",
        )?;
        let ids: Vec<i64> = stmt
            .query_map(params![source_id, tail], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        for id in ids {
            conn.execute(
                "UPDATE mail_profile SET name = ?2 WHERE id = ?1",
                params![id, p.name],
            )?;
            matched.push(id);
        }
    }
    Ok(matched)
}

/// Where a message keeps `text`, one of its recipient lists: in its own row
/// (`(Some(text), None)`), or, when long, in `mail_recipient_list` once for
/// every message that has it (`(None, Some(id))`).
fn recipient_list<'a>(
    conn: &Connection,
    text: &'a str,
) -> Result<(Option<&'a str>, Option<i64>), CaseError> {
    if text.len() < super::schema::RECIPIENT_LIST_MIN {
        return Ok((Some(text), None));
    }
    let id = conn
        .prepare_cached(
            "INSERT INTO mail_recipient_list (text) VALUES (?1)
             ON CONFLICT (text) DO UPDATE SET text = excluded.text RETURNING id",
        )?
        .query_row([text], |r| r.get(0))?;
    Ok((None, Some(id)))
}

/// A message's recipients (`to` or `cc`) as SQL, on `mail_message m`: its own
/// column, or its list (`recipient_list`).
pub(crate) fn recipients_sql(field: &str) -> String {
    format!(
        "COALESCE(m.{field}_text, (SELECT l.text FROM mail_recipient_list l WHERE l.id = m.{field}_list), '')"
    )
}

/// The recipient lists no message has any more, removed.
pub(crate) fn drop_unused_recipient_lists(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(
        "DELETE FROM mail_recipient_list WHERE id NOT IN (
           SELECT to_list FROM mail_message WHERE to_list IS NOT NULL
           UNION SELECT cc_list FROM mail_message WHERE cc_list IS NOT NULL)",
    )?;
    Ok(())
}

/// Stores messages of one folder.
pub fn insert_messages(
    conn: &Connection,
    source_id: i64,
    folder_id: i64,
    file_id: i64,
    messages: &[NewMessage],
) -> Result<(), CaseError> {
    changed();
    let mut stmt = conn.prepare_cached(
        "INSERT INTO mail_message
           (source_id, folder_id, file_id, offset, length, seq, subject, from_name, from_addr,
            to_text, cc_text, date, message_id, in_reply_to, refs, attachments, flags, deleted, pgp,
            subject_clear, to_list, cc_list)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19,
                 ?20, ?21, ?22)",
    )?;
    for m in messages {
        let s = &m.summary;
        let (to, to_list) = recipient_list(conn, &s.to)?;
        let (cc, cc_list) = recipient_list(conn, &s.cc)?;
        stmt.execute(params![
            source_id,
            folder_id,
            file_id,
            m.offset as i64,
            m.length as i64,
            m.seq,
            s.subject,
            s.from_name,
            s.from_addr,
            to,
            cc,
            s.date,
            s.message_id,
            s.in_reply_to,
            s.references.join(" "),
            s.attachments,
            s.status,
            m.deleted,
            s.pgp.map(|p| match p {
                crate::mail::message::PgpKind::Encrypted => "encrypted",
                crate::mail::message::PgpKind::Signed => "signed",
            }),
            s.subject_clear,
            to_list,
            cc_list,
        ])?;
    }
    Ok(())
}

/// The decrypted subject of the encrypted message at (`file_id`, `offset`),
/// learned by a reader that opened it (the content index, an advanced search):
/// what the list and the results show. Nothing changes when it is the stored
/// subject, or already known.
pub fn set_clear_subject(
    conn: &Connection,
    file_id: i64,
    offset: i64,
    subject: &str,
) -> Result<(), CaseError> {
    if subject.trim().is_empty() {
        return Ok(());
    }
    let known = conn
        .prepare_cached(
            "UPDATE mail_message SET subject_clear = ?3
         WHERE file_id = ?1 AND offset = ?2 AND pgp = 'encrypted' AND deleted_on IS NULL
           AND subject IS NOT ?3 AND subject_clear IS NOT ?3",
        )?
        .execute(params![file_id, offset, subject])?
        == 0;
    if !known {
        changed();
    }
    Ok(())
}

/// Groups the live messages of `source_id` into discussions
/// (`crate::mail::threads`) and records each message's place.
pub fn thread_source(conn: &Connection, source_id: i64) -> Result<u64, CaseError> {
    let placed = threads::thread(&thread_inputs(conn, source_id)?);
    store_threads(conn, &placed)?;
    Ok(placed.len() as u64)
}

/// What [`threads::thread`] needs of every message of `source_id`.
pub fn thread_inputs(conn: &Connection, source_id: i64) -> Result<Vec<threads::Input>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT id, message_id, in_reply_to, refs, date FROM mail_message
         WHERE source_id = ?1 AND deleted_on IS NULL",
    )?;
    let inputs = stmt
        .query_map([source_id], |r| {
            let refs: Option<String> = r.get(3)?;
            Ok(threads::Input {
                id: r.get(0)?,
                message_id: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                in_reply_to: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                references: refs
                    .unwrap_or_default()
                    .split_whitespace()
                    .map(String::from)
                    .collect(),
                date: r.get(4)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(inputs)
}

/// Writes where each message sits in its discussion -- called in bounded
/// batches by the treatment, so the case lock is never held for a whole
/// mailbox's worth of updates.
pub fn store_threads(conn: &Connection, placed: &[threads::Placed]) -> Result<(), CaseError> {
    changed();
    let mut up = conn.prepare_cached(
        "UPDATE mail_message SET thread_id = ?2, thread_pos = ?3, thread_depth = ?4,
                thread_latest = ?5 WHERE id = ?1",
    )?;
    for p in placed {
        up.execute(params![p.id, p.thread, p.pos, p.depth, p.latest])?;
    }
    Ok(())
}

// ---- reading ------------------------------------------------------------------

/// What a view shows messages of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    All,
    Profile(i64),
    Account(i64),
    Folder(i64),
}

impl Scope {
    /// `(SQL condition on m = mail_message, f = mail_folder, a = mail_account, id)`.
    /// The same on a folder `f` joined to its account `a` (no message):
    /// the live folders of the scope.
    pub(crate) fn folder_condition(self) -> (&'static str, i64) {
        match self {
            Scope::All => ("?1 = 0", 0),
            Scope::Profile(id) => ("a.profile_id = ?1", id),
            Scope::Account(id) => ("f.account_id = ?1", id),
            Scope::Folder(id) => ("f.id = ?1", id),
        }
    }

    pub(crate) fn condition(self) -> (&'static str, i64) {
        match self {
            // `?1` is always bound (to 0): a condition that never uses it is an error.
            Scope::All => ("?1 = 0", 0),
            Scope::Profile(id) => ("a.profile_id = ?1", id),
            Scope::Account(id) => ("f.account_id = ?1", id),
            Scope::Folder(id) => ("m.folder_id = ?1", id),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AccountNode {
    pub id: i64,
    pub name: String,
    pub email: String,
    pub kind: String,
    pub server_dir: String,
    pub messages: u64,
    pub deleted: u64,
}

#[derive(Debug, Clone)]
pub struct ProfileNode {
    pub id: i64,
    pub source_id: i64,
    pub client: String,
    pub root: String,
    pub name: String,
    pub accounts: Vec<AccountNode>,
}

/// Every profile of the case with its accounts and their message counts.
pub fn tree(conn: &Connection) -> Result<Vec<ProfileNode>, CaseError> {
    let mut counts: HashMap<i64, (u64, u64)> = HashMap::new();
    let mut stmt = conn.prepare(
        "SELECT f.account_id, COUNT(*), COALESCE(SUM(m.deleted), 0)
         FROM mail_message m INDEXED BY idx_mail_message_summary
         JOIN mail_folder f ON f.id = m.folder_id
         WHERE m.deleted_on IS NULL GROUP BY f.account_id",
    )?;
    for row in stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            (r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u64),
        ))
    })? {
        let (account, c) = row?;
        counts.insert(account, c);
    }
    let mut out = Vec::new();
    let mut profiles = conn.prepare(
        "SELECT p.id, p.source_id, p.client, p.root, COALESCE(p.name, '')
         FROM mail_profile p
         WHERE p.deleted_on IS NULL
           AND p.source_id IN (SELECT id FROM source WHERE deleted_on IS NULL)
         ORDER BY p.client, p.root",
    )?;
    let mut accounts = conn.prepare(
        "SELECT id, COALESCE(name, server_dir), COALESCE(email, ''), COALESCE(kind, ''), server_dir
         FROM mail_account WHERE profile_id = ?1 AND deleted_on IS NULL ORDER BY server_dir",
    )?;
    for p in profiles.query_map([], |r| {
        Ok(ProfileNode {
            id: r.get(0)?,
            source_id: r.get(1)?,
            client: r.get(2)?,
            root: r.get(3)?,
            name: r.get(4)?,
            accounts: Vec::new(),
        })
    })? {
        let mut p = p?;
        p.accounts = accounts
            .query_map([p.id], |r| {
                let id: i64 = r.get(0)?;
                let (messages, deleted) = counts.get(&id).copied().unwrap_or_default();
                Ok(AccountNode {
                    id,
                    name: r.get(1)?,
                    email: r.get(2)?,
                    kind: r.get(3)?,
                    server_dir: r.get(4)?,
                    messages,
                    deleted,
                })
            })?
            .collect::<Result<_, _>>()?;
        out.push(p);
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct FolderNode {
    pub id: i64,
    pub account_id: i64,
    pub parent_id: Option<i64>,
    pub name: String,
    pub path: String,
    pub special: Option<String>,
    pub messages: u64,
    pub deleted: u64,
}

/// The folders of a profile or an account, with the message counts.
pub fn folders(conn: &Connection, scope: Scope) -> Result<Vec<FolderNode>, CaseError> {
    let (cond, id) = match scope {
        Scope::Profile(id) => ("a.profile_id = ?1", id),
        Scope::Account(id) => ("f.account_id = ?1", id),
        // Always true, but it uses the parameter every branch binds (a
        // bound parameter the statement doesn't mention is an error).
        _ => ("?1 = 0", 0),
    };
    let sql = format!(
        "SELECT f.id, f.account_id, f.parent_id, f.name, f.path, f.special,
                (SELECT COUNT(*) FROM mail_message m INDEXED BY idx_mail_message_summary
                  WHERE m.folder_id = f.id AND m.deleted_on IS NULL),
                (SELECT COALESCE(SUM(m.deleted), 0)
                   FROM mail_message m INDEXED BY idx_mail_message_summary
                  WHERE m.folder_id = f.id AND m.deleted_on IS NULL)
         FROM mail_folder f JOIN mail_account a ON a.id = f.account_id
         WHERE f.deleted_on IS NULL AND a.deleted_on IS NULL AND {cond}
         ORDER BY a.server_dir, f.path"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![id], |r| {
        Ok(FolderNode {
            id: r.get(0)?,
            account_id: r.get(1)?,
            parent_id: r.get(2)?,
            name: r.get(3)?,
            path: r.get(4)?,
            special: r.get(5)?,
            messages: r.get::<_, i64>(6)? as u64,
            deleted: r.get::<_, i64>(7)? as u64,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// A file that gave results: where it is in the file table.
#[derive(Debug, Clone)]
pub struct LinkedFile {
    pub file_id: i64,
    pub source_id: i64,
    pub account_id: Option<i64>,
    pub role: String,
    pub path: String,
    pub address: Option<String>,
    pub size: Option<i64>,
}

/// The files behind a profile (all of its accounts', and its own), or
/// behind one account.
pub fn files(conn: &Connection, scope: Scope) -> Result<Vec<LinkedFile>, CaseError> {
    let (cond, id) = match scope {
        Scope::Account(id) => ("l.account_id = ?1", id),
        Scope::Profile(id) => ("l.profile_id = ?1", id),
        _ => ("?1 = 0", 0),
    };
    let sql = format!(
        "SELECT l.file_id, r.source_id, l.account_id, l.role, r.path, r.address, r.size_bytes
         FROM mail_file l JOIN file_ref r ON r.id = l.file_id
         WHERE l.deleted_on IS NULL AND {cond}
         ORDER BY l.role DESC, r.path"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![id], |r| {
        Ok(LinkedFile {
            file_id: r.get(0)?,
            source_id: r.get(1)?,
            account_id: r.get(2)?,
            role: r.get(3)?,
            path: r.get(4)?,
            address: r.get(5)?,
            size: r.get(6)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Keeps the profile's login key material (`key4.db`): small, so a master
/// password can be tried later, whenever the case gets one.
pub fn set_profile_key(
    conn: &Connection,
    profile_id: i64,
    key: &nss::KeyMaterial,
) -> Result<(), CaseError> {
    let data: String = conn.query_row(
        "SELECT data FROM mail_profile WHERE id = ?1",
        [profile_id],
        |r| r.get(0),
    )?;
    let mut data: Value = serde_json::from_str(&data).unwrap_or_else(|_| json!({}));
    data["key"] = key.to_json();
    conn.execute(
        "UPDATE mail_profile SET data = ?2 WHERE id = ?1",
        params![profile_id, data.to_string()],
    )?;
    Ok(())
}

/// The live profiles of a source.
pub fn profiles_of_source(conn: &Connection, source_id: i64) -> Result<Vec<i64>, CaseError> {
    let mut stmt =
        conn.prepare("SELECT id FROM mail_profile WHERE source_id = ?1 AND deleted_on IS NULL")?;
    let ids = stmt.query_map([source_id], |r| r.get(0))?;
    Ok(ids.collect::<Result<_, _>>()?)
}

/// What trying to decrypt a profile's saved logins came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginsOutcome {
    /// No `key4.db` was read for the profile, or no `logins.json`.
    Nothing,
    /// The profile has a master password and none of those tried is it.
    Locked,
    /// `with`: `empty` (the default), or the origin the caller gave the
    /// password (`case`: one of the case's secrets, `typed`).
    Decrypted {
        with: &'static str,
        fields: usize,
        total: usize,
    },
}

/// Decrypts the profile's saved logins: the empty master password first,
/// then each of `passwords` (origin, text), stopping at the one that unlocks
/// the profile's key. The user names and passwords are kept in the profile's
/// logins, in the clear like the case's other secrets (`case::secrets`); the
/// state of the attempt is in `loginsDecryption`.
pub fn decrypt_logins(
    conn: &Connection,
    profile_id: i64,
    passwords: &[(&'static str, String)],
) -> Result<LoginsOutcome, CaseError> {
    let data: String = conn.query_row(
        "SELECT data FROM mail_profile WHERE id = ?1",
        [profile_id],
        |r| r.get(0),
    )?;
    let mut data: Value = serde_json::from_str(&data).unwrap_or_else(|_| json!({}));
    let Some(material) = nss::KeyMaterial::from_json(&data["key"]) else {
        return Ok(LoginsOutcome::Nothing);
    };
    if !data["logins"].is_array() {
        return Ok(LoginsOutcome::Nothing);
    }
    let candidates =
        std::iter::once(("empty", "")).chain(passwords.iter().map(|(o, p)| (*o, p.as_str())));
    let unlocked = candidates
        .into_iter()
        .find_map(|(origin, pw)| material.unlock(pw).map(|k| (origin, k)));
    let Some((with, key)) = unlocked else {
        data["loginsDecryption"] = json!({ "state": "locked" });
        write_profile_data(conn, profile_id, &data)?;
        return Ok(LoginsOutcome::Locked);
    };
    let (mut fields, mut total) = (0, 0);
    for login in data["logins"].as_array_mut().into_iter().flatten() {
        for (enc, plain) in [
            ("encryptedUsername", "username"),
            ("encryptedPassword", "password"),
        ] {
            let Some(field) = login[enc].as_str() else {
                continue;
            };
            total += 1;
            if let Some(text) = key.decrypt(field) {
                fields += 1;
                login[plain] = Value::String(text);
            }
        }
    }
    data["loginsDecryption"] = json!({ "state": "decrypted", "with": with });
    write_profile_data(conn, profile_id, &data)?;
    Ok(LoginsOutcome::Decrypted {
        with,
        fields,
        total,
    })
}

/// The passwords the profile's saved logins gave once decrypted (each once):
/// what joins the case's secrets so that every other module can try them.
pub fn profile_passwords(conn: &Connection, profile_id: i64) -> Result<Vec<String>, CaseError> {
    let data: String = conn.query_row(
        "SELECT data FROM mail_profile WHERE id = ?1",
        [profile_id],
        |r| r.get(0),
    )?;
    let data: Value = serde_json::from_str(&data).unwrap_or_else(|_| json!({}));
    let mut out: Vec<String> = Vec::new();
    for login in data["logins"].as_array().into_iter().flatten() {
        if let Some(p) = login["password"].as_str().filter(|p| !p.is_empty()) {
            if !out.iter().any(|o| o == p) {
                out.push(p.to_string());
            }
        }
    }
    Ok(out)
}

/// The OpenPGP keys a keyring file of the profile holds, kept in the profile's
/// data (`pgpKeys`): `file` replaces what the same file gave before.
pub fn set_profile_pgp_keys(
    conn: &Connection,
    profile_id: i64,
    file: &str,
    secret: bool,
    keys: &[crate::mail::pgp::KeyInfo],
) -> Result<(), CaseError> {
    let data: String = conn.query_row(
        "SELECT data FROM mail_profile WHERE id = ?1",
        [profile_id],
        |r| r.get(0),
    )?;
    let mut data: Value = serde_json::from_str(&data).unwrap_or_else(|_| json!({}));
    let mut all: Vec<Value> = data["pgpKeys"].as_array().cloned().unwrap_or_default();
    all.retain(|k| k["file"].as_str() != Some(file));
    all.extend(keys.iter().map(|k| {
        json!({
            "file": file,
            "secret": secret,
            "fingerprint": k.fingerprint,
            "keyIds": k.key_ids,
            "userIds": k.user_ids,
        })
    }));
    data["pgpKeys"] = Value::Array(all);
    write_profile_data(conn, profile_id, &data)
}

fn write_profile_data(conn: &Connection, profile_id: i64, data: &Value) -> Result<(), CaseError> {
    conn.execute(
        "UPDATE mail_profile SET data = ?2 WHERE id = ?1",
        params![profile_id, data.to_string()],
    )?;
    Ok(())
}

/// What the info pane never needs: the encrypted blobs and the key.
fn strip_encrypted(details: &mut Value) {
    if let Some(data) = details["data"].as_object_mut() {
        data.remove("key");
    }
    let strip = |logins: &mut Value| {
        for login in logins.as_array_mut().into_iter().flatten() {
            if let Some(obj) = login.as_object_mut() {
                obj.remove("encryptedUsername");
                obj.remove("encryptedPassword");
            }
        }
    };
    strip(&mut details["data"]["logins"]);
    strip(&mut details["logins"]);
}

/// A profile's or an account's own details, as stored: for the
/// "Informations" pane. An account's also carry the saved logins of its
/// profile that name its servers (`logins`): the connection history the
/// client recorded.
pub fn details(conn: &Connection, scope: Scope) -> Result<Value, CaseError> {
    let mut details = stored_details(conn, scope)?;
    if let Scope::Account(id) = scope {
        let profile_data: Option<String> = conn
            .query_row(
                "SELECT p.data FROM mail_account a JOIN mail_profile p ON p.id = a.profile_id
                 WHERE a.id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()?;
        let logins = profile_data
            .and_then(|d| serde_json::from_str::<Value>(&d).ok())
            .and_then(|d| d.get("logins").cloned())
            .and_then(|l| l.as_array().cloned())
            .unwrap_or_default();
        // The hosts the account talks to: its own and its outgoing servers'.
        let mut hosts: Vec<String> = Vec::new();
        if let Some(h) = details["hostname"].as_str().filter(|h| !h.is_empty()) {
            hosts.push(h.to_ascii_lowercase());
        }
        for i in details["data"]["identities"]
            .as_array()
            .into_iter()
            .flatten()
        {
            if let Some(h) = i["smtpSettings"]["hostname"]
                .as_str()
                .filter(|h| !h.is_empty())
            {
                hosts.push(h.to_ascii_lowercase());
            }
            // Apple Mail names the outgoing server as `host:port`.
            if let Some(h) = i["smtp"]
                .as_str()
                .map(|s| s.split(':').next().unwrap_or_default())
                .filter(|h| !h.is_empty())
            {
                hosts.push(h.to_ascii_lowercase());
            }
        }
        let mut mine: Vec<Value> = logins
            .into_iter()
            .filter(|l| {
                let h = l["hostname"]
                    .as_str()
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                hosts.iter().any(|x| h.contains(x.as_str()))
            })
            .collect();
        // Apple Mail keeps no password of its own: the macOS keychain does.
        mine.extend(keychain_logins(conn, id, &details, &hosts)?);
        details["logins"] = Value::Array(mine);
    }
    strip_encrypted(&mut details);
    Ok(details)
}

/// The scheme of a keychain item's `protocol` (a mail server's), as the logins name
/// their servers (`pop3://host`).
fn mail_scheme(protocol: &str) -> Option<&'static str> {
    Some(match protocol.to_ascii_lowercase().as_str() {
        "pop3" | "pops" | "pop3s" => "pop3",
        "imap" | "imps" | "imaps" => "imap",
        "smtp" | "smtps" => "smtp",
        _ => return None,
    })
}

/// The passwords the macOS keychain holds for an **Apple Mail** account: the internet
/// passwords of the mail servers the account talks to (its own and its outgoing
/// server's), of the same user's keychain, as logins the "Informations" pane shows
/// like a Thunderbird profile's. An account that names no server (a Yahoo or iCloud
/// account) is told by its user name -- the item's account is the user name, the
/// address or the part before the `@` -- on a server of the address's domain.
/// Nothing for another client's account, or a keychain the case could not open (its
/// items then have no secret).
fn keychain_logins(
    conn: &Connection,
    account: i64,
    details: &Value,
    hosts: &[String],
) -> Result<Vec<Value>, CaseError> {
    let profile: Option<(i64, String, String)> = conn
        .query_row(
            "SELECT p.source_id, p.client, p.root FROM mail_account a
             JOIN mail_profile p ON p.id = a.profile_id WHERE a.id = ?1",
            [account],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((source, _, root)) = profile.filter(|p| p.1 == "apple_mail") else {
        return Ok(Vec::new());
    };
    // `/Users/<user>/Library/Mail`: that user's keychain.
    let user = root
        .split('/')
        .skip_while(|c| !c.eq_ignore_ascii_case("users"))
        .nth(1)
        .map(str::to_string);
    let lower = |k: &str| details[k].as_str().unwrap_or_default().to_ascii_lowercase();
    let (username, email) = (lower("username"), lower("email"));
    let mut names: Vec<String> = vec![username.clone(), email.clone()];
    names.extend(
        [&username, &email]
            .iter()
            .filter_map(|n| n.split_once('@').map(|(local, _)| local.to_string())),
    );
    names.retain(|n| !n.is_empty());
    // The address's domain, for an account that names no server: `yahoo` of `yahoo.fr`.
    let stems: Vec<String> = [&username, &email]
        .iter()
        .filter_map(|n| n.split_once('@'))
        .filter_map(|(_, domain)| domain.split('.').next().map(str::to_string))
        .filter(|s| s.len() > 2)
        .collect();
    let mut stmt = conn.prepare(
        "SELECT data FROM windows_artifact
         WHERE source_id = ?1 AND kind = 'macos.keychain' AND deleted_on IS NULL
           AND (?2 IS NULL OR user_name = ?2)",
    )?;
    let mut out: Vec<Value> = Vec::new();
    let mut seen: std::collections::HashSet<(String, String, String, String)> = Default::default();
    let rows = stmt.query_map(rusqlite::params![source, user], |r| r.get::<_, String>(0))?;
    for data in rows {
        let Ok(item) = serde_json::from_str::<Value>(&data?) else {
            continue;
        };
        let (Some(service), Some(scheme)) = (
            item["service"].as_str().map(str::to_ascii_lowercase),
            item["protocol"].as_str().and_then(mail_scheme),
        ) else {
            continue;
        };
        let who = item["account"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let on_host = hosts.contains(&service);
        let by_name = hosts.is_empty()
            && names.contains(&who)
            && stems.iter().any(|s| service.contains(s.as_str()));
        if !(on_host || by_name) {
            continue;
        }
        let password = item["secret"].as_str().unwrap_or_default().to_string();
        let key = (scheme.to_string(), service.clone(), who, password.clone());
        if !seen.insert(key) {
            continue;
        }
        out.push(json!({
            "hostname": format!("{scheme}://{service}"),
            "username": item["account"],
            "password": password,
            "created": item["created"],
            "passwordChanged": item["modified"],
            "port": item["port"],
            "from": "keychain",
        }));
    }
    Ok(out)
}

/// A profile's or an account's own details, as stored: for the
/// "Informations" pane.
fn stored_details(conn: &Connection, scope: Scope) -> Result<Value, CaseError> {
    Ok(match scope {
        Scope::Profile(id) => conn
            .query_row(
                "SELECT client, root, COALESCE(name, ''), data FROM mail_profile WHERE id = ?1",
                [id],
                |r| {
                    Ok(json!({
                        "client": r.get::<_, String>(0)?,
                        "root": r.get::<_, String>(1)?,
                        "name": r.get::<_, String>(2)?,
                        "data": serde_json::from_str::<Value>(&r.get::<_, String>(3)?).unwrap_or_default(),
                    }))
                },
            )
            .optional()?
            .unwrap_or_default(),
        Scope::Account(id) => conn
            .query_row(
                "SELECT COALESCE(name, ''), COALESCE(email, ''), COALESCE(kind, ''),
                        COALESCE(hostname, ''), COALESCE(username, ''), COALESCE(store, ''),
                        server_dir, data
                 FROM mail_account WHERE id = ?1",
                [id],
                |r| {
                    Ok(json!({
                        "name": r.get::<_, String>(0)?,
                        "email": r.get::<_, String>(1)?,
                        "kind": r.get::<_, String>(2)?,
                        "hostname": r.get::<_, String>(3)?,
                        "username": r.get::<_, String>(4)?,
                        "store": r.get::<_, String>(5)?,
                        "serverDir": r.get::<_, String>(6)?,
                        "data": serde_json::from_str::<Value>(&r.get::<_, String>(7)?).unwrap_or_default(),
                    }))
                },
            )
            .optional()?
            .unwrap_or_default(),
        _ => Value::Null,
    })
}

/// A file that gave results, with what it holds: the messages of a mailbox,
/// counted as the client flags them.
#[derive(Debug, Clone, Default)]
pub struct FileStat {
    pub file_id: i64,
    pub source_id: i64,
    pub account_id: Option<i64>,
    pub account: String,
    pub role: String,
    pub path: String,
    pub address: Option<String>,
    pub size: Option<i64>,
    /// The folder the mailbox is, when it is one.
    pub folder: String,
    pub messages: u64,
    pub unread: u64,
    pub replied: u64,
    pub forwarded: u64,
    pub starred: u64,
    pub deleted: u64,
    pub with_attachments: u64,
    pub encrypted: u64,
    pub signed: u64,
    pub threads: u64,
    pub first: Option<String>,
    pub last: Option<String>,
}

/// The files behind a scope with their message statistics (a mailbox's
/// counts come from the messages read in it; a configuration file has none).
pub fn file_stats(conn: &Connection, scope: Scope) -> Result<Vec<FileStat>, CaseError> {
    let (cond, id) = match scope {
        Scope::Account(id) => ("l.account_id = ?1", id),
        Scope::Profile(id) => ("l.profile_id = ?1", id),
        _ => ("?1 = 0", 0),
    };
    let sql = format!(
        "WITH s AS (
           SELECT file_id, COUNT(*) total,
                  SUM(flags & 1 = 0) unread, SUM(flags & 2 != 0) replied,
                  SUM(flags & 4096 != 0) forwarded, SUM(flags & 4 != 0) starred,
                  SUM(deleted) deleted, SUM(attachments > 0) att,
                  SUM(pgp = 'encrypted') enc, SUM(pgp = 'signed') sig,
                  COUNT(DISTINCT thread_id) threads, MIN(date) first, MAX(date) last
           FROM mail_message WHERE deleted_on IS NULL GROUP BY file_id)
         SELECT l.file_id, r.source_id, l.account_id, COALESCE(a.name, ''), l.role, r.path,
                r.address, r.size_bytes,
                COALESCE((SELECT f.path FROM mail_folder f
                          WHERE f.file_id = l.file_id AND f.deleted_on IS NULL LIMIT 1), ''),
                COALESCE(s.total, 0), COALESCE(s.unread, 0), COALESCE(s.replied, 0),
                COALESCE(s.forwarded, 0), COALESCE(s.starred, 0), COALESCE(s.deleted, 0),
                COALESCE(s.att, 0), COALESCE(s.enc, 0), COALESCE(s.sig, 0),
                COALESCE(s.threads, 0), s.first, s.last
         FROM mail_file l JOIN file_ref r ON r.id = l.file_id
              LEFT JOIN mail_account a ON a.id = l.account_id
              LEFT JOIN s ON s.file_id = l.file_id
         WHERE l.deleted_on IS NULL AND {cond}
         GROUP BY l.file_id, l.account_id
         ORDER BY l.role DESC, r.path"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![id], |r| {
        let n = |i: usize| -> rusqlite::Result<u64> { Ok(r.get::<_, i64>(i)?.max(0) as u64) };
        Ok(FileStat {
            file_id: r.get(0)?,
            source_id: r.get(1)?,
            account_id: r.get(2)?,
            account: r.get(3)?,
            role: r.get(4)?,
            path: r.get(5)?,
            address: r.get(6)?,
            size: r.get(7)?,
            folder: r.get(8)?,
            messages: n(9)?,
            unread: n(10)?,
            replied: n(11)?,
            forwarded: n(12)?,
            starred: n(13)?,
            deleted: n(14)?,
            with_attachments: n(15)?,
            encrypted: n(16)?,
            signed: n(17)?,
            threads: n(18)?,
            first: r.get(19)?,
            last: r.get(20)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

#[cfg(test)]
pub(crate) mod tests;

/// A message id as indexes and mailboxes write it, comparable: no angle
/// brackets, no case.
fn message_key(id: &str) -> String {
    id.trim().trim_matches(['<', '>']).to_ascii_lowercase()
}

/// What comparing the folder indexes' rows with the mailboxes came to.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IndexReconciled {
    /// Rows dropped: the message is in the mailbox, which has its own row.
    pub dropped: usize,
    /// Rows the index called stored whose message is not in the mailbox.
    pub missing: usize,
    /// Rows left as they were: the mailbox was not read.
    pub not_compared: usize,
}

/// Compares the artefacts of the folder indexes of `source_id`
/// (`thunderbird.index`) with the messages the Mail treatment read from the
/// mailboxes, by account, folder and message id:
/// * the message is in the mailbox: the row is dropped (the mailbox's own row
///   says it all) -- unless the index says it was deleted or removed, which is
///   kept and told *still in the mailbox*;
/// * a row the index calls *stored* whose message is **not** in the mailbox:
///   kept and told so -- compacted away, or deleted from the file;
/// * no message of that folder was read: the row is told *not compared*;
/// * a row without a message id keeps what the index says.
pub fn reconcile_folder_indexes(
    conn: &Connection,
    source_id: i64,
) -> Result<IndexReconciled, CaseError> {
    use std::collections::{HashMap, HashSet};
    let mut mailboxes: HashMap<(String, String), HashSet<String>> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT a.server_dir, f.path, m.message_id
             FROM mail_message m
             JOIN mail_folder f ON f.id = m.folder_id
             JOIN mail_account a ON a.id = f.account_id
             WHERE m.source_id = ?1 AND m.deleted_on IS NULL",
        )?;
        let rows = stmt.query_map([source_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        })?;
        for row in rows {
            let (account, folder, id) = row?;
            let set = mailboxes.entry((account, folder)).or_default();
            if let Some(id) = id.filter(|i| !i.trim().is_empty()) {
                set.insert(message_key(&id));
            }
        }
    }
    type Row = (i64, Option<String>, Option<String>, Option<String>, String);
    let rows: Vec<Row> = {
        let mut stmt = conn.prepare(
            "SELECT id, json_extract(data, '$.account'), json_extract(data, '$.folder'),
                    json_extract(data, '$.message_id'), json_extract(data, '$.state')
             FROM windows_artifact
             WHERE source_id = ?1 AND kind = 'thunderbird.index' AND deleted_on IS NULL",
        )?;
        let rows = stmt.query_map([source_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?;
        rows.collect::<Result<_, _>>()?
    };
    let now = crate::dates::now();
    let mut out = IndexReconciled::default();
    for (id, account, folder, message_id, state) in rows {
        let key = (account.unwrap_or_default(), folder.unwrap_or_default());
        let set_state = |new: &str| {
            conn.execute(
                "UPDATE windows_artifact SET data = json_set(data, '$.state', ?2) WHERE id = ?1",
                rusqlite::params![id, new],
            )
        };
        let Some(held) = mailboxes.get(&key) else {
            if state == "stored" {
                set_state("stored (the mailbox was not read)")?;
                out.not_compared += 1;
            }
            continue;
        };
        let Some(message_id) = message_id.filter(|m| !m.trim().is_empty()) else {
            continue;
        };
        if held.contains(&message_key(&message_id)) {
            match state.as_str() {
                "stored" | "header only" => {
                    conn.execute(
                        "UPDATE windows_artifact SET deleted_on = ?2 WHERE id = ?1",
                        rusqlite::params![id, now],
                    )?;
                    out.dropped += 1;
                }
                "removed from the index" => {
                    set_state("removed from the index, still in the mailbox")?;
                }
                "deleted on the server" => {
                    set_state("deleted on the server, still in the mailbox")?;
                }
                _ => {}
            }
        } else if state == "stored" {
            set_state("stored in the index, not in the mailbox")?;
            out.missing += 1;
        }
    }
    super::windows_artifacts::rewritten(conn, source_id, "thunderbird.index")?;
    Ok(out)
}

/// What comparing Apple Mail's index with the `.emlx` files came to.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct AppleIndexReconciled {
    /// Messages of the index the mailbox holds.
    pub held: usize,
    /// Messages only the index knows: not downloaded, or their file is gone.
    pub missing: usize,
    /// Rows left as they were: no `.emlx` of that profile was read.
    pub not_compared: usize,
}

/// The version folder (`.../library/mail/v8`, lower case) a path of an Apple Mail
/// profile is under.
fn apple_version_dir(path: &str) -> Option<String> {
    let norm = path.replace('\\', "/");
    let comps: Vec<&str> = norm.split('/').collect();
    let at = (1..comps.len().saturating_sub(1)).find(|&i| {
        comps[i].eq_ignore_ascii_case("mail")
            && comps[i - 1].eq_ignore_ascii_case("library")
            && crate::mail::apple_mail::is_version_dir(comps[i + 1])
    })?;
    Some(comps[..at + 2].join("/").to_ascii_lowercase())
}

/// Tells each row of Apple Mail's index (`apple_mail.index`) whether the mailbox
/// holds its message -- an `.emlx` named after its `ROWID` in the same version
/// folder -- *in the mailbox*, *not in the mailbox* (a header-only message, a file
/// cleaned away), or *no mailbox read* when none of that version's files was.
pub fn reconcile_apple_index(
    conn: &Connection,
    source_id: i64,
) -> Result<AppleIndexReconciled, CaseError> {
    use std::collections::HashSet;
    let mut held: HashSet<(String, i64)> = HashSet::new();
    let mut versions: HashSet<String> = HashSet::new();
    {
        let mut stmt = conn.prepare(
            "SELECT f.path FROM mail_message m JOIN file_ref f ON f.id = m.file_id
             WHERE m.source_id = ?1 AND m.deleted_on IS NULL AND f.path LIKE '%.emlx'",
        )?;
        for path in stmt.query_map([source_id], |r| r.get::<_, String>(0))? {
            let path = path?;
            let Some(version) = apple_version_dir(&path) else {
                continue;
            };
            let stem = path.rsplit(['/', '\\']).next().unwrap_or("");
            if let Ok(rowid) = stem.split('.').next().unwrap_or("").parse::<i64>() {
                held.insert((version.clone(), rowid));
            }
            versions.insert(version);
        }
    }
    let rows: Vec<(i64, Option<String>, Option<i64>)> = {
        let mut stmt = conn.prepare(
            "SELECT w.id, COALESCE(w.origin_path, (SELECT o.path FROM file_ref o WHERE o.id = w.origin_file_id)),
                    json_extract(w.data, '$.rowid')
             FROM windows_artifact w
             WHERE w.source_id = ?1 AND w.kind = 'apple_mail.index' AND w.deleted_on IS NULL",
        )?;
        let rows = stmt.query_map([source_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect::<Result<_, _>>()?
    };
    let mut out = AppleIndexReconciled::default();
    for (id, origin, rowid) in rows {
        let version = origin.as_deref().and_then(apple_version_dir);
        let state = match (version, rowid) {
            (Some(v), Some(r)) if held.contains(&(v.clone(), r)) => {
                out.held += 1;
                "in the mailbox"
            }
            (Some(v), Some(_)) if versions.contains(&v) => {
                out.missing += 1;
                "not in the mailbox"
            }
            _ => {
                out.not_compared += 1;
                "no mailbox read"
            }
        };
        conn.prepare_cached(
            "UPDATE windows_artifact SET data = json_set(data, '$.state', ?2) WHERE id = ?1",
        )?
        .execute(rusqlite::params![id, state])?;
    }
    super::windows_artifacts::rewritten(conn, source_id, "apple_mail.index")?;
    Ok(out)
}
