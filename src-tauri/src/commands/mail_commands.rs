//! The Mail view's commands: the profiles/accounts/folders tree, a window
//! of a folder's messages (filtered, sorted, grouped in discussions by the
//! case -- see `forensics_core::case::mail_query`), one message as the
//! reader shows it, its raw source, and its attachments. Reading only: a
//! message is read back from its mailbox in the evidence by the offset the
//! case recorded, and nothing is written to the evidence.

use std::collections::BTreeMap;

use forensics_core::case::mail::{self, Scope};
use forensics_core::case::mail_query::{self, Listing, MailQuery, MessageRow};
use forensics_core::case::parts::{Connection, Parts};
use forensics_core::case::{file_refs, fulltext, item_tags, CaseError};
use forensics_core::datasource::memory::BytesSource;
use forensics_core::mail::{apple_mail, message, windows_mail};
use serde::{Deserialize, Serialize};
use tauri::State;

use crate::commands::filesystem_commands::mount_volume;
use crate::commands::source_commands::{to_source_info, SourceInfo};
use crate::commands::windows_artifact_commands::marks_state;
use crate::state::{AppState, SourceId};

/// What trying to decrypt a profile's saved logins came to.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginsDecryptionDto {
    /// `nothing` (no key or no logins read), `locked` (a master password is
    /// set and none tried is it), `decrypted`.
    pub state: &'static str,
    /// `empty`, `case` (one of the case's secrets) or `typed`.
    pub with: Option<&'static str>,
    pub fields: usize,
    pub total: usize,
}

/// Tries the profile's master password: the empty one, every password of the
/// case's secrets (any module needing a password reads the same trousseau),
/// and only then the one typed. Journalled without any password.
pub(crate) fn try_decrypt_logins(
    state: &AppState,
    profile_id: i64,
    typed: Option<&str>,
) -> Result<LoginsDecryptionDto, String> {
    use forensics_core::case::mail::LoginsOutcome;
    let case_path = state
        .with_case(|c| c.path().to_path_buf())
        .map_err(|e| e.to_string())?;
    let outcome = state
        .with_case_retrying(|case| {
            let conn = case.connection();
            let mut passwords: Vec<(&'static str, String)> =
                forensics_core::case::secrets::password_candidates(conn)?
                    .into_iter()
                    .map(|p| ("case", p))
                    .collect();
            // Only when the case's own passwords failed does the typed one count.
            passwords.extend(typed.map(|t| ("typed", t.to_string())));
            mail::decrypt_logins(conn, profile_id, &passwords)
        })
        .map_err(|e| e.to_string())?;
    // What the saved logins held joins the case's secrets, like every password
    // an artefact gives in the clear.
    if matches!(outcome, LoginsOutcome::Decrypted { .. })
        && crate::commands::source_commands::same_case(state, &case_path).is_ok()
    {
        match state.with_case_retrying(|case| {
            let found = mail::profile_passwords(case.connection(), profile_id)?;
            forensics_core::case::secrets::add_discovered_passwords(case.connection(), &found)
        }) {
            Ok(0) => {}
            Ok(added) => crate::journal::case_secrets_discovered(state, added, "mail"),
            Err(e) => tracing::warn!(profile_id, "mail: passwords found not kept: {e}"),
        }
    }
    let dto = match outcome {
        LoginsOutcome::Nothing => LoginsDecryptionDto {
            state: "nothing",
            with: None,
            fields: 0,
            total: 0,
        },
        LoginsOutcome::Locked => LoginsDecryptionDto {
            state: "locked",
            with: None,
            fields: 0,
            total: 0,
        },
        LoginsOutcome::Decrypted {
            with,
            fields,
            total,
        } => LoginsDecryptionDto {
            state: "decrypted",
            with: Some(with),
            fields,
            total,
        },
    };
    if dto.state != "nothing" {
        crate::journal::mail_logins_decrypted(
            state, profile_id, dto.state, dto.with, dto.fields, dto.total,
        );
    }
    Ok(dto)
}

/// "Déchiffrer les mots de passe" of a profile: `password` is a master
/// password to try as well; `remember` adds it to the case's secrets when it
/// is the one that worked, so every other module can use it too.
#[tauri::command(async)]
pub fn decrypt_mail_logins(
    state: State<'_, AppState>,
    profile_id: i64,
    password: Option<String>,
    remember: bool,
) -> Result<LoginsDecryptionDto, String> {
    let typed = password.as_deref().filter(|p| !p.is_empty());
    let dto = try_decrypt_logins(&state, profile_id, typed)?;
    if let (Some(pw), "typed", true) = (typed, dto.with.unwrap_or_default(), remember) {
        let id = state
            .with_case_retrying(|case| {
                forensics_core::case::secrets::add_secret(
                    case.connection(),
                    "password",
                    pw,
                    pw.as_bytes(),
                )
            })
            .map_err(|e| e.to_string())?;
        crate::journal::case_secret_added(&state, id, "password");
    }
    Ok(dto)
}

/// What a view shows: `all`, a `profile`, an `account` or a `folder`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeDto {
    pub kind: String,
    #[serde(default)]
    pub id: i64,
}

impl ScopeDto {
    pub(crate) fn scope(&self) -> Scope {
        match self.kind.as_str() {
            "profile" => Scope::Profile(self.id),
            "account" => Scope::Account(self.id),
            "folder" => Scope::Folder(self.id),
            _ => Scope::All,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MailAccountDto {
    pub id: i64,
    pub name: String,
    pub email: String,
    pub kind: String,
    pub server_dir: String,
    pub messages: u64,
    pub deleted: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MailProfileDto {
    pub id: i64,
    /// The case's `source.id` the profile was found in.
    pub source_id: i64,
    pub client: String,
    pub root: String,
    pub name: String,
    pub accounts: Vec<MailAccountDto>,
}

/// Every profile of the case, with its accounts: the Artefacts tab's
/// "Mail" node.
#[tauri::command(async)]
pub fn get_mail_tree(state: State<'_, AppState>) -> Result<Vec<MailProfileDto>, String> {
    let tree = state
        .with_case(|case| mail::tree(case.connection()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    Ok(tree
        .into_iter()
        .map(|p| MailProfileDto {
            id: p.id,
            source_id: p.source_id,
            client: p.client,
            root: p.root,
            name: p.name,
            accounts: p
                .accounts
                .into_iter()
                .map(|a| MailAccountDto {
                    id: a.id,
                    name: a.name,
                    email: a.email,
                    kind: a.kind,
                    server_dir: a.server_dir,
                    messages: a.messages,
                    deleted: a.deleted,
                })
                .collect(),
        })
        .collect())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MailFolderDto {
    pub id: i64,
    pub account_id: i64,
    pub parent_id: Option<i64>,
    pub name: String,
    pub path: String,
    pub special: Option<String>,
    pub messages: u64,
    pub deleted: u64,
}

/// The folders of a profile or an account.
#[tauri::command(async)]
pub fn get_mail_folders(
    state: State<'_, AppState>,
    scope: ScopeDto,
) -> Result<Vec<MailFolderDto>, String> {
    let folders = state
        .with_case(|case| mail::folders(case.connection(), scope.scope()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    Ok(folders
        .into_iter()
        .map(|f| MailFolderDto {
            id: f.id,
            account_id: f.account_id,
            parent_id: f.parent_id,
            name: f.name,
            path: f.path,
            special: f.special,
            messages: f.messages,
            deleted: f.deleted,
        })
        .collect())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MailFileDto {
    pub file_id: i64,
    /// The case's `source.id`.
    pub source_id: i64,
    pub account_id: Option<i64>,
    /// `mailbox` or `config`.
    pub role: String,
    pub path: String,
    /// The file's entry address: what the file browser reopens it by.
    pub address: Option<String>,
    pub size: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MailInfoDto {
    pub details: serde_json::Value,
    pub files: Vec<MailFileDto>,
}

/// A profile's or an account's settings and the files that gave the
/// results.
#[tauri::command(async)]
pub fn get_mail_info(state: State<'_, AppState>, scope: ScopeDto) -> Result<MailInfoDto, String> {
    let (details, files) = state
        .with_case(|case| -> Result<_, forensics_core::case::CaseError> {
            let conn = case.connection();
            Ok((
                mail::details(conn, scope.scope())?,
                mail::files(conn, scope.scope())?,
            ))
        })
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    Ok(MailInfoDto {
        details,
        files: files
            .into_iter()
            .map(|f| MailFileDto {
                file_id: f.file_id,
                source_id: f.source_id,
                account_id: f.account_id,
                role: f.role,
                path: f.path,
                address: f.address,
                size: f.size,
            })
            .collect(),
    })
}

/// A file that gave results, with the statistics of the messages read in it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MailFileStatDto {
    pub file_id: i64,
    /// The case's `source.id`.
    pub source_id: i64,
    pub account_id: Option<i64>,
    pub account: String,
    /// `mailbox` or `config`.
    pub role: String,
    pub path: String,
    pub address: Option<String>,
    pub size: Option<i64>,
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

/// The files behind a profile or an account, mailboxes first, each with its
/// message statistics.
#[tauri::command(async)]
pub fn get_mail_file_stats(
    state: State<'_, AppState>,
    scope: ScopeDto,
) -> Result<Vec<MailFileStatDto>, String> {
    let rows = state
        .with_case(|case| mail::file_stats(case.connection(), scope.scope()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    Ok(rows
        .into_iter()
        .map(|f| MailFileStatDto {
            file_id: f.file_id,
            source_id: f.source_id,
            account_id: f.account_id,
            account: f.account,
            role: f.role,
            path: f.path,
            address: f.address,
            size: f.size,
            folder: f.folder,
            messages: f.messages,
            unread: f.unread,
            replied: f.replied,
            forwarded: f.forwarded,
            starred: f.starred,
            deleted: f.deleted,
            with_attachments: f.with_attachments,
            encrypted: f.encrypted,
            signed: f.signed,
            threads: f.threads,
            first: f.first,
            last: f.last,
        })
        .collect())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MailRowDto {
    pub id: i64,
    pub source_id: i64,
    pub file_id: i64,
    pub file_path: String,
    pub file_address: Option<String>,
    pub folder_id: i64,
    pub folder: String,
    pub account: String,
    pub offset: i64,
    pub size: i64,
    pub subject: String,
    pub from_name: String,
    pub from_addr: String,
    pub to: String,
    pub cc: String,
    pub date: Option<String>,
    pub message_id: String,
    pub attachments: i64,
    pub flags: u32,
    /// The client's flags, named (`read`, `starred`, `expunged`...).
    pub status: Vec<&'static str>,
    pub deleted: bool,
    pub pgp: Option<String>,
    pub thread_id: Option<i64>,
    pub depth: i64,
    pub thread_count: i64,
    /// The tags on the message.
    pub tags: Vec<super::tag_commands::TagDto>,
}

impl From<MessageRow> for MailRowDto {
    fn from(r: MessageRow) -> Self {
        MailRowDto {
            status: forensics_core::mail::thunderbird::flags::names(r.flags),
            id: r.id,
            source_id: r.source_id,
            file_id: r.file_id,
            file_path: r.file_path,
            file_address: r.file_address,
            folder_id: r.folder_id,
            folder: r.folder_path,
            account: r.account,
            offset: r.offset,
            size: r.length,
            subject: r.subject,
            from_name: r.from_name,
            from_addr: r.from_addr,
            to: r.to,
            cc: r.cc,
            date: r.date,
            message_id: r.message_id,
            attachments: r.attachments,
            flags: r.flags,
            deleted: r.deleted,
            pgp: r.pgp,
            thread_id: r.thread_id,
            depth: r.thread_depth,
            thread_count: r.thread_count,
            tags: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MailPageDto {
    pub rows: Vec<MailRowDto>,
    pub matched: u64,
    pub total: u64,
    /// What the scope's messages were when the window was read: under another one,
    /// the same place of the list may hold another message.
    pub state: String,
}

/// `then`, given the list of the messages of `scope` that `query` keeps, before any
/// discussion is opened (`AppState::answered`), with the case in hand, and what the
/// list was made of.
pub(super) fn with_listing<T>(
    state: &AppState,
    scope: Scope,
    query: &MailQuery,
    asked: &serde_json::Value,
    then: impl Fn(&Connection, &Listing, String) -> Result<T, CaseError>,
) -> Result<T, String> {
    // The list doesn't depend on the discussions opened: opening or closing one
    // filters it, no new look at the messages.
    let mut asked = asked.clone();
    if let Some(o) = asked.as_object_mut() {
        o.remove("expanded");
    }
    let key = |conn: &Connection| -> Result<String, CaseError> {
        let marks = marks_state(conn, &query.query)?;
        // A search looks in the bodies the content index holds.
        let indexed = match query.query.search.trim().is_empty() {
            true => String::new(),
            false => fulltext::mail_state(conn)?,
        };
        let changes = mail::changes();
        Ok(format!(
            "{scope:?}\u{1}{changes}\u{1}{marks}\u{1}{indexed}\u{1}{asked}"
        ))
    };
    let look = |case: Parts| mail_query::listing(case, scope, query);
    state.answered(state.mail_listing(), key, look, |conn, listing| {
        then(conn, listing, key(conn)?)
    })
}

/// A window (`offset`, `limit`) of the list of `scope` under `query` (the
/// table's filters, search and sort, plus the discussion mode). The ordered
/// ids are kept (`AppState::mail_ids`): scrolling reads only the window.
#[tauri::command(async)]
pub fn query_mail_messages(
    state: State<'_, AppState>,
    scope: ScopeDto,
    query: serde_json::Value,
    offset: u64,
    limit: u64,
) -> Result<MailPageDto, String> {
    let parsed: MailQuery = serde_json::from_value(query.clone()).map_err(|e| e.to_string())?;
    let scope = scope.scope();
    let (rows, mut tags, matched, total, changes) =
        with_listing(&state, scope, &parsed, &query, |conn, listing, key| {
            let key = format!("{}\u{1}{key}\u{1}{:?}", state.case_no(), parsed.expanded);
            let kept = state.mail_ids();
            let ids = match kept.get(&key) {
                Some(ids) => ids,
                None => kept.keep(key, listing.shown(&parsed.expanded)),
            };
            let start = (offset as usize).min(ids.len());
            let end = start
                .saturating_add(limit.min(2_000) as usize)
                .min(ids.len());
            let rows = mail_query::rows_by_ids(conn, &ids[start..end])?;
            let page_ids: Vec<i64> = rows.iter().map(|r| r.id).collect();
            let tags = item_tags::message_tags_of(conn, &page_ids)?;
            let (total, changes) = mail_query::scope_state(conn, scope)?;
            Ok((rows, tags, ids.len() as u64, total, changes))
        })?;
    Ok(MailPageDto {
        rows: rows
            .into_iter()
            .map(|r| {
                let mut row = MailRowDto::from(r);
                row.tags = tags
                    .remove(&row.id)
                    .unwrap_or_default()
                    .into_iter()
                    .map(super::tag_commands::TagDto::from)
                    .collect();
                row
            })
            .collect(),
        matched,
        total,
        state: format!("{total} {changes}"),
    })
}

/// The values of the value-list columns (`status`, `state`, `pgp`) of a
/// scope, with how many messages have each.
#[tauri::command(async)]
pub fn get_mail_column_values(
    state: State<'_, AppState>,
    scope: ScopeDto,
) -> Result<BTreeMap<String, Vec<(String, u64)>>, String> {
    state
        .with_case(|case| mail_query::column_values(case.connection(), scope.scope()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MailMessageDto {
    pub row: MailRowDto,
    /// `None` when the message's bytes can't be read any more.
    pub detail: Option<message::Detail>,
    pub error: Option<String>,
    /// For each attachment of `detail`, its element in the case's file table
    /// (the Mail treatment wrote it under the mailbox's row) -- `None` while
    /// it hasn't been through the treatment.
    pub attachment_elements: Vec<Option<AttachmentElementDto>>,
    /// An OpenPGP message: whether it opened, to which keys it was written.
    pub pgp: Option<crate::commands::mail_pgp::PgpDto>,
}

/// An attachment as a row of the file table.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentElementDto {
    pub file_id: i64,
    pub source_id: i64,
    pub path: String,
    pub address: Option<String>,
    pub size: Option<i64>,
}

/// The raw bytes of message `id`, read from its mailbox in the volume
/// `source_id` (the runtime id of the case source it was found in).
/// At most `max` bytes of it are read: a message's length comes from the
/// mailbox's own structure (a damaged mbox with no separator is one
/// "message" the size of the file), and an allocation sized by it unbounded
/// could abort the application. Returns the row, the bytes read and the
/// message's whole length.
///
/// `complete`: a partial Apple Mail message gets its attachments back from
/// the files the client keeps beside it (the reader, not the source tab).
fn raw_message(
    state: &AppState,
    source_id: SourceId,
    id: i64,
    max: u64,
    complete: bool,
) -> Result<(MessageRow, Vec<u8>, u64), String> {
    let row = state
        .with_case(|case| mail_query::row(case.connection(), id))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "message not found".to_string())?;
    if state
        .get_source_case_row_id(source_id)
        .map_err(|e| e.to_string())?
        != row.source_id
    {
        return Err("the message is not in this source".into());
    }
    let fs = mount_volume(state, source_id)?;
    let file = fs
        .open_entry(&row.file_path, row.file_address.as_deref())
        .map_err(|e| e.to_string())?;
    let start = row.offset as u64;
    let end = start.saturating_add(row.length as u64).min(file.len());
    let whole = end.saturating_sub(start);
    let bytes = file
        .read_range(start..start + whole.min(max))
        .map_err(|e| e.to_string())?;
    // Windows 10's Mail app keeps no message file: the viewer reads one built
    // from the message's summary and its body file (when the app kept it).
    if windows_mail::is_body_path(&row.file_path) || windows_mail::is_store_path(&row.file_path) {
        let body: &[u8] = if windows_mail::is_store_path(&row.file_path) {
            &[]
        } else {
            &bytes
        };
        let (attachments, extra) = unistore_details(state, fs.as_ref(), &row);
        let built = windows_mail::synthesize(
            &windows_mail::Headers {
                subject: &row.subject,
                from_name: &row.from_name,
                from_addr: &row.from_addr,
                to: &row.to,
                cc: &row.cc,
                date: row.date.as_deref(),
                message_id: &row.message_id,
                extra: &extra,
            },
            body,
            &attachments
                .iter()
                .map(|(info, data)| windows_mail::Part {
                    info,
                    data: data.as_deref(),
                })
                .collect::<Vec<_>>(),
        );
        let len = built.len() as u64;
        return Ok((row, built, len));
    }
    if let Some(dir) = apple_mail::attachments_dir(&row.file_path).filter(|_| complete) {
        if whole <= bytes.len() as u64 {
            let read = |part: &str, name: &str| -> Option<Vec<u8>> {
                // A name from the message's headers is a file name, not a path.
                if name.contains(['/', '\\']) || name == ".." {
                    return None;
                }
                let f = fs.open_file(&format!("{dir}/{part}/{name}")).ok()?;
                f.read_range(0..f.len().min(MAX_APPLE_ATTACHMENT)).ok()
            };
            if let Some(full) = apple_mail::complete(&bytes, &read) {
                let len = full.len() as u64;
                return Ok((row, full, len));
            }
        }
    }
    Ok((row, bytes, whole))
}

/// An attachment of an Apple Mail partial message put back at most this long.
const MAX_APPLE_ATTACHMENT: u64 = 64 * 1024 * 1024;

/// An attachment of a Windows 10 Mail message read at most this far.
const MAX_UNISTORE_ATTACHMENT: u64 = 64 * 1024 * 1024;

/// Attachments with their bytes (when kept), and the extra header lines.
type UnistoreDetails = (
    Vec<(windows_mail::AttachmentInfo, Option<Vec<u8>>)>,
    Vec<(String, String)>,
);

/// What `store.vol` knows of a Windows 10 Mail message beyond its summary: its
/// attachments (its `Attachment` table, by the message's row), with their
/// bytes -- found by name among the app's data files -- when the app kept
/// them, and its other properties (flags, times, IMAP position...) as headers.
fn unistore_details(
    state: &AppState,
    fs: &dyn forensics_core::filesystem::FileSystem,
    row: &MessageRow,
) -> UnistoreDetails {
    let lower = row.file_path.to_ascii_lowercase();
    let Some(at) = lower.rfind("/comms/") else {
        return Default::default();
    };
    let comms = &row.file_path[..at + "/comms".len()];
    let Ok(store) = fs.open_entry(&format!("{comms}/UnistoreDB/store.vol"), None) else {
        return Default::default();
    };
    // The transaction logs lie beside the store: replayed in memory.
    let siblings =
        |name: &str| -> Option<std::sync::Arc<dyn forensics_core::datasource::DataSource>> {
            fs.open_file(&format!("{comms}/UnistoreDB/{name}"))
                .ok()
                .map(|s| {
                    std::sync::Arc::from(s)
                        as std::sync::Arc<dyn forensics_core::datasource::DataSource>
                })
        };
    let Ok(db) =
        forensics_core::ese::Database::open_with_logs(std::sync::Arc::from(store), &siblings)
    else {
        return Default::default();
    };
    let extra = windows_mail::message_properties(&db, row.seq);
    // All the attachments read for one message, within a budget: each is
    // capped, hundreds of them would not be.
    let mut read_so_far = 0u64;
    let attachments = windows_mail::attachments_of(&db, row.seq)
        .into_iter()
        .map(|info| {
            let name = windows_mail::attachment_file_name(info.row_id);
            let pattern = format!("{comms}/unistore/data/%{name}");
            let data =
                file_refs::paths_matching(&state.in_parts(), row.source_id, &[pattern.as_str()])
                    .ok()
                    .and_then(|found| found.into_iter().next())
                    .and_then(|(_, path)| fs.open_entry(&path, None).ok())
                    .filter(|f| {
                        read_so_far += f.len().min(MAX_UNISTORE_ATTACHMENT);
                        read_so_far <= MAX_ATTACHMENT_MESSAGE
                    })
                    .and_then(|f| f.read_range(0..f.len().min(MAX_UNISTORE_ATTACHMENT)).ok());
            (info, data)
        })
        .collect();
    (attachments, extra)
}

/// A message read at most this far to be shown: its headers, its text and
/// the attachments it lists (beyond, `truncated`).
const MAX_SHOWN_MESSAGE: u64 = 32 * 1024 * 1024;
/// A message read at most this far to open one of its attachments.
const MAX_ATTACHMENT_MESSAGE: u64 = 256 * 1024 * 1024;

/// Message `id` as the reader shows it (`source_id`: the runtime id of the
/// volume it is in, opened by the caller).
#[tauri::command]
pub async fn get_mail_message(
    state: State<'_, AppState>,
    source_id: SourceId,
    id: i64,
) -> Result<MailMessageDto, String> {
    let owned = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (mut row, stored, whole) = raw_message(&owned, source_id, id, MAX_SHOWN_MESSAGE, true)?;
        // An encrypted message is shown decrypted when the profile's keys and
        // the case's passphrases open it; the source tab keeps the stored one.
        // A message cut short can't be decrypted: it says so as a failure.
        let opened = (whole <= stored.len() as u64)
            .then(|| crate::commands::mail_pgp::open(&owned, source_id, &row, &stored))
            .flatten();
        let decrypted = opened.as_ref().is_some_and(|o| o.dto.state == "decrypted");
        if let Some(o) = opened.as_ref().filter(|_| decrypted) {
            let key = o.dto.key.as_ref().map(|k| k.fingerprint.as_str());
            crate::journal::mail_pgp_decrypted(&owned, id, key);
        }
        let (pgp, bytes) = match opened {
            Some(o) => (Some(o.dto), o.bytes),
            None => (None, stored),
        };
        // The real subject of a decrypted message (the envelope's is `...`),
        // whether or not the list was read after its keys were known.
        if decrypted {
            let subject = message::summarize_head(&bytes).subject;
            if !subject.trim().is_empty() {
                row.subject = subject;
            }
        }
        let detail = message::detail(&bytes).map(|mut d| {
            if whole > bytes.len() as u64 && !decrypted {
                d.truncated = true;
                d.size = whole;
            }
            d
        });
        // A decrypted message's attachments are not the mailbox's elements.
        let attachment_elements = detail
            .as_ref()
            .map(|d| {
                if decrypted {
                    vec![None; d.attachments.len()]
                } else {
                    attachment_elements(&owned, &row, &d.attachments)
                }
            })
            .unwrap_or_default();
        Ok(MailMessageDto {
            error: detail
                .is_none()
                .then(|| "this is not a readable message".to_string()),
            detail,
            row: row.into(),
            attachment_elements,
            pgp,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// "Saisir une phrase de passe" on an encrypted message the profile's keys
/// did not open: tries it with the keys and, when it opens the message, adds
/// it to the case's secrets if `remember` is set (every module needing a
/// password reads the same trousseau), else keeps it for this session only.
/// Returns whether the message opened.
#[tauri::command(async)]
pub fn unlock_mail_pgp(
    state: State<'_, AppState>,
    source_id: SourceId,
    id: i64,
    passphrase: String,
    remember: bool,
) -> Result<bool, String> {
    let case_path = state
        .with_case(|c| c.path().to_path_buf())
        .map_err(|e| e.to_string())?;
    let (row, bytes, whole) = raw_message(&state, source_id, id, MAX_SHOWN_MESSAGE, false)?;
    if whole > bytes.len() as u64 || passphrase.is_empty() {
        return Ok(false);
    }
    let opened =
        crate::commands::mail_pgp::open_typed(&state, source_id, &row, &bytes, Some(&passphrase))
            .is_some_and(|o| o.dto.state == "decrypted");
    if opened {
        // Kept in the case it was typed for, never in one opened meanwhile.
        crate::commands::source_commands::same_case(&state, &case_path)?;
        crate::commands::mail_pgp::keep_passphrase(&state, passphrase, remember)?;
    }
    Ok(opened)
}

/// The file-table row of each attachment of `row`'s message, found by the path
/// the mailbox's container gives it (`embedded::element_paths`).
fn attachment_elements(
    state: &AppState,
    row: &MessageRow,
    attachments: &[message::Attachment],
) -> Vec<Option<AttachmentElementDto>> {
    let none = || vec![None; attachments.len()];
    if attachments.is_empty() || row.seq < 0 {
        return none();
    }
    // The message's number in its mailbox, from 1.
    let paths = forensics_core::filesystem::embedded::element_paths(
        row.seq as u32 + 1,
        &row.subject,
        attachments,
    );
    state
        .with_case(|case| {
            paths
                .iter()
                .map(|p| {
                    let path = format!("{}/{p}", row.file_path);
                    file_refs::find_by_path(case.connection(), row.source_id, &path)
                        .ok()
                        .flatten()
                        .map(|f| AttachmentElementDto {
                            file_id: f.id,
                            source_id: row.source_id,
                            path,
                            address: f.address,
                            size: f.size,
                        })
                })
                .collect()
        })
        .unwrap_or_else(|_| none())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MailSourceDto {
    /// The message as stored, decoded as UTF-8 (bytes that aren't text are
    /// replaced) -- cut at `MAX_SOURCE`.
    pub text: String,
    pub size: u64,
    pub truncated: bool,
}

/// The source text shown at most (the rest is counted).
const MAX_SOURCE: usize = 8 * 1024 * 1024;

/// The raw message exactly as stored in the mailbox.
#[tauri::command]
pub async fn get_mail_source(
    state: State<'_, AppState>,
    source_id: SourceId,
    id: i64,
) -> Result<MailSourceDto, String> {
    let owned = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (_, bytes, size) = raw_message(&owned, source_id, id, MAX_SOURCE as u64, false)?;
        let truncated = size > bytes.len() as u64;
        let shown = &bytes[..];
        Ok(MailSourceDto {
            text: String::from_utf8_lossy(shown).into_owned(),
            size,
            truncated,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// An attachment opened for the viewer.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MailAttachmentOpened {
    pub source: SourceInfo,
    /// The attachment's name (what it holds, when it was decrypted).
    pub name: String,
    /// It was an OpenPGP file the profile's keys opened: the name it had.
    pub decrypted_from: Option<String>,
}

/// Attachment `index` of message `id`, opened as a transient source (like a
/// previewed file) the file viewer and the hex viewer can read. Returns the
/// source and the attachment's name.
#[tauri::command]
pub async fn open_mail_attachment(
    state: State<'_, AppState>,
    source_id: SourceId,
    id: i64,
    index: u32,
) -> Result<MailAttachmentOpened, String> {
    let owned = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (row, bytes, whole) = raw_message(&owned, source_id, id, MAX_ATTACHMENT_MESSAGE, true)?;
        if whole > bytes.len() as u64 {
            return Err(format!(
                "message too large to open an attachment here ({whole} bytes): extract its mailbox"
            ));
        }
        let bytes = crate::commands::mail_pgp::displayed(&owned, source_id, &row, bytes);
        let (name, _mime, data) = message::attachment_bytes(&bytes, index)
            .ok_or_else(|| "attachment not found".to_string())?;
        // An attachment that is an OpenPGP file the profile's keys open is
        // shown opened (`save_mail_attachment` keeps the stored bytes).
        let (name, data, decrypted_from) = match crate::commands::mail_pgp::decrypted_attachment(
            &owned, source_id, &row, &name, &data,
        ) {
            Some((plain, bytes)) => (plain, bytes, Some(name)),
            None => (name, data, None),
        };
        let new_id = owned.insert_source(Box::new(BytesSource::new(data)));
        let src = owned.get_source(new_id).map_err(|e| e.to_string())?;
        Ok(MailAttachmentOpened {
            source: to_source_info(new_id, src.as_ref(), -1, -1, None),
            name,
            decrypted_from,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Attachment `index` of message `id` written into `folder` under its own
/// name (made portable, never over a file already there: " (2)"). Returns
/// the path written. The decoded bytes only -- nothing of the evidence is
/// touched.
#[tauri::command]
pub async fn save_mail_attachment(
    state: State<'_, AppState>,
    source_id: SourceId,
    id: i64,
    index: u32,
    folder: String,
) -> Result<String, String> {
    let owned = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (row, bytes, whole) = raw_message(&owned, source_id, id, MAX_ATTACHMENT_MESSAGE, true)?;
        if whole > bytes.len() as u64 {
            return Err(format!(
                "message too large to extract an attachment here ({whole} bytes): extract its mailbox"
            ));
        }
        let bytes = crate::commands::mail_pgp::displayed(&owned, source_id, &row, bytes);
        let (name, _mime, data) = message::attachment_bytes(&bytes, index)
            .ok_or_else(|| "attachment not found".to_string())?;
        let (clean, _) = forensics_core::export::sanitize(if name.trim().is_empty() {
            "attachment"
        } else {
            &name
        });
        let dir = std::path::Path::new(&folder);
        crate::commands::refuse_evidence_folder(&owned, dir)?;
        let path = write_new(dir, &clean, &data).map_err(|e| e.to_string())?;
        crate::journal::mail_attachment_saved(
            &owned,
            id,
            index,
            &path.to_string_lossy(),
            data.len() as u64,
        );
        Ok(path.to_string_lossy().into_owned())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// `data` in a new file `name` of `dir`, " (2)", " (3)"... before the
/// extension when the name is taken (`create_new`: never overwrites).
fn write_new(
    dir: &std::path::Path,
    name: &str,
    data: &[u8],
) -> std::io::Result<std::path::PathBuf> {
    use std::io::Write;
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_string(), format!(".{e}")),
        _ => (name.to_string(), String::new()),
    };
    for n in 1..=10_000u32 {
        let file = if n == 1 {
            name.to_string()
        } else {
            format!("{stem} ({n}){ext}")
        };
        let path = dir.join(file);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut f) => {
                f.write_all(data)?;
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "too many files with this name",
    ))
}

#[cfg(test)]
mod tests {
    use super::write_new;

    #[test]
    fn an_extracted_attachment_never_replaces_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let a = write_new(dir.path(), "report.pdf", b"one").unwrap();
        let b = write_new(dir.path(), "report.pdf", b"two").unwrap();
        let c = write_new(dir.path(), "README", b"three").unwrap();
        let d = write_new(dir.path(), "README", b"four").unwrap();
        let names: Vec<_> = [&a, &b, &c, &d]
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            ["report.pdf", "report (2).pdf", "README", "README (2)"]
        );
        assert_eq!(std::fs::read(&a).unwrap(), b"one");
        assert_eq!(std::fs::read(&b).unwrap(), b"two");
    }
}
