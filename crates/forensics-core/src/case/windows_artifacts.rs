//! What the "Artefacts Windows" treatment read out of a source's files
//! (`windows_artifact`): one row per interpreted record -- a prefetch file,
//! a jump list entry, a scheduled task... -- with its columns as JSON
//! (`data`, keyed by the column ids of `crate::artifacts`), a primary
//! timestamp for sorting, and **where it came from** (the file's row, its
//! path, a locator inside it: a registry key, an offset, a record id).
//!
//! Results are derived data: a run *replaces* the rows of the kinds it ran
//! for, in the sources it ran on (removed: a superseded result is no history
//! worth keeping), so running again never duplicates anything and never touches
//! another kind or source.

use std::collections::BTreeMap;

use rusqlite::{params, Connection, OptionalExtension};

use super::CaseError;

/// A record to store.
#[derive(Debug, Clone, Default)]
pub struct NewArtifact {
    pub kind: String,
    /// The Windows user it belongs to, when the file says so (profile folder).
    pub user: Option<String>,
    /// Primary timestamp, naive `YYYY-MM-DD HH:MM:SS` (UTC unless the
    /// column says otherwise): what the table sorts by.
    pub occurred: Option<String>,
    /// A short label for the row (the application, the task...).
    pub title: Option<String>,
    /// Column id -> value.
    pub data: BTreeMap<String, serde_json::Value>,
    pub origin_file_id: Option<i64>,
    pub origin_path: Option<String>,
    pub origin_locator: Option<String>,
}

/// The artefacts with a column that repeats the row's title, and that
/// column: stored as `null` when it equals the title (`insert`), put back by
/// [`stored_data`]. The largest found in 8 real cases (`browsers.history`:
/// 25 MB, `usn_journal`: 24 MB...); none of these columns is read from the
/// stored JSON by SQL (the secrets, Mail, the messengers' keys read others).
/// A value already `null` is dropped at writing: `null` means "the title".
pub(crate) const TITLE_COLUMNS: &[(&str, &str)] = &[
    ("browsers.history", "title"),
    ("usn_journal", "name"),
    ("browsers.http_cache", "url"),
    ("srum.application_usage", "application"),
    ("ios.health", "type"),
    ("browsers.favicons", "url"),
    ("browsers.searches", "term"),
    ("timestomp", "name"),
    ("browsers.cache_storage", "url"),
    ("macos.messages", "text"),
    ("logfile", "name"),
];

/// Row `w`'s `data` as read back: [`TITLE_COLUMNS`]' `null` replaced by the
/// title; `macos.fsevents`' `fs_path` -- not written at all, every row has
/// one -- set from it (138 million rows from one iPhone, the path twice in
/// each; rows written before still have it, set again to the same value).
pub(crate) fn stored_data() -> &'static str {
    static SQL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SQL.get_or_init(|| {
        let path: String = TITLE_COLUMNS
            .iter()
            .map(|(kind, column)| format!(" WHEN '{kind}' THEN '$.\"{column}\"'"))
            .collect();
        let path = format!("(CASE w.kind{path} END)");
        format!(
            "(CASE WHEN w.kind = 'macos.fsevents' THEN json_set(w.data, '$.fs_path', w.title)
               WHEN w.title IS NOT NULL AND json_type(w.data, {path}) = 'null'
                 THEN json_set(w.data, {path}, w.title)
               ELSE w.data END)"
        )
    })
}

/// Row `alias`'s origin path: stored only when it is not its origin file's
/// own (never, in 3.85 million rows of five real cases: 59 bytes a row in
/// one of 138 million rows, 100 in a browser's history).
pub(crate) fn origin_path_sql(alias: &str) -> String {
    format!("COALESCE({alias}.origin_path, (SELECT o.path FROM file_ref o WHERE o.id = {alias}.origin_file_id))")
}

/// `data` as stored: a [`TITLE_COLUMNS`] column equal to the title as `null`.
fn stored_json(
    kind: &str,
    title: Option<&str>,
    data: &BTreeMap<String, serde_json::Value>,
) -> String {
    use serde_json::Value;
    let column = TITLE_COLUMNS
        .iter()
        .find(|(k, _)| *k == kind)
        .map(|(_, c)| *c);
    let encode =
        |d: &BTreeMap<String, Value>| serde_json::to_string(d).unwrap_or_else(|_| "{}".into());
    let Some(column) = column else {
        return encode(data);
    };
    let mut data = data.clone();
    match data.get(column) {
        Some(Value::String(s)) if Some(s.as_str()) == title => {
            data.insert(column.to_string(), Value::Null);
        }
        Some(Value::Null) => {
            data.remove(column);
        }
        _ => {}
    }
    encode(&data)
}

/// A row as listed.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredArtifact {
    pub id: i64,
    pub source_id: i64,
    pub kind: String,
    pub user: Option<String>,
    pub occurred: Option<String>,
    pub title: Option<String>,
    pub data: BTreeMap<String, serde_json::Value>,
    pub origin_file_id: Option<i64>,
    pub origin_path: Option<String>,
    pub origin_locator: Option<String>,
    /// The origin file's entry address (`file_ref.address`): what the file
    /// browser reopens it by, never its path.
    pub origin_address: Option<String>,
}

/// The folders the change journal has named so far, `(record, sequence)` to
/// `(name, parent record, parent sequence)`: what finds the path of a folder
/// the file table no longer has (deleted, its record reused) from the
/// journal's own records of its creation and renaming. Kept across the
/// batches of one journal, in the journal's order, so a folder has the name
/// it had *at that time*.
#[derive(Default)]
pub struct JournalDirs(std::collections::HashMap<(u64, u64), (String, u64, u64)>);

/// Adds `parent_path` to the change-journal rows (`usn_journal`) of `rows`:
/// the folder each record's `parent_record`/`parent_sequence` names, looked
/// up by its NTFS address in the source's file table. A folder deleted since
/// has the sequence number *after* the one the journal recorded (the record
/// was freed): taken as the same folder. One the table has not -- or has
/// reused for another folder -- is followed up through `dirs` (the journal's
/// own folder records) to the first folder the table has: the path is then
/// that one's and the names the journal gave; an end the table cannot place
/// is `[?]`. A folder neither knows: no path, nothing made up.
pub fn resolve_usn_parents(
    conn: &Connection,
    source_id: i64,
    rows: &mut [NewArtifact],
    dirs: &mut JournalDirs,
) -> Result<(), CaseError> {
    use std::collections::HashMap;
    let number = |row: &NewArtifact, key: &str| row.data.get(key).and_then(|v| v.as_u64());
    let mut seen: HashMap<(u64, u64), Option<String>> = HashMap::new();
    let mut stmt = conn.prepare_cached(
        "SELECT address, path FROM file_ref
         WHERE source_id = ?1 AND address >= ?2 AND address < ?3 AND deleted_on IS NULL",
    )?;
    // The file table's path of a folder (a freed record is the one before).
    let mut table = |record: u64, sequence: u64| -> Result<Option<String>, CaseError> {
        if let Some(known) = seen.get(&(record, sequence)) {
            return Ok(known.clone());
        }
        // `ntfs:<record>-<sequence>`: every sequence of the record.
        let (from, to) = (format!("ntfs:{record:x}-"), format!("ntfs:{record:x}."));
        let mut best: Option<(u8, String)> = None;
        let found = stmt.query_map(params![source_id, from, to], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        })?;
        for entry in found {
            let (address, path) = entry?;
            let Some(path) = path else { continue };
            // A named stream's address (`...:data:<name>`) is not the file's.
            let seq = address
                .strip_prefix(&from)
                .filter(|rest| !rest.contains(':'))
                .and_then(|rest| u64::from_str_radix(rest, 16).ok());
            let rank = match seq {
                Some(s) if s == sequence => 0,
                Some(s) if s == sequence + 1 => 1,
                _ => continue,
            };
            if best.as_ref().is_none_or(|(r, _)| rank < *r) {
                best = Some((rank, path));
            }
        }
        // The volume's root is not a row of the table.
        let path = best
            .map(|(_, p)| p)
            .or((record == 5).then(|| "/".to_string()));
        seen.insert((record, sequence), path.clone());
        Ok(path)
    };
    for row in rows
        .iter_mut()
        .filter(|r| matches!(r.kind.as_str(), "usn_journal" | "timestomp" | "logfile"))
    {
        let (Some(record), Some(sequence)) =
            (number(row, "parent_record"), number(row, "parent_sequence"))
        else {
            continue;
        };
        // A folder's own record: what it is called now, and where.
        if row
            .data
            .get("attributes")
            .and_then(|v| v.as_str())
            .is_some_and(|a| a.contains("directory"))
        {
            if let (Some(file), Some(file_seq), Some(name)) = (
                number(row, "file_record"),
                number(row, "file_sequence"),
                row.data.get("name").and_then(|v| v.as_str()),
            ) {
                dirs.0
                    .insert((file, file_seq), (name.to_string(), record, sequence));
            }
        }
        let mut names: Vec<String> = Vec::new();
        let mut at = (record, sequence);
        let mut base = None;
        for _ in 0..64 {
            if let Some(path) = table(at.0, at.1)? {
                base = Some(path);
                break;
            }
            match dirs.0.get(&at) {
                Some((name, parent, parent_seq)) => {
                    names.push(name.clone());
                    at = (*parent, *parent_seq);
                }
                None => break,
            }
        }
        let path = match (base, names.is_empty()) {
            (Some(base), true) => Some(base),
            (Some(base), false) => {
                names.reverse();
                Some(format!(
                    "{}/{}",
                    base.trim_end_matches('/'),
                    names.join("/")
                ))
            }
            (None, true) => None,
            (None, false) => {
                names.reverse();
                Some(format!("[?]/{}", names.join("/")))
            }
        };
        if let Some(path) = path {
            row.data.insert("parent_path".into(), path.into());
        }
    }
    Ok(())
}

/// Folders where Windows' own servicing and installers set whole-second
/// package times on files that were just created, which is what the
/// `timestomp` rules look for (18 131 of 18 815 suspect records on a real
/// Windows 11 volume, almost all under `WinSxS`).
const SERVICING: &[&str] = &[
    "/windows/winsxs",
    "/windows/servicing",
    "/windows/softwaredistribution",
    "/windows/installer",
    "/windows/system32/driverstore",
    "/windows/assembly",
    "/windows/microsoft.net",
    "/windows/system32/catroot",
    "/programdata/microsoft/windows defender",
    "/programdata/package cache",
];

/// Drops the `timestomp` rows found under [`SERVICING`] folders (a row whose
/// folder is not known stays).
pub fn drop_servicing_timestomps(rows: &mut Vec<NewArtifact>) {
    rows.retain(|r| {
        r.kind != "timestomp"
            || r.data
                .get("parent_path")
                .and_then(|v| v.as_str())
                .is_none_or(|p| {
                    let p = p.to_lowercase();
                    !SERVICING.iter().any(|s| {
                        p == *s || p.strip_prefix(s).is_some_and(|rest| rest.starts_with('/'))
                    })
                })
    });
}

/// Names the `logfile` rows that only know a file's record number (a write to
/// a file the log never saw created): the file table has it under
/// `ntfs:<record>-<sequence>`; its path gives the name and the folder. A record
/// the table does not have stays a number; a stream is not the file.
pub fn resolve_logfile_files(
    conn: &Connection,
    source_id: i64,
    rows: &mut [NewArtifact],
) -> Result<(), CaseError> {
    let mut stmt = conn.prepare_cached(
        "SELECT address, path FROM file_ref
         WHERE source_id = ?1 AND address >= ?2 AND address < ?3 AND deleted_on IS NULL",
    )?;
    // The path and the sequence of the file a record holds now, from the table.
    let mut seen: std::collections::HashMap<u64, Option<(String, u64)>> = Default::default();
    let mut table = |record: u64| -> Result<Option<(String, u64)>, CaseError> {
        if let Some(known) = seen.get(&record) {
            return Ok(known.clone());
        }
        let (from, to) = (format!("ntfs:{record:x}-"), format!("ntfs:{record:x}."));
        let mut best: Option<(String, u64)> = None;
        for found in stmt.query_map(params![source_id, from, to], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        })? {
            let (address, path) = found?;
            let sequence = address
                .strip_prefix(&from)
                .filter(|rest| !rest.contains(':'))
                .and_then(|rest| u64::from_str_radix(rest, 16).ok());
            if let (Some(sequence), Some(path)) = (sequence, path) {
                // The latest sequence is the file the record holds now.
                if best.as_ref().is_none_or(|(_, s)| sequence > *s) {
                    best = Some((path, sequence));
                }
            }
        }
        // The volume's root is not a row of the table.
        let best = best.or((record == 5).then(|| ("/".to_string(), 5)));
        seen.insert(record, best.clone());
        Ok(best)
    };
    for row in rows.iter_mut().filter(|r| r.kind == "logfile") {
        let number = |row: &NewArtifact, key: &str| row.data.get(key).and_then(|v| v.as_u64());
        // The folder a file was moved from.
        if let Some(previous) = number(row, "previous_parent_record") {
            if let Some((path, _)) = table(previous)? {
                row.data.insert("previous_parent_path".into(), path.into());
            }
        }
        if row.data.contains_key("name") {
            continue;
        }
        let Some(record) = number(row, "file_record") else {
            continue;
        };
        if let Some((path, sequence)) = table(record)? {
            let (dir, name) = path.rsplit_once('/').unwrap_or(("", &path));
            row.title = Some(name.to_string());
            row.data.insert("name".into(), name.to_string().into());
            row.data.insert(
                "parent_path".into(),
                if dir.is_empty() { "/" } else { dir }.into(),
            );
            row.data.insert("file_sequence".into(), sequence.into());
        }
    }
    Ok(())
}

/// Adds the downloaded file's own dates to the `zone_identifier` rows of
/// `rows` (`file_created`, `file_modified`, and the row's time: when the file
/// was saved): a `Zone.Identifier` stream has none, and the file's row in the
/// source's file table is found by its path.
pub fn resolve_zone_files(
    conn: &Connection,
    source_id: i64,
    rows: &mut [NewArtifact],
) -> Result<(), CaseError> {
    let mut stmt = conn.prepare_cached(
        "SELECT created, modified FROM file_ref INDEXED BY idx_file_ref_path
         WHERE source_id = ?1 AND path = ?2 AND is_dir = 0 AND deleted_on IS NULL LIMIT 1",
    )?;
    for row in rows.iter_mut().filter(|r| r.kind == "zone_identifier") {
        let Some(file) = row
            .data
            .get("file")
            .and_then(|v| v.as_str())
            .map(String::from)
        else {
            continue;
        };
        let dates: Option<(Option<String>, Option<String>)> = stmt
            .query_row(params![source_id, file], |r| Ok((r.get(0)?, r.get(1)?)))
            .ok();
        let Some((created, modified)) = dates else {
            continue;
        };
        row.occurred = created.clone().or_else(|| modified.clone());
        for (key, value) in [("file_created", created), ("file_modified", modified)] {
            if let Some(v) = value {
                row.data.insert(key.into(), v.into());
            }
        }
    }
    Ok(())
}

/// Removes the rows of `kinds` for `source_id`: what a run on those kinds
/// supersedes (a superseded result is no history worth keeping: the journal says
/// a run was made), the ones earlier versions only marked deleted included.
/// Returns how many were live.
pub fn replace_kinds(
    conn: &Connection,
    source_id: i64,
    kinds: &[&str],
) -> Result<usize, CaseError> {
    let (mut n, mut stale) = (0, 0);
    for kind in kinds {
        n += conn.execute(
            "DELETE FROM windows_artifact INDEXED BY idx_windows_artifact_origin
             WHERE source_id = ?1 AND kind = ?2 AND deleted_on IS NULL",
            params![source_id, kind],
        )?;
        stale += conn.execute(
            "DELETE FROM windows_artifact INDEXED BY idx_windows_artifact_live
             WHERE source_id = ?1 AND kind = ?2 AND deleted_on IS NOT NULL",
            params![source_id, kind],
        )?;
    }
    if n + stale > 0 {
        forget_indexed(conn, source_id)?;
    }
    Ok(n)
}

/// Removes some of what [`replace_kinds`] removes: whether there was any. A step
/// of [`super::parts::steps`], run before it: removing millions of rows in one
/// go keeps everyone from the case for as long. `kinds`: whether it is one of them.
pub fn clear_some(
    conn: &Connection,
    source_id: i64,
    kinds: impl Fn(&str) -> bool,
) -> Result<bool, CaseError> {
    let held = {
        let sql = "SELECT kind FROM artifact_count WHERE source_id = ?1 AND live > 0";
        let mut stmt = conn.prepare_cached(sql)?;
        let held = stmt.query_map([source_id], |r| r.get::<_, String>(0))?;
        held.collect::<Result<Vec<_>, _>>()?
    };
    let Some(kind) = held.iter().find(|k| kinds(k)) else {
        return Ok(false);
    };
    if super::fulltext::clear_some(conn, source_id, super::fulltext::Kind::Artifact)? {
        return Ok(true);
    }
    super::parts::remove_some(
        conn,
        "windows_artifact",
        "SELECT id FROM windows_artifact INDEXED BY idx_windows_artifact_origin
         WHERE source_id = ?1 AND kind = ?2 AND deleted_on IS NULL",
        params![source_id, kind],
    )
}

/// What the content index held of `source_id`'s artefacts goes when some of them
/// do: it keeps them by id and knows how far it has been by the newest id
/// (`fulltext::heads`, "ids only grow"), and the rows written next take ids again.
/// The next indexing run starts over for this kind.
fn forget_indexed(conn: &Connection, source_id: i64) -> Result<(), CaseError> {
    super::fulltext::remove_kind(conn, source_id, super::fulltext::Kind::Artifact)
}

/// Where an artefact keeps a password it gave in the clear: the field, and the
/// longest value taken (a token longer than a password is left out -- every
/// password of the case is tried against each locked item, and a key derivation
/// costs milliseconds; a browser's saved login has no cap).
const PASSWORD_FIELDS: &[(&str, &str, Option<usize>)] = &[
    ("browsers.logins", "password", None),
    ("credential_manager", "secret", Some(64)),
    ("windows_vault", "secret", Some(64)),
    // The pass phrase of a Wi-Fi profile, decrypted or kept in the clear.
    ("wifi_profiles", "wifi_key", Some(64)),
    ("macos.keychain", "secret", Some(64)),
    ("ios.keychain", "secret", Some(64)),
    // Private Photo Vault's PIN (kept in the clear in the keychain) and an album's own code.
    ("ios.photo_vault", "password", Some(64)),
    // KeepSafe: an album's own code is in the clear in the base (the vault's passcode is a bcrypt hash).
    ("ios.keepsafe", "password", Some(64)),
    ("android.wifi_networks", "password", Some(64)),
    // What an extraction tool took of an Android phone's protected storage, its keys apart.
    ("android.extraction_secrets", "secret", Some(64)),
    ("linux.network", "password", Some(64)),
    // A container's environment (`MYSQL_ROOT_PASSWORD=...`).
    ("linux.docker", "password", Some(64)),
    // ...and every other password variable of it, a line each.
    ("linux.docker", "passwords", None),
    // A password a memory image kept in the clear (an HTTP Basic header, `password=`).
    ("memory.secrets", "password", Some(64)),
];

/// The artefacts among `kinds` that can give a password.
pub fn password_kinds<'a>(kinds: &[&'a str]) -> Vec<&'a str> {
    kinds
        .iter()
        .copied()
        .filter(|k| PASSWORD_FIELDS.iter().any(|(kind, ..)| kind == k))
        .collect()
}

/// The certificates (DER) an iPhone's keychain of `source_id` gave, with the
/// private key that pairs with each when there is one (`certificate_der`,
/// `private_key_der`, base64), and where each was found (the volume's name, the
/// file): what joins the case's certificates (`case::certificates`).
pub fn discovered_certificates(
    conn: &Connection,
    source_id: i64,
) -> Result<Vec<crate::case::certificates::Found>, CaseError> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut stmt = conn.prepare(&format!(
        "SELECT json_extract(a.data, '$.certificate_der'), json_extract(a.data, '$.private_key_der'),
                s.display_name || ' : ' || COALESCE({}, '')
         FROM windows_artifact a JOIN source s ON s.id = a.source_id
         WHERE a.source_id = ?1 AND a.kind = 'ios.keychain' AND a.deleted_on IS NULL
           AND json_extract(a.data, '$.certificate_der') IS NOT NULL",
        origin_path_sql("a")
    ))?;
    let rows = stmt.query_map(params![source_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (cert, key, origin) = row?;
        if let Ok(certificate) = b64.decode(cert) {
            out.push(crate::case::certificates::Found {
                certificate,
                private_key: key.and_then(|k| b64.decode(k).ok()),
                origin,
            });
        }
    }
    Ok(out)
}

/// Every password the `kinds` of `source_id` gave in the clear -- **the single
/// place that says what a treatment feeds the case's secrets with** (`case::
/// secrets`), whichever platform it reads: the placeholders of a value that
/// stayed closed -- `(encrypted…`, `(binary…`, `(hashed)`, `(N bytes)`, what
/// the artefact readers write -- are not passwords; one that merely begins
/// with a parenthesis is. Each once.
pub fn discovered_passwords(
    conn: &Connection,
    source_id: i64,
    kinds: &[&str],
) -> Result<Vec<String>, CaseError> {
    let mut found: Vec<String> = Vec::new();
    for (kind, field, cap) in PASSWORD_FIELDS.iter().filter(|(k, ..)| kinds.contains(k)) {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT json_extract(data, ?3) FROM windows_artifact
             WHERE source_id = ?1 AND kind = ?2 AND deleted_on IS NULL
               AND json_extract(data, ?3) IS NOT NULL
               AND json_extract(data, ?3) <> ''
               AND length(json_extract(data, ?3)) <= ?4",
        )?;
        let limit = cap.map_or(i64::MAX, |c| c as i64);
        let path = format!("$.{field}");
        let rows = stmt.query_map(params![source_id, kind, path, limit], |r| {
            r.get::<_, String>(0)
        })?;
        for p in rows {
            let p = p?;
            // Counted again: SQLite's `length` stops at a NUL.
            if cap.is_none_or(|c| p.chars().count() <= c) {
                keep_passwords(field, &p, &mut found);
            }
        }
    }
    Ok(found)
}

/// Adds to `found` the passwords the value of a password `field` is, those it
/// does not hold yet (see [`discovered_passwords`]).
fn keep_passwords(field: &str, value: &str, found: &mut Vec<String>) {
    let lower = value.to_ascii_lowercase();
    if lower.starts_with("(encrypted")
        || lower.starts_with("(binary")
        || lower == "(hashed)"
        || (lower.starts_with('(') && lower.ends_with(" bytes)"))
    {
        return;
    }
    // `passwords`: several, a line each, each under the usual cap.
    let pieces: Vec<&str> = if field == "passwords" {
        value.lines().filter(|l| l.len() <= 64).collect()
    } else {
        vec![value]
    };
    for piece in pieces {
        if !piece.is_empty() && !found.iter().any(|f| f == piece) {
            found.push(piece.to_string());
        }
    }
}

/// What the keychain an extraction keeps with a phone's files gives in the
/// clear: what the `ios.keychain` artefact would add to the case, known as
/// soon as the volume `fs` (named `volume`) opens. The passwords, and the
/// certificates with their keys; nothing for a volume without such a keychain.
/// With them, the phone's unlock code when its extraction says it (UFED's `.ufd`).
pub fn phone_keychain_secrets(
    fs: &dyn crate::filesystem::FileSystem,
    volume: &str,
) -> (Vec<String>, Vec<crate::case::certificates::Found>) {
    use crate::artifacts;
    use crate::filesystem::{ufed, FsPropertyValue};
    use base64::Engine;
    use std::sync::Arc;
    const KIND: &str = "ios.keychain";
    let b64 = base64::engine::general_purpose::STANDARD;
    let (mut passwords, mut certificates) = (Vec::new(), Vec::new());
    for p in fs.info().map(|i| i.properties).unwrap_or_default() {
        if let (ufed::PASSCODE, FsPropertyValue::Text(code)) = (p.key, p.value) {
            passwords.push(code);
        }
    }
    let Some((_, field, cap)) = PASSWORD_FIELDS.iter().find(|(k, ..)| *k == KIND) else {
        return (passwords, certificates);
    };
    // From a file of Cellebrite's `filesystem1`: every place an extraction uses is looked in.
    for path in crate::messenger::ios_keychain::files_for(fs, "/filesystem1/x") {
        let Some(role) = artifacts::classify(&path).filter(|r| r.kinds().contains(&KIND)) else {
            continue;
        };
        let Ok(source) = fs.open_file(&path) else {
            continue;
        };
        let input = artifacts::Input {
            path: &path,
            source: Arc::from(source),
            sibling: &|_| None,
        };
        let rows = match artifacts::read(role, &input, &[KIND].into(), &Default::default()) {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!(path, "keychain not read: {e}");
                continue;
            }
        };
        for row in &rows {
            let text = |k: &str| row.data.get(k).and_then(|v| v.as_str());
            if let Some(p) = text(field).filter(|p| cap.is_none_or(|c| p.chars().count() <= c)) {
                keep_passwords(field, p, &mut passwords);
            }
            if let Some(certificate) = text("certificate_der").and_then(|c| b64.decode(c).ok()) {
                certificates.push(crate::case::certificates::Found {
                    certificate,
                    private_key: text("private_key_der").and_then(|k| b64.decode(k).ok()),
                    origin: format!("{volume} : {path}"),
                });
            }
        }
    }
    (passwords, certificates)
}

/// The key files `/etc/crypttab` named and the Linux treatment found on the volume
/// (`linux.crypttab`, `keyfile_content` in hex): their path and bytes, each once --
/// what joins the case's secrets to open a LUKS volume.
pub fn discovered_keyfiles(
    conn: &Connection,
    source_id: i64,
) -> Result<Vec<(String, Vec<u8>)>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT DISTINCT json_extract(data, '$.keyfile'), json_extract(data, '$.keyfile_content')
         FROM windows_artifact
         WHERE source_id = ?1 AND kind = 'linux.crypttab' AND deleted_on IS NULL
           AND json_extract(data, '$.keyfile_content') IS NOT NULL",
    )?;
    let rows = stmt.query_map(params![source_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    for row in rows {
        let (path, hex) = row?;
        let bytes: Option<Vec<u8>> = (hex.len() % 2 == 0)
            .then(|| {
                (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
                    .collect()
            })
            .flatten();
        if let Some(bytes) = bytes.filter(|b| !b.is_empty()) {
            if !out.iter().any(|(_, b)| *b == bytes) {
                out.push((path, bytes));
            }
        }
    }
    Ok(out)
}

/// Removes the rows of `kinds` that came from the file `origin_file_id`: what
/// reading that file again supersedes, without touching the same kinds read
/// from another file of the source (a client's several databases). Returns how
/// many were live.
pub fn replace_origin(
    conn: &Connection,
    source_id: i64,
    origin_file_id: i64,
    kinds: &[&str],
) -> Result<usize, CaseError> {
    let (mut n, mut stale) = (0, 0);
    for kind in kinds {
        for (count, deleted) in [(&mut n, "NULL"), (&mut stale, "NOT NULL")] {
            *count += conn
                .prepare_cached(&format!(
                    "DELETE FROM windows_artifact INDEXED BY idx_windows_artifact_file
                     WHERE source_id = ?1 AND kind = ?2 AND origin_file_id = ?3
                       AND deleted_on IS {deleted}"
                ))?
                .execute(params![source_id, kind, origin_file_id])?;
        }
    }
    if n + stale > 0 {
        forget_indexed(conn, source_id)?;
    }
    Ok(n)
}

/// Stores `rows` for `source_id`.
pub fn insert(conn: &Connection, source_id: i64, rows: &[NewArtifact]) -> Result<(), CaseError> {
    // Never read; the short form (19 bytes, not 32: 4 GB over 138 million rows).
    let now = crate::dates::text(crate::dates::now_secs());
    let mut path_of = conn.prepare_cached("SELECT path FROM file_ref WHERE id = ?1")?;
    // The rows of a batch come from few files: the last one's path kept.
    let mut last: Option<(i64, Option<String>)> = None;
    let mut stmt = conn.prepare_cached(
        "INSERT INTO windows_artifact
           (source_id, kind, user_name, occurred, title, data,
            origin_file_id, origin_path, origin_locator, created_on)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )?;
    for r in rows {
        let origin_path = match (r.origin_file_id, r.origin_path.as_deref()) {
            (Some(file), Some(path)) => {
                if last.as_ref().is_none_or(|(id, _)| *id != file) {
                    let found: Option<Option<String>> =
                        path_of.query_row([file], |x| x.get(0)).optional()?;
                    last = Some((file, found.flatten()));
                }
                let own = last.as_ref().and_then(|(_, p)| p.as_deref()) == Some(path);
                (!own).then_some(path)
            }
            (_, path) => path,
        };
        stmt.execute(params![
            source_id,
            r.kind,
            r.user,
            r.occurred,
            r.title,
            stored_json(&r.kind, r.title.as_deref(), &r.data),
            r.origin_file_id,
            origin_path,
            r.origin_locator,
            now,
        ])?;
    }
    Ok(())
}

/// How many live rows each kind has, over the whole case (the tree's counts).
pub fn kind_counts(conn: &Connection) -> Result<BTreeMap<String, u64>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT kind, SUM(live) FROM artifact_count
         WHERE source_id IN (SELECT id FROM source WHERE deleted_on IS NULL)
         GROUP BY kind HAVING SUM(live) > 0",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64))
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Rows per source and artefact for the kinds starting with `prefix` (`ios.`):
/// the tree's one node per phone backup.
pub fn source_kind_counts(
    conn: &Connection,
    prefix: &str,
) -> Result<Vec<(i64, String, u64)>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT source_id, kind, live FROM artifact_count
         WHERE live > 0 AND substr(kind, 1, length(?1)) = ?1
           AND source_id IN (SELECT id FROM source WHERE deleted_on IS NULL)
         ORDER BY 1, 2",
    )?;
    let rows = stmt.query_map([prefix], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)? as u64,
        ))
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// When a device's clock was wrong, from its own changes (`*.clock_changes`), and by how much.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClockDoubt {
    pub source_id: i64,
    /// The first and last seconds, as that clock said them (since 1970).
    pub start: i64,
    pub end: i64,
    /// Seconds to add to a date written then; `None`: not known.
    pub correction: Option<i64>,
    /// Up to here the clock gave these times when it was right too.
    pub twice: Option<i64>,
}

pub fn clock_doubts(conn: &Connection) -> Result<Vec<ClockDoubt>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT source_id,
                -- Its first second is no date (`unix_seconds_text`).
                COALESCE(CAST(strftime('%s', json_extract(data, '$.clock_after')) AS INTEGER), 2),
                CAST(strftime('%s', json_extract(data, '$.doubtful_until')) AS INTEGER) AS last,
                json_extract(data, '$.clock_correction'),
                CAST(strftime('%s', json_extract(data, '$.given_twice_until')) AS INTEGER)
         FROM windows_artifact
         WHERE source_id IN (SELECT id FROM source WHERE deleted_on IS NULL)
           AND kind IN ('ios.clock_changes', 'macos.clock_changes', 'android.clock_changes')
           AND deleted_on IS NULL AND last IS NOT NULL
         ORDER BY 1, 2",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(ClockDoubt {
            source_id: r.get(0)?,
            start: r.get(1)?,
            end: r.get(2)?,
            correction: r.get(3)?,
            twice: r.get(4)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Rows of the browsers' artefacts (`browsers.*`) per source, browser (their
/// `web_browser` value) and artefact, for the browsers' node of the tree: one
/// sub-node per browser (Chrome, Edge, Firefox...) holds its own artefacts --
/// those of a phone backup under the backup's own node, by their source.
pub fn browser_counts(conn: &Connection) -> Result<Vec<(i64, String, String, u64)>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT source_id, sub, grp, n FROM row_count
         WHERE name = 'browser' AND n > 0
           AND source_id IN (SELECT id FROM source WHERE deleted_on IS NULL)
         ORDER BY 1, 2, 3",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)? as u64,
        ))
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The live rows of `kind`, over every source or one, oldest first (rows
/// without a date last).
pub fn list(
    conn: &Connection,
    kind: &str,
    source_id: Option<i64>,
) -> Result<Vec<StoredArtifact>, CaseError> {
    let stored = stored_data();
    let mut stmt = conn.prepare(&format!(
        "SELECT w.id, w.source_id, w.kind, w.user_name, w.occurred, w.title, {stored},
                w.origin_file_id, COALESCE(w.origin_path, f.path), w.origin_locator, f.address
         FROM windows_artifact w
         LEFT JOIN file_ref f ON f.id = w.origin_file_id
         WHERE w.kind = ?1 AND w.deleted_on IS NULL
           AND (?2 IS NULL OR w.source_id = ?2)
           AND w.source_id IN (SELECT id FROM source WHERE deleted_on IS NULL)
         ORDER BY w.occurred IS NULL, w.occurred, w.id"
    ))?;
    let rows = stmt.query_map(params![kind, source_id], |r| {
        let data: String = r.get(6)?;
        Ok(StoredArtifact {
            id: r.get(0)?,
            source_id: r.get(1)?,
            kind: r.get(2)?,
            user: r.get(3)?,
            occurred: r.get(4)?,
            title: r.get(5)?,
            data: serde_json::from_str(&data).unwrap_or_default(),
            origin_file_id: r.get(7)?,
            origin_path: r.get(8)?,
            origin_locator: r.get(9)?,
            origin_address: r.get(10)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Notes that rows of `kind` were rewritten in place. The triggers that keep
/// `artifact_count` see rows come and go only; what was worked out from the rows
/// (a table's order, the Timeline) goes by its `changes`.
pub(super) fn rewritten(conn: &Connection, source_id: i64, kind: &str) -> Result<(), CaseError> {
    conn.execute(
        "UPDATE artifact_count SET changes = changes + 1 WHERE source_id = ?1 AND kind = ?2",
        params![source_id, kind],
    )?;
    Ok(())
}

/// The longest a spoken request can take from the end of its recording to the
/// search it opens (seconds), and the clock slack the other way.
const VOICE_BEFORE: i64 = 120;
const VOICE_AFTER: i64 = 5;

/// Pairs the voice recordings of a source (`cortana.voice`) with the voice
/// searches (`cortana.web`, `mode` voice) they led to, **by time**: a
/// recording's last write, then a search opened up to two minutes later.
/// Nothing in the files says which recording made which search, so each
/// search takes the latest recording that ended before it (and none is used
/// twice); a recording with no audio, or from another user, is never paired.
/// The pairing is written in both rows (`search`, `search_time` /
/// `recording`) and recomputed whole at each call. Returns how many pairs.
pub fn link_voice_searches(conn: &Connection, source_id: i64) -> Result<usize, CaseError> {
    use serde_json::Value as Json;
    let when = |s: Option<String>| s.and_then(|s| crate::dates::secs_of(&s));
    struct Row {
        id: i64,
        user: Option<String>,
        at: Option<i64>,
        data: BTreeMap<String, Json>,
        before: String,
    }
    let load = |sql: &str, basis: bool| -> Result<Vec<Row>, CaseError> {
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(params![source_id], |r| {
            let data: String = r.get(3)?;
            let time_basis: Option<String> = if basis { r.get(5)? } else { None };
            // A file's dates are used only when they are UTC (or unsaid).
            let usable = time_basis
                .as_deref()
                .is_none_or(|b| b.is_empty() || b.eq_ignore_ascii_case("utc"));
            let at: Option<String> = r.get(2)?;
            Ok(Row {
                id: r.get(0)?,
                user: r.get(1)?,
                at: if usable { when(at) } else { None },
                data: serde_json::from_str(&data).unwrap_or_default(),
                before: data,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    };
    let mut recordings = load(
        "SELECT w.id, w.user_name, f.modified, w.data, 0, f.time_basis
         FROM windows_artifact w JOIN file_ref f ON f.id = w.origin_file_id
         WHERE w.source_id = ?1 AND w.kind = 'cortana.voice' AND w.deleted_on IS NULL",
        true,
    )?;
    let mut searches = load(
        "SELECT w.id, w.user_name, w.occurred, w.data, 0, NULL
         FROM windows_artifact w
         WHERE w.source_id = ?1 AND w.kind = 'cortana.web' AND w.deleted_on IS NULL",
        false,
    )?;
    for r in &mut recordings {
        r.data.remove("search");
        r.data.remove("search_time");
    }
    for s in &mut searches {
        s.data.remove("recording");
    }
    let mut order: Vec<usize> = (0..searches.len())
        .filter(|&i| {
            searches[i].at.is_some()
                && searches[i].data.get("mode").and_then(Json::as_str) == Some("voice")
        })
        .collect();
    order.sort_by_key(|&i| searches[i].at);
    let mut used = vec![false; recordings.len()];
    let mut pairs = 0;
    for i in order {
        let at = searches[i].at.expect("filtered");
        let best = (0..recordings.len())
            .filter(|&j| {
                let rec = &recordings[j];
                let heard = rec.data.get("duration").and_then(Json::as_str) != Some("no audio");
                let gap = rec.at.map(|t| at - t);
                !used[j]
                    && heard
                    && rec.user == searches[i].user
                    && gap.is_some_and(|g| (-VOICE_AFTER..=VOICE_BEFORE).contains(&g))
            })
            .max_by_key(|&j| recordings[j].at);
        if let Some(j) = best {
            used[j] = true;
            pairs += 1;
            let query = searches[i].data.get("query").cloned().unwrap_or(Json::Null);
            recordings[j].data.insert("search".into(), query);
            if let Some(t) = &searches[i].data.get("accessed") {
                recordings[j]
                    .data
                    .insert("search_time".into(), (*t).clone());
            }
            let name = recordings[j]
                .data
                .get("name")
                .cloned()
                .unwrap_or(Json::Null);
            searches[i].data.insert("recording".into(), name);
        }
    }
    for row in recordings.iter().chain(&searches) {
        let after = serde_json::to_string(&row.data).unwrap_or_else(|_| "{}".into());
        if after != row.before {
            conn.execute(
                "UPDATE windows_artifact SET data = ?2 WHERE id = ?1",
                params![row.id, after],
            )?;
        }
    }
    rewritten(conn, source_id, "cortana.voice")?;
    rewritten(conn, source_id, "cortana.web")?;
    Ok(pairs)
}

/// The kinds whose rows name a recording beside the file they were read from
/// (`recording_path`: a file name in the same folder).
const RECORDING_KINDS: &[&str] = &["ios.voicemail"];

/// A recording of a row of the case, as the file table has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recording {
    pub file_id: i64,
    pub source_id: i64,
    pub path: String,
    pub address: Option<String>,
    pub size: Option<i64>,
}

/// The recording row `id` names (a voicemail's `<ROWID>.amr`, in the folder of
/// the `voicemail.db` it was read from), if the volume's file table has it: the
/// row's file is where the folder is, never a path made of the row's text alone
/// (a name with a `/` or `..` finds nothing).
/// What the "Aperçu" tab of a row shows, one item each: a value worth
/// reading whole (JSON, XML, a long or multi-line text) and the files the
/// values hold (`filesystem::embedded::local_storage::media_in`).
#[derive(Debug, PartialEq)]
pub struct Preview {
    /// The column it comes from.
    pub column: String,
    pub ext: &'static str,
    pub mime: String,
    /// `JSON`, `XML`, `text`, `data: URI` or `base64`.
    pub form: String,
    pub bytes: Vec<u8>,
}

/// A text shorter than this, on fewer lines, reads well in the details.
const PREVIEW_TEXT: usize = 200;

/// A value worth a look of its own: `(extension, form)`.
fn text_preview(s: &str) -> Option<(&'static str, &'static str)> {
    let t = s.trim_start_matches('\u{feff}').trim();
    if (t.starts_with('{') || t.starts_with('['))
        && serde_json::from_str::<serde_json::Value>(t).is_ok()
    {
        // A JSON number or an empty object says nothing more than the cell.
        return (t.len() > 2).then_some(("json", "JSON"));
    }
    if t.starts_with('<') && t.ends_with('>') && t.len() > 8 {
        return Some(("xml", "XML"));
    }
    (t.chars().count() > PREVIEW_TEXT || t.lines().count() > 3).then_some(("txt", "text"))
}

/// The previews of row `id`, its columns in their order: each value worth
/// reading whole, then the files its values hold.
pub fn previews_of(conn: &Connection, id: i64) -> Result<Vec<Preview>, CaseError> {
    use crate::filesystem::embedded::local_storage::media_in;
    let Some(row) = super::artifact_query::rows_by_ids(conn, &[id])?
        .into_iter()
        .next()
    else {
        return Ok(Vec::new());
    };
    let (mut texts, mut files) = (Vec::new(), Vec::new());
    for (column, value) in &row.data {
        let values: Vec<&str> = match value {
            serde_json::Value::String(s) => vec![s.as_str()],
            serde_json::Value::Array(items) => items.iter().filter_map(|v| v.as_str()).collect(),
            _ => Vec::new(),
        };
        for v in values {
            if let Some((ext, form)) = text_preview(v) {
                texts.push(Preview {
                    column: column.clone(),
                    ext,
                    mime: match ext {
                        "json" => "application/json",
                        "xml" => "application/xml",
                        _ => "text/plain",
                    }
                    .into(),
                    form: form.into(),
                    bytes: v.as_bytes().to_vec(),
                });
            }
            files.extend(media_in(v).into_iter().map(|f| Preview {
                column: column.clone(),
                ext: f.ext,
                mime: f.mime,
                form: f.form.into(),
                bytes: f.bytes,
            }));
        }
    }
    texts.extend(files);
    Ok(texts)
}

/// A file of the volume a row's "Aperçu" shows: an embedded element of the
/// row's file (the body of a cached response, a picture a site kept) or a
/// file one of its columns names (`body_file`, `blob_files`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeFile {
    /// The volume's row in the case.
    pub source_id: i64,
    pub path: String,
    pub address: Option<String>,
    pub name: String,
    pub size: u64,
    /// An element inside a file (`<file>!emb:<n>`), not a file of its own.
    pub embedded: bool,
    /// Only these bytes of the file (`start`, `len`): a body inside one of
    /// Chromium's block files (`data_2 @ 331776`).
    pub range: Option<(u64, u64)>,
    /// The body's `Content-Encoding`, to undo when it is shown (a body
    /// stored as received).
    pub encoding: Option<String>,
}

/// Files of the volume listed by a row's "Aperçu" at most.
const MAX_VOLUME_PREVIEWS: usize = 200;

/// The files of the volume artefact row `id` stands for, from the case's file
/// table (nothing read from the evidence): the embedded elements of its file and
/// of the file its `body_file` names, then the files its `body_file` (a body
/// stored as received: only when it is not compressed) and `blob_files` name.
/// Elements are listed once included ("Inclure les fichiers incorporés", or
/// "Navigateurs web" asked to).
pub fn volume_previews_of(conn: &Connection, id: i64) -> Result<Vec<VolumeFile>, CaseError> {
    let Some(row) = super::artifact_query::rows_by_ids(conn, &[id])?
        .into_iter()
        .next()
    else {
        return Ok(Vec::new());
    };
    let text = |k: &str| row.data.get(k).and_then(|v| v.as_str()).map(str::to_string);
    let by_exact_path =
        |path: &str, any_case: bool| -> Result<Option<(i64, VolumeFile)>, CaseError> {
            Ok(conn
                .query_row(
                    if any_case {
                        "SELECT id, path, address, name, COALESCE(size_bytes, 0) FROM file_ref
                     WHERE source_id = ?1 AND path = ?2 COLLATE NOCASE AND deleted_on IS NULL
                       AND is_dir = 0
                     LIMIT 1"
                    } else {
                        "SELECT id, path, address, name, COALESCE(size_bytes, 0)
                     FROM file_ref INDEXED BY idx_file_ref_path
                     WHERE source_id = ?1 AND path = ?2 AND deleted_on IS NULL AND is_dir = 0
                     LIMIT 1"
                    },
                    params![row.source_id, path],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            VolumeFile {
                                source_id: row.source_id,
                                path: r.get(1)?,
                                address: r.get(2)?,
                                name: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                                size: r.get::<_, i64>(4)?.max(0) as u64,
                                embedded: false,
                                range: None,
                                encoding: None,
                            },
                        ))
                    },
                )
                .optional()?)
        };
    // A path as the artefact gives it, else whatever its case (Internet
    // Explorer's WebCache writes a package's folder in lower case; NTFS
    // finds it, the file table compares exactly).
    let by_path = |path: &str| -> Result<Option<(i64, VolumeFile)>, CaseError> {
        Ok(match by_exact_path(path, false)? {
            Some(found) => Some(found),
            None => by_exact_path(path, true)?,
        })
    };
    // A file of its own, or `data_3 @ 4096`: a body inside a block file.
    let body = text("body_file");
    let (body_path, body_at) = match body.as_deref().and_then(|b| b.rsplit_once(" @ ")) {
        Some((path, at)) => (Some(path.to_string()), at.parse::<u64>().ok()),
        None => (body.clone(), None),
    };
    let body_file = match &body_path {
        Some(path) => by_path(path)?,
        None => None,
    };
    // The body as the page received it: the bytes the row names, its
    // encoding undone when shown, named after its URL.
    let body_shown = |f: VolumeFile| -> Option<VolumeFile> {
        let name = text("url")
            .and_then(|u| {
                let path = u.split(['?', '#']).next().unwrap_or(&u).to_string();
                path.rsplit('/')
                    .next()
                    .filter(|l| !l.is_empty())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| f.name.clone());
        let size = text("size").and_then(|s| s.parse::<u64>().ok());
        let range = match body_at {
            Some(at) => Some((at, size?)),
            None => None,
        };
        Some(VolumeFile {
            name,
            size: range.map_or(f.size, |(_, len)| len),
            range,
            encoding: text("content_encoding"),
            ..f
        })
    };
    // The file the row comes from, when it is the row's own: a file other rows
    // come from too (a Chromium cache's `data_1`, Internet Explorer's
    // `WebCacheV01.dat`) holds every row's elements, none of them this row's --
    // listed, each row showed that file's first element.
    let own_origin = match row.origin_file_id {
        Some(origin) => !conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM windows_artifact
                           WHERE origin_file_id = ?1 AND id <> ?2 AND deleted_on IS NULL)",
            params![origin, id],
            |r| r.get::<_, bool>(0),
        )?,
        None => false,
    };
    let mut parents: Vec<i64> = row
        .origin_file_id
        .filter(|_| own_origin)
        .into_iter()
        .collect();
    // A block file holds many bodies: its elements are not this row's.
    if body_at.is_none() {
        parents.extend(body_file.as_ref().map(|(id, _)| *id));
    }
    let mut out = Vec::new();
    let mut stmt = conn.prepare_cached(
        "SELECT c.path, c.address, c.name, COALESCE(c.size_bytes, 0)
         FROM file_ref p JOIN file_ref c ON c.parent_file_id = p.id
         WHERE p.id = ?1 AND c.deleted_on IS NULL AND c.is_dir = 0
           AND substr(c.address, 1, length(p.address) + 5) = p.address || '!emb:'
         ORDER BY c.id LIMIT ?2",
    )?;
    for parent in parents {
        let found = stmt.query_map(params![parent, MAX_VOLUME_PREVIEWS as i64], |r| {
            Ok(VolumeFile {
                source_id: row.source_id,
                path: r.get(0)?,
                address: r.get(1)?,
                name: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                size: r.get::<_, i64>(3)?.max(0) as u64,
                embedded: true,
                range: None,
                encoding: None,
            })
        })?;
        for f in found {
            out.push(f?);
        }
    }
    // A body stored as received (a file of its own, or bytes of a block file),
    // when no element of it was listed: decoded when shown.
    if out.is_empty() {
        out.extend(body_file.and_then(|(_, f)| body_shown(f)));
    }
    // `<path> (<type>, <size> bytes)`, one a line.
    for line in text("blob_files").unwrap_or_default().lines() {
        let path = line.rsplit_once(" (").map_or(line, |(p, _)| p);
        if let Some((_, f)) = by_path(path)? {
            out.push(f);
        }
    }
    out.truncate(MAX_VOLUME_PREVIEWS);
    Ok(out)
}

/// A response of a browser's own cache kept inside one of its block files
/// (`data_2 @ 331776`): its block file and how it is published
/// (`crypto::attachment_keys`, listed as that file's element).
#[derive(Debug, Clone)]
pub struct BlockBody {
    pub source_id: i64,
    /// The block file's path in the volume.
    pub path: String,
    /// Its name in the keys' table (`attachment_keys::block_name`).
    pub name: String,
    pub entry: crate::crypto::attachment_keys::Entry,
}

/// Whether `browser` (a row's `web_browser`) is a browser of its own -- not an
/// application's web view (Edge WebView2, Skype, Acrobat...): its cache holds
/// no messenger's media.
fn is_browser_proper(browser: &str) -> bool {
    [
        "Chrome", "Edge", "Brave", "Opera", "Vivaldi", "Chromium", "Yandex", "CCleaner",
    ]
    .iter()
    .any(|b| browser.starts_with(b))
        && browser != "Edge WebView2"
}

/// The bodies a browser's page cache keeps inside its block files
/// (`browsers.http_cache` rows with a `body_sha256`), of `source_id` or of the
/// whole case.
pub fn http_block_bodies(
    conn: &Connection,
    source_id: Option<i64>,
) -> Result<Vec<BlockBody>, CaseError> {
    use crate::crypto::attachment_keys::{block_name, Block, Entry, HTTP_CACHE};
    let mut stmt = conn.prepare(
        "SELECT source_id, data FROM windows_artifact
         WHERE kind = 'browsers.http_cache' AND deleted_on IS NULL
           AND (?1 IS NULL OR source_id = ?1)
           AND json_extract(data, '$.body_sha256') IS NOT NULL",
    )?;
    let rows = stmt.query_map(params![source_id], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (source, data) = row?;
        let Ok(data) = serde_json::from_str::<serde_json::Value>(&data) else {
            continue;
        };
        let text = |k: &str| data.get(k).and_then(|v| v.as_str()).unwrap_or("");
        if !is_browser_proper(text("web_browser")) {
            continue;
        }
        let Some((path, start)) = text("body_file").rsplit_once(" @ ") else {
            continue;
        };
        let (Ok(start), Ok(len)) = (start.parse::<u64>(), text("size").parse::<u64>()) else {
            continue;
        };
        let hex = text("body_sha256");
        let mut digest = [0u8; 32];
        if hex.len() != 64
            || (0..32).any(|i| {
                u8::from_str_radix(hex.get(2 * i..2 * i + 2).unwrap_or("zz"), 16)
                    .map(|b| digest[i] = b)
                    .is_err()
            })
        {
            continue;
        }
        let block = Block { start, len, digest };
        let file = path.rsplit('/').next().unwrap_or(path);
        let url = text("url");
        let title = url
            .split(['?', '#'])
            .next()
            .and_then(|u| u.rsplit('/').next())
            .filter(|l| !l.is_empty())
            .map(String::from);
        let encoding = Some(text("content_encoding").trim().to_string()).filter(|e| !e.is_empty());
        out.push(BlockBody {
            source_id: source,
            path: path.to_string(),
            name: block_name(file, &block),
            entry: Entry {
                key: Vec::new(),
                size: len,
                title,
                block: Some(block),
                app: Some(HTTP_CACHE),
                encoding,
            },
        });
    }
    Ok(out)
}

pub fn recording_of(conn: &Connection, id: i64) -> Result<Option<Recording>, CaseError> {
    let found = conn
        .query_row(
            "SELECT a.kind, json_extract(a.data, '$.recording_path'), f.source_id, f.path
             FROM windows_artifact a JOIN file_ref f ON f.id = a.origin_file_id
             WHERE a.id = ?1 AND a.deleted_on IS NULL",
            params![id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((kind, Some(name), source_id, origin)) = found else {
        return Ok(None);
    };
    if !RECORDING_KINDS.contains(&kind.as_str()) || name.contains(['/', '\\']) || name == ".." {
        return Ok(None);
    }
    let Some((folder, _)) = origin.rsplit_once('/') else {
        return Ok(None);
    };
    let path = format!("{folder}/{name}");
    Ok(
        super::file_refs::find_by_path(conn, source_id, &path)?.map(|f| Recording {
            file_id: f.id,
            source_id,
            path,
            address: f.address,
            size: f.size,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::case::sources::{add_source, NewSource};
    use crate::case::Case;

    fn case_with_source() -> (tempfile::TempDir, Case, i64) {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "WIN-ART", &BTreeMap::new(), None).unwrap();
        let host = crate::case::hosts::create_host(case.connection(), "PC").unwrap();
        let source = add_source(
            case.connection(),
            &NewSource {
                host_id: host,
                display_name: "disk.dd",
                backend_kind: "local_file",
                origin_path: Some("/tmp/disk.dd"),
                ..Default::default()
            },
        )
        .unwrap();
        (dir, case, source)
    }

    #[test]
    fn the_times_a_clock_was_wrong_are_those_of_its_changes() {
        let (_dir, case, source) = case_with_source();
        let conn = case.connection();
        let change = |kind: &str, columns: &[(&str, serde_json::Value)]| NewArtifact {
            kind: kind.into(),
            data: columns
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
            ..Default::default()
        };
        let after = |d: &str| ("clock_after", d.into());
        let until = |d: &str| ("doubtful_until", d.into());
        let rows = [
            change(
                "ios.clock_changes",
                &[
                    after("2025-03-03 08:50:00"),
                    until("2025-03-03 10:50:00"),
                    ("clock_correction", 172_800.into()),
                    ("given_twice_until", "2025-03-03 09:30:00".into()),
                ],
            ),
            // Right from there on.
            change("ios.clock_changes", &[after("2025-03-05 10:50:00")]),
            // Started at 1970's first second.
            change("macos.clock_changes", &[until("1970-01-01 00:02:00")]),
            change(
                "android.clock_changes",
                &[after("1970-01-01 01:00:00"), until("1970-01-01 01:10:00")],
            ),
        ];
        insert(conn, source, &rows).unwrap();
        let doubt = |start, end, correction, twice| ClockDoubt {
            source_id: source,
            start,
            end,
            correction,
            twice,
        };
        assert_eq!(
            clock_doubts(conn).unwrap(),
            [
                doubt(2, 120, None, None),
                doubt(3_600, 4_200, None, None),
                doubt(
                    1_740_991_800,
                    1_740_999_000,
                    Some(172_800),
                    Some(1_740_994_200)
                ),
            ]
        );
    }

    #[test]
    fn a_write_the_log_only_knows_by_its_record_is_named_from_the_file_table() {
        use crate::case::file_refs::{upsert_files, NewFile};
        let (_dir, case, source) = case_with_source();
        let file = |address: &str, path: &str| NewFile {
            address: address.into(),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.into(),
            ..Default::default()
        };
        upsert_files(
            case.connection(),
            source,
            None,
            &[
                file("ntfs:29-1", "/Users/a/old.docx"),
                file("ntfs:29-3", "/Users/a/Docs/report.docx"),
                // A named stream is not the file.
                file("ntfs:29-3:data:x", "/Users/a/Docs/report.docx:x"),
            ],
        )
        .unwrap();
        let unnamed = |record: u64| {
            let mut r = row("logfile", None, "x");
            r.data.remove("name");
            r.title = None;
            r.data.insert("file_record".into(), record.into());
            r
        };
        let mut rows = vec![
            unnamed(0x29),
            unnamed(0x30),
            row("logfile", None, "kept.txt"),
        ];
        resolve_logfile_files(case.connection(), source, &mut rows).unwrap();
        // The latest sequence is the file the record holds.
        assert_eq!(rows[0].data["name"], "report.docx");
        assert_eq!(rows[0].data["parent_path"], "/Users/a/Docs");
        assert_eq!(rows[0].data["file_sequence"], 3);
        assert_eq!(rows[0].title.as_deref(), Some("report.docx"));
        // A record the table does not have stays a number.
        assert!(!rows[1].data.contains_key("name"));
        // The folder a file was moved from: its path, the root's included.
        let mut moved = vec![row("logfile", None, "m.txt"), row("logfile", None, "n.txt")];
        moved[0]
            .data
            .insert("previous_parent_record".into(), 5.into());
        moved[1]
            .data
            .insert("previous_parent_record".into(), 0x29.into());
        resolve_logfile_files(case.connection(), source, &mut moved).unwrap();
        assert_eq!(moved[0].data["previous_parent_path"], "/");
        assert_eq!(
            moved[1].data["previous_parent_path"],
            "/Users/a/Docs/report.docx"
        );
        // A row that has its name is left alone.
        assert_eq!(rows[2].data["name"], "kept.txt");
    }

    #[test]
    fn the_clear_passwords_of_the_saved_logins_are_found_once_each() {
        let (_dir, case, source) = case_with_source();
        let login = |password: &str| {
            let mut r = row("browsers.logins", None, "site");
            r.data.insert("password".into(), password.into());
            r
        };
        let mut none = row("browsers.logins", None, "site");
        none.data.remove("password");
        insert(
            case.connection(),
            source,
            &[
                login("hunter2"),
                login("hunter2"),
                login("(encrypted: not this key)"),
                login("(encrypted)"),
                login("(binary, 5 bytes)"),
                login("s3cret"),
                // A password that merely begins with a parenthesis is one.
                login("(secret)"),
                none,
            ],
        )
        .unwrap();
        let mut found =
            discovered_passwords(case.connection(), source, &["browsers.logins"]).unwrap();
        found.sort();
        assert_eq!(found, ["(secret)", "hunter2", "s3cret"]);
    }

    #[test]
    fn the_clear_secrets_of_the_credential_stores_are_found_but_not_tokens() {
        let (_dir, case, source) = case_with_source();
        let secret = |kind: &str, v: &str| {
            let mut r = row(kind, None, "target");
            r.data.insert("secret".into(), v.into());
            r
        };
        insert(
            case.connection(),
            source,
            &[
                secret("credential_manager", "pw-one"),
                secret("windows_vault", "pw-one"),
                secret("windows_vault", "pw-two"),
                secret("credential_manager", "(binary, 40 bytes)"),
                secret(
                    "credential_manager",
                    "(encrypted: the Windows password is not in the case's secrets)",
                ),
                secret("credential_manager", &"t".repeat(65)),
                secret("browsers.logins", "not-from-here"),
            ],
        )
        .unwrap();
        let mut found = discovered_passwords(
            case.connection(),
            source,
            &["credential_manager", "windows_vault"],
        )
        .unwrap();
        found.sort();
        assert_eq!(found, ["pw-one", "pw-two"]);
    }

    #[test]
    fn every_artefact_that_gives_a_password_in_the_clear_is_collected() {
        let (_dir, case, source) = case_with_source();
        let with = |kind: &str, key: &str, v: &str| {
            let mut r = row(kind, None, "x");
            r.data.insert(key.into(), v.into());
            r
        };
        insert(
            case.connection(),
            source,
            &[
                with("linux.network", "password", "linux-wifi"),
                with("android.wifi_networks", "password", "phone-wifi"),
                with("wifi_profiles", "wifi_key", "windows-wifi"),
                with("macos.keychain", "secret", "mac-secret"),
                with("macos.keychain", "secret", "(binary, 12 bytes)"),
                with("linux.network", "password", ""),
                // Another artefact's field of the same name is nobody's password.
                with("linux.accounts", "password_hash", "$6$salt$hash"),
                with("android.packages", "password", "not-a-password"),
            ],
        )
        .unwrap();
        let kinds = [
            "linux.network",
            "android.wifi_networks",
            "wifi_profiles",
            "macos.keychain",
        ];
        let mut found = discovered_passwords(case.connection(), source, &kinds).unwrap();
        found.sort();
        assert_eq!(
            found,
            ["linux-wifi", "mac-secret", "phone-wifi", "windows-wifi"]
        );
        // Only the artefacts asked for.
        let only = discovered_passwords(case.connection(), source, &["linux.network"]).unwrap();
        assert_eq!(only, ["linux-wifi"]);
        // A token longer than a password is left out, a NUL in it or not (where SQLite stops counting).
        for long in ["x".repeat(65), format!("short\0{}", "x".repeat(65))] {
            let kind = "ios.keychain";
            insert(case.connection(), source, &[with(kind, "secret", &long)]).unwrap();
            let found = discovered_passwords(case.connection(), source, &[kind]).unwrap();
            assert!(found.is_empty(), "{} characters", long.len());
        }
        assert_eq!(
            password_kinds(&["linux.network", "linux.accounts", "browsers.logins"]),
            ["linux.network", "browsers.logins"]
        );
    }

    #[test]
    fn a_journal_record_gets_its_parent_folders_path_from_the_file_table() {
        use crate::case::file_refs::{upsert_files, NewFile};
        let (_dir, case, source) = case_with_source();
        let folder = |address: &str, path: &str, deleted: bool| NewFile {
            address: address.into(),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.into(),
            is_dir: true,
            is_deleted: deleted,
            ..Default::default()
        };
        upsert_files(
            case.connection(),
            source,
            None,
            &[
                folder("ntfs:10-3", "/Users/a/Docs", false),
                // Freed since: its record now has the next sequence number.
                folder("ntfs:20-6", "/Users/a/Old", true),
                // Reused by another folder (sequence 9 against the 4 recorded).
                folder("ntfs:30-9", "/Other", false),
                // A file's named stream is not a folder.
                folder("ntfs:40-1:data:$J", "/$Extend/$UsnJrnl/:$J", false),
            ],
        )
        .unwrap();
        let record = |parent: u64, sequence: u64| {
            let mut r = row("usn_journal", None, "x");
            r.data.insert("parent_record".into(), parent.into());
            r.data.insert("parent_sequence".into(), sequence.into());
            r
        };
        let mut rows = vec![
            record(0x10, 3),
            record(0x20, 5),
            record(0x30, 4),
            record(5, 5),
            record(0x40, 1),
            row("prefetch", None, "not a journal record"),
        ];
        resolve_usn_parents(
            case.connection(),
            source,
            &mut rows,
            &mut Default::default(),
        )
        .unwrap();
        fn path(r: &NewArtifact) -> Option<&str> {
            r.data.get("parent_path").and_then(|v| v.as_str())
        }
        assert_eq!(path(&rows[0]), Some("/Users/a/Docs"));
        assert_eq!(
            path(&rows[1]),
            Some("/Users/a/Old"),
            "a freed folder is the one before"
        );
        assert_eq!(
            path(&rows[2]),
            None,
            "a reused record is another folder: nothing made up"
        );
        assert_eq!(path(&rows[3]), Some("/"), "the root is record 5");
        assert_eq!(path(&rows[4]), None);
        assert_eq!(path(&rows[5]), None);
    }

    #[test]
    fn a_folder_the_table_lacks_is_followed_up_through_the_journals_own_records() {
        use crate::case::file_refs::{upsert_files, NewFile};
        let (_dir, case, source) = case_with_source();
        upsert_files(
            case.connection(),
            source,
            None,
            &[NewFile {
                address: "ntfs:10-3".into(),
                name: "Docs".into(),
                path: "/Users/a/Docs".into(),
                is_dir: true,
                ..Default::default()
            }],
        )
        .unwrap();
        // A journal record: `name` (record `file`.`file_seq`) of `parent`.`parent_seq`.
        let record = |name: &str, dir: bool, file: (u64, u64), parent: (u64, u64)| {
            let mut r = row("usn_journal", None, name);
            r.data.insert("name".into(), name.into());
            r.data.insert(
                "attributes".into(),
                if dir { "directory" } else { "archive" }.into(),
            );
            r.data.insert("file_record".into(), file.0.into());
            r.data.insert("file_sequence".into(), file.1.into());
            r.data.insert("parent_record".into(), parent.0.into());
            r.data.insert("parent_sequence".into(), parent.1.into());
            r
        };
        // Docs (in the table) holds `tmp` (0x50), which holds `deep` (0x60),
        // both folders since deleted, then a file in `deep`; and a file in a
        // folder nobody knows.
        let mut rows = vec![
            record("tmp", true, (0x50, 1), (0x10, 3)),
            record("deep", true, (0x60, 1), (0x50, 1)),
            record("a.txt", false, (0x70, 1), (0x60, 1)),
            record("b.txt", false, (0x71, 1), (0x99, 1)),
            // `deep`'s parent was another folder altogether, orphaned.
            record("lost", true, (0x80, 1), (0x81, 1)),
            record("c.txt", false, (0x72, 1), (0x80, 1)),
        ];
        let mut dirs = JournalDirs::default();
        resolve_usn_parents(case.connection(), source, &mut rows, &mut dirs).unwrap();
        let path = |r: &NewArtifact| {
            r.data
                .get("parent_path")
                .and_then(|v| v.as_str())
                .map(String::from)
        };
        assert_eq!(path(&rows[1]).as_deref(), Some("/Users/a/Docs/tmp"));
        assert_eq!(path(&rows[2]).as_deref(), Some("/Users/a/Docs/tmp/deep"));
        assert_eq!(path(&rows[3]), None, "nobody knows that folder");
        assert_eq!(
            path(&rows[5]).as_deref(),
            Some("[?]/lost"),
            "an end the table cannot place"
        );
        // The folders are remembered for the next batch.
        let mut next = vec![record("late.txt", false, (0x73, 1), (0x60, 1))];
        resolve_usn_parents(case.connection(), source, &mut next, &mut dirs).unwrap();
        assert_eq!(path(&next[0]).as_deref(), Some("/Users/a/Docs/tmp/deep"));
    }

    #[test]
    fn the_browsers_rows_are_counted_for_each_browser() {
        let (_dir, case, source) = case_with_source();
        let browser = |kind: &str, name: &str| {
            let mut r = row(kind, None, "x");
            r.data.insert("web_browser".into(), name.into());
            r
        };
        insert(
            case.connection(),
            source,
            &[
                browser("browsers.history", "Chrome"),
                browser("browsers.history", "Chrome"),
                browser("browsers.cookies", "Chrome"),
                browser("browsers.history", "Firefox"),
                row("browsers.history", None, "no browser named"),
                row("prefetch", None, "not a browser"),
            ],
        )
        .unwrap();
        assert_eq!(
            browser_counts(case.connection()).unwrap(),
            [
                (source, "".to_string(), "browsers.history".to_string(), 1),
                (
                    source,
                    "Chrome".to_string(),
                    "browsers.cookies".to_string(),
                    1
                ),
                (
                    source,
                    "Chrome".to_string(),
                    "browsers.history".to_string(),
                    2
                ),
                (
                    source,
                    "Firefox".to_string(),
                    "browsers.history".to_string(),
                    1
                ),
            ]
        );
    }

    #[test]
    fn a_zone_stream_gets_the_dates_of_the_file_it_marks() {
        use crate::case::file_refs::{upsert_files, NewFile};
        let (_dir, case, source) = case_with_source();
        let file = |path: &str, created: Option<&str>| NewFile {
            address: format!("ntfs:{path}"),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.into(),
            created: created.map(String::from),
            modified: Some("2025-01-02 03:04:05".into()),
            ..Default::default()
        };
        upsert_files(
            case.connection(),
            source,
            None,
            &[
                file("/Users/a/Downloads/a.pdf", Some("2025-01-01 10:00:00")),
                file("/Users/a/Downloads/b.zip", None),
            ],
        )
        .unwrap();
        let zone = |file: &str| {
            let mut r = row("zone_identifier", None, "x");
            r.data.insert("file".into(), file.into());
            r
        };
        let mut rows = vec![
            zone("/Users/a/Downloads/a.pdf"),
            zone("/Users/a/Downloads/b.zip"),
            zone("/Users/a/Downloads/gone.exe"),
            row("prefetch", None, "not a zone stream"),
        ];
        resolve_zone_files(case.connection(), source, &mut rows).unwrap();
        assert_eq!(rows[0].occurred.as_deref(), Some("2025-01-01 10:00:00"));
        assert_eq!(rows[0].data["file_modified"], "2025-01-02 03:04:05");
        assert_eq!(
            rows[1].occurred.as_deref(),
            Some("2025-01-02 03:04:05"),
            "no creation date: the modification"
        );
        assert!(rows[2].occurred.is_none() && !rows[2].data.contains_key("file_created"));
        assert!(rows[3].occurred.is_none());
    }

    fn row(kind: &str, when: Option<&str>, title: &str) -> NewArtifact {
        NewArtifact {
            kind: kind.into(),
            occurred: when.map(String::from),
            title: Some(title.into()),
            data: BTreeMap::from([("name".to_string(), serde_json::json!(title))]),
            origin_path: Some("/x".into()),
            ..Default::default()
        }
    }

    /// A container with two password variables gives both to the case's
    /// secrets, not only the one it shows.
    #[test]
    fn every_password_of_a_container_is_discovered() {
        let (_dir, case, source) = case_with_source();
        let docker = NewArtifact {
            kind: "linux.docker".into(),
            data: BTreeMap::from([
                ("password".to_string(), serde_json::json!("alpha")),
                ("passwords".to_string(), serde_json::json!("alpha\nbeta")),
            ]),
            ..Default::default()
        };
        insert(case.connection(), source, &[docker]).unwrap();
        let found = discovered_passwords(case.connection(), source, &["linux.docker"]).unwrap();
        assert_eq!(found, ["alpha", "beta"]);
    }

    #[test]
    fn a_browsers_bodies_in_block_files_are_published_from_its_rows() {
        let (_dir, case, source) = case_with_source();
        let body = |browser: &str, sha: Option<&str>| {
            let mut r = row("browsers.http_cache", None, "u");
            for (k, v) in [
                ("web_browser", browser),
                ("url", "https://a.example/img/x.png?v=1"),
                ("size", "10"),
                ("content_encoding", "br"),
                ("body_file", "/Chrome/Cache/Cache_Data/data_2 @ 8192"),
            ] {
                r.data.insert(k.into(), serde_json::json!(v));
            }
            if let Some(sha) = sha {
                r.data.insert("body_sha256".into(), serde_json::json!(sha));
            }
            r
        };
        let sha = "ab".repeat(32);
        insert(
            case.connection(),
            source,
            &[
                body("Chrome", Some(&sha)),
                // An application's web view, a body never hashed: not published.
                body("Edge WebView2", Some(&sha)),
                body("Chrome", None),
            ],
        )
        .unwrap();
        let found = http_block_bodies(case.connection(), Some(source)).unwrap();
        assert_eq!(found.len(), 1);
        let b = &found[0];
        assert_eq!(b.path, "/Chrome/Cache/Cache_Data/data_2");
        assert!(b.name.starts_with("data_2@8192@abababab"), "{}", b.name);
        assert_eq!(b.entry.title.as_deref(), Some("x.png"));
        assert_eq!(b.entry.encoding.as_deref(), Some("br"));
        assert_eq!(
            b.entry.block.as_ref().map(|b| (b.start, b.len)),
            Some((8192, 10))
        );
    }

    #[test]
    fn a_rows_files_of_the_volume_are_its_elements_and_the_files_it_names() {
        use crate::case::file_refs::{self, NewFile};
        let (_dir, case, source) = case_with_source();
        let conn = case.connection();
        let file = |address: &str, path: &str| NewFile {
            address: address.into(),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.into(),
            size_bytes: Some(10),
            ..Default::default()
        };
        let ids = file_refs::upsert_files(
            conn,
            source,
            None,
            &[
                file("a:1", "/Cache/0123456789abcdef_0"),
                file("a:2", "/cache2/morgue/3/{x}.final"),
                file("a:3", "/IndexedDB/https_a_0.indexeddb.blob/1/00/5"),
                file("a:4", "/Cache/f_000001"),
                file("a:5", "/Cache/data_3"),
            ],
        )
        .unwrap();
        // The entry's body and the `.final`'s, included as elements.
        file_refs::upsert_files(
            conn,
            source,
            Some(ids[0]),
            &[file("a:1!emb:0", "/Cache/0123456789abcdef_0/logo.png")],
        )
        .unwrap();
        file_refs::upsert_files(
            conn,
            source,
            Some(ids[1]),
            &[file("a:2!emb:0", "/cache2/morgue/3/{x}.final/x.jpg")],
        )
        .unwrap();
        let mut entry = row("browsers.cache_storage", None, "https://a/logo.png");
        entry.origin_file_id = Some(ids[0]);
        let mut firefox = row("browsers.cache_storage", None, "https://a/x.jpg");
        firefox.data.insert(
            "body_file".into(),
            serde_json::json!("/cache2/morgue/3/{x}.final"),
        );
        let mut idb = row("browsers.indexeddb", None, "k");
        idb.data.insert(
            "blob_files".into(),
            serde_json::json!(
                "/IndexedDB/https_a_0.indexeddb.blob/1/00/5 (image/png, 10 bytes)\n/gone (x)"
            ),
        );
        let mut plain = row("browsers.http_cache", None, "https://a/p.png");
        plain
            .data
            .insert("url".into(), serde_json::json!("https://a/p.png"));
        plain.data.insert("size".into(), serde_json::json!("40"));
        plain
            .data
            .insert("body_file".into(), serde_json::json!("/Cache/f_000001"));
        let mut gzipped = plain.clone();
        gzipped
            .data
            .insert("content_encoding".into(), serde_json::json!("gzip"));
        let mut in_blocks = plain.clone();
        in_blocks.data.insert(
            "body_file".into(),
            serde_json::json!("/Cache/data_3 @ 8192"),
        );
        let mut ie = plain.clone();
        // Internet Explorer's WebCache gives the folder in another case.
        ie.data
            .insert("body_file".into(), serde_json::json!("/cache/F_000001"));
        // The cache rows all come from one block file whose bodies were included:
        // its elements are none of them (listed, every row showed the first one).
        file_refs::upsert_files(
            conn,
            source,
            Some(ids[4]),
            &[
                file("a:5!emb:0", "/Cache/data_3/other.js"),
                file("a:5!emb:1", "/Cache/data_3/another.css"),
            ],
        )
        .unwrap();
        for r in [&mut plain, &mut gzipped, &mut in_blocks, &mut ie] {
            r.origin_file_id = Some(ids[4]);
        }
        insert(
            conn,
            source,
            &[entry, firefox, idb, plain, gzipped, in_blocks, ie],
        )
        .unwrap();
        let rows: Vec<i64> = conn
            .prepare("SELECT id FROM windows_artifact ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let names = |id: i64| -> Vec<(String, bool)> {
            volume_previews_of(conn, id)
                .unwrap()
                .into_iter()
                .map(|f| (f.name, f.embedded))
                .collect()
        };
        assert_eq!(names(rows[0]), [("logo.png".to_string(), true)]);
        assert_eq!(names(rows[1]), [("x.jpg".to_string(), true)]);
        assert_eq!(names(rows[2]), [("5".to_string(), false)]);
        // A body stored as received, named by its URL: its encoding and, inside a
        // block file, its bytes go with it.
        assert_eq!(names(rows[3]), [("p.png".to_string(), false)]);
        let gz = volume_previews_of(conn, rows[4]).unwrap();
        assert_eq!(gz[0].encoding.as_deref(), Some("gzip"));
        let block = volume_previews_of(conn, rows[5]).unwrap();
        assert_eq!(
            (block[0].path.as_str(), block[0].range),
            ("/Cache/data_3", Some((8192, 40)))
        );
        let ie = volume_previews_of(conn, rows[6]).unwrap();
        assert_eq!(ie[0].path, "/Cache/f_000001");
    }

    #[test]
    fn a_rows_values_and_the_files_they_hold_are_previewed() {
        use base64::Engine;
        let (_dir, case, source) = case_with_source();
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend([7u8; 100]);
        let b64 = base64::engine::general_purpose::STANDARD.encode(&png);
        let mut r = row("browsers.local_storage", None, "avatar");
        r.data.insert(
            "value".into(),
            serde_json::json!(format!(r#"{{"icon":"data:image/png;base64,{b64}"}}"#)),
        );
        r.data.insert("key".into(), serde_json::json!("avatar"));
        insert(
            case.connection(),
            source,
            &[r, row("browsers.local_storage", None, "x")],
        )
        .unwrap();
        let ids: Vec<i64> = case
            .connection()
            .prepare("SELECT id FROM windows_artifact ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        // The JSON value itself, then the picture inside it; the short key, nothing.
        let found = previews_of(case.connection(), ids[0]).unwrap();
        let what: Vec<(&str, &str, &str)> = found
            .iter()
            .map(|p| (p.column.as_str(), p.ext, p.form.as_str()))
            .collect();
        assert_eq!(
            what,
            [("value", "json", "JSON"), ("value", "png", "data: URI")]
        );
        assert_eq!(found[1].bytes, png);
        assert!(previews_of(case.connection(), ids[1]).unwrap().is_empty());
        assert!(previews_of(case.connection(), 999).unwrap().is_empty());
        // What else is worth a look: XML, a long or multi-line text -- not a number.
        assert_eq!(
            text_preview("<toast><text>Bonjour</text></toast>"),
            Some(("xml", "XML"))
        );
        assert_eq!(text_preview(&"mot ".repeat(60)), Some(("txt", "text")));
        assert_eq!(text_preview("a\nb\nc\nd\ne"), Some(("txt", "text")));
        assert_eq!(text_preview("12"), None);
        assert_eq!(text_preview("{}"), None);
    }

    #[test]
    fn a_voicemails_recording_is_the_file_beside_its_database() {
        use crate::case::file_refs::{upsert_files, NewFile};
        let (_dir, case, source) = case_with_source();
        let file = |address: &str, path: &str| NewFile {
            address: address.into(),
            name: path.rsplit('/').next().unwrap().into(),
            path: path.into(),
            size_bytes: Some(51302),
            ..Default::default()
        };
        let ids = upsert_files(
            case.connection(),
            source,
            None,
            &[
                file(
                    "ibk:db",
                    "/private/var/mobile/Library/Voicemail/voicemail.db",
                ),
                file("ibk:12", "/private/var/mobile/Library/Voicemail/12.amr"),
                file("ibk:other", "/elsewhere/13.amr"),
            ],
        )
        .unwrap();
        let voicemail = |name: &str| {
            let mut r = row("ios.voicemail", None, "+33600000000");
            r.origin_file_id = Some(ids[0]);
            r.data
                .insert("recording_path".into(), serde_json::json!(name));
            r
        };
        insert(
            case.connection(),
            source,
            &[
                voicemail("12.amr"),
                voicemail("13.amr"),
                voicemail("../12.amr"),
                // Another kind never names a recording this way.
                {
                    let mut r = voicemail("12.amr");
                    r.kind = "ios.voice_memos".into();
                    r
                },
            ],
        )
        .unwrap();
        let ids_of_rows: Vec<i64> = case
            .connection()
            .prepare("SELECT id FROM windows_artifact ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let found = recording_of(case.connection(), ids_of_rows[0])
            .unwrap()
            .unwrap();
        assert_eq!(found.address.as_deref(), Some("ibk:12"));
        assert_eq!(found.path, "/private/var/mobile/Library/Voicemail/12.amr");
        assert_eq!(found.size, Some(51302));
        // Not in that folder, a name that leaves it, another kind: nothing.
        for id in &ids_of_rows[1..] {
            assert_eq!(recording_of(case.connection(), *id).unwrap(), None);
        }
        assert_eq!(recording_of(case.connection(), 9999).unwrap(), None);
    }

    #[test]
    fn servicing_folders_are_left_out_of_the_timestomp_rows() {
        let at = |path: Option<&str>| {
            let mut r = row("timestomp", None, "x.dll");
            if let Some(p) = path {
                r.data.insert("parent_path".into(), serde_json::json!(p));
            }
            r
        };
        let mut rows = vec![
            at(Some("/Windows/WinSxS/amd64_x")),
            at(Some("/Windows/servicing")),
            at(Some("/Users/a/Downloads")),
            at(Some("/Windows/WinSxSX")),
            at(None),
        ];
        let mut other = row("usn_journal", None, "y");
        other
            .data
            .insert("parent_path".into(), serde_json::json!("/Windows/WinSxS"));
        rows.push(other);
        drop_servicing_timestomps(&mut rows);
        let kept: Vec<_> = rows
            .iter()
            .map(|r| r.data.get("parent_path").and_then(|v| v.as_str()))
            .collect();
        assert_eq!(
            kept,
            [
                Some("/Users/a/Downloads"),
                Some("/Windows/WinSxSX"),
                None,
                Some("/Windows/WinSxS")
            ]
        );
    }

    /// A second run replaces its kind's rows without touching another kind,
    /// and what is listed is the latest only.
    #[test]
    fn a_run_replaces_its_kinds_and_nothing_else() {
        let (_d, case, source) = case_with_source();
        let conn = case.connection();
        insert(
            conn,
            source,
            &[
                row("prefetch", Some("2024-01-02 00:00:00"), "b.exe"),
                row("prefetch", Some("2024-01-01 00:00:00"), "a.exe"),
                row("scheduled_tasks", None, "task"),
            ],
        )
        .unwrap();
        let titles = |kind: &str| -> Vec<String> {
            list(conn, kind, None)
                .unwrap()
                .into_iter()
                .filter_map(|r| r.title)
                .collect()
        };
        assert_eq!(titles("prefetch"), ["a.exe", "b.exe"]);
        assert_eq!(kind_counts(conn).unwrap()["prefetch"], 2);

        assert_eq!(replace_kinds(conn, source, &["prefetch"]).unwrap(), 2);
        insert(conn, source, &[row("prefetch", None, "c.exe")]).unwrap();
        assert_eq!(titles("prefetch"), ["c.exe"]);
        assert_eq!(titles("scheduled_tasks"), ["task"]);
        assert_eq!(kind_counts(conn).unwrap()["prefetch"], 1);
        // Another source is untouched by a run on this one.
        assert!(list(conn, "prefetch", Some(source + 1)).unwrap().is_empty());
        // The replaced rows are gone, not kept marked deleted.
        let stored: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM windows_artifact WHERE kind = 'prefetch'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stored, 1);
    }

    /// The content index counts on ids only growing: what it held of a source's
    /// artefacts goes with a run that replaces them.
    #[test]
    fn a_rerun_forgets_what_the_content_index_held_of_the_artefacts() {
        let (_d, case, source) = case_with_source();
        let conn = case.connection();
        insert(conn, source, &[row("prefetch", None, "a.exe")]).unwrap();
        conn.execute(
            "INSERT INTO fulltext_doc (source_id, kind, ref, title, created_on) VALUES (?1, 'artifact', '1', 'a', 'now')",
            [source],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO fulltext_run (source_id, kind, through, indexed_on) VALUES (?1, 'artifact', 99, 'now')",
            [source],
        )
        .unwrap();
        replace_kinds(conn, source, &["prefetch"]).unwrap();
        let held: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM fulltext_doc WHERE kind = 'artifact'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let ran: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM fulltext_run WHERE kind = 'artifact'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!((held, ran), (0, 0));
    }
    /// A spoken request: the recording ends, the search opens a few seconds later.
    #[test]
    fn a_voice_search_is_paired_with_the_recording_before_it() {
        use crate::case::file_refs::{upsert_files, NewFile};
        let (_d, case, source) = case_with_source();
        let conn = case.connection();
        let file = |name: &str, modified: &str| NewFile {
            address: format!("ntfs:{name}"),
            name: name.into(),
            path: format!("/{name}"),
            modified: Some(modified.into()),
            ..Default::default()
        };
        let ids = upsert_files(
            conn,
            source,
            None,
            &[
                file("w0.wav", "2020-01-03 15:10:00"),
                file("w1.wav", "2020-01-03 15:10:20"),
                file("w2.wav", "2020-01-03 15:10:40"),
                file("w3.wav", "2020-01-02 15:10:40"),
            ],
        )
        .unwrap();
        let recording = |name: &str, file: i64, duration: &str, user: &str| NewArtifact {
            kind: "cortana.voice".into(),
            user: Some(user.into()),
            data: BTreeMap::from([
                ("name".to_string(), serde_json::json!(name)),
                ("duration".to_string(), serde_json::json!(duration)),
            ]),
            origin_file_id: Some(file),
            ..Default::default()
        };
        let search = |query: &str, at: &str, mode: Option<&str>| NewArtifact {
            kind: "cortana.web".into(),
            user: Some("zoe".into()),
            occurred: Some(at.into()),
            data: {
                let mut d = BTreeMap::from([
                    ("query".to_string(), serde_json::json!(query)),
                    ("accessed".to_string(), serde_json::json!(at)),
                ]);
                if let Some(m) = mode {
                    d.insert("mode".into(), serde_json::json!(m));
                }
                d
            },
            ..Default::default()
        };
        insert(
            conn,
            source,
            &[
                recording("w0.wav", ids[0], "no audio", "zoe"),
                recording("w1.wav", ids[1], "2.6 s", "zoe"),
                recording("w2.wav", ids[2], "5.3 s", "zoe"),
                recording("w3.wav", ids[3], "3.0 s", "zoe"),
                search(
                    "Été à la plage d'Arcachon",
                    "2020-01-03 15:10:44",
                    Some("voice"),
                ),
                search("Horaires des marées", "2020-01-02 15:10:44", Some("voice")),
                // A voice search no recording precedes, and a typed one.
                search(
                    "Je veux écouter la radio",
                    "2020-01-02 15:10:00",
                    Some("voice"),
                ),
                search("recette gratin", "2020-01-02 15:10:42", None),
            ],
        )
        .unwrap();
        assert_eq!(link_voice_searches(conn, source).unwrap(), 2);
        let paired = |kind: &str, key: &str| -> BTreeMap<String, String> {
            list(conn, kind, None)
                .unwrap()
                .into_iter()
                .filter_map(|r| {
                    Some((
                        r.data
                            .get("name")
                            .or(r.data.get("query"))?
                            .as_str()?
                            .to_string(),
                        r.data.get(key)?.as_str()?.to_string(),
                    ))
                })
                .collect()
        };
        // The latest recording that ended before the search; the empty one,
        // the earlier one and the typed search are left out.
        assert_eq!(
            paired("cortana.voice", "search"),
            BTreeMap::from([
                (
                    "w2.wav".to_string(),
                    "Été à la plage d'Arcachon".to_string()
                ),
                ("w3.wav".to_string(), "Horaires des marées".to_string()),
            ])
        );
        assert_eq!(
            paired("cortana.web", "recording"),
            BTreeMap::from([
                (
                    "Été à la plage d'Arcachon".to_string(),
                    "w2.wav".to_string()
                ),
                ("Horaires des marées".to_string(), "w3.wav".to_string()),
            ])
        );
        // Run again: the same pairs, and none doubled.
        assert_eq!(link_voice_searches(conn, source).unwrap(), 2);
    }
}
