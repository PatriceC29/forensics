//! Case-wide secrets trousseau (cahier des charges §17 — "gestionnaire
//! centralisé permettant de fournir des secrets aux différents modules"):
//! passwords, BitLocker recovery keys, and extracted BEK (startup key
//! file) key bytes today, tried automatically against any locked
//! BitLocker volume encountered (`open_partition`'s own
//! `maybe_unlock_bitlocker`). Deliberately one shared table rather than a
//! BitLocker-specific one: a plain password is just as usable to try
//! against a protected archive or a LUKS passphrase prompt once those
//! modules exist (§17 lists both alongside BitLocker/LUKS keys
//! explicitly) — they'd read the same `kind: "password"` rows this module
//! already stores, no migration needed when that day comes. EFS
//! certificates are a different shape of secret (not a password/key
//! blob) and aren't modeled here yet — tracked in `TODO.md`.
//!
//! Same shape as `hosts.rs`/`tags.rs`: free functions on `&Connection`,
//! writing under `Case`'s ambient transaction, soft-deleting via
//! `deleted_on` — nothing is ever physically destroyed (§4).
//!
//! Deliberately persists secrets in the clear in the case's own SQLite
//! file, on explicit user direction: these are legally collected during
//! an authorized investigation and need to be reused across the whole
//! case, the same way any comparable forensic tool keeps a per-case
//! password bank. `crypto::Secret`'s own "never persisted, never logged"
//! discipline still governs the in-memory unwrap of one of these rows at
//! unlock time -- it's what feeds `Secret::password`/`recovery_key`/
//! `external_key`, just no longer the only place a secret's bytes live.

use rusqlite::Connection;

use super::CaseError;

pub struct CaseSecretRow {
    pub id: i64,
    pub kind: String,
    pub label: String,
    pub secret_data: Vec<u8>,
    pub created_on: String,
}

fn row_to_secret(row: &rusqlite::Row) -> rusqlite::Result<CaseSecretRow> {
    Ok(CaseSecretRow {
        id: row.get(0)?,
        kind: row.get(1)?,
        label: row.get(2)?,
        secret_data: row.get(3)?,
        created_on: row.get(4)?,
    })
}

/// Every non-deleted secret in the case, oldest first -- both the
/// trousseau modal's tables and `open_partition`'s automatic-unlock loop
/// read this (the loop tries them in this same order).
pub fn list_secrets(conn: &Connection) -> Result<Vec<CaseSecretRow>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT id, kind, label, secret_data, created_on FROM case_secret
         WHERE deleted_on IS NULL ORDER BY created_on",
    )?;
    let rows = stmt.query_map([], row_to_secret)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
}

/// The id of the newest live secret, 0 when there is none: what says whether a
/// volume refused earlier deserves another try (a secret was added since).
pub fn newest_secret_id(conn: &Connection) -> Result<i64, CaseError> {
    Ok(conn.query_row(
        "SELECT COALESCE(MAX(id), 0) FROM case_secret WHERE deleted_on IS NULL",
        [],
        |r| r.get(0),
    )?)
}

/// The case's passwords, oldest first, as text: what any module that needs a
/// password tries before asking (a Mozilla profile's master password, a
/// protected archive, a LUKS passphrase...). A BitLocker recovery key or a
/// BEK file is not one.
pub fn password_candidates(conn: &Connection) -> Result<Vec<String>, CaseError> {
    Ok(list_secrets(conn)?
        .into_iter()
        .filter(|s| s.kind == "password")
        .filter_map(|s| String::from_utf8(s.secret_data).ok())
        .collect())
}

/// The passwords as a list file: one a line, the format "Importer une liste..." reads
/// back. A password holding a line break would come back as two, so it is left out:
/// the text and how many were left out.
pub fn password_list_text(passwords: &[String]) -> (String, usize) {
    let (keep, skipped): (Vec<&String>, Vec<&String>) =
        passwords.iter().partition(|p| !p.contains(['\n', '\r']));
    let mut text = keep
        .iter()
        .map(|p| p.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    if !text.is_empty() {
        text.push('\n');
    }
    (text, skipped.len())
}

/// Hands the case's passwords to the engines that decrypt documents
/// (`crypto::document_passwords`): after every change of the trousseau, and
/// when a case opens. A failed read leaves the list empty, never stale.
pub fn publish_passwords(conn: &Connection) {
    // The case's tests would change the list under the decryption tests.
    #[cfg(test)]
    let _guard = crate::crypto::document_passwords::test_guard();
    crate::crypto::document_passwords::set(password_candidates(conn).unwrap_or_default());
}

/// `kind` is one of `"password"`/`"recovery_key"`/`"bek"`/`"keyfile"` (the table's own
/// `CHECK` constraint enforces this at the SQLite level too). `label` is
/// what the trousseau modal displays verbatim; `secret_data` is what
/// `open_partition` feeds straight into `crypto::Secret::password`/
/// `recovery_key`/`external_key` -- see this module's own doc comment for
/// which is which per `kind`.
pub fn add_secret(
    conn: &Connection,
    kind: &str,
    label: &str,
    secret_data: &[u8],
) -> Result<i64, CaseError> {
    let now = crate::dates::now();
    conn.execute(
        "INSERT INTO case_secret (kind, label, secret_data, created_on)
         VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![kind, label, secret_data, now],
    )?;
    let id = conn.last_insert_rowid();
    publish_passwords(conn);
    Ok(id)
}

/// Adds every password of `passwords` in one savepoint, the passwords
/// published once: a list of a hundred thousand lines is one write, not a
/// hundred thousand (each also re-read the whole trousseau). Their ids, in
/// order.
pub fn add_passwords(conn: &Connection, passwords: &[String]) -> Result<Vec<i64>, CaseError> {
    let now = crate::dates::now();
    conn.execute_batch("SAVEPOINT add_passwords")?;
    let added = (|| -> Result<Vec<i64>, CaseError> {
        let mut stmt = conn.prepare_cached(
            "INSERT INTO case_secret (kind, label, secret_data, created_on)
             VALUES ('password', ?1, ?2, ?3)",
        )?;
        let mut ids = Vec::with_capacity(passwords.len());
        for p in passwords {
            stmt.execute(rusqlite::params![p, p.as_bytes(), now])?;
            ids.push(conn.last_insert_rowid());
        }
        Ok(ids)
    })();
    match added {
        Ok(ids) => {
            conn.execute_batch("RELEASE add_passwords")?;
            publish_passwords(conn);
            Ok(ids)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK TO add_passwords; RELEASE add_passwords");
            Err(e)
        }
    }
}

/// Adds the passwords found in the evidence (a browser's saved logins) that the
/// trousseau does not hold yet, once each. A password the user deleted from the
/// trousseau is not brought back. How many were added.
pub fn add_discovered_passwords(
    conn: &Connection,
    passwords: &[String],
) -> Result<usize, CaseError> {
    let mut known: std::collections::HashSet<String> = conn
        .prepare("SELECT secret_data FROM case_secret WHERE kind = 'password'")?
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .filter_map(|b| String::from_utf8(b.ok()?).ok())
        .collect();
    let new: Vec<String> = passwords
        .iter()
        .filter(|p| !p.is_empty() && known.insert((*p).clone()))
        .cloned()
        .collect();
    if !new.is_empty() {
        add_passwords(conn, &new)?;
    }
    Ok(new.len())
}

/// Adds the key files a treatment found (`(path, bytes)`, `/etc/crypttab`'s) as
/// secrets of kind `keyfile`, each once by content -- one the user deleted does not
/// come back. How many were new.
pub fn add_discovered_keyfiles(
    conn: &Connection,
    keyfiles: &[(String, Vec<u8>)],
) -> Result<usize, CaseError> {
    let mut known: Vec<Vec<u8>> = conn
        .prepare("SELECT secret_data FROM case_secret WHERE kind = 'keyfile'")?
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .filter_map(Result::ok)
        .collect();
    let mut added = 0;
    for (path, bytes) in keyfiles {
        if bytes.is_empty() || known.contains(bytes) {
            continue;
        }
        add_secret(conn, "keyfile", path, bytes)?;
        known.push(bytes.clone());
        added += 1;
    }
    Ok(added)
}

pub fn soft_delete_secret(conn: &Connection, id: i64) -> Result<(), CaseError> {
    let now = crate::dates::now();
    conn.execute(
        "UPDATE case_secret SET deleted_on = ?1 WHERE id = ?2",
        rusqlite::params![now, id],
    )?;
    publish_passwords(conn);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::case::Case;

    fn new_case(reference: &str) -> (tempfile::TempDir, Case) {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), reference, &BTreeMap::new(), None).unwrap();
        (dir, case)
    }

    /// Key files found (`crypttab`): each once by content; one the user
    /// deleted does not come back.
    #[test]
    fn discovered_key_files_join_once() {
        let (_dir, case) = new_case("KEY-1");
        let conn = case.connection();
        let found = vec![
            ("/etc/keys/a.key".to_string(), vec![1u8, 2, 3]),
            ("/etc/keys/b.key".to_string(), vec![1u8, 2, 3]),
        ];
        assert_eq!(add_discovered_keyfiles(conn, &found).unwrap(), 1);
        assert_eq!(add_discovered_keyfiles(conn, &found).unwrap(), 0);
        let id = list_secrets(conn)
            .unwrap()
            .into_iter()
            .find(|s| s.kind == "keyfile")
            .unwrap()
            .id;
        soft_delete_secret(conn, id).unwrap();
        assert_eq!(add_discovered_keyfiles(conn, &found).unwrap(), 0);
    }

    #[test]
    fn add_list_and_delete_a_password_secret() {
        let (_dir, case) = new_case("SEC-1");
        let conn = case.connection();

        let id = add_secret(conn, "password", "Password123", b"Password123").unwrap();
        let secrets = list_secrets(conn).unwrap();
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].id, id);
        assert_eq!(secrets[0].kind, "password");
        assert_eq!(secrets[0].label, "Password123");
        assert_eq!(secrets[0].secret_data, b"Password123");

        soft_delete_secret(conn, id).unwrap();
        assert!(list_secrets(conn).unwrap().is_empty());
    }

    #[test]
    fn secrets_of_every_kind_round_trip_and_list_oldest_first() {
        let (_dir, case) = new_case("SEC-2");
        let conn = case.connection();

        let recovery = "471207-278498-422125-177177-561902-537405-468006-693451";
        add_secret(conn, "password", "hunter2", b"hunter2").unwrap();
        add_secret(conn, "recovery_key", recovery, recovery.as_bytes()).unwrap();
        let bek_key = [0x42u8; 32];
        add_secret(conn, "bek", "C:\\keys\\clef.bek", &bek_key).unwrap();

        let secrets = list_secrets(conn).unwrap();
        assert_eq!(secrets.len(), 3);
        assert_eq!(secrets[0].kind, "password");
        assert_eq!(secrets[1].kind, "recovery_key");
        assert_eq!(secrets[1].label, recovery);
        assert_eq!(secrets[2].kind, "bek");
        assert_eq!(secrets[2].secret_data, bek_key);
    }

    #[test]
    fn the_exported_list_is_the_one_the_import_reads() {
        let passwords = vec![
            "Azerty1!".to_string(),
            " spaced ".to_string(),
            "two\nlines".to_string(),
            "é€".to_string(),
        ];
        let (text, skipped) = password_list_text(&passwords);
        assert_eq!(skipped, 1);
        assert_eq!(text, "Azerty1!\n spaced \né€\n");
        // What the import does with a file: lines, none blank, kept verbatim.
        let back: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(back, ["Azerty1!", " spaced ", "é€"]);
        assert_eq!(password_list_text(&[]), (String::new(), 0));
    }

    #[test]
    fn an_invalid_kind_is_rejected_by_the_schema_itself() {
        let (_dir, case) = new_case("SEC-3");
        let conn = case.connection();

        assert!(add_secret(conn, "not_a_real_kind", "x", b"x").is_err());
    }

    #[test]
    fn discovered_passwords_are_added_once_and_a_deleted_one_stays_deleted() {
        let (_dir, case) = new_case("SEC-5");
        let conn = case.connection();
        let known = add_secret(conn, "password", "known", b"known").unwrap();
        let list = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // Known already, twice in the list, empty: only "a" and "b" are new.
        assert_eq!(
            add_discovered_passwords(conn, &list(&["known", "a", "b", "a", ""])).unwrap(),
            2
        );
        assert_eq!(
            add_discovered_passwords(conn, &list(&["a", "b"])).unwrap(),
            0
        );
        assert_eq!(password_candidates(conn).unwrap(), ["known", "a", "b"]);
        // The user took "known" out: it is not put back.
        soft_delete_secret(conn, known).unwrap();
        assert_eq!(
            add_discovered_passwords(conn, &list(&["known"])).unwrap(),
            0
        );
        assert_eq!(password_candidates(conn).unwrap(), ["a", "b"]);
    }

    /// A list is added in one write, in order, every password usable.
    #[test]
    fn a_password_list_is_added_at_once() {
        let (_dir, case) = new_case("SEC-4");
        let conn = case.connection();
        let list: Vec<String> = (0..1000).map(|i| format!("pw{i}")).collect();
        let ids = add_passwords(conn, &list).unwrap();
        assert_eq!(ids.len(), 1000);
        let secrets = list_secrets(conn).unwrap();
        assert_eq!(secrets.len(), 1000);
        assert_eq!(secrets[999].label, "pw999");
        assert_eq!(secrets[0].secret_data, b"pw0");
        assert!(ids.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(password_candidates(conn).unwrap().len(), 1000);
    }
}
