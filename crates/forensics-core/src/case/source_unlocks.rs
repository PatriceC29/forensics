//! Which case secret (`case::secrets`) unlocked an encrypted source -- a
//! BitLocker volume, an encrypted phone backup (its password is then tried
//! first: each wrong one costs a slow derivation). Recorded each time the unlocking secret changes,
//! never once per open; a different secret supersedes the previous record
//! by soft deletion (§4), so the history of what opened the volume stays.

use rusqlite::{params, Connection, OptionalExtension};

use super::CaseError;

/// The secret behind a source's current unlock record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceUnlock {
    pub secret_id: i64,
    pub kind: String,
    pub label: String,
    pub unlocked_on: String,
}

/// Records that `secret_id` unlocked `source_id`. Returns `true` when this
/// is new (first unlock, or another secret than last time) -- what the
/// journal records -- and `false` when it only repeats the current record.
pub fn record_unlock(conn: &Connection, source_id: i64, secret_id: i64) -> Result<bool, CaseError> {
    if current_unlock(conn, source_id)?.is_some_and(|u| u.secret_id == secret_id) {
        return Ok(false);
    }
    let now = crate::dates::now();
    conn.execute(
        "UPDATE source_unlock SET deleted_on = ?1 WHERE source_id = ?2 AND deleted_on IS NULL",
        params![now, source_id],
    )?;
    conn.execute(
        "INSERT INTO source_unlock (source_id, secret_id, unlocked_on) VALUES (?1, ?2, ?3)",
        params![source_id, secret_id, now],
    )?;
    Ok(true)
}

/// `source_id`'s current unlock record, with the secret's kind and label
/// (read even if the secret was deleted from the trousseau since).
pub fn current_unlock(
    conn: &Connection,
    source_id: i64,
) -> Result<Option<SourceUnlock>, CaseError> {
    conn.query_row(
        "SELECT u.secret_id, s.kind, s.label, u.unlocked_on
         FROM source_unlock u JOIN case_secret s ON s.id = u.secret_id
         WHERE u.source_id = ?1 AND u.deleted_on IS NULL
         ORDER BY u.id DESC LIMIT 1",
        [source_id],
        |r| {
            Ok(SourceUnlock {
                secret_id: r.get(0)?,
                kind: r.get(1)?,
                label: r.get(2)?,
                unlocked_on: r.get(3)?,
            })
        },
    )
    .optional()
    .map_err(CaseError::from)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::case::sources::{add_source, NewSource};
    use crate::case::{secrets, Case};

    #[test]
    fn an_unlock_is_recorded_once_per_secret_and_superseded_by_another() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "UNLOCK", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host = crate::case::hosts::create_host(conn, "PC").unwrap();
        let volume = add_source(
            conn,
            &NewSource {
                host_id: host,
                display_name: "C:",
                backend_kind: "partition",
                ..Default::default()
            },
        )
        .unwrap();
        let pw = secrets::add_secret(conn, "password", "hunter2", b"hunter2").unwrap();
        let key = secrets::add_secret(conn, "recovery_key", "1234", b"1234").unwrap();

        assert_eq!(current_unlock(conn, volume).unwrap(), None);
        assert!(record_unlock(conn, volume, pw).unwrap());
        assert!(
            !record_unlock(conn, volume, pw).unwrap(),
            "same secret: no new record"
        );
        let u = current_unlock(conn, volume).unwrap().unwrap();
        assert_eq!((u.kind.as_str(), u.label.as_str()), ("password", "hunter2"));

        assert!(record_unlock(conn, volume, key).unwrap());
        assert_eq!(
            current_unlock(conn, volume).unwrap().unwrap().secret_id,
            key
        );
        let rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM source_unlock", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 2, "the earlier record stays, superseded");
    }
}
