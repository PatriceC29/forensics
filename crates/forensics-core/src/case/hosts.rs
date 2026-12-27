//! Hosts (cahier des charges §6.4) — the device/machine a source was taken
//! from. A real table rather than a text column on `source`, so that
//! merging two hosts discovered to be the same machine is a reversible
//! write (`merge_hosts` below), not a lossy mass rename.

use rusqlite::Connection;

use super::CaseError;

/// Creates a host, generated automatically and named after a source until
/// the caller has an explicit user choice (`HostChoice`/`resolve_host`
/// below, added in a later Phase 3 step) — still the fallback `resolve_host`
/// itself uses for `HostChoice::New`.
pub fn create_host(conn: &Connection, name: &str) -> Result<i64, CaseError> {
    let now = crate::dates::now();
    conn.execute(
        "INSERT INTO host (name, created_on) VALUES (?1, ?2)",
        rusqlite::params![name, now],
    )?;
    Ok(conn.last_insert_rowid())
}

pub struct HostRow {
    pub id: i64,
    pub name: String,
}

/// Every non-deleted host in the case, alphabetically — for the host
/// picker (§6.4) shown when adding a source.
pub fn list_hosts(conn: &Connection) -> Result<Vec<HostRow>, CaseError> {
    let mut stmt =
        conn.prepare("SELECT id, name FROM host WHERE deleted_on IS NULL ORDER BY name")?;
    let rows = stmt.query_map([], |row| {
        Ok(HostRow {
            id: row.get(0)?,
            name: row.get(1)?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
}

/// What the host picker resolves to: either the user picked an existing
/// host, or typed a name for a new one. `Copy` (both variants trivially
/// are: an `i64` and a `&str`) so a closure matching on one can be `Fn`
/// rather than `FnOnce` -- needed for `AppState::with_case_retrying`,
/// whose retry loop calls its closure more than once.
#[derive(Debug, Clone, Copy)]
pub enum HostChoice<'a> {
    Existing(i64),
    New(&'a str),
}

pub fn resolve_host(conn: &Connection, choice: HostChoice) -> Result<i64, CaseError> {
    match choice {
        HostChoice::Existing(id) => Ok(id),
        HostChoice::New(name) => create_host(conn, name),
    }
}

/// Merges `from_id` into `into_id`: every source currently on `from_id`
/// moves to `into_id`, then `from_id` itself is soft-deleted (`deleted_on`,
/// same convention `sources::find_id`/`list_sources` already filter on) --
/// reversible in the sense that no row is ever actually destroyed, matching
/// the project's non-destructive stance (§4). Two plain `execute()` calls
/// under `Case`'s own already-open session transaction (`case/mod.rs`) --
/// not a nested `BEGIN`, which SQLite doesn't support and none of this
/// module's sibling write functions (`sources::add_source`,
/// `sources::record_subtree`) use either. No-op if the two ids are equal.
pub fn merge_hosts(conn: &Connection, into_id: i64, from_id: i64) -> Result<(), CaseError> {
    if into_id == from_id {
        return Ok(());
    }
    conn.execute(
        "UPDATE source SET host_id = ?1 WHERE host_id = ?2",
        rusqlite::params![into_id, from_id],
    )?;
    let now = crate::dates::now();
    conn.execute(
        "UPDATE host SET deleted_on = ?1 WHERE id = ?2",
        rusqlite::params![now, from_id],
    )?;
    Ok(())
}

/// Renames a host in place (§6.4: an auto-generated or user-typed name
/// isn't final — the examiner can make it more meaningful once they know
/// which machine it actually is). Plain write under the session's ambient
/// transaction, same pattern as `merge_hosts` above.
pub fn rename_host(conn: &Connection, host_id: i64, name: &str) -> Result<(), CaseError> {
    conn.execute(
        "UPDATE host SET name = ?1 WHERE id = ?2",
        rusqlite::params![name, host_id],
    )?;
    Ok(())
}

/// The sources of `host_id` still in the case, those read through others included.
pub fn sources_of(conn: &Connection, host_id: i64) -> Result<Vec<i64>, CaseError> {
    let sql = "SELECT id FROM source WHERE host_id = ?1 AND deleted_on IS NULL";
    let mut stmt = conn.prepare(sql)?;
    let ids = stmt.query_map([host_id], |r| r.get(0))?;
    Ok(ids.collect::<Result<_, _>>()?)
}

/// Deletes `host_id` and every source attached to it, each source's whole
/// subtree included (a child normally shares its root's host, but the
/// subtree is followed through `parent_source_id` regardless, the same walk
/// as `sources::soft_delete`). Marked only (`deleted_on`), like
/// `merge_hosts`: what came from the sources is erased next (`reset::purge`).
/// Returns how many sources were deleted.
pub fn delete_host(conn: &Connection, host_id: i64) -> Result<usize, CaseError> {
    let now = crate::dates::now();
    let sources = conn.execute(
        "WITH RECURSIVE subtree(id) AS (
            SELECT id FROM source WHERE host_id = ?1
            UNION
            SELECT source.id FROM source JOIN subtree ON source.parent_source_id = subtree.id
         )
         UPDATE source SET deleted_on = ?2
         WHERE id IN (SELECT id FROM subtree) AND deleted_on IS NULL",
        rusqlite::params![host_id, now],
    )?;
    conn.execute(
        "UPDATE host SET deleted_on = ?1 WHERE id = ?2 AND deleted_on IS NULL",
        rusqlite::params![now, host_id],
    )?;
    Ok(sources)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::case::Case;

    #[test]
    fn list_hosts_excludes_merged_ones() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-HOSTS-LIST", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let a = create_host(conn, "PC-A").unwrap();
        let b = create_host(conn, "PC-B").unwrap();

        let names: Vec<String> = list_hosts(conn)
            .unwrap()
            .into_iter()
            .map(|h| h.name)
            .collect();
        assert_eq!(names, vec!["PC-A".to_string(), "PC-B".to_string()]);

        merge_hosts(conn, a, b).unwrap();
        let names: Vec<String> = list_hosts(conn)
            .unwrap()
            .into_iter()
            .map(|h| h.name)
            .collect();
        assert_eq!(names, vec!["PC-A".to_string()]);
    }

    #[test]
    fn merge_hosts_reassigns_sources() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-HOSTS-MERGE", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let into = create_host(conn, "PC-A").unwrap();
        let from = create_host(conn, "PC-B").unwrap();
        crate::case::sources::add_source(
            conn,
            &crate::case::sources::NewSource {
                host_id: from,
                display_name: "test.dd",
                backend_kind: "local_file",
                origin_path: Some("/tmp/test.dd"),
                ..Default::default()
            },
        )
        .unwrap();

        merge_hosts(conn, into, from).unwrap();

        let host_id: i64 = conn
            .query_row(
                "SELECT host_id FROM source WHERE origin_path = '/tmp/test.dd'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(host_id, into);
    }

    #[test]
    fn delete_host_deletes_its_sources_and_their_children_only() {
        use crate::case::sources::{add_source, NewSource};
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-HOSTS-DELETE", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let gone = create_host(conn, "PC-A").unwrap();
        let kept = create_host(conn, "PC-B").unwrap();
        let src = |host_id, name, parent| NewSource {
            host_id,
            display_name: name,
            backend_kind: "local_file",
            parent_source_id: parent,
            ..Default::default()
        };
        let image = add_source(conn, &src(gone, "a.E01", None)).unwrap();
        add_source(conn, &src(gone, "partition", Some(image))).unwrap();
        add_source(conn, &src(kept, "b.E01", None)).unwrap();

        assert_eq!(delete_host(conn, gone).unwrap(), 2);

        let hosts: Vec<String> = list_hosts(conn)
            .unwrap()
            .into_iter()
            .map(|h| h.name)
            .collect();
        assert_eq!(hosts, vec!["PC-B".to_string()]);
        let live: Vec<String> = conn
            .prepare("SELECT display_name FROM source WHERE deleted_on IS NULL")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(live, vec!["b.E01".to_string()]);
        // Soft deletion: every row is still there.
        let all: i64 = conn
            .query_row("SELECT COUNT(*) FROM source", [], |r| r.get(0))
            .unwrap();
        assert_eq!(all, 3);
    }

    #[test]
    fn merge_hosts_is_a_noop_for_the_same_id() {
        let dir = tempfile::tempdir().unwrap();
        let case =
            Case::create(dir.path(), "TEST-HOSTS-MERGE-NOOP", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let a = create_host(conn, "PC-A").unwrap();

        merge_hosts(conn, a, a).unwrap();

        assert_eq!(list_hosts(conn).unwrap().len(), 1);
    }

    #[test]
    fn rename_host_updates_the_name() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-HOSTS-RENAME", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let id = create_host(conn, "auto-generated-name").unwrap();

        rename_host(conn, id, "Ordinateur du salon").unwrap();

        let names: Vec<String> = list_hosts(conn)
            .unwrap()
            .into_iter()
            .map(|h| h.name)
            .collect();
        assert_eq!(names, vec!["Ordinateur du salon".to_string()]);
    }

    #[test]
    fn resolve_host_creates_or_passes_through() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-HOSTS-RESOLVE", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let existing = create_host(conn, "PC-A").unwrap();

        assert_eq!(
            resolve_host(conn, HostChoice::Existing(existing)).unwrap(),
            existing
        );
        let created = resolve_host(conn, HostChoice::New("PC-B")).unwrap();
        assert_ne!(created, existing);
        assert_eq!(list_hosts(conn).unwrap().len(), 2);
    }
}
