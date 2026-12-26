//! Results of the file-type-identification treatment (`typeid`), persisted
//! in the case's `file_type` table. Same recompute-by-soft-delete-and-
//! insert shape as `source_hashes.rs`/`usage_periods.rs`: nothing is ever
//! overwritten in place (§4) -- a rerun of the treatment supersedes the
//! previous result for that file rather than mutating it.

use rusqlite::{params, Connection, OptionalExtension};

use crate::typeid::{TypeInfo, TypeStatus};

use super::file_refs::ADDRESS_CHUNK;
use super::parts::{files_with, Parts};
use super::CaseError;

pub struct FileTypeRow {
    pub file_id: i64,
    pub label: String,
    pub category: String,
    pub status: TypeStatus,
}

fn status_str(status: TypeStatus) -> &'static str {
    match status {
        TypeStatus::NotVerified => "not_verified",
        TypeStatus::Confirmed => "confirmed",
        TypeStatus::Identified => "identified",
        TypeStatus::Mismatch => "mismatch",
        TypeStatus::Unknown => "unknown",
    }
}

fn parse_status(s: &str) -> TypeStatus {
    match s {
        "confirmed" => TypeStatus::Confirmed,
        "identified" => TypeStatus::Identified,
        "mismatch" => TypeStatus::Mismatch,
        "unknown" => TypeStatus::Unknown,
        // An unrecognized value (a future status this build doesn't know
        // yet, or a hand-edited row) falls back to the honest "haven't
        // verified this" rather than guessing.
        _ => TypeStatus::NotVerified,
    }
}

/// Stores `info` as `file_id`'s identification result, replacing any previous
/// one (a superseded result is no history worth keeping).
pub fn store_type(conn: &Connection, file_id: i64, info: &TypeInfo) -> Result<(), CaseError> {
    let now = crate::dates::now();
    conn.execute("DELETE FROM file_type WHERE file_id = ?1", params![file_id])?;
    conn.execute(
        "INSERT INTO file_type (file_id, label, category, status, computed_on)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            file_id,
            info.label,
            info.category,
            status_str(info.status),
            now
        ],
    )?;
    Ok(())
}

/// The current (non-superseded) identification result for `file_id`, if
/// the treatment has ever run on it.
pub fn get_type(conn: &Connection, file_id: i64) -> Result<Option<FileTypeRow>, CaseError> {
    conn.query_row(
        "SELECT file_id, label, category, status FROM file_type
         WHERE file_id = ?1 AND deleted_on IS NULL",
        [file_id],
        |row| {
            Ok(FileTypeRow {
                file_id: row.get(0)?,
                label: row.get(1)?,
                category: row.get(2)?,
                status: parse_status(&row.get::<_, String>(3)?),
            })
        },
    )
    .optional()
    .map_err(CaseError::from)
}

/// The current identification result of those of `addresses` (entries of
/// `source_id`) that have one, keyed by address -- what a directory listing
/// overlays onto its extension-only guesses (`typeid::type_from_name`).
/// Cost is proportional to the listing, not to the volume: each chunk is a
/// probe of `file_ref`'s `UNIQUE(source_id, address)` index plus
/// `idx_file_type_file`. (It used to load every typed file of the whole
/// volume on every listing -- up to hundreds of thousands of rows, under
/// the case's one lock, once per listing; with the tree prefetching one
/// listing per visible folder, that is what froze the app on a large real
/// `[orphans]`, 2026-09-30.)
pub fn types_for_addresses(
    conn: &Connection,
    source_id: i64,
    addresses: &[&str],
) -> Result<std::collections::HashMap<String, FileTypeRow>, CaseError> {
    let mut out = std::collections::HashMap::new();
    for chunk in addresses.chunks(ADDRESS_CHUNK) {
        let placeholders = vec!["?"; chunk.len()].join(",");
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT file_ref.address, file_type.file_id, file_type.label,
                    file_type.category, file_type.status
             FROM file_ref
             JOIN file_type ON file_type.file_id = file_ref.id
                           AND file_type.deleted_on IS NULL
             WHERE file_ref.source_id = ? AND file_ref.address IN ({placeholders})"
        ))?;
        let params = std::iter::once(&source_id as &dyn rusqlite::ToSql)
            .chain(chunk.iter().map(|a| a as &dyn rusqlite::ToSql));
        let rows = stmt.query_map(rusqlite::params_from_iter(params), |row| {
            Ok((
                row.get::<_, String>(0)?,
                FileTypeRow {
                    file_id: row.get(1)?,
                    label: row.get(2)?,
                    category: row.get(3)?,
                    status: parse_status(&row.get::<_, String>(4)?),
                },
            ))
        })?;
        for row in rows {
            let (address, info) = row?;
            out.insert(address, info);
        }
    }
    Ok(out)
}

/// Files of `source_id` that already have a stored type -- what a type
/// identification run skips unless asked to recompute.
pub fn files_with_type(
    case: Parts,
    source_id: i64,
) -> Result<std::collections::HashSet<i64>, CaseError> {
    files_with(case, source_id, "file_type", "t.deleted_on IS NULL", &[])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use crate::case::file_refs::{self, NewFile};
    use crate::case::sources::{self, NewSource};
    use crate::case::{hosts, Case};

    fn case_with_file() -> (tempfile::TempDir, Case, i64) {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-TYPEID", &BTreeMap::new(), None).unwrap();
        let host = hosts::create_host(case.connection(), "PC").unwrap();
        let source_id = sources::add_source(
            case.connection(),
            &NewSource {
                host_id: host,
                display_name: "disk.dd",
                backend_kind: "raw_image",
                ..Default::default()
            },
        )
        .unwrap();
        let file_id = file_refs::resolve_file_ref(
            case.connection(),
            source_id,
            &NewFile {
                address: "fat:0".to_string(),
                name: "photo.jpg".to_string(),
                path: "/photo.jpg".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        (dir, case, file_id)
    }

    #[test]
    fn stores_and_reads_back_a_result() {
        let (_dir, case, file_id) = case_with_file();
        let info = TypeInfo {
            label: "JPEG image".to_string(),
            category: "images".to_string(),
            status: TypeStatus::Confirmed,
        };
        store_type(case.connection(), file_id, &info).unwrap();
        let row = get_type(case.connection(), file_id).unwrap().unwrap();
        assert_eq!(row.label, "JPEG image");
        assert_eq!(row.category, "images");
        assert_eq!(row.status, TypeStatus::Confirmed);
    }

    #[test]
    fn a_recompute_supersedes_the_previous_result_not_overwrites_it() {
        let (_dir, case, file_id) = case_with_file();
        store_type(
            case.connection(),
            file_id,
            &TypeInfo {
                label: "ZIP archive".to_string(),
                category: "archives".to_string(),
                status: TypeStatus::Mismatch,
            },
        )
        .unwrap();
        store_type(
            case.connection(),
            file_id,
            &TypeInfo {
                label: "JPEG image".to_string(),
                category: "images".to_string(),
                status: TypeStatus::Confirmed,
            },
        )
        .unwrap();
        let row = get_type(case.connection(), file_id).unwrap().unwrap();
        assert_eq!(row.status, TypeStatus::Confirmed);
        let total: i64 = case
            .connection()
            .query_row("SELECT COUNT(*) FROM file_type", [], |r| r.get(0))
            .unwrap();
        assert_eq!(total, 1, "the superseded row is replaced, not kept");
    }

    #[test]
    fn list_by_address_joins_against_file_ref() {
        let (_dir, case, file_id) = case_with_file();
        store_type(
            case.connection(),
            file_id,
            &TypeInfo {
                label: "JPEG image".to_string(),
                category: "images".to_string(),
                status: TypeStatus::Confirmed,
            },
        )
        .unwrap();
        let source_id = case
            .connection()
            .query_row(
                "SELECT source_id FROM file_ref WHERE id = ?1",
                [file_id],
                |r| r.get(0),
            )
            .unwrap();
        let map =
            types_for_addresses(case.connection(), source_id, &["fat:0", "fat:ffff"]).unwrap();
        assert_eq!(map["fat:0"].label, "JPEG image");
        assert_eq!(
            map.len(),
            1,
            "an unknown or untyped address is simply absent"
        );
        // More addresses than one chunk: still one result per typed entry.
        let many: Vec<String> = (0..1200).map(|i| format!("fat:x{i}")).collect();
        let mut refs: Vec<&str> = many.iter().map(String::as_str).collect();
        refs.push("fat:0");
        let map = types_for_addresses(case.connection(), source_id, &refs).unwrap();
        assert_eq!(map.len(), 1);
    }

    #[test]
    fn get_type_is_none_before_the_treatment_ever_runs() {
        let (_dir, case, file_id) = case_with_file();
        assert!(get_type(case.connection(), file_id).unwrap().is_none());
    }
}
