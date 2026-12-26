//! A volume's usage period (§8, "Période d'usage"): the oldest creation and
//! newest modification found anywhere in its tree. Persisted in the case so
//! it survives a reopen without rescanning, yet recomputable: like
//! `source_hashes`, a recompute never overwrites -- it soft-deletes the
//! previous computation (`deleted_on`) and inserts the new one, so what was
//! found and when stays in the file (§4). Free functions on `&Connection`,
//! same shape as `tags.rs`.

use rusqlite::{params, Connection, OptionalExtension};

use super::CaseError;
use crate::filesystem::UsagePeriod;

/// Where a stored period came from.
pub const ORIGIN_INVENTORY: &str = "inventory";
pub const ORIGIN_SCAN: &str = "scan";

pub struct StoredUsagePeriod {
    pub period: UsagePeriod,
    /// [`ORIGIN_INVENTORY`] (gathered by the volume inventory's own walk) or
    /// [`ORIGIN_SCAN`] (the explicit "scan" button).
    pub origin: String,
    pub computed_on: String,
}

/// Stores `period` as `source_id`'s current one, superseding the previous;
/// returns the instant it was stamped with.
pub fn store_usage_period(
    conn: &Connection,
    source_id: i64,
    period: &UsagePeriod,
    origin: &str,
) -> Result<String, CaseError> {
    let now = crate::dates::now();
    let json = serde_json::to_string(period)
        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
    conn.execute(
        "UPDATE volume_usage_period SET deleted_on = ?1
         WHERE source_id = ?2 AND deleted_on IS NULL",
        params![now, source_id],
    )?;
    conn.execute(
        "INSERT INTO volume_usage_period (source_id, period_json, origin, computed_on)
         VALUES (?1, ?2, ?3, ?4)",
        params![source_id, json, origin, now],
    )?;
    Ok(now)
}

/// The current (non-superseded) usage period of `source_id`, if any was ever
/// computed. A row whose JSON no longer parses (a future shape) reads as
/// absent rather than failing the dialog.
pub fn load_usage_period(
    conn: &Connection,
    source_id: i64,
) -> Result<Option<StoredUsagePeriod>, CaseError> {
    let row: Option<(String, String, String)> = conn
        .query_row(
            "SELECT period_json, origin, computed_on FROM volume_usage_period
             WHERE source_id = ?1 AND deleted_on IS NULL ORDER BY id DESC LIMIT 1",
            [source_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    Ok(row.and_then(|(json, origin, computed_on)| {
        Some(StoredUsagePeriod {
            period: serde_json::from_str(&json).ok()?,
            origin,
            computed_on,
        })
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use crate::case::sources::{self, NewSource};
    use crate::case::{hosts, Case};
    use crate::filesystem::UsageExtremum;

    fn period(created: &str) -> UsagePeriod {
        UsagePeriod {
            oldest_created: Some(UsageExtremum {
                path: "/a".into(),
                timestamp: created.into(),
                size_bytes: 3,
                is_dir: false,
            }),
            newest_modified: None,
            far_future: None,
        }
    }

    #[test]
    fn a_period_stored_before_the_far_future_note_still_reads() {
        let old = r#"{"oldest_created":null,"newest_modified":null}"#;
        let p: UsagePeriod = serde_json::from_str(old).unwrap();
        assert!(p.far_future.is_none());
    }

    #[test]
    fn a_recompute_supersedes_the_previous_period_without_destroying_it() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-PERIOD", &BTreeMap::new(), None).unwrap();
        let host = hosts::create_host(case.connection(), "PC").unwrap();
        let source = sources::add_source(
            case.connection(),
            &NewSource {
                host_id: host,
                display_name: "disk.dd",
                backend_kind: "raw_image",
                ..Default::default()
            },
        )
        .unwrap();
        assert!(load_usage_period(case.connection(), source)
            .unwrap()
            .is_none());

        store_usage_period(
            case.connection(),
            source,
            &period("2020-01-01 00:00:00"),
            ORIGIN_INVENTORY,
        )
        .unwrap();
        store_usage_period(
            case.connection(),
            source,
            &period("2021-02-02 00:00:00"),
            ORIGIN_SCAN,
        )
        .unwrap();

        let current = load_usage_period(case.connection(), source)
            .unwrap()
            .unwrap();
        assert_eq!(current.period, period("2021-02-02 00:00:00"));
        assert_eq!(current.origin, ORIGIN_SCAN);
        let rows: i64 = case
            .connection()
            .query_row("SELECT count(*) FROM volume_usage_period", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 2, "the first computation is kept, soft-deleted");
        case.close(false).unwrap();
    }
}
