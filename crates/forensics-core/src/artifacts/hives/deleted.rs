//! `registry_deleted`: the keys and values a hive's free cells still hold
//! (`Hive::deleted`), one row per key and one per value, every hive alike.

use super::{put, Ctx};
use crate::case::windows_artifacts::NewArtifact;
use crate::registry::DeletedValue;

const KIND: &str = "registry_deleted";

fn value_row(
    c: &Ctx,
    key_path: Option<&str>,
    occurred: Option<String>,
    v: &DeletedValue,
) -> NewArtifact {
    let mut row = NewArtifact {
        kind: KIND.into(),
        occurred: occurred.clone(),
        origin_locator: Some(format!(
            "{}\\{} @ 0x{:x}",
            c.name,
            key_path.unwrap_or("?"),
            v.offset
        )),
        ..Default::default()
    };
    put(&mut row, "entry_type", Some("deleted value"));
    put(&mut row, "registry_key", key_path);
    put(&mut row, "name", Some(v.value.name.as_str()));
    put(&mut row, "type", Some(v.value.kind_name()));
    if v.data_lost {
        put(&mut row, "state", Some("data overwritten"));
    } else {
        put(&mut row, "value", Some(v.value.display()));
    }
    put(&mut row, "key_modified", occurred);
    row
}

pub(super) fn rows(c: &Ctx) -> Vec<NewArtifact> {
    let d = c.hive.deleted();
    let mut rows = Vec::new();
    for k in &d.keys {
        let mut row = NewArtifact {
            kind: KIND.into(),
            occurred: k.key.last_written.clone(),
            origin_locator: Some(format!("{}\\{} @ 0x{:x}", c.name, k.path, k.offset())),
            ..Default::default()
        };
        let what = if k.earlier_record {
            "earlier key record"
        } else {
            "deleted key"
        };
        put(&mut row, "entry_type", Some(what));
        put(&mut row, "registry_key", Some(k.path.as_str()));
        put(&mut row, "name", Some(k.key.name.as_str()));
        put(&mut row, "key_modified", k.key.last_written.clone());
        rows.push(row);
        for v in &k.values {
            rows.push(value_row(c, Some(&k.path), k.key.last_written.clone(), v));
        }
    }
    rows.extend(d.values.iter().map(|v| value_row(c, None, None, v)));
    rows
}
