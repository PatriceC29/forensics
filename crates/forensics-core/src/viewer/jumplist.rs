//! Jump lists in the file viewer (`*.automaticDestinations-ms`,
//! `*.customDestinations-ms`): the entries of the list as a table, read by
//! the same code as the "Jump Lists" artefact (`crate::artifacts`).

use std::collections::HashSet;
use std::sync::Arc;

use super::{ViewOptions, ViewerContent, ViewerOutput, ViewerProvider};
use crate::artifacts::{self, Input, Role};
use crate::datasource::DataSource;
use crate::error::ForensicsError;

/// The columns shown, in order (ids of the artefact's columns).
const COLUMNS: &[&str] = &[
    "last_modified",
    "linked_path",
    "arguments",
    "access_count",
    "pinned",
    "volume_label",
    "volume_serial",
    "hostname",
    "target_modified",
];

fn role_of(name: &str) -> Option<Role> {
    match artifacts::classify(&format!("/{name}")) {
        Some(r @ (Role::JumpAutomatic | Role::JumpCustom)) => Some(r),
        _ => None,
    }
}

pub struct JumpListViewer;

impl ViewerProvider for JumpListViewer {
    fn name(&self) -> &'static str {
        "jumplist"
    }

    fn accepts(&self, _head: &[u8], name: &str) -> bool {
        role_of(name).is_some()
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        name: &str,
        _options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        let Some(role) = role_of(name) else {
            return Ok(None);
        };
        let none = |_: &str| -> Option<Arc<dyn DataSource>> { None };
        let input = Input {
            path: name,
            source: source.clone(),
            sibling: &none,
        };
        let wanted: HashSet<&str> = ["jump_lists"].into();
        let Ok(entries) = artifacts::read(role, &input, &wanted, &Default::default()) else {
            return Ok(None);
        };
        if entries.is_empty() {
            return Ok(None);
        }
        let mut rows = vec![COLUMNS.iter().map(|c| (*c).to_string()).collect::<Vec<_>>()];
        for e in &entries {
            rows.push(
                COLUMNS
                    .iter()
                    .map(|c| match e.data.get(*c) {
                        Some(serde_json::Value::String(s)) => s.clone(),
                        Some(v) => v.to_string(),
                        None => String::new(),
                    })
                    .collect(),
            );
        }
        let mut properties = Vec::new();
        if let Some(first) = entries.first() {
            for (code, col) in [("appId", "app_id"), ("appName", "app_name")] {
                if let Some(v) = first.data.get(col).and_then(|v| v.as_str()) {
                    properties.push((code.to_string(), v.to_string()));
                }
            }
        }
        Ok(Some(ViewerOutput::content(
            "jumplist",
            ViewerContent::Sheet {
                properties,
                sheet_names: Vec::new(),
                rows,
            },
            0,
            1,
            Vec::new(),
        )))
    }
}
