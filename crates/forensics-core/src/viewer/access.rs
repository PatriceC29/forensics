//! Microsoft Access databases (`.mdb`, `.accdb`) in the file viewer: the
//! tables, then each table as a sheet (one page per table), read by the
//! hand-written reader (`crate::access`) -- never the Jet/ACE engine, which
//! can write to the file. System tables are listed but come after the
//! user's; rows whose slot is flagged deleted are shown, marked.

use std::sync::{Arc, Mutex, Weak};

use super::{ViewOptions, ViewerContent, ViewerOutput, ViewerProvider};
use crate::access::{Database, Table, Value};
use crate::datasource::DataSource;
use crate::error::ForensicsError;

/// Rows shown per table (the rest are counted).
const MAX_ROWS: usize = 5_000;
/// Characters of a text value shown.
const MAX_TEXT: usize = 500;
const OVERVIEW: &str = "tables";

/// The data pages of the last database shown, by its source (held weakly: a
/// source dropped and another made at the same place never matches).
#[allow(clippy::type_complexity)]
static LAST_OWNERS: Mutex<Option<(Weak<dyn DataSource>, Arc<crate::access::Owners>)>> =
    Mutex::new(None);

fn cell(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::Bool(b) => if *b { "true" } else { "false" }.into(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => f.to_string(),
        // Ten-thousandths: the sign kept below one unit too (-0.0005).
        Value::Money(m) => format!(
            "{}{}.{:04}",
            if *m < 0 { "-" } else { "" },
            m.unsigned_abs() / 10_000,
            m.unsigned_abs() % 10_000
        ),
        Value::Date(d) => date(*d),
        Value::Guid(g) => g.clone(),
        Value::Text(t) => {
            let mut s: String = t.chars().take(MAX_TEXT).collect();
            if t.chars().count() > MAX_TEXT {
                s.push('…');
            }
            s
        }
        Value::Bytes(b) => {
            let head: String = b.iter().take(16).map(|x| format!("{x:02x}")).collect();
            format!(
                "<blob {} bytes{}{}>",
                b.len(),
                if head.is_empty() { "" } else { ": " },
                head
            )
        }
    }
}

/// An OLE automation date (days since 1899-12-30; below zero the fraction
/// still counts forward) as `YYYY-MM-DD HH:MM:SS`.
fn date(days: f64) -> String {
    if !days.is_finite() || days.abs() > 3_000_000.0 {
        return days.to_string();
    }
    let whole = days.trunc();
    let frac = (days - whole).abs();
    let secs = (whole * 86_400.0 + (frac * 86_400.0).round()) as i64;
    let base = crate::dates::days_of(1899, 12, 30) * crate::dates::DAY;
    crate::dates::text(base + secs).unwrap_or_else(|| days.to_string())
}

pub struct AccessViewer;

impl ViewerProvider for AccessViewer {
    fn name(&self) -> &'static str {
        "access"
    }

    fn accepts(&self, head: &[u8], _name: &str) -> bool {
        head.starts_with(&[0, 1, 0, 0])
            && (head[4..].starts_with(b"Standard Jet DB")
                || head[4..].starts_with(b"Standard ACE DB"))
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        _name: &str,
        options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        let Ok(db) = Database::open(source.clone()) else {
            return Ok(None);
        };
        // Turning to another table re-renders with the same source: its data
        // pages were found by the last pass over the file.
        let seen = LAST_OWNERS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .filter(|(seen, _)| Weak::ptr_eq(seen, &Arc::downgrade(source)))
            .map(|(_, owners)| owners.clone());
        match seen {
            Some(owners) => db.set_owners(owners),
            // The pass over the file, without holding the lock.
            None => {
                let owners = db.owners();
                *LAST_OWNERS.lock().unwrap_or_else(|p| p.into_inner()) =
                    Some((Arc::downgrade(source), owners));
            }
        }
        let Ok(mut tables) = db.tables() else {
            return Ok(None);
        };
        // The user's tables first, each group by name.
        tables.sort_by_key(|t| (t.system, t.name.to_lowercase()));
        let mut names = vec![OVERVIEW.to_string()];
        names.extend(tables.iter().map(|t| t.name.clone()));
        let page = (options.page as usize).min(names.len() - 1);

        let rows = if page == 0 {
            let mut rows = vec![vec![
                "table".to_string(),
                "columns".into(),
                "rows (declared)".into(),
                "kind".into(),
            ]];
            for t in &tables {
                rows.push(vec![
                    t.name.clone(),
                    t.columns
                        .iter()
                        .map(|c| c.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", "),
                    t.declared_rows.to_string(),
                    if t.system { "system" } else { "table" }.into(),
                ]);
            }
            rows
        } else {
            table_rows(&db, &tables[page - 1])
        };
        let label = match db.version {
            0 => "Access 97 (Jet 3)",
            1 => "Access 2000-2003 (Jet 4)",
            _ => "Access 2007 and later (ACE)",
        };
        let properties = vec![
            ("Format".to_string(), label.to_string()),
            ("Page size".to_string(), db.page_size().to_string()),
            (
                "Tables".to_string(),
                tables.iter().filter(|t| !t.system).count().to_string(),
            ),
        ];
        let pages = names.len() as u32;
        Ok(Some(ViewerOutput::content(
            "access",
            ViewerContent::Sheet {
                properties,
                sheet_names: names,
                rows,
            },
            page as u32,
            pages,
            Vec::new(),
        )))
    }
}

fn table_rows(db: &Database, t: &Table) -> Vec<Vec<String>> {
    let mut header: Vec<String> = t.columns.iter().map(|c| c.name.clone()).collect();
    let Ok(data) = db.rows(t, MAX_ROWS + 1) else {
        return vec![header, vec!["… table unreadable".to_string()]];
    };
    let any_deleted = data.iter().any(|r| r.deleted);
    if any_deleted {
        header.push("(deleted)".into());
    }
    let mut rows = vec![header];
    for r in data.iter().take(MAX_ROWS) {
        let mut cells: Vec<String> = r.values.iter().map(cell).collect();
        if any_deleted {
            cells.push(if r.deleted { "deleted" } else { "" }.into());
        }
        rows.push(cells);
    }
    if data.len() > MAX_ROWS {
        rows.push(vec![format!(
            "… more than {MAX_ROWS} rows, the rest not shown"
        )]);
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_count_from_1899_12_30() {
        assert_eq!(date(0.0), "1899-12-30 00:00:00");
        assert_eq!(date(1.5), "1899-12-31 12:00:00");
        assert_eq!(date(44_927.25), "2023-01-01 06:00:00");
        assert_eq!(date(f64::NAN), "NaN");
    }

    #[test]
    fn money_keeps_four_decimals() {
        assert_eq!(cell(&Value::Money(12_345_678)), "1234.5678");
        assert_eq!(cell(&Value::Money(5)), "0.0005");
        assert_eq!(cell(&Value::Money(-5)), "-0.0005");
        assert_eq!(cell(&Value::Money(-12_345_678)), "-1234.5678");
        assert_eq!(cell(&Value::Money(i64::MIN)), "-922337203685477.5808");
    }

    #[test]
    fn a_database_gives_an_overview_then_a_sheet_per_table() {
        let src: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(
            crate::access::tests::database(),
        ));
        let page = |n: u32| {
            let out = AccessViewer
                .render(
                    &src,
                    "a.mdb",
                    &ViewOptions {
                        page: n,
                        ..Default::default()
                    },
                )
                .unwrap()
                .unwrap();
            match out.content.unwrap() {
                ViewerContent::Sheet {
                    sheet_names, rows, ..
                } => (sheet_names, rows),
                _ => panic!("not a sheet"),
            }
        };
        let (names, overview) = page(0);
        assert_eq!(names, ["tables", "People"]);
        assert_eq!(overview[1][..2], ["People", "Id, Name, Active"]);
        let (_, people) = page(1);
        assert_eq!(people[0], ["Id", "Name", "Active", "(deleted)"]);
        assert_eq!(people[1], ["1", "Ada", "true", ""]);
        assert_eq!(people[3], ["3", "Gone", "true", "deleted"]);
    }

    #[test]
    fn something_else_declines() {
        let src: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(
            b"\0\x01\0\0Standard Jet DB\0junk".to_vec(),
        ));
        assert!(AccessViewer.accepts(b"\0\x01\0\0Standard Jet DB\0", "a.mdb"));
        assert!(AccessViewer
            .render(&src, "a.mdb", &ViewOptions::default())
            .unwrap()
            .is_none());
    }
}
