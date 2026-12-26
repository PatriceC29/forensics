//! Opera Touch (iOS): a Core Data store, `Library/Application Support/
//! Opera_Touch.sqlite`. `ZDBVISIT` (one row for each visit: the date in seconds
//! since 2001 -- UTC --, the navigation type of `WKNavigationType`, the
//! duration in seconds, the visit it came from) joined to `ZDBURL` (address,
//! title, number of visits); `ZDBTAB` and `ZDBTABPAGE` (the tabs, open or closed,
//! private or not, the page each shows and when it was last used). A tab's
//! back/forward list (`ZHISTORY`) is not a property list: it is not read.

use std::collections::{HashMap, HashSet};

use super::{get, is_sqlite, put, secs_text, sink, text, Cols, Engine, Visit, MAX_REMEMBERED};
use crate::artifacts::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::sqlite::Value;

pub(super) fn identity(_path: &str) -> Option<(String, String)> {
    Some(("Opera Touch".into(), "Default".into()))
}

fn cocoa(v: Option<&Value>) -> Option<String> {
    let s = v?.as_f64()?;
    // Zero or less, or not a number: no date.
    if s.is_nan() || s <= 0.0 {
        return None;
    }
    secs_text(crate::util::apple_to_unix(s)?)
}

/// `WKNavigationType`, which `ZTRANSITION` holds.
fn navigation(n: Option<i64>) -> &'static str {
    match n {
        Some(0) => "link",
        Some(1) => "form submission",
        Some(2) => "back/forward",
        Some(3) => "reload",
        Some(4) => "form resubmission",
        Some(-1) | None => "other",
        _ => "unknown",
    }
}

pub(super) fn read(
    input: &Input,
    wanted: &HashSet<&str>,
    part: &mut dyn FnMut(Vec<NewArtifact>),
) -> Result<Vec<NewArtifact>, String> {
    if !is_sqlite(input) {
        return Ok(Vec::new());
    }
    let Some(mut out) = sink(input, Engine::OperaTouch, wanted, part) else {
        return Ok(Vec::new());
    };
    let db = super::super::open_sqlite(input)?;
    let table = |name: &str| db.table(name).map_err(|e| e.to_string());
    let file = input
        .path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_string();
    if let (Some(urls), Some(visits)) = (table("ZDBURL")?, table("ZDBVISIT")?) {
        let uc = Cols::of(&urls);
        let mut pages: HashMap<i64, (String, Option<String>, Option<i64>)> = HashMap::new();
        db.scan(urls.root, &mut |rowid, v| {
            if let (Some(id), Some(url)) = (rowid, text(get(&v, uc.at("zurl")))) {
                pages.insert(
                    id,
                    (
                        url,
                        text(get(&v, uc.at("ztitle"))),
                        get(&v, uc.at("zvisitcount")).and_then(Value::as_int),
                    ),
                );
            }
            pages.len() < MAX_REMEMBERED
        })
        .map_err(|e| e.to_string())?;
        let vc = Cols::of(&visits);
        let (url_i, date_i, tr_i) = (vc.at("zurl"), vc.at("zvisitdate"), vc.at("ztransition"));
        let (dur_i, from_i, user_i) = (
            vc.at("zvisitduration"),
            vc.at("zfromvisit"),
            vc.at("zuserinitiated"),
        );
        let mut by_visit: HashMap<i64, i64> = HashMap::new();
        let mut live: HashSet<(i64, i64)> = HashSet::new();
        let describe = |row: &[Value]| {
            let kind = navigation(get(row, tr_i).and_then(Value::as_int));
            if get(row, user_i).and_then(Value::as_int) == Some(1) {
                format!("{kind}, user initiated")
            } else {
                kind.to_string()
            }
        };
        db.scan(visits.root, &mut |rowid, v| {
            let (Some(id), Some(url_id)) = (rowid, get(&v, url_i).and_then(Value::as_int)) else {
                return true;
            };
            if by_visit.len() < MAX_REMEMBERED {
                by_visit.insert(id, url_id);
            }
            let Some((url, title, count)) = pages.get(&url_id) else {
                return true;
            };
            live.insert((
                url_id,
                get(&v, date_i).and_then(Value::as_f64).unwrap_or(0.0) as i64,
            ));
            let from = get(&v, from_i)
                .and_then(Value::as_int)
                .and_then(|f| by_visit.get(&f))
                .and_then(|u| pages.get(u))
                .map(|(u, _, _)| u.clone());
            out.visit(Visit {
                url: url.clone(),
                title: title.clone(),
                when: cocoa(get(&v, date_i)),
                transition: describe(&v),
                duration: get(&v, dur_i)
                    .and_then(Value::as_int)
                    .map(|s| s * 1_000_000),
                from_url: from,
                origin: format!("visit {id}"),
                visits: *count,
                ..Default::default()
            })
        })
        .map_err(|e| e.to_string())?;
        // What was deleted and is still in the file.
        for gone in db.recover(&visits).unwrap_or_default() {
            let (Some(url_id), Some(time)) = (
                get(&gone.values, url_i).and_then(Value::as_int),
                get(&gone.values, date_i).and_then(Value::as_f64),
            ) else {
                continue;
            };
            let Some((url, title, count)) = pages.get(&url_id) else {
                continue;
            };
            if !live.insert((url_id, time as i64)) {
                continue;
            }
            if !out.visit(Visit {
                url: url.clone(),
                title: title.clone(),
                when: cocoa(get(&gone.values, date_i)),
                transition: describe(&gone.values),
                origin: format!("visit {}", gone.rowid.map_or("?".into(), |r| r.to_string())),
                visits: *count,
                deleted: Some(gone.origin),
                ..Default::default()
            }) {
                break;
            }
        }
    }
    // The tabs: the page each shows, when it was last used, open or closed, private or not.
    if wanted.contains("browsers.sessions") {
        if let (Some(tabs), Some(pages)) = (table("ZDBTAB")?, table("ZDBTABPAGE")?) {
            let pc = Cols::of(&pages);
            let mut private: HashMap<i64, bool> = HashMap::new();
            db.scan(pages.root, &mut |rowid, v| {
                if let Some(id) = rowid {
                    private.insert(
                        id,
                        get(&v, pc.at("zisincognito")).and_then(Value::as_int) == Some(1),
                    );
                }
                true
            })
            .map_err(|e| e.to_string())?;
            let c = Cols::of(&tabs);
            let mut stored = Vec::new();
            db.scan(tabs.root, &mut |rowid, v| {
                let g = |n: &str| get(&v, c.at(n));
                let Some(url) = text(g("zcurrenturl")) else {
                    return true;
                };
                let used = cocoa(g("zlastused"));
                let mut row = out.base("browsers.sessions");
                row.occurred = used.clone();
                row.title = text(g("zcurrenttitle")).or_else(|| Some(url.clone()));
                row.origin_locator = Some(format!(
                    "{file} tab {}",
                    rowid.map_or("?".into(), |r| r.to_string())
                ));
                put(&mut row, "url", Some(url));
                put(&mut row, "title", text(g("zcurrenttitle")));
                put(&mut row, "visit_time", used);
                put(&mut row, "file", Some(file.clone()));
                if g("zpage")
                    .and_then(Value::as_int)
                    .and_then(|p| private.get(&p))
                    .copied()
                    == Some(true)
                {
                    put(&mut row, "transition", Some("private tab".into()));
                }
                if let Some(id) = rowid {
                    row.data.insert("session_tab".into(), id.into());
                }
                if g("zclosed").and_then(Value::as_int) == Some(1) {
                    put(&mut row, "session_closed", Some("closed".into()));
                }
                stored.push(row);
                stored.len() < super::MAX_SMALL
            })
            .map_err(|e| e.to_string())?;
            for row in stored {
                if !out.push(row) {
                    break;
                }
            }
        }
    }
    Ok(out.finish())
}
