//! The filters the index cannot answer alone: the text of a row and its tags
//! are in the case. They give the rows of each family that match
//! ([`Refs`]), which [`super::query::Reader::match_rows`] turns into events.

use std::collections::HashMap;

use rusqlite::{params, Connection};

use super::build::{Cursor, CHUNK};
use super::query::Refs;
use super::Family;
use crate::case::artifact_query::fold;
use crate::case::{item_tags, CaseError};

/// The rows carrying any of `tags`.
pub fn tagged(conn: &Connection, tags: &[i64]) -> Result<HashMap<Family, Refs>, CaseError> {
    let mut out: HashMap<Family, Refs> = HashMap::new();
    if tags.is_empty() {
        return Ok(out);
    }
    let list = super::query::ids(tags);
    let mut add = |family: Family, rows: Vec<i64>| {
        let refs = out.entry(family).or_default();
        rows.into_iter().for_each(|id| refs.insert(id));
    };
    let rows = |sql: &str| -> Result<Vec<i64>, CaseError> {
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    };
    add(
        Family::File,
        rows(&format!(
            "SELECT t.file_id FROM file_tag t JOIN tag ON tag.id = t.tag_id
             WHERE t.tag_id IN ({list}) AND t.deleted_on IS NULL AND tag.deleted_on IS NULL"
        ))?,
    );
    let kinds: Vec<String> = {
        let mut stmt = conn.prepare(&format!(
            "SELECT DISTINCT kind FROM artifact_tag WHERE tag_id IN ({list}) AND deleted_on IS NULL"
        ))?;
        let kinds = stmt.query_map([], |r| r.get(0))?;
        kinds.collect::<Result<_, _>>()?
    };
    for kind in kinds {
        let ids = item_tags::artifact_ids_with_tags(conn, &kind, tags)?;
        add(Family::Artifact, ids.into_iter().collect());
    }
    let mail = item_tags::message_ids_with_tags(conn, tags)?;
    add(Family::Mail, mail.into_iter().collect());
    add(
        Family::Messenger,
        rows(&format!(
            "SELECT m.id FROM messenger_tag t
             JOIN messenger_account a ON a.file_id = t.file_id AND a.source_id = t.source_id
             JOIN messenger_chat c ON c.account_id = a.id
             JOIN messenger_message m ON m.chat_id = c.id AND m.row_id = t.row_id
             JOIN tag ON tag.id = t.tag_id
             WHERE t.tag_id IN ({list}) AND t.deleted_on IS NULL AND tag.deleted_on IS NULL
               AND m.deleted_on IS NULL AND c.deleted_on IS NULL AND a.deleted_on IS NULL"
        ))?,
    );
    Ok(out)
}

/// Changes whenever a mark is put on or taken off anything.
pub fn marks_state(conn: &Connection) -> Result<String, CaseError> {
    let mut out = String::new();
    for table in ["file_tag", "artifact_tag", "mail_tag", "messenger_tag"] {
        let (n, last): (i64, String) = conn.query_row(
            &format!(
                "SELECT COUNT(deleted_on), COUNT(*) || COALESCE(MAX(tagged_on), '') FROM {table}"
            ),
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        out += &format!("{n}:{last};");
    }
    Ok(out)
}

/// A text looked for in the rows: anywhere in them, whatever the case and the
/// accents.
pub struct Needle {
    plain: String,
    /// As a JSON text has it (`\` and `"` escaped): what an artefact's stored
    /// columns are first tried against.
    json: String,
    /// The application's own words, whole, as a JSON text has them -- the interface shows them
    /// (and is asked for them) in its language -- and the kinds of artefacts they are in.
    words: Vec<String>,
    kinds: Vec<String>,
}

impl Needle {
    /// `None` for a blank text: nothing to look for.
    pub fn new(text: &str) -> Option<Needle> {
        let plain = fold(text.trim());
        if plain.is_empty() {
            return None;
        }
        let json = serde_json::Value::from(plain.as_str()).to_string();
        Some(Needle {
            json: json[1..json.len() - 1].to_string(),
            plain,
            words: Vec::new(),
            kinds: Vec::new(),
        })
    }

    /// Also the artefacts of `kinds` one of whose columns says one of `words`.
    pub fn or_words(mut self, kinds: Vec<String>, words: &[String]) -> Needle {
        let quoted = |w: &String| serde_json::Value::from(w.as_str()).to_string();
        self.words = words.iter().map(quoted).collect();
        self.kinds = kinds;
        self
    }

    fn is_in(&self, text: Option<&str>) -> bool {
        text.is_some_and(|t| fold(t).contains(&self.plain))
    }

    fn is_in_columns(&self, data: &str) -> bool {
        fn any(v: &serde_json::Value, of: &Needle) -> bool {
            use serde_json::Value;
            match v {
                Value::String(s) => of.is_in(Some(s)),
                Value::Number(n) => n.to_string().contains(&of.plain),
                Value::Array(v) => v.iter().any(|v| any(v, of)),
                Value::Object(o) => o.values().any(|v| any(v, of)),
                _ => false,
            }
        }
        // The names of the columns are in the text too: only a hit is parsed.
        fold(data).contains(&self.json)
            && serde_json::from_str(data).is_ok_and(|v: serde_json::Value| any(&v, self))
    }
}

/// Adds to `found` the next rows of a part that hold `needle`; `cursor` is one
/// of [`Cursor::new`]. Returns how many were read.
pub fn search_chunk(
    conn: &Connection,
    source: i64,
    family: Family,
    cursor: &mut Cursor,
    needle: &Needle,
    found: &mut Refs,
) -> Result<u64, CaseError> {
    let Some(step) = cursor.step_name() else {
        return Ok(0);
    };
    let (group, after) = cursor.after();
    let limit = CHUNK as i64;
    let mut last = (group, after);
    let mut n = 0;
    match family {
        Family::File => {
            let mut stmt = conn.prepare_cached(
                "SELECT id, path FROM file_ref INDEXED BY idx_file_ref_kind
                 WHERE source_id = ?1 AND is_dir = ?2 AND id > ?3 AND deleted_on IS NULL
                 ORDER BY id LIMIT ?4",
            )?;
            let mut rows = stmt.query(params![source, step == "1", after, limit])?;
            while let Some(r) = rows.next()? {
                n += 1;
                last.1 = r.get(0)?;
                if needle.is_in(r.get_ref(1)?.as_str_or_null().ok().flatten()) {
                    found.insert(last.1);
                }
            }
        }
        Family::Artifact => {
            let mut stmt = conn.prepare_cached(
                "SELECT id, COALESCE(origin_file_id, 0), title, user_name, data
                 FROM windows_artifact INDEXED BY idx_windows_artifact_origin
                 WHERE source_id = ?1 AND kind = ?2 AND deleted_on IS NULL
                   AND (COALESCE(origin_file_id, 0), id) > (?3, ?4)
                 ORDER BY COALESCE(origin_file_id, 0), id LIMIT ?5",
            )?;
            let kinds = &needle.kinds;
            let words = if kinds.contains(&step) {
                needle.words.as_slice()
            } else {
                &[]
            };
            let mut rows = stmt.query(params![source, step, group, after, limit])?;
            while let Some(r) = rows.next()? {
                n += 1;
                last = (r.get(1)?, r.get(0)?);
                let text = |at: usize| r.get_ref(at).ok()?.as_str_or_null().ok().flatten();
                if needle.is_in(text(2))
                    || needle.is_in(text(3))
                    || text(4).is_some_and(|d| {
                        needle.is_in_columns(d) || words.iter().any(|w| d.contains(w.as_str()))
                    })
                {
                    found.insert(last.1);
                }
            }
        }
        Family::Mail | Family::Messenger => {
            let mail = format!(
                "SELECT m.id, COALESCE(m.subject, '') || char(10) || COALESCE(m.from_name, '') || ' '
                        || COALESCE(m.from_addr, '') || char(10) || {} || char(10) || {}
                 FROM mail_message m
                 WHERE m.source_id = ?1 AND m.deleted_on IS NULL AND m.id > ?2
                 ORDER BY m.id LIMIT ?3",
                crate::case::mail::recipients_sql("to"),
                crate::case::mail::recipients_sql("cc")
            );
            let sql = if family == Family::Mail {
                mail.as_str()
            } else {
                "SELECT m.id, COALESCE(m.body, '') || char(10) || COALESCE(m.att_title, '') || char(10)
                        || COALESCE(m.sender_name, '') || ' ' || COALESCE(m.sender, '') || char(10)
                        || COALESCE(c.name, '') || ' ' || c.key
                 FROM messenger_message m
                 CROSS JOIN messenger_chat c ON c.id = m.chat_id
                 CROSS JOIN messenger_account a ON a.id = c.account_id
                 WHERE a.source_id = ?1 AND m.id > ?2 AND m.deleted_on IS NULL
                   AND c.deleted_on IS NULL AND a.deleted_on IS NULL
                 ORDER BY m.id LIMIT ?3"
            };
            let mut stmt = conn.prepare_cached(sql)?;
            let mut rows = stmt.query(params![source, after, limit])?;
            while let Some(r) = rows.next()? {
                n += 1;
                last.1 = r.get(0)?;
                if needle.is_in(r.get_ref(1)?.as_str_or_null().ok().flatten()) {
                    found.insert(last.1);
                }
            }
        }
    }
    cursor.advance(n, last);
    Ok(n as u64)
}
