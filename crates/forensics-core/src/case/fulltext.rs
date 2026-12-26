//! The case's full-text index (9.3): what the "Indexer le contenu" treatment
//! writes and the search reads.
//!
//! One index over four kinds of document -- a **file** (its text, from the
//! viewers), a **mail message** (subject, people, body, attachment names, from
//! its mailbox), an **artefact** (the values of a Windows artefact row) and an
//! **instant message** (its words, from the case's rows) -- so one query finds
//! a word wherever it is. Each document is a `fulltext_doc`
//! row naming it by identity, never by an id a new run would change (a mail
//! message by its mailbox file and offset, an artefact by the identity its
//! tags use, an instant message by its account's store and its row in it, as
//! its tags do), its words in the index under the same id ([`words`], a
//! Tantivy index beside the case file). Nothing of the text is kept: it stays
//! in the evidence, and a result's excerpt is read from it again.
//!
//! Derived data: a run replaces what it indexes again (per file, or per
//! source for artefacts), and a source reset purges it ([`purge_sources`]).
//! Measured on a real Thunderbird profile (36 935 messages, 184 MB of text):
//! 79 MB of index (0.5 % of the 15 GB of mailboxes), 3 s to write, a query in
//! about a millisecond.

use std::collections::{HashMap, HashSet};

use std::path::Path;

use rusqlite::{params, params_from_iter, Connection, OptionalExtension};

use super::parts::{by_file, distinct, files_of, in_hand, once, steps, Parts, REMOVED};
use super::CaseError;

/// What a document is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    File,
    Mail,
    Artifact,
    Messenger,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::File => "file",
            Kind::Mail => "mail",
            Kind::Artifact => "artifact",
            Kind::Messenger => "messenger",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "file" => Some(Kind::File),
            "mail" => Some(Kind::Mail),
            "artifact" => Some(Kind::Artifact),
            "messenger" => Some(Kind::Messenger),
            _ => None,
        }
    }
}

/// A document to index.
#[derive(Debug, Clone)]
pub struct NewDoc {
    pub source_id: i64,
    pub kind: Kind,
    /// The file (`file_ref.id`): the file itself, a message's mailbox, an
    /// artefact's origin file, an instant message's account store; 0 for none.
    pub file_id: i64,
    /// What tells the document from the others of its file: a message's
    /// offset in the mailbox, an artefact's identity, an instant message's row
    /// in its store; empty for a file.
    pub reference: String,
    pub title: String,
    pub people: String,
    pub body: String,
    pub files: String,
    /// Kept in the case beside the index (an OCR text: the evidence holds no
    /// text to read again).
    pub stored_text: Option<String>,
    /// Characters at the start of `body` that repeat the end of the piece
    /// before (a long text file's pieces overlap: `viewer::text::SEAM`); not
    /// stored.
    pub seam: usize,
}

/// Adds `docs` to the index. Returns how many.
pub fn add(conn: &Connection, docs: &[NewDoc]) -> Result<usize, CaseError> {
    let now = crate::dates::now();
    let mut doc = conn.prepare_cached(
        "INSERT INTO fulltext_doc (source_id, kind, file_id, ref, title, chars, created_on, text)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?;
    // A row id SQLite gives again: the words it had are replaced (`Words::add`),
    // not removed again when the case is saved.
    let mut not_gone = conn.prepare_cached("DELETE FROM fulltext_gone WHERE id = ?1")?;
    let words = words(conn)?;
    for d in docs {
        let chars = d.title.len() + d.people.len() + d.body.len() + d.files.len();
        doc.execute(params![
            d.source_id,
            d.kind.as_str(),
            d.file_id,
            d.reference,
            d.title,
            chars as i64,
            now,
            d.stored_text
        ])?;
        let id = conn.last_insert_rowid();
        not_gone.execute([id])?;
        words.add(id, [&d.title, &d.people, &d.body, &d.files])?;
    }
    Ok(docs.len())
}

/// Removes the documents of `kind` that `file_id` holds in `source_id`
/// (what indexing it again replaces), and a file's mark of having no text.
pub fn remove_file_docs(
    conn: &Connection,
    source_id: i64,
    kind: Kind,
    file_id: i64,
) -> Result<(), CaseError> {
    if kind == Kind::File {
        conn.execute("DELETE FROM fulltext_no_text WHERE file_id = ?1", [file_id])?;
    }
    remove_where(
        conn,
        "source_id = ?1 AND kind = ?2 AND file_id = ?3",
        params![source_id, kind.as_str(), file_id],
    )?;
    Ok(())
}

/// Removes every document of `kind` of `source_id`, and the record of the run
/// that covered them (cut short before the new ones are all there, the source
/// is no longer said to be up to date).
pub fn remove_kind(conn: &Connection, source_id: i64, kind: Kind) -> Result<(), CaseError> {
    while clear_some(conn, source_id, kind)? {}
    Ok(())
}

/// Removes some of what [`remove_kind`] removes, the run's record first: whether
/// there was any document. A step of [`super::parts::steps`].
pub fn clear_some(conn: &Connection, source_id: i64, kind: Kind) -> Result<bool, CaseError> {
    let args = params![source_id, kind.as_str()];
    conn.prepare_cached("DELETE FROM fulltext_run WHERE source_id = ?1 AND kind = ?2")?
        .execute(args)?;
    if kind == Kind::File {
        conn.prepare_cached("DELETE FROM fulltext_no_text WHERE source_id = ?1")?
            .execute([source_id])?;
    }
    let some = format!(
        "id IN (SELECT id FROM fulltext_doc INDEXED BY idx_fulltext_doc_source
                WHERE source_id = ?1 AND kind = ?2 LIMIT {REMOVED})"
    );
    Ok(remove_where(conn, &some, args)? > 0)
}

/// How many documents it removed.
fn remove_where(
    conn: &Connection,
    condition: &str,
    args: impl rusqlite::Params + Copy,
) -> Result<usize, CaseError> {
    // Their words go when the case is saved (`fulltext_gone`, filled by a trigger).
    if !any_shared(conn)? {
        let sql = format!("DELETE FROM fulltext_doc WHERE {condition}");
        return Ok(conn.prepare_cached(&sql)?.execute(args)?);
    }
    let mut stmt =
        conn.prepare_cached(&format!("SELECT id FROM fulltext_doc WHERE {condition}"))?;
    let doomed: HashSet<i64> = stmt
        .query_map(args, |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    let n = doomed.len();
    remove_docs(conn, doomed)?;
    Ok(n)
}

/// Whether any document shares another's words ([`add_same`]): the partial
/// index answers at once, and with none, documents go the plain way.
fn any_shared(conn: &Connection) -> Result<bool, CaseError> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM fulltext_doc WHERE words_of IS NOT NULL)",
        [],
        |r| r.get(0),
    )?)
}

/// Removes the documents `doomed` and their words -- except the words other
/// documents share: a document whose words a copy of its file elsewhere
/// shares ([`add_same`]) and that stays hands its row over to that copy (same
/// words, so the same index row; its identity becomes the copy's), and the
/// other copies keep pointing to it.
fn remove_docs(conn: &Connection, mut doomed: HashSet<i64>) -> Result<(), CaseError> {
    let holders: Vec<i64> = {
        let mut holds = conn.prepare_cached(
            "SELECT 1 FROM fulltext_doc WHERE id = ?1 AND words_of IS NULL
               AND EXISTS (SELECT 1 FROM fulltext_doc a WHERE a.words_of = ?1)",
        )?;
        let mut out = Vec::new();
        for &id in &doomed {
            if holds.exists([id])? {
                out.push(id);
            }
        }
        out
    };
    for holder in holders {
        let heir: Option<i64> = {
            let mut sharers =
                conn.prepare_cached("SELECT id FROM fulltext_doc WHERE words_of = ?1 ORDER BY id")?;
            let ids = sharers.query_map([holder], |r| r.get::<_, i64>(0))?;
            let mut heir = None;
            for id in ids {
                let id = id?;
                if !doomed.contains(&id) {
                    heir = Some(id);
                    break;
                }
            }
            heir
        };
        if let Some(heir) = heir {
            conn.execute(
                "UPDATE fulltext_doc SET
                   (source_id, kind, file_id, ref, title, chars, created_on, text) =
                   (SELECT source_id, kind, file_id, ref, title, chars, created_on, text
                    FROM fulltext_doc WHERE id = ?2)
                 WHERE id = ?1",
                params![holder, heir],
            )?;
            conn.execute("DELETE FROM fulltext_doc WHERE id = ?1", [heir])?;
            doomed.remove(&holder);
        }
    }
    // Their words go when the case is saved (`fulltext_gone`, filled by a trigger).
    let mut doc = conn.prepare_cached("DELETE FROM fulltext_doc WHERE id = ?1")?;
    for id in doomed {
        doc.execute([id])?;
    }
    Ok(())
}

// ------------------------------------------------- the same file, indexed once

/// The digests a file's content is told by when its copies are indexed once:
/// no two different contents are known to give the same (MD5's and SHA-1's
/// collisions can be made, so they are not).
pub const SAME_CONTENT_ALGORITHMS: [&str; 4] = ["SHA-256", "SHA-512", "BLAKE2", "BLAKE3"];

/// A file whose text the index holds, and what a copy of it must have for
/// its documents to be the same: its size, name and path (a document's
/// title and `files`) and one digest of its content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedFile {
    pub file_id: i64,
    pub size: u64,
    pub name: String,
    pub path: String,
    pub algorithm: String,
    pub digest: String,
}

/// The files with documents in the index and a digest in
/// [`SAME_CONTENT_ALGORITHMS`] (one row each digest): what a copy of one, of
/// the same name, path, size and digest, is indexed as ([`add_same`]).
pub fn indexed_with_digest(case: Parts) -> Result<Vec<IndexedFile>, CaseError> {
    let marks = vec!["?"; SAME_CONTENT_ALGORITHMS.len()].join(",");
    let args: Vec<&dyn rusqlite::ToSql> = SAME_CONTENT_ALGORITHMS.iter().map(|a| a as _).collect();
    let mut out = Vec::new();
    by_file(
        case,
        &format!(
            "SELECT b.id, b.size_bytes, b.name, b.path, h.algorithm, h.digest
             FROM file_ref b NOT INDEXED
             CROSS JOIN file_hash h INDEXED BY idx_file_hash_file ON h.file_id = b.id
             WHERE b.id BETWEEN ?1 AND ?2 AND h.deleted_on IS NULL AND h.algorithm IN ({marks})
               AND EXISTS (SELECT 1 FROM fulltext_doc d
                           WHERE d.source_id = b.source_id AND d.kind = 'file'
                             AND d.file_id = b.id)"
        ),
        &args,
        |r| {
            out.push(IndexedFile {
                file_id: r.get(0)?,
                size: r.get::<_, Option<i64>>(1)?.unwrap_or(0).max(0) as u64,
                name: r.get(2)?,
                path: r.get(3)?,
                algorithm: r.get(4)?,
                digest: r.get(5)?,
            });
            Ok(())
        },
    )?;
    Ok(out)
}

/// Indexes `file_id` (of `source_id`) as `same_as` is indexed: a document for
/// each of `same_as`'s, sharing its words (`words_of`), its kept text copied.
/// The caller has found the two contents' digests equal; done only when the
/// two files have the same name, path and size too -- then each document is
/// exactly what reading the file would have given. How many documents (0:
/// `same_as` has none, or is not that same file).
pub fn add_same(
    conn: &Connection,
    source_id: i64,
    file_id: i64,
    same_as: i64,
) -> Result<usize, CaseError> {
    let same: bool = conn
        .query_row(
            "SELECT a.name = b.name AND a.path = b.path AND a.size_bytes IS b.size_bytes
             FROM file_ref a, file_ref b WHERE a.id = ?1 AND b.id = ?2",
            params![file_id, same_as],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(false);
    if !same || file_id == same_as {
        return Ok(0);
    }
    let now = crate::dates::now();
    Ok(conn.execute(
        "INSERT INTO fulltext_doc
           (source_id, kind, file_id, ref, title, chars, created_on, text, words_of)
         SELECT ?1, 'file', ?2, ref, title, chars, ?4, text, COALESCE(words_of, id)
         FROM fulltext_doc
         WHERE source_id = (SELECT source_id FROM file_ref WHERE id = ?3)
           AND kind = 'file' AND file_id = ?3 ORDER BY id",
        params![source_id, file_id, same_as, now],
    )?)
}

/// Records that `file_id` was read and gave no text (its documents removed), `ocr` whether OCR read its
/// pictures: neither a search nor a new run reads it again -- but a run with OCR does read again a file
/// marked without (a scanned PDF).
pub fn mark_no_text(
    conn: &Connection,
    source_id: i64,
    file_id: i64,
    ocr: bool,
) -> Result<(), CaseError> {
    remove_file_docs(conn, source_id, Kind::File, file_id)?;
    conn.execute(
        "INSERT OR REPLACE INTO fulltext_no_text (file_id, source_id, ocr) VALUES (?1, ?2, ?3)",
        params![file_id, source_id, ocr],
    )?;
    Ok(())
}

/// The files of `source_id` marked with no text by a run without OCR.
pub fn no_text_without_ocr(case: Parts, source_id: i64) -> Result<HashSet<i64>, CaseError> {
    without_text(case, source_id, "ocr = 0")
}

fn without_text(case: Parts, source_id: i64, which: &str) -> Result<HashSet<i64>, CaseError> {
    let sql = format!(
        "SELECT file_id FROM fulltext_no_text INDEXED BY idx_fulltext_no_text_source
         WHERE file_id BETWEEN ?1 AND ?2 AND source_id = ?3 AND {which}"
    );
    files_of(case, &sql, &[&source_id])
}

/// The files of `source_id` the index has read for `kind` -- with a
/// document, or (files) found with no text: what a run need not index again,
/// and what a search need not read unless the index found a term in it.
pub fn indexed_files(case: Parts, source_id: i64, kind: Kind) -> Result<HashSet<i64>, CaseError> {
    let mut out = files_of(
        case,
        "SELECT DISTINCT file_id FROM fulltext_doc INDEXED BY idx_fulltext_doc_source
         WHERE file_id BETWEEN ?1 AND ?2 AND source_id = ?3 AND kind = ?4",
        &[&source_id, &kind.as_str()],
    )?;
    if kind == Kind::File {
        out.extend(without_text(case, source_id, "1")?);
    }
    Ok(out)
}

/// Documents indexed, by kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub files: u64,
    pub mail: u64,
    pub artifacts: u64,
    pub messengers: u64,
}

/// The documents indexed (all sources, or `source_id`'s).
pub fn counts(conn: &Connection, source_id: Option<i64>) -> Result<Counts, CaseError> {
    let mut out = Counts::default();
    let mut stmt = conn.prepare_cached(
        "SELECT grp, SUM(n) FROM row_count
         WHERE name = 'doc' AND (?1 IS NULL OR source_id = ?1) GROUP BY grp",
    )?;
    let rows = stmt.query_map([source_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    })?;
    for row in rows {
        let (kind, n) = row?;
        match Kind::parse(&kind) {
            Some(Kind::File) => out.files = n as u64,
            Some(Kind::Mail) => out.mail = n as u64,
            Some(Kind::Artifact) => out.artifacts = n as u64,
            Some(Kind::Messenger) => out.messengers = n as u64,
            None => {}
        }
    }
    Ok(out)
}

/// What the index holds of the mail messages, as a token that changes with it:
/// how many, and when each source was last gone through.
pub fn mail_state(conn: &Connection) -> Result<String, CaseError> {
    let runs: Option<String> = conn
        .prepare_cached(
            "SELECT GROUP_CONCAT(source_id || ' ' || indexed_on) FROM fulltext_run
             WHERE kind = 'mail'",
        )?
        .query_row([], |r| r.get(0))?;
    let held = counts(conn, None)?.mail;
    Ok(format!("{held} {}", runs.unwrap_or_default()))
}

/// The newest row of each kind there is to index in `source_id` (`None`:
/// none): its files (any entry of its table), its mail messages, its Windows
/// artefacts, its instant messages -- ids only grow, and a new run of the
/// Mail, Windows or Messageries treatment writes new rows. What an indexing run records it has covered
/// ([`record_run`]) and what [`stale`] compares.
pub fn heads(conn: &Connection, source_id: i64) -> Result<[Option<i64>; 4], CaseError> {
    let one = |sql: &str| -> Result<Option<i64>, CaseError> {
        Ok(conn.query_row(sql, [source_id], |r| r.get(0))?)
    };
    Ok([
        // Files and folders apart: each a single step down `idx_file_ref_kind`
        // (`MAX(id)` over the source alone reads all its entries).
        one("SELECT MAX(m) FROM (
               SELECT MAX(id) AS m FROM file_ref WHERE source_id = ?1 AND is_dir = 0
               UNION ALL SELECT MAX(id) FROM file_ref WHERE source_id = ?1 AND is_dir = 1)")?,
        one("SELECT MAX(id) FROM mail_message WHERE source_id = ?1 AND deleted_on IS NULL")?,
        // Kept by its triggers (`MAX(id)` over the rows: no index in that
        // order, 2 minutes for 138 million rows).
        one("SELECT MAX(head) FROM artifact_count WHERE source_id = ?1 AND live > 0")?,
        one("SELECT MAX(m.id) FROM messenger_message m
             JOIN messenger_chat c ON c.id = m.chat_id
             JOIN messenger_account a ON a.id = c.account_id
             WHERE a.source_id = ?1 AND m.deleted_on IS NULL")?,
    ])
}

/// Whether `kind` of artefact is a file system's journal
/// (`artifacts::JOURNAL_KINDS`).
pub fn is_journal(kind: &str) -> bool {
    crate::artifacts::JOURNAL_KINDS.contains(&kind)
}

/// The kinds of artefact of `source_id` with how many rows each has, the
/// journals last (what [`covered`] counts on).
pub fn artifact_kinds(conn: &Connection, source_id: i64) -> Result<Vec<(String, u64)>, CaseError> {
    let mut stmt = conn.prepare_cached(
        "SELECT kind, live FROM artifact_count WHERE source_id = ?1 AND live > 0 ORDER BY kind",
    )?;
    let mut kinds = stmt
        .query_map([source_id], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))?
        .collect::<Result<Vec<(String, u64)>, _>>()?;
    kinds.sort_by_key(|(kind, _)| is_journal(kind));
    Ok(kinds)
}

/// Which of a source's own rows the index holds whole: those a search need
/// only read where the index found a term.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Covered {
    /// The artefacts, the journals aside.
    pub artifacts: bool,
    pub journals: bool,
    pub messengers: bool,
}

/// See [`Covered`]. A kind whose run is recorded and has no newer row
/// ([`up_to_date`]) was indexed whole, the journals or not: a row is one
/// document, so counting says which. Counting alone would not do: rows added
/// since can be as many as the journals.
pub fn covered(conn: &Connection, source_id: i64) -> Result<Covered, CaseError> {
    let held = counts(conn, Some(source_id))?;
    let (mut rows, mut journals) = (0, 0);
    for (kind, n) in artifact_kinds(conn, source_id)? {
        *(if is_journal(&kind) {
            &mut journals
        } else {
            &mut rows
        }) += n;
    }
    let [_, _, artifacts, messengers] = heads(conn, source_id)?;
    let run = up_to_date(conn, source_id, Kind::Artifact, artifacts)?;
    let whole = run && held.artifacts == rows + journals;
    Ok(Covered {
        artifacts: whole || (run && held.artifacts == rows),
        journals: whole,
        messengers: up_to_date(conn, source_id, Kind::Messenger, messengers)?
            && held.messengers == messenger_count(conn, source_id)?,
    })
}

/// The case's journal rows, and whether the index holds those of a source.
pub fn journals(conn: &Connection) -> Result<(u64, bool), CaseError> {
    let mut stmt = conn.prepare_cached(
        "SELECT c.source_id, c.kind, c.live FROM artifact_count c
         JOIN source s ON s.id = c.source_id AND s.deleted_on IS NULL WHERE c.live > 0",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })?;
    let (mut n, mut indexed) = (0, false);
    for row in rows {
        let (source, kind, live) = row?;
        if is_journal(&kind) {
            n += live as u64;
            indexed = indexed || covered(conn, source)?.journals;
        }
    }
    Ok((n, indexed))
}

const KINDS: [Kind; 4] = [Kind::File, Kind::Mail, Kind::Artifact, Kind::Messenger];

/// Whether an indexing run covered `kind` of `source_id` up to `head`, its
/// newest row ([`heads`]; none: there is nothing to cover).
fn up_to_date(
    conn: &Connection,
    source_id: i64,
    kind: Kind,
    head: Option<i64>,
) -> Result<bool, CaseError> {
    let Some(head) = head else { return Ok(true) };
    let through: Option<i64> = conn
        .query_row(
            "SELECT through FROM fulltext_run WHERE source_id = ?1 AND kind = ?2",
            params![source_id, kind.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(through.is_some_and(|t| t >= head))
}

/// Records that an indexing run covered `kind` of `source_id` through row
/// `through` (see [`heads`]).
pub fn record_run(
    conn: &Connection,
    source_id: i64,
    kind: Kind,
    through: i64,
) -> Result<(), CaseError> {
    conn.execute(
        "INSERT INTO fulltext_run (source_id, kind, through, indexed_on) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(source_id, kind) DO UPDATE SET through = ?3, indexed_on = ?4",
        params![source_id, kind.as_str(), through, crate::dates::now()],
    )?;
    Ok(())
}

/// A source the index lacks something of.
#[derive(Debug, Clone, PartialEq)]
pub struct Stale {
    pub source_id: i64,
    pub name: String,
    pub kinds: Vec<Kind>,
}

/// The sources (with a finished inventory) that have rows no indexing run
/// covered: files, mail messages, artefacts or instant messages added since, or never indexed.
/// Empty: the index is up to date.
pub fn stale(conn: &Connection) -> Result<Vec<Stale>, CaseError> {
    let mut sources = conn.prepare_cached(
        "SELECT s.id, s.display_name FROM volume_inventory v
         JOIN source s ON s.id = v.source_id AND s.deleted_on IS NULL
         WHERE v.finished_on IS NOT NULL ORDER BY s.id",
    )?;
    let sources: Vec<(i64, String)> = sources
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let mut out = Vec::new();
    for (source_id, name) in sources {
        let heads = heads(conn, source_id)?;
        let mut kinds = Vec::new();
        for (kind, head) in KINDS.into_iter().zip(heads) {
            if !up_to_date(conn, source_id, kind, head)? {
                kinds.push(kind);
            }
        }
        if !kinds.is_empty() {
            out.push(Stale {
                source_id,
                name,
                kinds,
            });
        }
    }
    Ok(out)
}

/// Purges the index of `source_ids` (a source reset).
pub fn purge_sources(conn: &Connection, source_ids: &[i64]) -> Result<(), CaseError> {
    if source_ids.is_empty() {
        return Ok(());
    }
    let marks = vec!["?"; source_ids.len()].join(",");
    conn.execute(
        &format!("DELETE FROM fulltext_run WHERE source_id IN ({marks})"),
        params_from_iter(source_ids),
    )?;
    conn.execute(
        &format!("DELETE FROM fulltext_no_text WHERE source_id IN ({marks})"),
        params_from_iter(source_ids),
    )?;
    if any_shared(conn)? {
        let mut stmt = conn.prepare(&format!(
            "SELECT id FROM fulltext_doc WHERE source_id IN ({marks})"
        ))?;
        let doomed: HashSet<i64> = stmt
            .query_map(params_from_iter(source_ids), |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        return remove_docs(conn, doomed);
    }
    conn.execute(
        &format!("DELETE FROM fulltext_doc WHERE source_id IN ({marks})"),
        params_from_iter(source_ids),
    )?;
    Ok(())
}

// ------------------------------------------------- what there is to index

/// The live messages of a mailbox file, `(offset, length)` by offset.
pub fn mailbox_messages(conn: &Connection, file_id: i64) -> Result<Vec<(u64, u64)>, CaseError> {
    let mut stmt = conn.prepare_cached(
        "SELECT offset, length FROM mail_message
         WHERE file_id = ?1 AND deleted_on IS NULL ORDER BY offset",
    )?;
    let rows = stmt.query_map([file_id], |r| {
        Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64))
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The offsets of the live messages of a mailbox file the Mail treatment found
/// encrypted with OpenPGP.
pub fn mailbox_encrypted(conn: &Connection, file_id: i64) -> Result<HashSet<u64>, CaseError> {
    let mut stmt = conn.prepare_cached(
        "SELECT offset FROM mail_message
         WHERE file_id = ?1 AND pgp = 'encrypted' AND deleted_on IS NULL",
    )?;
    let rows = stmt.query_map([file_id], |r| Ok(r.get::<_, i64>(0)? as u64))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The mailbox files of `source_id` that hold messages the Mail treatment read.
pub fn mailbox_files(conn: &Connection, source_id: i64) -> Result<HashSet<i64>, CaseError> {
    let mut stmt = conn.prepare_cached(&format!(
        "{} SELECT v FROM each WHERE EXISTS (
             SELECT 1 FROM mail_message INDEXED BY idx_mail_message_position
             WHERE file_id = v AND source_id = ?1 AND deleted_on IS NULL)",
        distinct("mail_message", "file_id")
    ))?;
    let rows = stmt.query_map([source_id], |r| r.get::<_, i64>(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// A Windows 10 Mail message's summary, for indexing it: the app keeps no
/// message file, the viewer's message is built from these and the body file.
#[derive(Debug, Clone)]
pub struct UnistoreRow {
    pub file_id: i64,
    pub offset: u64,
    pub subject: String,
    pub from_name: String,
    pub from_addr: String,
    pub to: String,
    pub cc: String,
    pub date: Option<String>,
    pub message_id: String,
}

/// The live Windows 10 Mail messages of `source_id` (those whose file is a
/// body file of the app's data, or its database).
pub fn unistore_messages(conn: &Connection, source_id: i64) -> Result<Vec<UnistoreRow>, CaseError> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT m.file_id, m.offset, COALESCE(m.subject, ''), COALESCE(m.from_name, ''),
                COALESCE(m.from_addr, ''), {}, {},
                m.date, COALESCE(m.message_id, '')
         FROM mail_message m JOIN file_ref f ON f.id = m.file_id
         WHERE m.source_id = ?1 AND m.deleted_on IS NULL
           AND (lower(f.path) LIKE '%/unistore/data/%1013.dat'
                OR lower(f.path) LIKE '%/unistoredb/store.vol')",
        super::mail::recipients_sql("to"),
        super::mail::recipients_sql("cc"),
    ))?;
    let rows = stmt.query_map([source_id], |r| {
        Ok(UnistoreRow {
            file_id: r.get(0)?,
            offset: r.get::<_, i64>(1)?.max(0) as u64,
            subject: r.get(2)?,
            from_name: r.get(3)?,
            from_addr: r.get(4)?,
            to: r.get(5)?,
            cc: r.get(6)?,
            date: r.get(7)?,
            message_id: r.get(8)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Characters of an artefact's values kept.
const MAX_ARTIFACT_CHARS: usize = 16 * 1024;

/// (`origin_path` stored only when not the origin file's own:
/// `windows_artifacts::origin_path_sql`.)
const ARTIFACT_COLUMNS: &str = "id, kind, COALESCE(user_name, ''), COALESCE(occurred, ''),
    COALESCE(title, ''), data, COALESCE(origin_file_id, 0),
    COALESCE(origin_path, (SELECT o.path FROM file_ref o WHERE o.id = windows_artifact.origin_file_id), ''),
    COALESCE(origin_locator, ''), source_id";

/// An artefact row (selected with `ARTIFACT_COLUMNS`) as a document.
fn artifact_doc_of(r: &rusqlite::Row) -> rusqlite::Result<NewDoc> {
    let (kind, user, occurred, title, data, file, path, locator, source_id): (
        String,
        String,
        String,
        String,
        String,
        i64,
        String,
        String,
        i64,
    ) = (
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
        r.get(9)?,
    );
    let mut body = String::new();
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&data) {
        json_text(&v, &mut body);
    }
    Ok(NewDoc {
        source_id,
        kind: Kind::Artifact,
        file_id: file,
        // The identity the tags use (`item_tags`).
        reference: format!("{kind}\u{1f}{locator}\u{1f}{occurred}\u{1f}{title}"),
        title,
        people: user,
        body,
        files: path,
        stored_text: None,
        seam: 0,
    })
}

/// The rows of one kind of artefact of `source_id` as documents, at most
/// `limit`, in the order of `idx_windows_artifact_origin` -- their origin file
/// (0: none), then their id -- after `after` (`(0, 0)` to start), and the last
/// one's place. `file`: only those of that file.
///
/// By kind, for the index: asked for a source's rows in the order of their
/// ids, SQLite read and sorted all of them for each chunk (2 minutes for
/// 2 000 rows of 139 million).
pub fn artifact_docs(
    conn: &Connection,
    source_id: i64,
    kind: &str,
    file: Option<i64>,
    after: (i64, i64),
    limit: usize,
) -> Result<(Vec<NewDoc>, (i64, i64)), CaseError> {
    let (mut docs, mut last) = (Vec::new(), after);
    // The rest of the file `after` is in, then the files past it: a single
    // comparison of the pair is one SQLite does not look up in the index.
    let steps = [
        ("= ?3 AND id > ?4", "id"),
        ("> ?3 AND ?4 IS NOT NULL", "COALESCE(origin_file_id, 0), id"),
    ];
    for (place, order) in &steps[..if file.is_some() { 1 } else { 2 }] {
        let left = limit - docs.len();
        if left == 0 {
            break;
        }
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT {ARTIFACT_COLUMNS} FROM windows_artifact INDEXED BY idx_windows_artifact_origin
             WHERE source_id = ?1 AND kind = ?2 AND deleted_on IS NULL
               AND COALESCE(origin_file_id, 0) {place} ORDER BY {order} LIMIT ?5"
        ))?;
        let mut rows = stmt.query(params![
            source_id,
            kind,
            file.unwrap_or(after.0),
            after.1,
            left as i64
        ])?;
        while let Some(r) = rows.next()? {
            let doc = artifact_doc_of(r)?;
            last = (doc.file_id, r.get(0)?);
            docs.push(doc);
        }
    }
    Ok((docs, last))
}

/// Artefact row `id` as a document, as `artifact_docs` gives it.
pub fn artifact_doc(conn: &Connection, id: i64) -> Result<Option<NewDoc>, CaseError> {
    use rusqlite::OptionalExtension;
    Ok(conn
        .query_row(
            &format!("SELECT {ARTIFACT_COLUMNS} FROM windows_artifact WHERE id = ?1"),
            [id],
            artifact_doc_of,
        )
        .optional()?)
}

/// Instant messages with words to index: a text, a caption, a contact card or
/// an attachment's name (a bare picture or a system line has none).
const MESSENGER_COLUMNS: &str = "m.id, a.source_id, a.file_id, m.row_id, COALESCE(c.name, c.key),
    CASE WHEN m.from_me = 1 THEN COALESCE(a.name, a.identifier, '')
         ELSE TRIM(COALESCE(m.sender_name, '') || ' ' || COALESCE(m.sender, '')) END,
    COALESCE(m.body, ''), TRIM(COALESCE(m.att_title, '') || ' ' || COALESCE(m.att_contact, '')),
    COALESCE(m.att_path, ''), COALESCE(m.quote, ''), COALESCE(m.reactions, ''),
    COALESCE(m.edits, '')";

const MESSENGER_FILTER: &str = "m.deleted_on IS NULL AND c.deleted_on IS NULL
    AND a.deleted_on IS NULL AND a.file_id IS NOT NULL
    AND (COALESCE(m.body, '') <> '' OR COALESCE(m.att_title, '') <> ''
         OR COALESCE(m.att_contact, '') <> '' OR COALESCE(m.att_path, '') <> '')";

/// `CROSS JOIN`: by the messages' ids, a page reads no more than itself.
const MESSENGER_FROM: &str = "FROM messenger_message m
    CROSS JOIN messenger_chat c ON c.id = m.chat_id
    CROSS JOIN messenger_account a ON a.id = c.account_id";

/// An instant message (selected with `MESSENGER_COLUMNS`) as a document: the
/// conversation is its title, the sender its people, the words its body (then
/// the line it quotes, who reacted and what it said before it was edited), the attachment's caption and file name
/// its files.
fn messenger_doc_of(r: &rusqlite::Row) -> rusqlite::Result<NewDoc> {
    let caption: String = r.get(7)?;
    let path: String = r.get(8)?;
    let name = path.rsplit(['/', '\\']).next().unwrap_or_default();
    let mut body = Vec::new();
    for i in [6, 9, 10, 11] {
        let part: String = r.get(i)?;
        if !part.is_empty() {
            body.push(part);
        }
    }
    Ok(NewDoc {
        source_id: r.get(1)?,
        kind: Kind::Messenger,
        file_id: r.get(2)?,
        // The identity the tags use (`item_tags`).
        reference: r.get::<_, i64>(3)?.to_string(),
        title: r.get(4)?,
        people: r.get(5)?,
        body: body.join("\n"),
        files: [caption.as_str(), name]
            .iter()
            .filter(|p| !p.is_empty())
            .copied()
            .collect::<Vec<_>>()
            .join(" "),
        stored_text: None,
        seam: 0,
    })
}

/// The live instant messages of `source_id` with words, after `after_id` (at
/// most `limit`), as documents, and the last message's id (`after_id` if
/// there were none).
pub fn messenger_docs(
    conn: &Connection,
    source_id: i64,
    after_id: i64,
    limit: usize,
) -> Result<(Vec<NewDoc>, i64), CaseError> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {MESSENGER_COLUMNS} {MESSENGER_FROM}
         WHERE a.source_id = ?1 AND m.id > ?2 AND {MESSENGER_FILTER} ORDER BY m.id LIMIT ?3"
    ))?;
    let mut rows = stmt.query(params![source_id, after_id, limit as i64])?;
    let (mut docs, mut last) = (Vec::new(), after_id);
    while let Some(r) = rows.next()? {
        last = r.get(0)?;
        docs.push(messenger_doc_of(r)?);
    }
    Ok((docs, last))
}

/// How many documents [`messenger_docs`] gives of `source_id`.
pub fn messenger_count(conn: &Connection, source_id: i64) -> Result<u64, CaseError> {
    let n: i64 = conn
        .prepare_cached(&format!(
            "SELECT COUNT(*) {MESSENGER_FROM} WHERE a.source_id = ?1 AND {MESSENGER_FILTER}"
        ))?
        .query_row([source_id], |r| r.get(0))?;
    Ok(n as u64)
}

/// Instant message `id` as a document, as `messenger_docs` gives it.
pub fn messenger_doc(conn: &Connection, id: i64) -> Result<Option<NewDoc>, CaseError> {
    Ok(conn
        .query_row(
            &format!("SELECT {MESSENGER_COLUMNS} {MESSENGER_FROM} WHERE m.id = ?1"),
            [id],
            messenger_doc_of,
        )
        .optional()?)
}

/// The text a search reads of `doc`: its title, the people, its text and
/// (a message's attachments, an artefact's file) the names it carries -- the
/// parts the index has, a file's path aside. One line each.
pub fn searchable_text(doc: &NewDoc) -> String {
    let mut text = String::with_capacity(doc.title.len() + doc.body.len() + 64);
    let files = if doc.kind == Kind::File {
        ""
    } else {
        doc.files.as_str()
    };
    for part in [
        doc.title.as_str(),
        doc.people.as_str(),
        doc.body.as_str(),
        files,
    ] {
        if !part.is_empty() {
            text.push_str(part);
            text.push('\n');
        }
    }
    text
}

/// The text kept in the index for file `file_id`'s document `reference`
/// (what OCR read), the file being of source `source_id` (what finds the row
/// through `idx_fulltext_doc_source`).
pub fn stored_text_of(
    conn: &Connection,
    source_id: i64,
    file_id: i64,
    reference: &str,
) -> Result<Option<String>, CaseError> {
    use rusqlite::OptionalExtension;
    Ok(conn
        .query_row(
            "SELECT text FROM fulltext_doc
             WHERE source_id = ?1 AND kind = 'file' AND file_id = ?2 AND ref = ?3
               AND text IS NOT NULL",
            params![source_id, file_id, reference],
            |r| r.get(0),
        )
        .optional()?)
}

/// The strings and numbers of `v`, one per line, up to [`MAX_ARTIFACT_CHARS`]: the long ones last, they never push a
/// short one out.
fn json_text(v: &serde_json::Value, out: &mut String) {
    use serde_json::Value as Json;
    fn leaves<'a>(v: &'a Json, out: &mut Vec<std::borrow::Cow<'a, str>>) {
        match v {
            Json::String(s) if !s.is_empty() => out.push(s.into()),
            Json::Number(n) => out.push(n.to_string().into()),
            Json::Array(a) => a.iter().for_each(|x| leaves(x, out)),
            Json::Object(o) => o.values().for_each(|x| leaves(x, out)),
            _ => {}
        }
    }
    let mut texts = Vec::new();
    leaves(v, &mut texts);
    texts.sort_by_key(|text| text.len() > 1024);
    for text in texts {
        if out.len() >= MAX_ARTIFACT_CHARS {
            return;
        }
        out.push_str(&text);
        out.push('\n');
    }
}

// ---------------------------------------------------------------- search

/// A search.
#[derive(Debug, Clone, Default)]
pub struct Query {
    /// What the user typed (see [`parse`]).
    pub text: String,
    /// Kinds to search; empty: all.
    pub kinds: Vec<Kind>,
    pub source_id: Option<i64>,
    pub offset: usize,
    pub limit: usize,
}

/// A result.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub doc_id: i64,
    pub kind: Kind,
    pub source_id: i64,
    pub file_id: i64,
    pub reference: String,
    pub title: String,
}

/// A part of a document a term can be narrowed to (`title:`, ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Column {
    Title = 0,
    People = 1,
    Body = 2,
    Files = 3,
}

/// What the user typed, read ([`parse`]).
#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    /// Words found together (a phrase when several), in `column` or any part;
    /// `prefix`: the last one is the start of a word.
    Term {
        column: Option<Column>,
        text: String,
        prefix: bool,
    },
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    AndNot(Box<Expr>, Box<Expr>),
}

/// What the user typed, read: words are ANDed, `"a phrase"` stays a phrase,
/// `OR` joins, `-word` excludes, `word*` is a prefix, and `title:`,
/// `people:`, `body:`, `files:` narrow a term to a part of the document.
/// Whatever else (punctuation) is no word, so nothing typed is an error.
/// `None`: nothing to look for.
pub fn parse(input: &str) -> Option<Expr> {
    enum Tok {
        Term(Expr, bool),
        Or,
    }
    let mut toks: Vec<Tok> = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        let mut negate = false;
        if c == '-' {
            negate = true;
            chars.next();
        }
        let mut column = None;
        // A `column:` prefix, when what comes before the colon is a column.
        let rest: String = chars.clone().collect();
        if let Some((head, _)) = rest.split_once(':') {
            column = match head {
                "title" => Some(Column::Title),
                "people" => Some(Column::People),
                "body" => Some(Column::Body),
                "files" => Some(Column::Files),
                _ => None,
            };
            if column.is_some() {
                for _ in 0..head.chars().count() + 1 {
                    chars.next();
                }
            }
        }
        let phrase = chars.peek() == Some(&'"');
        let mut word = String::new();
        if phrase {
            chars.next();
            for c in chars.by_ref() {
                if c == '"' {
                    break;
                }
                word.push(c);
            }
        } else {
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() {
                    break;
                }
                word.push(c);
                chars.next();
            }
        }
        if !phrase && !negate && column.is_none() && word == "OR" {
            toks.push(Tok::Or);
            continue;
        }
        let prefix = !phrase && word.ends_with('*');
        let text: String = word
            .trim_end_matches('*')
            .chars()
            .filter(|c| *c != '"')
            .collect();
        // A word with nothing but punctuation has no word to find.
        if !text.chars().any(char::is_alphanumeric) {
            continue;
        }
        toks.push(Tok::Term(
            Expr::Term {
                column,
                text,
                prefix,
            },
            negate,
        ));
    }
    // `a OR b`: the terms around an OR; the rest are ANDed; an exclusion
    // rides on what comes before it.
    let mut out: Option<Expr> = None;
    let mut pending_or = false;
    for t in toks {
        match t {
            Tok::Or => pending_or = true,
            Tok::Term(term, negate) => {
                out = Some(match out {
                    None => term,
                    Some(prev) if negate => Expr::AndNot(Box::new(prev), Box::new(term)),
                    Some(prev) if pending_or => Expr::Or(Box::new(prev), Box::new(term)),
                    Some(prev) => Expr::And(Box::new(prev), Box::new(term)),
                });
                pending_or = false;
            }
        }
    }
    out
}

/// The words of the case open on `conn` ([`register`]).
fn words(conn: &Connection) -> Result<std::sync::Arc<words::Words>, CaseError> {
    let path = conn.path().unwrap_or_default().to_string();
    open_words()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&path)
        .cloned()
        .ok_or_else(|| {
            CaseError::Io(std::io::Error::other(
                "content index: no index open for this case",
            ))
        })
}

type OpenWords = std::sync::Mutex<HashMap<String, std::sync::Arc<words::Words>>>;

/// The words of each open case, by its file as its connection names it: the
/// index's functions take the case's connection, like the rest of `case::*`.
fn open_words() -> &'static OpenWords {
    static OPEN: std::sync::OnceLock<OpenWords> = std::sync::OnceLock::new();
    OPEN.get_or_init(Default::default)
}

/// Opens the words of the case open on `conn` (`<case>.words`), checks them
/// against the case ([`recover`]) and makes them the case's. Their handle,
/// for [`unregister`].
pub(crate) fn register(
    conn: &Connection,
    case_file: &Path,
) -> Result<std::sync::Arc<words::Words>, CaseError> {
    let words = std::sync::Arc::new(words::Words::open(&words::folder_of(case_file))?);
    recover(conn, &words)?;
    let path = conn.path().unwrap_or_default().to_string();
    open_words()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(path, words.clone());
    Ok(words)
}

/// The case on `conn` is closed: its words are no longer its.
pub(crate) fn unregister(conn: &Connection, words: &std::sync::Arc<words::Words>) {
    let path = conn.path().unwrap_or_default().to_string();
    let mut open = open_words()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if open
        .get(&path)
        .is_some_and(|w| std::sync::Arc::ptr_eq(w, words))
    {
        open.remove(&path);
    }
}

/// The case's index generation (`case_field` `fulltext_gen`): which commit
/// of the words goes with the case as saved.
fn generation(conn: &Connection) -> Result<u64, CaseError> {
    Ok(conn
        .query_row(
            "SELECT value FROM case_field WHERE name = 'fulltext_gen'",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .and_then(|v| v.parse().ok())
        .unwrap_or(0))
}

fn set_generation(conn: &Connection, generation: u64) -> Result<(), CaseError> {
    conn.execute(
        "INSERT OR REPLACE INTO case_field (name, value) VALUES ('fulltext_gen', ?1)",
        [generation.to_string()],
    )?;
    Ok(())
}

/// The words and the case as saved disagree (the application stopped between
/// the two commits of a save, the words' folder lost or damaged): each
/// document of the case whose words are not there is removed, so the next
/// "Indexer le contenu" reads its file again. Run as the case opens.
fn recover(conn: &Connection, words: &words::Words) -> Result<(), CaseError> {
    let saved = generation(conn)?;
    if words.generation()? == saved {
        return Ok(());
    }
    let mut lost = Vec::new();
    {
        let mut stmt = conn.prepare("SELECT id FROM fulltext_doc WHERE words_of IS NULL")?;
        let ids = stmt.query_map([], |r| r.get::<_, i64>(0))?;
        for id in ids {
            let id = id?;
            if !words.has(id)? {
                lost.push(id);
            }
        }
    }
    if !lost.is_empty() {
        tracing::warn!(
            documents = lost.len(),
            "content index: documents without their words, to index again"
        );
        let mut drop = conn.prepare("DELETE FROM fulltext_doc WHERE id = ?1 OR words_of = ?1")?;
        for id in &lost {
            drop.execute([id])?;
        }
        // Whatever covered them is to be done again.
        conn.execute("DELETE FROM fulltext_run", [])?;
    }
    set_generation(conn, words.generation()?)
}

/// Before the case commits (`Case::save`, `Case::close`): the words of the
/// documents it removed go, and the words are committed as the case's next
/// generation, just before the case itself. Nothing removed nor written: no
/// commit.
pub(crate) fn commit_with_case(conn: &Connection, words: &words::Words) -> Result<(), CaseError> {
    let gone: Vec<i64> = {
        let mut stmt = conn.prepare("SELECT id FROM fulltext_gone")?;
        let ids = stmt.query_map([], |r| r.get(0))?;
        ids.collect::<Result<_, _>>()?
    };
    if gone.is_empty() && !words.pending() {
        return Ok(());
    }
    conn.execute_batch("SAVEPOINT fulltext_commit")?;
    let committed = (|| {
        let next = generation(conn)? + 1;
        conn.execute("DELETE FROM fulltext_gone", [])?;
        set_generation(conn, next)?;
        words.delete(&gone)?;
        words.commit(next)
    })();
    match committed {
        Ok(()) => conn.execute_batch("RELEASE fulltext_commit")?,
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK TO fulltext_commit; RELEASE fulltext_commit");
            return Err(e);
        }
    }
    Ok(())
}

/// Results counted at most (a very common word matches everything).
pub const COUNT_CAP: usize = 100_000;

/// Holders a step of [`documents_of`] looks up.
const HOLDERS: usize = if cfg!(test) { 2 } else { 1_000 };

/// The documents whose words `holders` are: each holder still in the case,
/// and the copies sharing its words ([`add_same`]), in the holders' order --
/// `(id, kind, source, file, ref, title)` passing `keep`.
fn documents_of(
    case: Parts,
    holders: &[i64],
    mut keep: impl FnMut(&Hit) -> bool,
    cap: usize,
) -> Result<Vec<Hit>, CaseError> {
    let shared = once(case, any_shared)?;
    let hit = |r: &rusqlite::Row| -> rusqlite::Result<Hit> {
        Ok(Hit {
            doc_id: r.get(0)?,
            kind: Kind::parse(&r.get::<_, String>(1)?).unwrap_or(Kind::File),
            source_id: r.get(2)?,
            file_id: r.get(3)?,
            reference: r.get(4)?,
            title: r.get(5)?,
        })
    };
    let mut out = Vec::new();
    let mut chunks = holders.chunks(HOLDERS);
    steps(case, |conn| {
        let mut own = conn.prepare_cached(
            "SELECT id, kind, source_id, file_id, ref, title FROM fulltext_doc
             WHERE id = ?1 AND words_of IS NULL",
        )?;
        let mut copies = conn.prepare_cached(
            "SELECT id, kind, source_id, file_id, ref, title FROM fulltext_doc
             WHERE words_of = ?1 ORDER BY id",
        )?;
        for &id in chunks.next().unwrap_or_default() {
            // A document removed since (its words go when the case is saved).
            let Some(h) = own.query_row([id], hit).optional()? else {
                continue;
            };
            if keep(&h) {
                out.push(h);
            }
            if shared {
                for c in copies.query_map([id], hit)? {
                    let c = c?;
                    if keep(&c) {
                        out.push(c);
                    }
                }
            }
        }
        Ok(chunks.len() > 0 && out.len() < cap)
    })?;
    out.truncate(cap);
    Ok(out)
}

/// Runs a search: the page of results, best first, and how many there are
/// (up to [`COUNT_CAP`]).
pub fn search(conn: &Connection, q: &Query) -> Result<(Vec<Hit>, usize), CaseError> {
    let Some(expr) = parse(&q.text) else {
        return Ok((Vec::new(), 0));
    };
    let words = words(conn)?;
    words.refresh()?;
    let holders: Vec<i64> = words
        .best(&expr, COUNT_CAP)?
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    let found = documents_of(
        &in_hand(conn),
        &holders,
        |h| {
            q.source_id.is_none_or(|s| h.source_id == s)
                && (q.kinds.is_empty() || q.kinds.contains(&h.kind))
        },
        COUNT_CAP,
    )?;
    let total = found.len();
    let page = found
        .into_iter()
        .skip(q.offset)
        .take(q.limit.clamp(1, 1_000))
        .collect();
    Ok((page, total))
}

/// What of a source holds a search's words ([`matching`]).
#[derive(Debug, Clone, Default)]
pub struct Matching {
    /// Its files and mail messages: `(kind, file, ref)`.
    pub docs: Vec<(Kind, i64, String)>,
    /// Where its artefacts are: `(kind of artefact, origin file)` -- never
    /// one by one, a common word being in millions of them.
    pub artifacts: HashSet<(String, i64)>,
    /// Whether an instant message holds them.
    pub messengers: bool,
}

/// What of `source_id` has words matching `query` (what the user typed,
/// [`parse`]): what an advanced search reads, of what was indexed.
// ponytail: every match's row is looked up -- slow for a word every journal
// row holds, when the journals were indexed; the kind in the words' index then.
pub fn matching(case: Parts, source_id: i64, query: &str) -> Result<Matching, CaseError> {
    let mut out = Matching::default();
    let Some(expr) = parse(query) else {
        return Ok(out);
    };
    let words = once(case, words)?;
    words.refresh()?;
    let holders = words.all(&expr)?;
    let keep = |h: &Hit| {
        if h.source_id != source_id {
            return false;
        }
        match h.kind {
            Kind::File | Kind::Mail => return true,
            Kind::Messenger => out.messengers = true,
            Kind::Artifact => {
                let kind = h.reference.split('\u{1f}').next().unwrap_or_default();
                out.artifacts.insert((kind.to_string(), h.file_id));
            }
        }
        false
    };
    let docs = documents_of(case, &holders, keep, usize::MAX)?;
    out.docs = docs
        .into_iter()
        .map(|h| (h.kind, h.file_id, h.reference))
        .collect();
    Ok(out)
}

/// The mail messages whose indexed words match `query` (what the user
/// typed), as `(file, offset)` -- how the Mail list is told a message's body
/// holds a search. Empty when the content was not indexed.
pub fn mail_matches(case: Parts, query: &str) -> Result<HashSet<(i64, i64)>, CaseError> {
    let Some(expr) = parse(query) else {
        return Ok(HashSet::new());
    };
    let words = once(case, words)?;
    words.refresh()?;
    let holders = words.all(&expr)?;
    let mut out = HashSet::new();
    for h in documents_of(case, &holders, |h| h.kind == Kind::Mail, usize::MAX)? {
        if let Ok(offset) = h.reference.parse::<i64>() {
            out.insert((h.file_id, offset));
        }
    }
    Ok(out)
}

/// A text kept in the index: `(ref, title, text)`.
pub type StoredText = (String, String, String);

/// The texts kept in the index for `source_id`'s files (what OCR read), by
/// file.
pub fn stored_texts(
    case: Parts,
    source_id: i64,
) -> Result<HashMap<i64, Vec<StoredText>>, CaseError> {
    let mut out: HashMap<i64, Vec<StoredText>> = HashMap::new();
    by_file(
        case,
        "SELECT file_id, ref, title, text FROM fulltext_doc INDEXED BY idx_fulltext_doc_source
         WHERE file_id BETWEEN ?1 AND ?2 AND source_id = ?3 AND kind = 'file'
           AND text IS NOT NULL",
        &[&source_id],
        |r| {
            let text = (r.get(1)?, r.get(2)?, r.get(3)?);
            out.entry(r.get(0)?).or_default().push(text);
            Ok(())
        },
    )?;
    Ok(out)
}

/// The text kept with a document (an OCR text), if it has one.
pub fn stored_text(conn: &Connection, doc_id: i64) -> Result<Option<String>, CaseError> {
    use rusqlite::OptionalExtension;
    Ok(conn
        .query_row(
            "SELECT text FROM fulltext_doc WHERE id = ?1",
            [doc_id],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten())
}

// ------------------------------------------------- a result, in the case's terms

/// A [`Hit`] resolved to the row it stands for now -- the file, the mail
/// message, the artefact -- with what a list shows of it. A document whose row
/// is gone (a new Mail run replaced the messages and the index was not
/// refreshed) has no `Found`.
#[derive(Debug, Clone, PartialEq)]
pub struct Found {
    pub hit: Hit,
    /// The row's id: `file_ref`, `mail_message`, `windows_artifact` or
    /// `messenger_message`.
    pub id: i64,
    pub source_display_name: String,
    pub name: String,
    pub detail: String,
    pub size_bytes: Option<i64>,
    pub when: Option<String>,
    pub address: Option<String>,
    pub artifact_kind: Option<String>,
    pub folder_id: Option<i64>,
}

/// `hits` resolved, in order, the ones with no row left dropped. Each kind
/// through a statement compiled once: 100 000 file items resolve in 0.16 s
/// (measured 2026-10-12; compiled at each call, seconds).
pub fn resolve(conn: &Connection, hits: Vec<Hit>) -> Result<Vec<Found>, CaseError> {
    let mut out = Vec::with_capacity(hits.len());
    for hit in hits {
        let found = match hit.kind {
            Kind::File => resolve_file(conn, &hit)?,
            Kind::Mail => resolve_message(conn, &hit)?,
            Kind::Artifact => resolve_artifact(conn, &hit)?,
            Kind::Messenger => resolve_messenger(conn, &hit)?,
        };
        out.extend(found);
    }
    Ok(out)
}

fn resolve_file(conn: &Connection, hit: &Hit) -> Result<Option<Found>, CaseError> {
    use rusqlite::OptionalExtension;
    Ok(conn
        .prepare_cached(
            "SELECT f.id, f.path, f.address, f.size_bytes, s.display_name
             FROM file_ref f JOIN source s ON s.id = f.source_id WHERE f.id = ?1",
        )?
        .query_row([hit.file_id], |r| {
            let path: String = r.get(1)?;
            Ok(Found {
                hit: hit.clone(),
                id: r.get(0)?,
                source_display_name: r.get(4)?,
                name: path.clone(),
                detail: path,
                size_bytes: r.get(3)?,
                when: None,
                address: r.get(2)?,
                artifact_kind: None,
                folder_id: None,
            })
        })
        .optional()?)
}

/// The live message at a mail item's (mailbox file, offset).
fn resolve_message(conn: &Connection, hit: &Hit) -> Result<Option<Found>, CaseError> {
    use rusqlite::OptionalExtension;
    Ok(conn
        .prepare_cached(
            "SELECT m.id, source.display_name, m.folder_id, f.path,
                    COALESCE(a.name, a.server_dir), COALESCE(m.subject_clear, m.subject, ''), m.date
             FROM mail_message m
             JOIN mail_folder f ON f.id = m.folder_id
             JOIN mail_account a ON a.id = f.account_id
             JOIN source ON source.id = m.source_id
             WHERE m.file_id = ?1 AND m.offset = ?2 AND m.deleted_on IS NULL
             LIMIT 1",
        )?
        .query_row(
            params![hit.file_id, hit.reference.parse::<i64>().unwrap_or(-1)],
            |r| {
                Ok(Found {
                    hit: hit.clone(),
                    id: r.get(0)?,
                    source_display_name: r.get(1)?,
                    name: r.get(5)?,
                    detail: format!("{} › {}", r.get::<_, String>(4)?, r.get::<_, String>(3)?),
                    size_bytes: None,
                    when: r.get(6)?,
                    address: None,
                    artifact_kind: None,
                    folder_id: Some(r.get(2)?),
                })
            },
        )
        .optional()?)
}

/// The live instant message at a messenger item's (account store, row).
fn resolve_messenger(conn: &Connection, hit: &Hit) -> Result<Option<Found>, CaseError> {
    Ok(conn
        .prepare_cached(
            "SELECT m.id, source.display_name, c.id, a.app, COALESCE(c.name, c.key),
                    CASE WHEN m.from_me = 1 THEN NULL ELSE COALESCE(m.sender_name, m.sender) END,
                    COALESCE(m.body, m.att_title, m.kind), m.sent
             FROM messenger_message m
             JOIN messenger_chat c ON c.id = m.chat_id AND c.deleted_on IS NULL
             JOIN messenger_account a ON a.id = c.account_id AND a.deleted_on IS NULL
             JOIN source ON source.id = a.source_id
             WHERE a.file_id = ?1 AND m.row_id = ?2 AND m.deleted_on IS NULL
             LIMIT 1",
        )?
        .query_row(
            params![hit.file_id, hit.reference.parse::<i64>().unwrap_or(-1)],
            |r| {
                let (app, chat): (String, String) = (r.get(3)?, r.get(4)?);
                let sender: Option<String> = r.get(5)?;
                Ok(Found {
                    hit: hit.clone(),
                    id: r.get(0)?,
                    source_display_name: r.get(1)?,
                    name: r.get(6)?,
                    detail: match sender {
                        Some(sender) => format!("{app} › {chat} — {sender}"),
                        None => format!("{app} › {chat}"),
                    },
                    size_bytes: None,
                    when: r.get(7)?,
                    address: None,
                    artifact_kind: None,
                    folder_id: Some(r.get(2)?),
                })
            },
        )
        .optional()?)
}

/// The live artefact row an artefact item stands for, by its identity.
fn resolve_artifact(conn: &Connection, hit: &Hit) -> Result<Option<Found>, CaseError> {
    use rusqlite::OptionalExtension;
    let mut parts = hit.reference.split('\u{1f}');
    let (kind, locator, occurred, title) = (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    );
    // By its date when it has one: by its file, every row of a database that
    // holds hundreds of thousands is read (2.7 s for one of an iPhone's health
    // records; under a millisecond by date).
    let (index, dated) = if occurred.is_empty() {
        (
            "idx_windows_artifact_origin",
            "COALESCE(a.occurred, '') = ?5",
        )
    } else {
        ("idx_windows_artifact_live", "a.occurred = ?5")
    };
    Ok(conn
        .prepare_cached(&format!(
            "SELECT a.id, source.display_name, a.kind, COALESCE(a.title, ''),
                    COALESCE(a.origin_path, (SELECT o.path FROM file_ref o WHERE o.id = a.origin_file_id), ''),
                    a.occurred
             FROM windows_artifact a INDEXED BY {index} JOIN source ON source.id = a.source_id
             WHERE a.source_id = ?1 AND a.kind = ?2
               AND COALESCE(a.origin_file_id, 0) = ?3
               AND COALESCE(a.origin_locator, '') = ?4
               AND {dated} AND COALESCE(a.title, '') = ?6
               AND a.deleted_on IS NULL LIMIT 1"
        ))?
        .query_row(
            params![hit.source_id, kind, hit.file_id, locator, occurred, title],
            |r| {
                let title: String = r.get(3)?;
                let kind: String = r.get(2)?;
                Ok(Found {
                    hit: hit.clone(),
                    id: r.get(0)?,
                    source_display_name: r.get(1)?,
                    name: if title.is_empty() {
                        kind.clone()
                    } else {
                        title
                    },
                    detail: r.get(4)?,
                    size_bytes: None,
                    when: r.get(5)?,
                    address: None,
                    artifact_kind: Some(kind),
                    folder_id: None,
                })
            },
        )
        .optional()?)
}

pub mod words;

#[cfg(test)]
mod tests;
