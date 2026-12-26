use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use forensics_core::case::fulltext::{self, Hit, Kind, NewDoc};
use forensics_core::case::text_search::{self, MatchRow, NewHit};
use forensics_core::mail::message;
use forensics_core::search::text::{fts_query, Prepared, TextTerm};
use forensics_core::viewer::ViewerRegistry;

use super::case_rows::{row_phase, walk, RowSet};
use super::indexing::{ContentIndexing, IndexOutcome, MAX_FILE_CHARS, MAX_MESSAGE_READ};
use super::*;

// --- Recherche avancée ---------------------------------------------------------

/// "Recherche avancée": each term looked for on its own in the text of the
/// case's files, mail messages and artefacts -- the text "Indexer le contenu"
/// reads, read again the same way (`ContentIndexing`'s extraction), plus what
/// OCR read, kept in the index. Every match is counted, the first ones kept
/// with the text around them (`case::text_search`). **The index only spares
/// reading**: a file it holds is read only when it found one of the terms
/// there; a file it does not hold is always read -- so a search finds the
/// same with or without it, and a partial index loses nothing. A regular
/// expression (`re:`) can't be asked of the index: everything is read.
pub(super) struct TextSearch {
    extract: ContentIndexing,
    terms: Vec<TextTerm>,
    files: bool,
    mail: bool,
    artifacts: bool,
    /// The file systems' journals among them (`artifacts::JOURNAL_KINDS`).
    journals: bool,
    /// The instant messages.
    messages: bool,
    use_index: bool,
    /// The search and its terms' ids, created with the first source.
    search: Mutex<Option<(i64, Vec<i64>)>>,
    sources: Mutex<Vec<String>>,
    /// Files of the run's sources that the index says hold none of the
    /// terms.
    skip: Mutex<HashSet<i64>>,
    /// Where the index found the terms in each source's artefacts and
    /// messages, and which of them it holds whole; none: all are read.
    rows: Mutex<HashMap<i64, (fulltext::Covered, fulltext::Matching)>>,
    /// What OCR read of the run's sources' files (kept in the index): by file.
    ocr: Mutex<HashMap<i64, Vec<fulltext::StoredText>>>,
    /// Results stored so far: an item a term was found in is one (the
    /// progress window's figure, every term together).
    hits: std::sync::atomic::AtomicU64,
}

/// Matches kept with their context per item and term; all are counted.
const KEPT: usize = 50;
/// Characters of context on each side of a match.
pub(crate) const WIDTH: usize = 60;

/// An item one or more terms were found in.
pub(super) struct FoundDoc {
    kind: Kind,
    file_id: i64,
    reference: String,
    title: String,
    /// `(term index, matches, the first ones with their context)`.
    terms: Vec<(usize, u64, Vec<MatchRow>)>,
}

/// What a document's terms matched, as its pieces come (a long text file's
/// come in pieces: one item for the file): every match counted, the first
/// `keep` kept with their context, at their position in the whole text. A
/// piece's start that repeats the one before (`NewDoc::seam`) is read for
/// what reaches past it only; the file's name is read with its first piece.
pub(crate) struct Matches<'a> {
    terms: &'a [TextTerm],
    keep: usize,
    /// Characters of the text before the next piece's own.
    base: usize,
    found: Vec<(u64, Vec<MatchRow>)>,
}

impl<'a> Matches<'a> {
    pub(crate) fn new(terms: &'a [TextTerm], keep: usize) -> Self {
        Matches {
            terms,
            keep,
            base: 0,
            found: vec![(0, Vec::new()); terms.len()],
        }
    }

    pub(crate) fn feed(&mut self, doc: &NewDoc) {
        let (text, skip) = if doc.seam == 0 {
            (fulltext::searchable_text(doc), 0)
        } else {
            (format!("{}\n", doc.body), doc.seam)
        };
        let prepared = Prepared::new(text);
        let base = self.base;
        for (term, (count, kept)) in self.terms.iter().zip(&mut self.found) {
            let (n, at) = prepared.find_after(term, self.keep - kept.len(), skip);
            *count += n;
            kept.extend(at.into_iter().map(|m| {
                let (before, matched, after) = prepared.context(&m, WIDTH);
                MatchRow {
                    position: (base + m.start - skip) as u64,
                    before,
                    matched,
                    after,
                }
            }));
        }
        self.base += prepared.char_len().saturating_sub(skip);
    }

    /// The matches of the first term, kept.
    pub(crate) fn into_first(self) -> Vec<MatchRow> {
        self.found
            .into_iter()
            .next()
            .map(|(_, k)| k)
            .unwrap_or_default()
    }

    fn into_found(
        self,
        kind: Kind,
        file_id: i64,
        reference: String,
        title: String,
    ) -> Option<FoundDoc> {
        let terms: Vec<(usize, u64, Vec<MatchRow>)> = self
            .found
            .into_iter()
            .enumerate()
            .filter(|(_, (count, _))| *count > 0)
            .map(|(i, (count, kept))| (i, count, kept))
            .collect();
        (!terms.is_empty()).then_some(FoundDoc {
            kind,
            file_id,
            reference,
            title,
            terms,
        })
    }
}

impl TextSearch {
    pub(super) fn new(
        terms: Vec<TextTerm>,
        files: bool,
        mail: bool,
        artifacts: bool,
        use_index: bool,
    ) -> Self {
        TextSearch {
            // OpenPGP messages are read decrypted, like the index holds them.
            extract: ContentIndexing::new(files, mail, false, None).decrypting(true),
            terms,
            files,
            mail,
            artifacts,
            journals: false,
            messages: false,
            use_index,
            rows: Mutex::default(),
            search: Mutex::default(),
            sources: Mutex::default(),
            skip: Mutex::default(),
            ocr: Mutex::default(),
            hits: Default::default(),
        }
    }

    /// The instant messages too, and the journals with the artefacts.
    pub(super) fn with_rows(mut self, messages: bool, journals: bool) -> Self {
        self.messages = messages;
        self.journals = journals;
        self
    }

    fn kinds(&self) -> String {
        [
            (self.files, "file"),
            (self.mail, "mail"),
            (self.artifacts, "artifact"),
            (self.messages, "messenger"),
        ]
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, k)| *k)
        .collect::<Vec<_>>()
        .join(",")
    }

    /// The terms found in `doc`, if any (`fulltext::searchable_text`).
    fn find(&self, doc: &NewDoc) -> Option<FoundDoc> {
        let mut found = Matches::new(&self.terms, KEPT);
        found.feed(doc);
        found.into_found(
            doc.kind,
            doc.file_id,
            doc.reference.clone(),
            doc.title.clone(),
        )
    }

    /// What `outcome` found: a mailbox's messages, each its own item; a
    /// file's pieces fed to `pieces` (the file is one item, `title` its name).
    fn sort(
        &self,
        outcome: IndexOutcome,
        pieces: &mut Matches,
        title: &mut Option<String>,
    ) -> Vec<FoundDoc> {
        match outcome {
            IndexOutcome::Docs(docs, Kind::File, _) => {
                for d in &docs {
                    pieces.feed(d);
                    title.get_or_insert_with(|| d.title.clone());
                }
                Vec::new()
            }
            IndexOutcome::Docs(docs, ..) => docs.iter().filter_map(|d| self.find(d)).collect(),
            _ => Vec::new(),
        }
    }

    /// The search and its terms' ids, created the first time.
    fn ids(&self, conn: &Connection) -> Result<(i64, Vec<i64>), CaseError> {
        let mut search = self
            .search
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(ids) = search.as_ref() {
            return Ok(ids.clone());
        }
        let terms: Vec<String> = self.terms.iter().map(|t| t.text.clone()).collect();
        let mut kinds = self.kinds();
        // Said with the results: the journals of the case were read, or not.
        if self.artifacts && fulltext::journals(conn)?.0 > 0 {
            kinds.push_str(if self.journals {
                ",journal"
            } else {
                ",no_journal"
            });
        }
        let ids = text_search::create(conn, &terms, &kinds, "", self.use_index)?;
        *search = Some(ids.clone());
        Ok(ids)
    }

    fn store_found(&self, case: &Case, source: i64, docs: &[FoundDoc]) -> Result<(), CaseError> {
        let (_, terms) = self.ids(case.connection())?;
        for doc in docs {
            // The subject read in a decrypted message is the results' name.
            if doc.kind == Kind::Mail {
                if let Ok(offset) = doc.reference.parse::<i64>() {
                    forensics_core::case::mail::set_clear_subject(
                        case.connection(),
                        doc.file_id,
                        offset,
                        &doc.title,
                    )?;
                }
            }
            for (i, count, contexts) in &doc.terms {
                self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                text_search::add_hit(
                    case.connection(),
                    &NewHit {
                        term_id: terms[*i],
                        kind: doc.kind,
                        source_id: source,
                        file_id: doc.file_id,
                        reference: &doc.reference,
                        title: &doc.title,
                        matches: *count,
                        contexts,
                    },
                )?;
            }
        }
        Ok(())
    }
}

impl Treatment for TextSearch {
    type Out = Vec<FoundDoc>;
    fn hits(&self) -> Option<u64> {
        Some(self.hits.load(std::sync::atomic::Ordering::Relaxed))
    }
    fn name(&self) -> &'static str {
        "text_search"
    }
    fn buffer_len(&self) -> usize {
        1
    }
    fn weight(&self, file: &FileForTreatment) -> u64 {
        file.size.max(1)
    }
    fn reads_whole_content(&self) -> bool {
        true
    }
    fn needs_volume(&self) -> bool {
        self.files || self.mail
    }
    fn details(&self) -> serde_json::Value {
        serde_json::json!({
            "terms": self.terms.len(),
            "kinds": self.kinds(),
            "index": self.use_index,
        })
    }
    fn prepare(&self, case: Parts, source_row: i64) -> Result<(), CaseError> {
        once(case, |conn| {
            let (id, _) = self.ids(conn)?;
            let name: String = conn.query_row(
                "SELECT display_name FROM source WHERE id = ?1",
                [source_row],
                |r| r.get(0),
            )?;
            let names = {
                let mut sources = self
                    .sources
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                sources.push(name);
                sources.join(", ")
            };
            text_search::set_sources(conn, id, &names)
        })?;

        // Every source is prepared before the first is read (the engine
        // plans the whole run first): what each one adds is kept -- by file,
        // and file ids are the case's.
        self.extract.prepare(case, source_row)?;
        self.ocr
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(fulltext::stored_texts(case, source_row)?);
        let mut skip = self
            .skip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let queries: Option<Vec<String>> = self.terms.iter().map(fts_query).collect();
        let Some(queries) = queries.filter(|_| self.use_index) else {
            return Ok(());
        };
        // What the index holds and where it found a term: only those of its
        // files are read, every file it does not hold is.
        let mut found_files = HashSet::new();
        let mut found_messages = HashSet::new();
        let mut rows = fulltext::Matching::default();
        for q in &queries {
            let found = fulltext::matching(case, source_row, q)?;
            for (kind, file, reference) in found.docs {
                found_files.insert(file);
                if kind == Kind::Mail {
                    found_messages.insert((file, reference.parse::<u64>().unwrap_or(0)));
                }
            }
            rows.artifacts.extend(found.artifacts);
            rows.messengers |= found.messengers;
        }
        if self.artifacts || self.messages {
            let covered = once(case, |conn| fulltext::covered(conn, source_row))?;
            self.rows
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(source_row, (covered, rows));
        }
        let indexed_mail = fulltext::indexed_files(case, source_row, Kind::Mail)?;
        let mut indexed = fulltext::indexed_files(case, source_row, Kind::File)?;
        indexed.extend(indexed_mail.iter().copied());
        skip.extend(indexed.difference(&found_files));
        self.extract.retain_messages(|file, offset| {
            !indexed_mail.contains(&file) || found_messages.contains(&(file, offset))
        });
        Ok(())
    }
    fn wanted(&self, file: &FileForTreatment) -> bool {
        let has_ocr = self
            .ocr
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&file.id);
        (self.extract.wanted(file) || (self.files && has_ocr))
            && !self
                .skip
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&file.id)
    }
    fn process(
        &self,
        fs: &dyn FileSystem,
        file: &FileForTreatment,
        buf: &mut [u8],
        cancel: &CancellationToken,
        on_bytes: &mut dyn FnMut(u64),
    ) -> Vec<FoundDoc> {
        let mut all = Vec::new();
        let last = self.process_parts(fs, file, buf, cancel, on_bytes, &mut |p| all.extend(p));
        all.extend(last);
        all
    }
    fn process_parts(
        &self,
        fs: &dyn FileSystem,
        file: &FileForTreatment,
        buf: &mut [u8],
        cancel: &CancellationToken,
        on_bytes: &mut dyn FnMut(u64),
        part: &mut dyn FnMut(Vec<FoundDoc>),
    ) -> Vec<FoundDoc> {
        // A long text file comes in pieces: one item for the whole file.
        let mut pieces = Matches::new(&self.terms, KEPT);
        let mut title = None;
        let mut last = if self.extract.wanted(file) || self.extract.is_mailbox(file.id) {
            let outcome = self
                .extract
                .process_parts(fs, file, buf, cancel, on_bytes, &mut |p| {
                    let docs = self.sort(p, &mut pieces, &mut title);
                    if !docs.is_empty() {
                        part(docs);
                    }
                });
            self.sort(outcome, &mut pieces, &mut title)
        } else {
            Vec::new()
        };
        if let Some(title) = title {
            last.extend(pieces.into_found(Kind::File, file.id, String::new(), title));
        }
        // What OCR read of it, kept in the index.
        let ocr = self
            .ocr
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&file.id)
            .cloned()
            .unwrap_or_default();
        for (reference, title, text) in ocr {
            let doc = NewDoc {
                source_id: 0,
                kind: Kind::File,
                file_id: file.id,
                reference,
                title,
                people: String::new(),
                body: text,
                files: String::new(),
                stored_text: None,
                seam: 0,
            };
            last.extend(self.find(&doc));
        }
        last
    }
    fn store(&self, case: &Case, file_id: i64, out: &Vec<FoundDoc>) -> Result<(), CaseError> {
        if out.is_empty() {
            return Ok(());
        }
        let source = file_refs::source_of(case.connection(), file_id)?;
        self.store_found(case, source, out)
    }
    fn rows(&self, out: &Vec<FoundDoc>) -> usize {
        out.iter().map(|d| d.terms.len()).sum::<usize>().max(1)
    }
    fn tally(&self, out: &Vec<FoundDoc>) -> String {
        if out.is_empty() { "none" } else { "found" }.into()
    }
    /// The artefacts and the instant messages: all of them, or those of the
    /// files the index found a term in when it holds them all.
    fn case_rows(
        &self,
        state: &AppState,
        source_row: i64,
        cancel: &CancellationToken,
        between: &mut dyn FnMut(),
    ) -> Result<(), String> {
        let (covered, found) = self
            .rows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&source_row)
            .unwrap_or_default();
        let mut search = |kind: Kind, sets: Vec<RowSet>| {
            walk(
                state,
                source_row,
                sets,
                row_phase(kind),
                cancel,
                &mut *between,
                |case, docs| {
                    let found: Vec<FoundDoc> = docs.iter().filter_map(|d| self.find(d)).collect();
                    self.store_found(case, source_row, &found)
                },
            )
            .map_err(|e| format!("not searched: {e}"))
        };
        if self.artifacts {
            let kinds = state
                .with_case_retrying(|c| fulltext::artifact_kinds(c.connection(), source_row))
                .map_err(|e| e.to_string())?;
            let mut sets = Vec::new();
            for (kind, total) in kinds {
                let journal = fulltext::is_journal(&kind);
                if journal && !self.journals {
                    continue;
                }
                let indexed = if journal {
                    covered.journals
                } else {
                    covered.artifacts
                };
                let files = indexed.then(|| {
                    let mut files: Vec<i64> = found
                        .artifacts
                        .iter()
                        .filter(|(k, _)| *k == kind)
                        .map(|(_, f)| *f)
                        .collect();
                    files.sort_unstable();
                    files
                });
                sets.push(RowSet {
                    total: files.as_ref().map_or(total, |f| f.len() as u64),
                    kind: Some(kind),
                    files,
                });
            }
            search(Kind::Artifact, sets)?;
        }
        if self.messages && (found.messengers || !covered.messengers) {
            let total = state
                .with_case_retrying(|c| fulltext::messenger_count(c.connection(), source_row))
                .map_err(|e| e.to_string())?;
            let set = RowSet {
                kind: None,
                files: None,
                total,
            };
            search(Kind::Messenger, vec![set])?;
        }
        Ok(())
    }
    fn ended(&self, state: &AppState, cancelled: bool, error: Option<&str>) {
        let Some((id, _)) = self
            .search
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        else {
            return;
        };
        let end = if cancelled {
            "cancelled"
        } else if error.is_some() {
            "failed"
        } else {
            "done"
        };
        let _ =
            state.with_case_retrying(|case| text_search::finish(case.connection(), id, end, error));
    }
}

/// The first `keep` matches of `term` in `item`, read again the way the
/// search read it (the same extraction, `Matches`): an artefact from the
/// case, what OCR read from the index, a file -- every piece of a long one --
/// or a message from its volume, which must be open. What an item's matches
/// past the kept ones are found in.
pub(crate) fn item_matches(
    state: &AppState,
    item: &Hit,
    term: &TextTerm,
    keep: usize,
) -> Result<Vec<MatchRow>, String> {
    let mut found = Matches::new(std::slice::from_ref(term), keep);
    let doc = |title: String, people: String, body: String, files: String, seam: usize| NewDoc {
        source_id: item.source_id,
        kind: item.kind,
        file_id: item.file_id,
        reference: item.reference.clone(),
        title,
        people,
        body,
        files,
        stored_text: None,
        seam,
    };
    let in_case = |f: &dyn Fn(&Case) -> Result<Option<NewDoc>, CaseError>| {
        state
            .with_case(|case| f(case))
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())
    };
    match item.kind {
        Kind::Artifact | Kind::Messenger => {
            let d = in_case(&|case| {
                let found = fulltext::resolve(case.connection(), vec![item.clone()])?;
                let Some(row) = found.first() else {
                    return Ok(None);
                };
                if item.kind == Kind::Artifact {
                    fulltext::artifact_doc(case.connection(), row.id)
                } else {
                    fulltext::messenger_doc(case.connection(), row.id)
                }
            })?
            .ok_or_else(|| "cet élément n'existe plus".to_string())?;
            found.feed(&d);
        }
        Kind::File if item.reference.starts_with("ocr:") => {
            let d = in_case(&|case| {
                Ok(fulltext::stored_text_of(
                    case.connection(),
                    item.source_id,
                    item.file_id,
                    &item.reference,
                )?
                .map(|text| doc(item.title.clone(), String::new(), text, String::new(), 0)))
            })?
            .ok_or_else(|| "ce texte lu par OCR n'est plus dans l'index".to_string())?;
            found.feed(&d);
        }
        Kind::File | Kind::Mail => {
            let source_id = state
                .sources_of_row(item.source_id)
                .into_iter()
                .next()
                .ok_or_else(|| "la source de cet élément n'est pas ouverte".to_string())?;
            let fs = crate::commands::filesystem_commands::mount_volume(state, source_id)?;
            let address: Option<String> = state
                .with_case(|case| {
                    case.connection().query_row(
                        "SELECT address FROM file_ref WHERE id = ?1",
                        [item.file_id],
                        |r| r.get::<_, Option<String>>(0),
                    )
                })
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            let address = address.ok_or_else(|| "ce fichier n'a plus d'adresse".to_string())?;
            let file = fs
                .open_entry(BY_ADDRESS_ONLY, Some(&address))
                .map_err(|e| e.to_string())?;
            if item.kind == Kind::File {
                let source: Arc<dyn DataSource> = Arc::from(file);
                // The whole file (one item for its pieces); a piece alone for
                // an item stored by piece (a search from before).
                let only: Option<u64> = item.reference.parse().ok();
                let mut any = false;
                ViewerRegistry::with_defaults().index_pieces(
                    &source,
                    &item.title,
                    MAX_FILE_CHARS,
                    &mut |offset, body, seam| {
                        if only.is_none_or(|o| o == offset) {
                            any = true;
                            found.feed(&doc(
                                item.title.clone(),
                                String::new(),
                                body,
                                String::new(),
                                seam,
                            ));
                        }
                        only.is_none_or(|o| offset < o)
                    },
                );
                if !any {
                    return Err("ce fichier ne donne plus ce texte".to_string());
                }
            } else {
                let offset: u64 = item.reference.parse().unwrap_or(0);
                let length = state
                    .with_case(|case| fulltext::mailbox_messages(case.connection(), item.file_id))
                    .map_err(|e| e.to_string())?
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .find(|&(o, _)| o == offset)
                    .map(|(_, l)| l)
                    .ok_or_else(|| "ce message n'existe plus".to_string())?;
                let end = offset.saturating_add(length).min(file.len());
                let want = end.saturating_sub(offset).min(MAX_MESSAGE_READ);
                let raw = file
                    .read_range(offset..offset + want)
                    .map_err(|e| e.to_string())?;
                let t = message::search_text(&raw);
                found.feed(&doc(t.subject, t.people, t.body, t.files, 0));
            }
        }
    }
    Ok(found.into_first())
}
