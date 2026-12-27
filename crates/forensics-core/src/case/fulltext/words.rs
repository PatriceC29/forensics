//! The words of the content index (Tantivy), in a folder beside the case
//! file (`<case>.words`): a document is the `fulltext_doc` row of the same
//! `id`, its four parts (`title`, `people`, `body`, `files`) indexed with
//! their positions (phrases), folded like the searches fold them (lower
//! case, no accents), nothing stored -- the text stays in the evidence.
//!
//! What the case's session means for them (`Case::save`, `Case::close`):
//! the words written are searchable once committed, which a search does
//! first ([`Words::refresh`]); the documents the case removed
//! (`fulltext_gone`) lose their words when the case is saved, in a commit made
//! just before the case's own, which carries the case's index generation
//! (`fulltext_gen`) -- what [`super::recover`] compares when the case opens.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use tantivy::collector::{DocSetCollector, TopDocs};
use tantivy::directory::error::{OpenReadError, OpenWriteError};
use tantivy::merge_policy::NoMergePolicy;
use tantivy::query::{
    BooleanQuery, BoostQuery, EmptyQuery, Occur, PhrasePrefixQuery, PhraseQuery, Query, TermQuery,
};
use tantivy::schema::{
    Field, IndexRecordOption, Schema, TextFieldIndexing, TextOptions, FAST, INDEXED,
};
use tantivy::tokenizer::{
    AsciiFoldingFilter, LowerCaser, RemoveLongFilter, SimpleTokenizer, TextAnalyzer,
};
use tantivy::{doc, Index, IndexReader, IndexWriter, ReloadPolicy, TantivyError, Term};

use super::Expr;
use crate::case::CaseError;

/// The analyzer's name in the index.
const FOLDED: &str = "folded";
/// Longer words are not indexed (an encoded blob, not a word anyone types).
const LONGEST_WORD: usize = 256;
/// Memory the writer's threads share before writing a segment.
const WRITER_BUDGET: usize = 256 * 1024 * 1024;
/// Writer threads at most.
const WRITER_THREADS: usize = 4;
/// A document part's weight in the ranking: a word in a title or a file's
/// path counts more than one in a body.
const WEIGHTS: [f32; 4] = [8.0, 2.0, 1.0, 4.0];

/// How long a commit the system refuses a file is made again.
const REFUSED_FOR: Duration = Duration::from_secs(2);

fn err(e: impl std::fmt::Display) -> CaseError {
    CaseError::Io(std::io::Error::other(format!("content index: {e}")))
}

/// Whether the system refused a file.
fn denied(e: &TantivyError) -> bool {
    let io = match e {
        TantivyError::IoError(io) => io,
        TantivyError::OpenReadError(OpenReadError::IoError { io_error, .. }) => io_error,
        TantivyError::OpenWriteError(OpenWriteError::IoError { io_error, .. }) => io_error,
        _ => return false,
    };
    io.kind() == std::io::ErrorKind::PermissionDenied
}

/// Where a case's words are: `<case>.words` beside `<case>.sqlite`.
pub fn folder_of(case_file: &Path) -> PathBuf {
    case_file.with_extension("words")
}

#[derive(Clone, Copy)]
struct Fields {
    id: Field,
    parts: [Field; 4],
}

/// A case's words.
pub struct Words {
    index: Index,
    reader: IndexReader,
    fields: Fields,
    /// Made at the first write (it holds threads and a lock file).
    writer: Mutex<Option<IndexWriter>>,
    /// Words written and not committed.
    pending: AtomicBool,
    /// The last commit's.
    generation: AtomicU64,
}

fn schema() -> (Schema, Fields) {
    let mut b = Schema::builder();
    let id = b.add_i64_field("id", INDEXED | FAST);
    let text = TextOptions::default().set_indexing_options(
        TextFieldIndexing::default()
            .set_tokenizer(FOLDED)
            .set_index_option(IndexRecordOption::WithFreqsAndPositions),
    );
    let parts = ["title", "people", "body", "files"].map(|n| b.add_text_field(n, text.clone()));
    (b.build(), Fields { id, parts })
}

fn analyzer() -> TextAnalyzer {
    TextAnalyzer::builder(SimpleTokenizer::default())
        .filter(RemoveLongFilter::limit(LONGEST_WORD))
        .filter(LowerCaser)
        .filter(AsciiFoldingFilter)
        .build()
}

impl std::fmt::Debug for Words {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Words").finish_non_exhaustive()
    }
}

impl Words {
    /// Opens the words in `dir`, made empty when there are none -- or when
    /// what is there cannot be opened (the case then finds its documents
    /// without words and drops them: `super::recover`).
    pub fn open(dir: &Path) -> Result<Words, CaseError> {
        let (schema, fields) = schema();
        let index = match Self::open_index(dir, &schema) {
            Ok(index) => index,
            Err(e) => {
                tracing::warn!("content index {}: {e}; made anew", dir.display());
                let _ = std::fs::remove_dir_all(dir);
                std::fs::create_dir_all(dir)?;
                Index::create_in_dir(dir, schema).map_err(err)?
            }
        };
        index.tokenizers().register(FOLDED, analyzer());
        let reader = index
            .reader_builder()
            .reload_policy(ReloadPolicy::Manual)
            .try_into()
            .map_err(err)?;
        let payload = index.load_metas().map_err(err)?.payload;
        Ok(Words {
            index,
            reader,
            fields,
            writer: Mutex::new(None),
            pending: AtomicBool::new(false),
            generation: AtomicU64::new(payload.and_then(|p| p.parse().ok()).unwrap_or(0)),
        })
    }

    fn open_index(dir: &Path, schema: &Schema) -> Result<Index, CaseError> {
        if dir.join("meta.json").exists() {
            let index = Index::open_in_dir(dir).map_err(err)?;
            if index.schema() != *schema {
                return Err(err("not the content index's layout"));
            }
            Ok(index)
        } else {
            std::fs::create_dir_all(dir)?;
            Index::create_in_dir(dir, schema.clone()).map_err(err)
        }
    }

    fn with_writer<T>(
        &self,
        f: impl FnOnce(&mut IndexWriter) -> tantivy::Result<T>,
    ) -> Result<T, CaseError> {
        let mut writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        if writer.is_none() {
            let threads = std::thread::available_parallelism()
                .map_or(1, |n| n.get())
                .clamp(1, WRITER_THREADS);
            *writer = Some(
                self.index
                    .writer_with_num_threads(threads, WRITER_BUDGET)
                    .map_err(err)?,
            );
        }
        f(writer.as_mut().expect("made above")).map_err(err)
    }

    /// Writes document `id`'s words (any words an earlier document of that
    /// id left are removed first: a row id SQLite gives again).
    pub fn add(&self, id: i64, parts: [&str; 4]) -> Result<(), CaseError> {
        let f = self.fields;
        self.with_writer(|w| {
            self.pending.store(true, Ordering::Relaxed);
            w.delete_term(Term::from_field_i64(f.id, id));
            w.add_document(doc!(
                f.id => id,
                f.parts[0] => parts[0],
                f.parts[1] => parts[1],
                f.parts[2] => parts[2],
                f.parts[3] => parts[3],
            ))
        })?;
        Ok(())
    }

    /// Removes the words of the documents `ids`.
    pub fn delete(&self, ids: &[i64]) -> Result<(), CaseError> {
        if ids.is_empty() {
            return Ok(());
        }
        let f = self.fields;
        self.with_writer(|w| {
            self.pending.store(true, Ordering::Relaxed);
            for &id in ids {
                w.delete_term(Term::from_field_i64(f.id, id));
            }
            Ok(())
        })
    }

    /// Words written and not committed.
    pub fn pending(&self) -> bool {
        self.pending.load(Ordering::Relaxed)
    }

    /// Commits what was written, the generation unchanged: what a search
    /// does first, so it finds what was just indexed.
    pub fn refresh(&self) -> Result<(), CaseError> {
        if !self.pending() {
            return Ok(());
        }
        self.with_writer(|w| match self.pending() {
            true => self.commit_with(w, self.generation()),
            // Another thread's commit took them while this one waited.
            false => Ok(()),
        })
    }

    /// Commits what was written as `generation`.
    pub fn commit(&self, generation: u64) -> Result<(), CaseError> {
        self.with_writer(|w| self.commit_with(w, generation))
    }

    /// The searches see what is committed before the writer is let go, and all of it is made
    /// again when a file is refused: Windows opens none that is being replaced, which the list
    /// of segments (`meta.json`) is by every commit, and by the writer's own threads when a
    /// merge ends. A search made while the case was saved failed on it ("access denied").
    fn commit_with(&self, w: &mut IndexWriter, generation: u64) -> tantivy::Result<()> {
        let since = Instant::now();
        loop {
            // Refused here, words are lost with the thread that wrote them: never again.
            let mut prepared = w.prepare_commit()?;
            prepared.set_payload(&generation.to_string());
            let seen = prepared.commit().and_then(|_| {
                self.generation.store(generation, Ordering::Relaxed);
                self.reader.reload()
            });
            match seen {
                Err(e) if denied(&e) && since.elapsed() < REFUSED_FOR => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(e),
                Ok(()) => {
                    self.pending.store(false, Ordering::Relaxed);
                    return Ok(());
                }
            }
        }
    }

    /// Rewrites the segments that hold words of removed documents: until then these are
    /// only marked, never found, for as long as other documents share their segment.
    /// `each` is told which one is next, `(done, total)`; its error stops there.
    pub fn compact(
        &self,
        each: impl Fn(u64, u64) -> Result<(), CaseError>,
    ) -> Result<(), CaseError> {
        let marked: Vec<_> = (self.index.searchable_segment_metas().map_err(err)?.iter())
            .filter(|segment| segment.num_deleted_docs() > 0)
            .map(|segment| segment.id())
            .collect();
        if marked.is_empty() {
            return Ok(());
        }
        // None of them taken by a merge of the writer's own meanwhile.
        self.with_writer(|w| {
            w.set_merge_policy(Box::new(NoMergePolicy));
            Ok(())
        })?;
        for (k, id) in marked.iter().enumerate() {
            each(k as u64, marked.len() as u64)?;
            self.with_writer(|w| w.merge(&[*id]).wait())?;
        }
        self.reader.reload().map_err(err)?;
        // Again, now that nothing reads the old ones: Windows removes no file in use.
        self.with_writer(|w| w.garbage_collect_files().wait())?;
        Ok(())
    }

    /// Forgets what was written since the last commit.
    pub fn rollback(&self) -> Result<(), CaseError> {
        let mut writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(w) = writer.as_mut() {
            w.rollback().map_err(err)?;
        }
        self.pending.store(false, Ordering::Relaxed);
        Ok(())
    }

    /// The generation of the last commit (0: none).
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    /// Whether committed words of document `id` are there.
    pub fn has(&self, id: i64) -> Result<bool, CaseError> {
        let term = Term::from_field_i64(self.fields.id, id);
        let searcher = self.reader.searcher();
        Ok(searcher.doc_freq(&term).map_err(err)? > 0)
    }

    /// The documents `expr` matches, best first, `limit` at most, with their
    /// score.
    pub fn best(&self, expr: &Expr, limit: usize) -> Result<Vec<(i64, f32)>, CaseError> {
        let query = self.query(expr);
        let searcher = self.reader.searcher();
        let top = searcher
            .search(&query, &TopDocs::with_limit(limit.max(1)).order_by_score())
            .map_err(err)?;
        let mut out = Vec::with_capacity(top.len());
        for (score, address) in top {
            if let Some(id) = self.id_of(&searcher, address)? {
                out.push((id, score));
            }
        }
        Ok(out)
    }

    /// Every document `expr` matches.
    pub fn all(&self, expr: &Expr) -> Result<Vec<i64>, CaseError> {
        let query = self.query(expr);
        let searcher = self.reader.searcher();
        let found = searcher.search(&query, &DocSetCollector).map_err(err)?;
        let mut out = Vec::with_capacity(found.len());
        for address in found {
            if let Some(id) = self.id_of(&searcher, address)? {
                out.push(id);
            }
        }
        Ok(out)
    }

    fn id_of(
        &self,
        searcher: &tantivy::Searcher,
        address: tantivy::DocAddress,
    ) -> Result<Option<i64>, CaseError> {
        let column = searcher
            .segment_reader(address.segment_ord)
            .fast_fields()
            .i64("id")
            .map_err(err)?;
        Ok(column.first(address.doc_id))
    }

    /// `expr` as a query of the index: a term is looked for in its part, or
    /// in each part (weighted); a term of several words is a phrase; `*`
    /// makes its last word a prefix.
    fn query(&self, expr: &Expr) -> Box<dyn Query> {
        match expr {
            Expr::Term {
                column,
                text,
                prefix,
            } => {
                let parts: Vec<usize> = match column {
                    Some(c) => vec![*c as usize],
                    None => (0..4).collect(),
                };
                let words = self.words_of(text);
                if words.is_empty() {
                    return Box::new(EmptyQuery);
                }
                let per_part: Vec<(Occur, Box<dyn Query>)> = parts
                    .into_iter()
                    .map(|p| {
                        let field = self.fields.parts[p];
                        let terms: Vec<Term> = words
                            .iter()
                            .map(|w| Term::from_field_text(field, w))
                            .collect();
                        let q: Box<dyn Query> = match (terms.len(), *prefix) {
                            (1, false) => Box::new(TermQuery::new(
                                terms[0].clone(),
                                IndexRecordOption::WithFreqs,
                            )),
                            (_, true) => {
                                let mut q = PhrasePrefixQuery::new(terms);
                                q.set_max_expansions(u32::MAX);
                                Box::new(q)
                            }
                            (_, false) => Box::new(PhraseQuery::new(terms)),
                        };
                        (
                            Occur::Should,
                            Box::new(BoostQuery::new(q, WEIGHTS[p])) as Box<dyn Query>,
                        )
                    })
                    .collect();
                Box::new(BooleanQuery::new(per_part))
            }
            Expr::And(a, b) => Box::new(BooleanQuery::new(vec![
                (Occur::Must, self.query(a)),
                (Occur::Must, self.query(b)),
            ])),
            Expr::Or(a, b) => Box::new(BooleanQuery::new(vec![
                (Occur::Should, self.query(a)),
                (Occur::Should, self.query(b)),
            ])),
            Expr::AndNot(a, b) => Box::new(BooleanQuery::new(vec![
                (Occur::Must, self.query(a)),
                (Occur::MustNot, self.query(b)),
            ])),
        }
    }

    /// `text`'s words as the index holds them.
    fn words_of(&self, text: &str) -> Vec<String> {
        let mut analyzer = analyzer();
        let mut stream = analyzer.token_stream(text);
        let mut out = Vec::new();
        while let Some(t) = stream.next() {
            out.push(t.text.clone());
        }
        out
    }

    /// How many documents have committed words (tests).
    #[cfg(test)]
    pub fn count(&self) -> u64 {
        self.reader.searcher().num_docs()
    }
}
