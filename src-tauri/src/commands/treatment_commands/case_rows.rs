use forensics_core::case::fulltext::{self, NewDoc};

use super::*;

/// Rows of the case a run reads, as the documents the content index makes of
/// them.
pub(super) struct RowSet {
    /// A kind of artefact; `None`: the instant messages.
    pub kind: Option<String>,
    /// Only the artefacts of these files.
    pub files: Option<Vec<i64>>,
    /// How many there are to read: rows, or `files`.
    pub total: u64,
}

/// What the window says while the rows of `kind` are read (`filePhase`).
pub(super) fn row_phase(kind: fulltext::Kind) -> &'static str {
    match kind {
        fulltext::Kind::Messenger => "caseMessages",
        _ => "caseArtifacts",
    }
}

/// Rows read per case-lock hold.
const CHUNK: usize = 2_000;

/// Reads `sets` of `source_row`, a chunk at a time, each handed to `each`
/// under the case's lock it was read under; stops when cancelled. `phase` is
/// what the window says meanwhile, with how far it is; `between` is called
/// between two chunks (`Treatment::case_rows`).
pub(super) fn walk(
    state: &AppState,
    source_row: i64,
    sets: Vec<RowSet>,
    phase: &str,
    cancel: &CancellationToken,
    between: &mut dyn FnMut(),
    each: impl Fn(&Case, &[NewDoc]) -> Result<(), CaseError>,
) -> Result<(), String> {
    let total: u64 = sets.iter().map(|s| s.total).sum();
    let mut before = 0;
    for set in sets {
        let mut read = 0u64;
        let mut after = (0, 0);
        // The file of `files` being read.
        let mut at = 0usize;
        loop {
            if cancel.is_cancelled() {
                return Ok(());
            }
            say_phase(phase, before + read.min(set.total), total);
            // Tried again from the same place when the case was busy: where it
            // is comes back with the rows.
            let step = state.with_case_retrying(|case| {
                let conn = case.connection();
                let (mut after, mut at) = (after, at);
                let docs = match (&set.kind, &set.files) {
                    (None, _) => {
                        let (docs, last) =
                            fulltext::messenger_docs(conn, source_row, after.1, CHUNK)?;
                        after.1 = last;
                        docs
                    }
                    (Some(kind), None) => {
                        let (docs, last) =
                            fulltext::artifact_docs(conn, source_row, kind, None, after, CHUNK)?;
                        after = last;
                        docs
                    }
                    (Some(kind), Some(files)) => {
                        let mut docs = Vec::new();
                        while docs.len() < CHUNK && at < files.len() {
                            let left = CHUNK - docs.len();
                            let (some, last) = fulltext::artifact_docs(
                                conn,
                                source_row,
                                kind,
                                Some(files[at]),
                                after,
                                left,
                            )?;
                            if some.len() < left {
                                at += 1;
                                after = (0, 0);
                            } else {
                                after = last;
                            }
                            docs.extend(some);
                        }
                        docs
                    }
                };
                each(case, &docs)?;
                Ok((docs.len(), after, at))
            });
            match step {
                Ok((0, ..)) => break,
                Ok((n, place, file)) => {
                    (after, at) = (place, file);
                    read = if set.files.is_some() {
                        at as u64
                    } else {
                        read + n as u64
                    };
                }
                Err(e) => {
                    let what = set.kind.as_deref().unwrap_or("messenger");
                    return Err(format!("{what}: {e}"));
                }
            }
            between();
            state.let_others_pass();
        }
        before += set.total;
    }
    Ok(())
}
