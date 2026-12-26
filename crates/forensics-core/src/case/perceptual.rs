//! The perceptual hashes of a case's pictures (`crate::perceptual`), in
//! `file_perceptual`: one row per file, algorithm and frame (an image has
//! frame 0, a recording one per picture taken), the hash of the picture in each
//! orientation end to end -- and, in `file_perceptual_state`, what the run
//! made of each file and with which settings, so a rerun with the same ones
//! skips it (the results *are* the cache, like the digests). A new run
//! supersedes the previous rows of its algorithms by soft deletion.

use std::collections::HashSet;

use rusqlite::{params, Connection, ToSql};

use super::hash_matches::files_with_algorithms;
use super::parts::{algorithms_of, clear_matches, each, files_with as files_with_row, Parts};
use super::CaseError;

/// What a run was set to do: stored with each file's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Names from `perceptual::Algorithm`.
    pub algorithms: Vec<String>,
    /// Pictures taken of a recording.
    pub frames: u32,
    /// Orientations hashed: 1, or `perceptual::ORIENTATIONS`.
    pub orientations: u32,
    /// Pictures with a side under this were left out.
    pub min_side: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Hashes were made.
    Ok,
    /// Nothing to hash: not a picture, too small, no media helper.
    None,
    /// A picture that could not be decoded.
    Failed,
}

impl State {
    fn as_str(self) -> &'static str {
        match self {
            State::Ok => "ok",
            State::None => "none",
            State::Failed => "failed",
        }
    }
}

/// A hash to store.
pub struct NewHash {
    pub algorithm: String,
    pub frame: u32,
    pub quality: u8,
    /// The hash in each orientation, the picture as it is first.
    pub variants: Vec<Vec<u8>>,
}

/// A stored hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredHash {
    pub algorithm: String,
    pub frame: u32,
    pub quality: u8,
    /// The hash in each orientation, the picture as it is first.
    pub variants: Vec<Vec<u8>>,
}

/// Stores what a run made of `file_id`: its state and `hashes`, superseding
/// the hashes it had of the run's algorithms.
pub fn store(
    conn: &Connection,
    file_id: i64,
    state: State,
    settings: &Settings,
    hashes: &[NewHash],
) -> Result<(), CaseError> {
    let now = crate::dates::now();
    // What this run replaces (a superseded hash is no history worth keeping).
    for algorithm in &settings.algorithms {
        conn.prepare_cached("DELETE FROM file_perceptual WHERE file_id = ?1 AND algorithm = ?2")?
            .execute(params![file_id, algorithm])?;
    }
    let mut insert = conn.prepare_cached(
        "INSERT INTO file_perceptual
           (file_id, algorithm, frame, orientations, hash, quality, computed_on)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?;
    for h in hashes {
        insert.execute(params![
            file_id,
            h.algorithm,
            h.frame,
            h.variants.len() as u32,
            h.variants.concat(),
            h.quality,
            now
        ])?;
    }
    conn.prepare_cached(
        "INSERT OR REPLACE INTO file_perceptual_state
           (file_id, state, algorithms, frames, orientations, min_side, computed_on)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?
    .execute(params![
        file_id,
        state.as_str(),
        settings.algorithms.join(","),
        settings.frames,
        settings.orientations,
        settings.min_side,
        now
    ])?;
    Ok(())
}

/// The files of `source_id` a run with `settings` has nothing to redo for:
/// their last run covered its algorithms, frames and orientations, and left
/// out no more pictures than it would.
pub fn files_done(
    case: Parts,
    source_id: i64,
    settings: &Settings,
) -> Result<HashSet<i64>, CaseError> {
    let mut args: Vec<&dyn ToSql> =
        vec![&settings.frames, &settings.orientations, &settings.min_side];
    let mut which = "t.frames >= ? AND t.orientations >= ? AND t.min_side <= ?".to_string();
    for algorithm in &settings.algorithms {
        which.push_str(" AND instr(',' || t.algorithms || ',', ',' || ? || ',') > 0");
        args.push(algorithm);
    }
    files_with_row(case, source_id, "file_perceptual_state", &which, &args)
}

/// The files of `source_id` with a current hash of any of `algorithms` --
/// the only ones a comparison can match.
pub fn files_with(
    case: Parts,
    source_id: i64,
    algorithms: &[String],
) -> Result<HashSet<i64>, CaseError> {
    files_with_algorithms(case, source_id, "file_perceptual", algorithms)
}

/// `file_id`'s current hashes.
pub fn hashes_of(conn: &Connection, file_id: i64) -> Result<Vec<StoredHash>, CaseError> {
    let mut stmt = conn.prepare_cached(
        "SELECT algorithm, frame, orientations, hash, quality FROM file_perceptual
         WHERE file_id = ?1 AND deleted_on IS NULL ORDER BY algorithm, frame",
    )?;
    let rows = stmt.query_map([file_id], |r| {
        let orientations: u32 = r.get(2)?;
        let all: Vec<u8> = r.get(3)?;
        let len = all.len() / orientations.max(1) as usize;
        Ok(StoredHash {
            algorithm: r.get(0)?,
            frame: r.get(1)?,
            quality: r.get(4)?,
            variants: if len == 0 {
                Vec::new()
            } else {
                all.chunks_exact(len).map(<[u8]>::to_vec).collect()
            },
        })
    })?;
    rows.collect::<Result<_, _>>().map_err(CaseError::from)
}

/// The algorithms the case's files have perceptual hashes of, each with how
/// many files: what a comparison can use.
pub fn counts(case: Parts) -> Result<Vec<(String, u64)>, CaseError> {
    algorithms_of(case, "file_perceptual")
}

/// Removes the perceptual matches of the files of `source_id` that have no hash of `algorithms`
/// any more.
pub fn clear_matches_without_hashes(
    case: Parts,
    source_id: i64,
    algorithms: &[String],
) -> Result<(), CaseError> {
    clear_matches(case, source_id, "file_perceptual", algorithms, "NOT NULL")
}

/// The entries of a base of `algorithm` the pictures of `file_ids` make: each
/// picture's hash as it is (orientation 0), as hex, from `min_quality` up. A
/// recording gives one per frame; the same hash is given once.
pub fn entries_for_base(
    case: Parts,
    file_ids: &HashSet<i64>,
    algorithm: &str,
    min_quality: u8,
) -> Result<(Vec<String>, u64), CaseError> {
    let mut seen = HashSet::new();
    let mut skipped = 0u64;
    let mut out = Vec::new();
    each(case, file_ids, |conn, &file| {
        for h in hashes_of(conn, file)? {
            if h.algorithm != algorithm {
                continue;
            }
            if h.quality < min_quality {
                skipped += 1;
                continue;
            }
            if let Some(first) = h.variants.first() {
                let hex: String = first.iter().map(|b| format!("{b:02x}")).collect();
                if seen.insert(hex.clone()) {
                    out.push(hex);
                }
            }
        }
        Ok(())
    })?;
    out.sort();
    Ok((out, skipped))
}

/// How many of `file_ids` have no hash of `algorithm`.
pub fn without_hash(
    case: Parts,
    file_ids: &HashSet<i64>,
    algorithm: &str,
) -> Result<u64, CaseError> {
    let mut without = 0u64;
    each(case, file_ids, |conn, &file| {
        let hashes = hashes_of(conn, file)?;
        without += u64::from(!hashes.iter().any(|h| h.algorithm == algorithm));
        Ok(())
    })?;
    Ok(without)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::case::parts::in_hand;
    use std::collections::BTreeMap;

    use crate::case::file_refs::{upsert_files, NewFile};
    use crate::case::sources::{self, NewSource};
    use crate::case::{hosts, Case};

    fn settings(algorithms: &[&str], frames: u32, orientations: u32, min_side: u32) -> Settings {
        Settings {
            algorithms: algorithms.iter().map(|s| s.to_string()).collect(),
            frames,
            orientations,
            min_side,
        }
    }

    fn hash(algorithm: &str, frame: u32, fill: u8, orientations: usize, len: usize) -> NewHash {
        NewHash {
            algorithm: algorithm.into(),
            frame,
            quality: 70,
            variants: (0..orientations)
                .map(|o| vec![fill.wrapping_add(o as u8); len])
                .collect(),
        }
    }

    #[test]
    fn hashes_are_stored_superseded_skipped_and_counted() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "TEST-PERC", &BTreeMap::new(), None).unwrap();
        let conn = case.connection();
        let host = hosts::create_host(conn, "PC").unwrap();
        let source = sources::add_source(
            conn,
            &NewSource {
                host_id: host,
                display_name: "disk.dd",
                backend_kind: "raw_image",
                ..Default::default()
            },
        )
        .unwrap();
        let file = |a: &str| NewFile {
            address: a.into(),
            name: format!("{a}.jpg"),
            path: format!("/{a}.jpg"),
            ..Default::default()
        };
        let ids = upsert_files(conn, source, None, &[file("a"), file("b")]).unwrap();
        let run = settings(&["PDQ", "aHash"], 3, 8, 64);
        assert!(files_done(&in_hand(conn), source, &run).unwrap().is_empty());
        store(
            conn,
            ids[0],
            State::Ok,
            &run,
            &[hash("PDQ", 0, 1, 8, 32), hash("aHash", 0, 9, 8, 8)],
        )
        .unwrap();
        store(conn, ids[1], State::None, &run, &[]).unwrap();

        // The variants come back in order, split by orientation.
        let stored = hashes_of(conn, ids[0]).unwrap();
        assert_eq!(stored.len(), 2);
        let pdq = stored.iter().find(|h| h.algorithm == "PDQ").unwrap();
        assert_eq!((pdq.variants.len(), pdq.variants[0].len()), (8, 32));
        assert_eq!(pdq.variants[3], vec![4u8; 32]);
        assert_eq!(
            counts(&in_hand(conn)).unwrap(),
            [("PDQ".into(), 1), ("aHash".into(), 1)]
        );
        assert_eq!(
            files_with(&in_hand(conn), source, &["PDQ".into()]).unwrap(),
            HashSet::from([ids[0]])
        );

        // Done for the same or lighter settings; not for heavier ones.
        let done = |s: &Settings| files_done(&in_hand(conn), source, s).unwrap().len();
        assert_eq!(done(&run), 2);
        assert_eq!(done(&settings(&["PDQ"], 1, 1, 64)), 2);
        assert_eq!(done(&settings(&["PDQ"], 1, 1, 128)), 2);
        assert_eq!(done(&settings(&["PDQ", "dHash"], 3, 8, 64)), 0);
        assert_eq!(done(&settings(&["PDQ"], 5, 8, 64)), 0);
        assert_eq!(done(&settings(&["PDQ"], 3, 8, 16)), 0);

        // A rerun supersedes the run's algorithms only.
        store(
            conn,
            ids[0],
            State::Ok,
            &settings(&["PDQ"], 3, 1, 64),
            &[hash("PDQ", 0, 7, 1, 32)],
        )
        .unwrap();
        let stored = hashes_of(conn, ids[0]).unwrap();
        assert_eq!(stored.len(), 2);
        let pdq = stored.iter().find(|h| h.algorithm == "PDQ").unwrap();
        assert_eq!((pdq.variants.len(), pdq.variants[0][0]), (1, 7));

        // What a base is fed with: the picture as it is, once, above a quality.
        let (entries, skipped) =
            entries_for_base(&in_hand(conn), &HashSet::from([ids[0]]), "PDQ", 50).unwrap();
        assert_eq!((entries.len(), skipped), (1, 0));
        assert_eq!(entries[0], "07".repeat(32));
        let (entries, skipped) =
            entries_for_base(&in_hand(conn), &HashSet::from([ids[0]]), "PDQ", 90).unwrap();
        assert_eq!((entries.len(), skipped), (0, 1));
        assert_eq!(
            without_hash(&in_hand(conn), &HashSet::from([ids[0], ids[1]]), "PDQ").unwrap(),
            1
        );
    }
}
