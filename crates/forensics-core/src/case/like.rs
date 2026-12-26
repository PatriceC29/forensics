//! SQL `LIKE` patterns (ASCII case-insensitive, `%` any run, `_` one character),
//! matched in Rust against many paths in a single pass.
//!
//! A treatment looking for a hundred kinds of file (`artifacts::PATH_PREFILTERS`:
//! 126 patterns) used to ask SQLite once per pattern -- 126 scans of a table of
//! two million paths, minutes on a real case (measured: about one second a scan
//! on a 2 002 362-file volume). Here the paths are read once; an Aho-Corasick
//! automaton over each pattern's longest literal says which patterns can match a
//! path, and only those are checked in full.

use aho_corasick::{AhoCorasick, MatchKind};

/// One pattern: its literal segments (lower case; `_` stays in them as the
/// one-character wildcard) between the `%`.
struct Like {
    segments: Vec<Vec<u8>>,
    /// The pattern starts / ends with `%`: its first / last segment is not
    /// anchored to the start / end of the path.
    open_start: bool,
    open_end: bool,
}

impl Like {
    fn new(pattern: &str) -> Like {
        let lower = pattern.to_ascii_lowercase();
        let segments = lower
            .split('%')
            .filter(|s| !s.is_empty())
            .map(|s| s.as_bytes().to_vec())
            .collect();
        Like {
            segments,
            open_start: lower.starts_with('%'),
            open_end: lower.ends_with('%'),
        }
    }

    /// The longest run of literal bytes (no wildcard) of the pattern: what a path
    /// must contain to match it. Fewer than two bytes tell nothing.
    fn anchor(&self) -> Option<&[u8]> {
        self.segments
            .iter()
            .flat_map(|s| s.split(|b| *b == b'_'))
            .max_by_key(|run| run.len())
            .filter(|run| run.len() >= 2)
    }

    /// Whether the lower-cased path `h` matches.
    fn matches(&self, h: &[u8]) -> bool {
        let n = self.segments.len();
        if n == 0 {
            return self.open_start || self.open_end || h.is_empty();
        }
        let mut pos = 0;
        for (i, seg) in self.segments.iter().enumerate() {
            let at_start = i == 0 && !self.open_start;
            let at_end = i == n - 1 && !self.open_end;
            let end = if at_start && at_end {
                // No `%`: the whole path.
                return match_at(h, 0, seg) == Some(h.len());
            } else if at_start {
                match_at(h, 0, seg)
            } else if at_end {
                // Ending the path, after what the earlier segments took (a `_`
                // may be up to four bytes wide).
                let from = h.len().saturating_sub(seg.len() * 4).max(pos);
                return (from..=h.len()).any(|i| match_at(h, i, seg) == Some(h.len()));
            } else {
                (pos..=h.len()).find_map(|i| match_at(h, i, seg))
            };
            match end {
                Some(end) => pos = end,
                None => return false,
            }
        }
        true
    }
}

/// Where `seg` ends if it matches `h` at `i`.
fn match_at(h: &[u8], i: usize, seg: &[u8]) -> Option<usize> {
    let mut j = i;
    for &b in seg {
        let c = *h.get(j)?;
        if b == b'_' {
            // One character: a UTF-8 sequence.
            j += match c {
                0xF0..=0xF7 => 4,
                0xE0..=0xEF => 3,
                0xC0..=0xDF => 2,
                _ => 1,
            };
            if j > h.len() {
                return None;
            }
        } else if c == b {
            j += 1;
        } else {
            return None;
        }
    }
    Some(j)
}

/// A set of patterns: a path matches when any of them does.
pub(crate) struct LikeSet {
    patterns: Vec<Like>,
    anchors: Option<AhoCorasick>,
    /// The pattern each anchor belongs to.
    owner: Vec<usize>,
    /// Patterns with no usable anchor, checked for every path.
    always: Vec<usize>,
    /// Scratch: the last path each pattern was checked for.
    stamp: Vec<u64>,
    path_no: u64,
    lower: Vec<u8>,
}

impl LikeSet {
    pub(crate) fn new(patterns: &[&str]) -> LikeSet {
        let patterns: Vec<Like> = patterns.iter().map(|p| Like::new(p)).collect();
        let mut anchored = Vec::new();
        let mut owner = Vec::new();
        let mut always = Vec::new();
        for (i, p) in patterns.iter().enumerate() {
            match p.anchor() {
                Some(a) => {
                    anchored.push(a.to_vec());
                    owner.push(i);
                }
                None => always.push(i),
            }
        }
        let anchors = (!anchored.is_empty())
            .then(|| {
                AhoCorasick::builder()
                    .match_kind(MatchKind::Standard)
                    .build(&anchored)
                    .ok()
            })
            .flatten();
        // An automaton that could not be built (never, for these sizes): every
        // pattern is checked in full, slower and as right.
        if anchors.is_none() {
            always = (0..patterns.len()).collect();
            owner.clear();
        }
        LikeSet {
            stamp: vec![0; patterns.len()],
            patterns,
            anchors,
            owner,
            always,
            path_no: 0,
            lower: Vec::new(),
        }
    }

    /// Whether `path` matches one of the patterns.
    pub(crate) fn is_match(&mut self, path: &str) -> bool {
        self.lower.clear();
        self.lower
            .extend(path.bytes().map(|b| b.to_ascii_lowercase()));
        self.path_no += 1;
        let no = self.path_no;
        let h = &self.lower;
        for &i in &self.always {
            if self.patterns[i].matches(h) {
                return true;
            }
        }
        if let Some(ac) = &self.anchors {
            for m in ac.find_overlapping_iter(h) {
                let i = self.owner[m.pattern().as_usize()];
                if self.stamp[i] != no {
                    self.stamp[i] = no;
                    if self.patterns[i].matches(h) {
                        return true;
                    }
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    /// What SQLite's own `LIKE` says, for every pattern and path: the matcher
    /// must give the same answer (it replaces that query).
    #[test]
    fn it_matches_what_sqlite_like_matches() {
        let patterns = [
            "%/prefetch/%.pf",
            "%.automaticdestinations-ms",
            "%/index.dat",
            "%/opera_touch.sqlite",
            "%/sessions/session_%",
            "%/container_v1/stores/data-%.sqlite",
            "%/.ds_store",
            "%/webcache/webcachev01.dat",
            "%",
            "a_c",
            "abc%",
            "%abc",
            "%a%b%c%",
            "%/%/%/x",
            "_",
            "%_%",
            "é%",
            "%.sqlite",
            "x%x",
        ];
        let paths = [
            "/Windows/Prefetch/CHROME.EXE-1234.pf",
            "/windows/prefetch/.pf",
            "/Users/a/AppData/x.automaticDestinations-ms",
            "/Users/a/Index.dat",
            "/a/Opera_Touch.sqlite",
            "/a/operaXtouch.sqlite",
            "/a/operaétouch.sqlite",
            "/a/opera-touch.sqlite",
            "/a/sessions/Session_1",
            "/a/sessions/session",
            "/c/container_v1/stores/data-1.sqlite",
            "/c/container_v1/stores/data-.sqlite",
            "/u/.DS_Store",
            "/u/x/.ds_store/y",
            "/WebCache/WebCacheV01.dat",
            "abc",
            "abcabc",
            "ab",
            "aXc",
            "aéc",
            "a€c",
            "éa",
            "x",
            "xx",
            "xax",
            "/a/b/c/x",
            "/a/b/x",
            "",
            "ab c",
            "a1b2c3",
            "/mixed/Path.SQLITE",
            "😀",
        ];
        let db = Connection::open_in_memory().unwrap();
        for pattern in patterns {
            let mut set = LikeSet::new(&[pattern]);
            for path in paths {
                let sql: bool = db
                    .query_row("SELECT ?1 LIKE ?2", [path, pattern], |r| r.get(0))
                    .unwrap();
                assert_eq!(set.is_match(path), sql, "{pattern:?} on {path:?}");
            }
        }
        // The union of several, found through the anchors.
        let mut set = LikeSet::new(&patterns[..8]);
        for path in paths {
            let sql = patterns[..8].iter().any(|p| {
                db.query_row("SELECT ?1 LIKE ?2", [path, p], |r| r.get::<_, bool>(0))
                    .unwrap()
            });
            assert_eq!(set.is_match(path), sql, "{path:?}");
        }
    }
}
