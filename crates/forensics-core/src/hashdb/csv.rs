//! CSV, the exchange format of hash databases: what a file's columns hold
//! ([`analyze_csv`], for the user to check before importing) and the import
//! itself ([`HashDb::import_csv`]), streamed -- an NSRL-sized file is
//! gigabytes -- into the base's external sort, duplicates dropped by the
//! merge.

use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use super::{db_err, parse_digest, HashDb};
use crate::error::ForensicsError;
use crate::job::CancellationToken;

/// Data rows looked at to describe a file.
const SAMPLE_ROWS: usize = 20;
/// Rows between two progress reports / cancellation checks.
const BATCH: usize = 50_000;
/// A line longer than this is not a hash list's (refused, not buffered).
const MAX_LINE: usize = 1 << 20;

/// One column of a CSV file, as seen in its first rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsvColumn {
    pub index: usize,
    /// Its header, when the file has one.
    pub header: Option<String>,
    /// Its first values.
    pub samples: Vec<String>,
}

/// What [`analyze_csv`] found, and its guess of which column holds each of
/// a base's algorithms -- for the user to check and correct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsvAnalysis {
    pub delimiter: char,
    pub has_header: bool,
    pub columns: Vec<CsvColumn>,
    /// Per algorithm of the base, in its order: the column guessed.
    pub mapping: Vec<Option<usize>>,
}

/// How to read a file, as confirmed by the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportPlan {
    pub delimiter: char,
    pub has_header: bool,
    /// Per algorithm of the base, in its order: the column holding it.
    pub columns: Vec<usize>,
}

/// An import's outcome.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// Data rows read (header and blank lines not counted).
    pub lines: u64,
    pub imported: u64,
    /// Rows already in the base, or repeated in the file.
    pub duplicates: u64,
    /// Rows without a valid digest for every algorithm of the base.
    pub rejected: u64,
    /// Stopped by the user: the rows above were imported, no more.
    pub cancelled: bool,
}

/// `line`'s fields: `delimiter`-separated, `"`-quoted fields with `""` for
/// a quote inside.
pub fn split_fields(line: &str, delimiter: char) -> Vec<String> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                field.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            c if c == delimiter && !quoted => fields.push(std::mem::take(&mut field)),
            c => field.push(c),
        }
    }
    fields.push(field);
    fields
}

/// The likeliest separator of `line`: the most frequent of `,` `;` tab `|`
/// outside quotes (`,` when none).
fn guess_delimiter(line: &str) -> char {
    let mut best = (',', 0);
    for d in [',', ';', '\t', '|'] {
        let n = split_fields(line, d).len() - 1;
        if n > best.1 {
            best = (d, n);
        }
    }
    best.0
}

/// A header cell reduced to letters and digits, lowercase.
fn normalized(header: &str) -> String {
    header
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Whether header `h` names `algorithm` (`SHA-1`, `sha1`, `"SHA1 hash"`...).
fn header_names(h: &str, algorithm: &str) -> bool {
    let h = normalized(h);
    let a = normalized(algorithm);
    let aliases: &[&str] = match a.as_str() {
        "crc32" => &["crc32", "crc"],
        "blake2" => &["blake2", "blake2b", "blake2b512"],
        _ => &[],
    };
    h == a || h.starts_with(&a) || aliases.iter().any(|x| h == *x)
}

/// Whether `text` is a digest of any supported algorithm.
fn is_any_digest(text: &str) -> bool {
    crate::hash::all_algorithms()
        .iter()
        .any(|a| parse_digest(a.name(), text).is_some())
        || crate::perceptual::Algorithm::ALL
            .iter()
            .any(|a| parse_digest(a.name(), text).is_some())
}

/// Reads the next line (lossy UTF-8, a BOM dropped), `None` at the end.
/// Returns the bytes consumed too, for progress.
fn next_line(
    reader: &mut impl BufRead,
    buf: &mut Vec<u8>,
) -> std::io::Result<Option<(String, u64)>> {
    buf.clear();
    let n = reader
        .by_ref()
        .take(MAX_LINE as u64 + 1)
        .read_until(b'\n', buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_LINE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "ligne de plus de 1 Mio : ce n'est pas une liste d'empreintes",
        ));
    }
    let bytes = buf.strip_prefix(b"\xef\xbb\xbf").unwrap_or(buf);
    let text = String::from_utf8_lossy(bytes)
        .trim_end_matches(['\r', '\n'])
        .to_string();
    Ok(Some((text, n as u64)))
}

/// Describes `path` for a base of `algorithms`: separator, header, the
/// first values of each column, and which column likely holds each
/// algorithm -- by its header's name, else by the length of its values.
pub fn analyze_csv(path: &Path, algorithms: &[String]) -> Result<CsvAnalysis, ForensicsError> {
    let file = std::fs::File::open(path).map_err(ForensicsError::Io)?;
    let mut reader = BufReader::new(file);
    let mut buf = Vec::new();
    let mut lines = Vec::new();
    while lines.len() <= SAMPLE_ROWS {
        match next_line(&mut reader, &mut buf).map_err(ForensicsError::Io)? {
            Some((line, _)) if line.trim().is_empty() => continue,
            Some((line, _)) => lines.push(line),
            None => break,
        }
    }
    let Some(first) = lines.first() else {
        return Err(db_err("fichier vide"));
    };
    let delimiter = guess_delimiter(first);
    let rows: Vec<Vec<String>> = lines.iter().map(|l| split_fields(l, delimiter)).collect();
    // A header: a first row with no digest in it, above rows that have one.
    let has_header = !rows[0].iter().any(|f| is_any_digest(f))
        && rows
            .iter()
            .skip(1)
            .any(|r| r.iter().any(|f| is_any_digest(f)));
    let width = rows.iter().map(Vec::len).max().unwrap_or(0);
    let data = &rows[usize::from(has_header)..];
    let columns: Vec<CsvColumn> = (0..width)
        .map(|i| CsvColumn {
            index: i,
            header: has_header.then(|| rows[0].get(i).cloned().unwrap_or_default()),
            samples: data
                .iter()
                .take(SAMPLE_ROWS)
                .filter_map(|r| r.get(i).cloned())
                .collect(),
        })
        .collect();

    let mut mapping: Vec<Option<usize>> = vec![None; algorithms.len()];
    let mut taken = vec![false; width];
    // By name first: the most reliable clue.
    for (k, algorithm) in algorithms.iter().enumerate() {
        if let Some(c) = columns.iter().find(|c| {
            !taken[c.index]
                && c.header
                    .as_deref()
                    .is_some_and(|h| header_names(h, algorithm))
        }) {
            mapping[k] = Some(c.index);
            taken[c.index] = true;
        }
    }
    // Then by shape: every sampled value a digest of the algorithm.
    for (k, algorithm) in algorithms.iter().enumerate() {
        if mapping[k].is_some() {
            continue;
        }
        if let Some(c) = columns.iter().find(|c| {
            !taken[c.index]
                && !c.samples.is_empty()
                && c.samples
                    .iter()
                    .all(|v| parse_digest(algorithm, v).is_some())
        }) {
            mapping[k] = Some(c.index);
            taken[c.index] = true;
        }
    }
    Ok(CsvAnalysis {
        delimiter,
        has_header,
        columns,
        mapping,
    })
}

impl HashDb {
    /// Imports `path` read as `plan` says: a row with a valid digest for
    /// every algorithm of the base is added (or counted a duplicate), any
    /// other is rejected. `on_progress(bytes read, file size)`. Cancelling
    /// keeps what was imported so far.
    pub fn import_csv(
        &mut self,
        path: &Path,
        plan: &ImportPlan,
        cancel: &CancellationToken,
        on_progress: &mut dyn FnMut(u64, u64),
    ) -> Result<ImportReport, ForensicsError> {
        let result = self.import_csv_inner(path, plan, cancel, on_progress);
        if result.is_err() {
            // Sorted runs and half-written files: not left behind.
            self.remove_temporary_files();
        }
        result.map_err(|e| match e {
            ForensicsError::Io(io) if io.kind() == std::io::ErrorKind::StorageFull => db_err(
                "espace disque insuffisant : un import a besoin temporairement d'environ trois \
                 fois la taille de la base dans son dossier (la base n'a pas été modifiée)",
            ),
            other => other,
        })
    }

    fn import_csv_inner(
        &mut self,
        path: &Path,
        plan: &ImportPlan,
        cancel: &CancellationToken,
        on_progress: &mut dyn FnMut(u64, u64),
    ) -> Result<ImportReport, ForensicsError> {
        if plan.columns.len() != self.info.algorithms.len() {
            return Err(db_err("une colonne par algorithme de la base est attendue"));
        }
        let file = std::fs::File::open(path).map_err(ForensicsError::Io)?;
        let total = file.metadata().map(|m| m.len()).unwrap_or(0);
        let mut reader = BufReader::with_capacity(1 << 20, file);
        let mut buf = Vec::new();
        let mut report = ImportReport::default();
        let mut read = 0u64;
        let mut header_pending = plan.has_header;
        let mut staging = self.staging();
        let mut record = Vec::with_capacity(64);
        let mut in_batch = 0usize;
        // Rows read so far -- all of them, or up to a cancellation -- are
        // sorted on the side, then merged with the base in one pass.
        while let Some((line, n)) = next_line(&mut reader, &mut buf).map_err(ForensicsError::Io)? {
            read += n;
            if line.trim().is_empty() {
                continue;
            }
            if std::mem::take(&mut header_pending) {
                continue;
            }
            report.lines += 1;
            let fields = split_fields(&line, plan.delimiter);
            let values: Option<Vec<&str>> = plan
                .columns
                .iter()
                .map(|&c| fields.get(c).map(String::as_str))
                .collect();
            record.clear();
            match values.map(|v| self.row_into(&v, &mut record)) {
                Some(Ok(())) => {
                    self.stage(&mut staging, &record)?;
                    in_batch += 1;
                }
                _ => report.rejected += 1,
            }
            if in_batch >= BATCH {
                in_batch = 0;
                on_progress(read, total);
                if cancel.is_cancelled() {
                    report.cancelled = true;
                    break;
                }
            }
        }
        // Merging: shown as a full bar.
        on_progress(total, total);
        let staged = staging.staged;
        report.imported = self.commit(staging)?;
        report.duplicates = staged - report.imported;
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_fields_and_separators() {
        assert_eq!(split_fields(r#""a,b",c,"d""e""#, ','), ["a,b", "c", "d\"e"]);
        assert_eq!(split_fields("a;b;;c", ';'), ["a", "b", "", "c"]);
        assert_eq!(guess_delimiter("a\tb\tc"), '\t');
        assert_eq!(guess_delimiter(r#""x;y","z""#), ',');
        assert_eq!(
            guess_delimiter("da39a3ee5e6b4b0d3255bfef95601890afd80709"),
            ','
        );
    }

    #[test]
    fn header_names_are_matched_loosely() {
        assert!(header_names("SHA-1", "SHA-1"));
        assert!(header_names("\"sha1\"", "SHA-1"));
        assert!(header_names("SHA256 hash", "SHA-256"));
        assert!(!header_names("SHA-256", "SHA-1"));
        assert!(header_names("CRC", "CRC-32"));
        assert!(header_names("Blake2b-512", "BLAKE2"));
        assert!(!header_names("FileName", "MD5"));
    }
}
