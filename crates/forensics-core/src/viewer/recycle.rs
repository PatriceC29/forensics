//! Windows Recycle Bin index files, shown as what they record: for a `$I<id>`
//! (Vista and later, one per deleted file) the original path, the size and the
//! deletion time; for an `INFO2` (before Vista, one per folder) the same for
//! each line. The layouts are read by `filesystem::recycle_bin`, which also
//! pairs them with the `$R` entries in the file browser.

use std::sync::Arc;

use super::{ViewOptions, ViewerContent, ViewerOutput, ViewerProvider};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::archive::{le32, le64};
use crate::filesystem::recycle_bin::{
    info2_records, parse_i, RecycleRecord, MAX_INFO2_LEN, MAX_I_LEN,
};

/// Records of an `INFO2` shown at most (each is a block of its own).
const MAX_SHOWN: usize = 500;

type Group = Vec<(String, String)>;

fn is_index_name(name: &str) -> bool {
    name.to_ascii_lowercase().starts_with("$i")
}

fn is_info2_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("info2")
}

/// A `$I` (version 1 or 2) or an `INFO2` (version 4 or 5, a believable record
/// size), told by the name and the header.
pub fn accepts(head: &[u8], name: &str) -> bool {
    if is_index_name(name) {
        return head.len() >= 24 && matches!(le64(head, 0), Some(1 | 2));
    }
    is_info2_name(name)
        && matches!(le32(head, 0), Some(4 | 5))
        && le32(head, 12).is_some_and(|s| (280..=4096).contains(&s))
}

fn push(g: &mut Group, code: &str, v: impl Into<String>) {
    let v = v.into();
    if !v.is_empty() {
        g.push((code.into(), v));
    }
}

/// The fields of one record. `content`: the name of the file that holds the
/// deleted data (`$R<id><ext>`, `D<drive><n><ext>`).
fn record_group(r: &RecycleRecord, content: String) -> Group {
    let mut g = Group::new();
    push(&mut g, "recycleOriginalPath", r.original_path.clone());
    push(&mut g, "recycleOriginalName", r.original_name().to_string());
    push(&mut g, "recycleSize", r.size.to_string());
    if let Some(d) = &r.deleted {
        push(&mut g, "recycleDeleted", d.clone());
    }
    push(&mut g, "recycleContent", content);
    g
}

/// `$I<id><ext>` -> `$R<id><ext>`.
fn content_of_index(name: &str) -> String {
    format!("$R{}", name.get(2..).unwrap_or_default())
}

/// `Dc12.txt` for drive 2 (`C`), record 12 and an original name `x.txt`.
fn content_of_info2(drive: u32, n: u32, original: &str) -> String {
    let letter = char::from(b'a'.wrapping_add(u8::try_from(drive).unwrap_or(0).min(25)));
    let ext = original
        .rsplit(['\\', '/'])
        .next()
        .and_then(|f| f.rfind('.').map(|i| &f[i..]))
        .unwrap_or_default();
    format!("D{letter}{n}{ext}")
}

pub fn parse(bytes: &[u8], name: &str) -> Option<Vec<(String, Group)>> {
    if is_index_name(name) {
        let record = parse_i(bytes)?;
        let version = le64(bytes, 0)?;
        let mut g = Group::new();
        push(
            &mut g,
            "recycleFormat",
            format!(
                "$I version {version} ({})",
                if version == 1 {
                    "Windows Vista - 10 1607"
                } else {
                    "Windows 10 1703+"
                }
            ),
        );
        g.extend(record_group(&record, content_of_index(name)));
        return Some(vec![("recycle".into(), g)]);
    }
    let version = le32(bytes, 0)?;
    let size = le32(bytes, 12)?;
    let records = info2_records(bytes);
    let mut info = Group::new();
    push(
        &mut info,
        "recycleFormat",
        format!("INFO2 version {version}"),
    );
    push(&mut info, "recycleRecordSize", size.to_string());
    push(&mut info, "recycleRecordCount", records.len().to_string());
    let mut groups = vec![("recycleInfo".to_string(), info)];
    for (i, (n, drive, record)) in records.iter().enumerate().take(MAX_SHOWN) {
        let mut g = record_group(record, content_of_info2(*drive, *n, &record.original_path));
        let letter = char::from(b'A'.wrapping_add(u8::try_from(*drive).unwrap_or(0).min(25)));
        g.insert(2, ("recycleDrive".into(), format!("{letter}:")));
        g.insert(3, ("recycleRecordNumber".into(), n.to_string()));
        groups.push((format!("recycleRecord:{}", i + 1), g));
    }
    Some(groups)
}

pub struct RecycleViewer;

impl ViewerProvider for RecycleViewer {
    fn name(&self) -> &'static str {
        "recycle"
    }

    fn accepts(&self, head: &[u8], name: &str) -> bool {
        accepts(head, name)
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        name: &str,
        _options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        let max = if is_info2_name(name) {
            MAX_INFO2_LEN
        } else {
            MAX_I_LEN
        };
        let bytes = source.read_range(0..source.len().min(max as u64))?;
        Ok(parse(&bytes, name).map(|groups| {
            ViewerOutput::content(
                "recycle",
                ViewerContent::Properties { groups },
                0,
                1,
                Vec::new(),
            )
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str, to: usize) -> Vec<u8> {
        let mut v: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
        v.resize(to, 0);
        v
    }

    fn filetime(unix: u64) -> [u8; 8] {
        ((unix + 11_644_473_600) * 10_000_000).to_le_bytes()
    }

    fn index_v1() -> Vec<u8> {
        let mut b = 1u64.to_le_bytes().to_vec();
        b.extend(1234u64.to_le_bytes());
        b.extend(filetime(1_700_000_000));
        b.extend(utf16(r"C:\Users\a\Documents\rapport.docx", 520));
        b
    }

    fn value<'a>(g: &'a Group, code: &str) -> Option<&'a str> {
        g.iter().find(|(c, _)| c == code).map(|(_, v)| v.as_str())
    }

    #[test]
    fn an_index_file_shows_what_was_deleted() {
        assert!(accepts(&index_v1(), "$IABC123.docx"));
        assert!(
            !accepts(&index_v1(), "report.docx"),
            "a name that is not an index"
        );
        assert!(!accepts(b"short", "$IABC123.docx"));
        let groups = parse(&index_v1(), "$IABC123.docx").unwrap();
        let g = &groups[0].1;
        assert_eq!(value(g, "recycleOriginalName"), Some("rapport.docx"));
        assert_eq!(value(g, "recycleSize"), Some("1234"));
        assert_eq!(value(g, "recycleDeleted"), Some("2023-11-14 22:13:20"));
        assert_eq!(value(g, "recycleContent"), Some("$RABC123.docx"));
        assert!(value(g, "recycleFormat").unwrap().contains("version 1"));
    }

    #[test]
    fn an_info2_lists_its_lines_with_the_name_of_each_deleted_file() {
        let mut b = Vec::new();
        b.extend(5u32.to_le_bytes());
        b.extend([0u8; 8]);
        b.extend(800u32.to_le_bytes());
        b.extend([0u8; 4]);
        for (n, path) in [(1u32, r"C:\Docs\notes.txt"), (2, r"C:\Docs\photo.jpg")] {
            let mut r = vec![0u8; 800];
            r[..path.len()].copy_from_slice(path.as_bytes());
            // The record number, then the drive (2 = C).
            r[260..264].copy_from_slice(&n.to_le_bytes());
            r[264..268].copy_from_slice(&2u32.to_le_bytes());
            r[268..276].copy_from_slice(&filetime(1_700_000_000));
            r[276..280].copy_from_slice(&99u32.to_le_bytes());
            b.extend(r);
        }
        assert!(accepts(&b, "INFO2"));
        assert!(!accepts(&b, "other"));
        let groups = parse(&b, "INFO2").unwrap();
        assert_eq!(groups.len(), 3);
        assert_eq!(value(&groups[0].1, "recycleRecordCount"), Some("2"));
        assert_eq!(value(&groups[1].1, "recycleContent"), Some("Dc1.txt"));
        assert_eq!(value(&groups[2].1, "recycleContent"), Some("Dc2.jpg"));
        assert_eq!(value(&groups[2].1, "recycleDrive"), Some("C:"));
    }

    #[test]
    fn the_registry_gives_an_index_file_to_this_viewer() {
        use crate::datasource::memory::BytesSource;
        let source: Arc<dyn DataSource> = Arc::new(BytesSource::new(index_v1()));
        let out = crate::viewer::ViewerRegistry::with_defaults()
            .render(&source, "$IABC123.docx", &ViewOptions::default())
            .unwrap()
            .unwrap();
        assert_eq!(out.viewer, "recycle");
        assert!(matches!(
            out.content,
            Some(ViewerContent::Properties { .. })
        ));
    }

    #[test]
    fn damage_never_panics() {
        let good = index_v1();
        for cut in 0..good.len() {
            let _ = parse(&good[..cut], "$I1");
        }
        for at in 0..good.len() {
            let mut bad = good.clone();
            bad[at] = 0xFF;
            let _ = parse(&bad, "$I1");
        }
        let _ = parse(&[0xFF; 64], "INFO2");
    }

    /// `FORENSICS_RECYCLE_DIR`: real `$I*` and `INFO2` files, shown.
    #[test]
    #[ignore]
    fn real_files_are_shown() {
        let Ok(dir) = std::env::var("FORENSICS_RECYCLE_DIR") else {
            return;
        };
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            // The extractor prefixes `<n>_`.
            let name = name
                .split_once('_')
                .map_or(name.clone(), |(_, n)| n.to_string());
            let bytes = std::fs::read(e.path()).unwrap();
            println!(
                "{name}: accepted {}",
                accepts(&bytes[..bytes.len().min(512)], &name)
            );
            for (g, items) in parse(&bytes, &name).unwrap_or_default().iter().take(4) {
                println!("  [{g}] {items:?}");
            }
        }
    }
}
