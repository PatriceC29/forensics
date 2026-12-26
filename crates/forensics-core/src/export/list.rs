//! The list the file browser's and the artefact tables' "Exporter la liste…" builds
//! (TSV, HTML, XML: the interface formats it, with the columns and the notation the
//! examiner chose) is written here, **a chunk at a time** -- an event log has millions
//! of rows, never all in memory. **Never over a file already there** (`create_new`, as
//! every output of the application): a name taken gets ` (2)`, ` (3)`...; a list split
//! into several files gets ` (1)`, ` (2)`... before the extension.

use std::fs::File;
use std::path::{Path, PathBuf};

/// Creates the file `index` (from 0) of a list of `parts` files beside `dest`'s name,
/// in `dest`'s folder: `dest` itself for one part, `<stem> (1).<ext>`... for several.
pub fn create_list_file(dest: &Path, index: u32, parts: u32) -> std::io::Result<(PathBuf, File)> {
    let dir = dest
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stem = dest
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| std::io::Error::other("no file name"))?;
    let ext = dest.extension().and_then(|e| e.to_str());
    let base = if parts <= 1 {
        stem.to_string()
    } else {
        format!("{stem} ({})", index.saturating_add(1))
    };
    for taken in 0..1000u32 {
        let named = if taken == 0 {
            base.clone()
        } else {
            format!("{base} ({})", taken + 1)
        };
        let path = dir.join(match ext {
            Some(e) => format!("{named}.{e}"),
            None => named,
        });
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "no free file name",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn a_list_is_written_beside_what_is_there_never_over_it() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("liste.tsv");
        std::fs::write(&dest, "evidence").unwrap();
        let (one, mut f) = create_list_file(&dest, 0, 1).unwrap();
        f.write_all(b"a").unwrap();
        assert_eq!(one, dir.path().join("liste (2).tsv"));
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "evidence");
        // Several parts: numbered before the extension, each one new.
        let names: Vec<_> = (0..3)
            .map(|i| {
                let (p, _) = create_list_file(&dest, i, 3).unwrap();
                p.file_name().unwrap().to_str().unwrap().to_string()
            })
            .collect();
        assert_eq!(
            names,
            ["liste (1).tsv", "liste (2) (2).tsv", "liste (3).tsv"]
        );
        assert_eq!(std::fs::read_to_string(&one).unwrap(), "a");
        // Not a name, not a folder: an error, nothing written.
        assert!(create_list_file(Path::new("/"), 0, 1).is_err());
        assert!(create_list_file(&dir.path().join("absent").join("x.tsv"), 0, 1).is_err());
    }
}
