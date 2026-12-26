//! The Program Compatibility Assistant's own records, Windows 11 22H2 and
//! later (`Windows\appcompat\pca`): a program Windows had to look at -- one
//! that failed to install, exited abnormally, or was handed to a compatibility
//! shim -- with the time it ran, in **UTC** (checked against the Prefetch time
//! of the same launch to the second). Plain text, `|`-separated:
//! - `PcaAppLaunchDic.txt` (UTF-8): `path|time` for the programs launched
//!   (the last launch of each path);
//! - `PcaGeneralDb0.txt`, `PcaGeneralDb1.txt` (UTF-16, usually without a byte
//!   order mark): `time|status|path|product|vendor|version|program id|message`,
//!   one line for each event; the program id is the AmCache's;
//! - `PcaWallpaperApp.txt` (UTF-16, `key=value` lines): the application a
//!   wallpaper was set from (empty on every volume seen: only filled when a
//!   row has a value, **not verified on one that is**).
//!
//! A path is kept as written -- `%USERPROFILE%`, `%programfiles%` and so on.

use super::Input;
use crate::case::windows_artifacts::NewArtifact;

const MAX_BYTES: u64 = 64 << 20;
const MAX_ROWS: usize = 500_000;

/// The text of a file: UTF-16 with or without a byte order mark (PCA writes
/// none), else UTF-8.
fn text(bytes: &[u8]) -> String {
    let utf16_without_mark =
        bytes.len() >= 4 && bytes[1] == 0 && bytes[3] == 0 && bytes[0] != 0 && bytes[2] != 0;
    if utf16_without_mark {
        encoding_rs::UTF_16LE.decode(bytes).0.into_owned()
    } else {
        super::powershell::decode(bytes)
    }
}

/// What a `PcaGeneralDb` status stands for, from the messages Windows writes
/// with them (seen on three volumes: 0, 2 and 3).
fn status(n: &str) -> String {
    match n {
        "0" => "installer failed".into(),
        "2" => "abnormal process exit".into(),
        "3" => "compatibility resolver called".into(),
        other => format!("status {other}"),
    }
}

fn row(file: &str, path: &str, when: Option<&str>, source: &str) -> NewArtifact {
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path).to_string();
    // `2024-01-02 03:04:05.250`: kept to the second like every other time.
    let when = when
        .map(|w| w.trim().split('.').next().unwrap_or("").to_string())
        .filter(|w| w.len() == 19);
    let mut r = NewArtifact {
        kind: "pca".into(),
        occurred: when.clone(),
        title: Some(name.clone()),
        origin_locator: Some(file.to_string()),
        ..Default::default()
    };
    r.data.insert("file_name".into(), name.into());
    r.data.insert("path".into(), path.into());
    if let Some(w) = when {
        r.data.insert("last_execution".into(), w.into());
    }
    r.data.insert("source".into(), source.into());
    r
}

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(MAX_BYTES))
        .map_err(|e| e.to_string())?;
    let body = text(&bytes);
    let file = input.path.rsplit(['/', '\\']).next().unwrap_or("");
    let lower = file.to_ascii_lowercase();
    let mut rows = Vec::new();
    if lower.starts_with("pcageneraldb") {
        for line in body.lines().filter(|l| !l.trim().is_empty()).take(MAX_ROWS) {
            let f: Vec<&str> = line.split('|').collect();
            if f.len() < 3 {
                continue;
            }
            let mut r = row(file, f[2], Some(f[0]), "PcaGeneralDb");
            let get = |i: usize| f.get(i).map(|s| s.trim()).filter(|s| !s.is_empty());
            let d = &mut r.data;
            d.insert("run_status".into(), status(f[1].trim()).into());
            for (key, i) in [
                ("product", 3),
                ("vendor", 4),
                ("version", 5),
                ("program_id", 6),
            ] {
                if let Some(v) = get(i) {
                    d.insert(key.into(), v.into());
                }
            }
            if let Some(message) = get(7) {
                d.insert("message".into(), message.into());
                // `Abnormal process exit with code 0xc000042c`
                if let Some(code) = message.split("code ").nth(1) {
                    d.insert("exit_code".into(), code.trim().into());
                }
            }
            rows.push(r);
        }
    } else if lower == "pcaapplaunchdic.txt" {
        for line in body.lines().filter(|l| !l.trim().is_empty()).take(MAX_ROWS) {
            let Some((path, when)) = line.rsplit_once('|') else {
                continue;
            };
            rows.push(row(file, path, Some(when), "PcaAppLaunchDic"));
        }
    } else {
        // `PcaWallpaperApp.txt`: `AppExeName=`, `AppExePath=`, `AppName=`, `Region=`.
        let value = |key: &str| {
            body.lines()
                .find_map(|l| l.strip_prefix(key))
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        if let Some(path) = value("AppExePath=").or_else(|| value("AppExeName=")) {
            let mut r = row(file, &path, None, "PcaWallpaperApp");
            if let Some(name) = value("AppName=") {
                r.data.insert("product".into(), name.into());
            }
            rows.push(r);
        }
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::datasource::memory::BytesSource;

    fn rows(name: &str, bytes: Vec<u8>) -> Vec<NewArtifact> {
        let path = format!("/Windows/appcompat/pca/{name}");
        let input = Input {
            path: &path,
            source: Arc::new(BytesSource::new(bytes)),
            sibling: &|_| None,
        };
        read(&input).unwrap()
    }

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn get<'a>(r: &'a NewArtifact, k: &str) -> Option<&'a str> {
        r.data.get(k).and_then(|v| v.as_str())
    }

    #[test]
    fn launches_come_with_their_time_in_utc() {
        let r = rows(
            "PcaAppLaunchDic.txt",
            b"C:\\Users\\Lucas\\Downloads\\Firefox Installer.exe|2024-01-02 03:04:05.250\nC:\\a|b\n".to_vec(),
        );
        assert_eq!(r.len(), 2);
        assert_eq!(get(&r[0], "file_name"), Some("Firefox Installer.exe"));
        assert_eq!(get(&r[0], "last_execution"), Some("2024-01-02 03:04:05"));
        assert_eq!(r[0].occurred.as_deref(), Some("2024-01-02 03:04:05"));
        // A line whose time is not one still lists the program.
        assert_eq!(get(&r[1], "last_execution"), None);
    }

    #[test]
    fn the_general_database_gives_status_program_and_exit_code() {
        let text = "2024-01-02 03:14:05.250|0|%USERPROFILE%\\downloads\\virtualbox-7.0.14-win.exe|oracle vm virtualbox|oracle and/or its affiliates|7.0.14.161095|00060123abcd|Installer failed\n\
                    2024-01-02 03:24:05.250|2|%USERPROFILE%\\downloads\\x.exe|||||Abnormal process exit with code 0xc000042c\n\
                    2024-01-02 03:34:05.250|3|%programdata%\\package cache\\vc_redist.x64.exe|||||PCA resolve is called, resolver name: DetectorShim_KernelDriver, result: 0\n";
        // Without a byte order mark, as Windows writes it.
        let r = rows("PcaGeneralDb0.txt", utf16(text));
        assert_eq!(r.len(), 3);
        assert_eq!(get(&r[0], "run_status"), Some("installer failed"));
        assert_eq!(get(&r[0], "product"), Some("oracle vm virtualbox"));
        assert_eq!(get(&r[0], "version"), Some("7.0.14.161095"));
        assert_eq!(get(&r[0], "program_id"), Some("00060123abcd"));
        assert_eq!(get(&r[1], "run_status"), Some("abnormal process exit"));
        assert_eq!(get(&r[1], "exit_code"), Some("0xc000042c"));
        assert_eq!(get(&r[1], "product"), None);
        assert_eq!(
            get(&r[2], "run_status"),
            Some("compatibility resolver called")
        );
        assert_eq!(get(&r[2], "exit_code"), None);
        // With one it reads the same.
        let mut marked = vec![0xFF, 0xFE];
        marked.extend(utf16(text));
        assert_eq!(rows("PcaGeneralDb1.txt", marked).len(), 3);
        assert!(rows("PcaGeneralDb1.txt", Vec::new()).is_empty());
    }

    #[test]
    fn an_empty_wallpaper_record_gives_no_row() {
        let empty = utf16("AppExeName=\nAppExePath=\nAppName=\nRegion=France");
        assert!(rows("PcaWallpaperApp.txt", empty).is_empty());
        let filled =
            utf16("AppExeName=w.exe\nAppExePath=C:\\Apps\\w.exe\nAppName=Wall\nRegion=France");
        let r = rows("PcaWallpaperApp.txt", filled);
        assert_eq!(get(&r[0], "path"), Some("C:\\Apps\\w.exe"));
        assert_eq!(get(&r[0], "product"), Some("Wall"));
    }

    #[test]
    fn damaged_files_never_panic() {
        let base =
            utf16("2024-01-02 03:14:05.250|0|%USERPROFILE%\\a.exe|p|v|1|id|Installer failed\n");
        let mut seed = 5u32;
        for name in [
            "PcaGeneralDb0.txt",
            "PcaAppLaunchDic.txt",
            "PcaWallpaperApp.txt",
        ] {
            for _ in 0..200 {
                let mut b = base.clone();
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                b.truncate((seed as usize >> 8) % (b.len() + 1));
                if !b.is_empty() {
                    let at = (seed as usize >> 4) % b.len();
                    b[at] ^= 0xFF;
                }
                let _ = rows(name, b);
            }
        }
    }

    #[test]
    fn the_four_files_are_recognised_in_their_folder_only() {
        use crate::artifacts::{classify, Role};
        for n in [
            "PcaAppLaunchDic.txt",
            "PcaGeneralDb0.txt",
            "PcaGeneralDb1.txt",
            "PcaWallpaperApp.txt",
        ] {
            assert_eq!(
                classify(&format!("/Windows/appcompat/pca/{n}")),
                Some(Role::Pca),
                "{n}"
            );
            assert_eq!(classify(&format!("/Users/a/{n}")), None, "{n}");
        }
    }

    /// `FORENSICS_PCA_DIR=<folder with the PCA files>`: what each file gives.
    #[test]
    #[ignore]
    fn real_pca_files() {
        let Ok(dir) = std::env::var("FORENSICS_PCA_DIR") else {
            return;
        };
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let r = rows(&name, std::fs::read(e.path()).unwrap());
            println!("{name}: {} rows", r.len());
            for x in r.iter().take(3) {
                println!("  {:?}", x.data);
            }
        }
    }
}
