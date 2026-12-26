//! PowerShell command history: PSReadLine (the console's line editor, on by
//! default since Windows 10) writes every command typed to
//! `<profile>\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\
//! <host>_history.txt`, one per line, no date -- `ConsoleHost` for the console,
//! `Visual Studio Code Host`, `Windows PowerShell ISE Host`. A command
//! continued over several lines (a trailing backtick) is several rows.
//! The file's own dates are on its row in the file browser.

use super::Input;
use crate::case::windows_artifacts::NewArtifact;

/// Bytes read of a history at most, and rows given (PSReadLine itself keeps
/// 4 096 commands: a file much longer is not one).
const MAX_BYTES: u64 = 16 << 20;
const MAX_ROWS: usize = 200_000;

/// Text written as UTF-16LE without a byte order mark (a Windows 7
/// `Report.wer`): Latin text whose every other byte is zero, from the start.
fn is_bomless_utf16le(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(16) & !1];
    head.len() >= 8
        && head.chunks_exact(2).all(|c| {
            c[1] == 0
                && (c[0] == b'\t' || c[0] == b'\n' || c[0] == b'\r' || c[0] >= 0x20 && c[0] < 0x7f)
        })
}

/// The text of a file: UTF-8 (with or without a byte order mark), or UTF-16
/// when a byte order mark says so -- or, with none, when it plainly is.
pub(super) fn decode(bytes: &[u8]) -> String {
    if is_bomless_utf16le(bytes) {
        return encoding_rs::UTF_16LE.decode(bytes).0.into_owned();
    }
    match bytes {
        [0xFF, 0xFE, rest @ ..] => encoding_rs::UTF_16LE.decode(rest).0.into_owned(),
        [0xFE, 0xFF, rest @ ..] => encoding_rs::UTF_16BE.decode(rest).0.into_owned(),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(MAX_BYTES))
        .map_err(|e| e.to_string())?;
    let text = decode(&bytes);
    let file = input.path.rsplit(['/', '\\']).next().unwrap_or("");
    let host = file.strip_suffix("_history.txt").unwrap_or(file);
    Ok(text
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .take(MAX_ROWS)
        .map(|(i, line)| {
            let mut row = NewArtifact {
                kind: "powershell_history".into(),
                title: Some(line.to_string()),
                origin_locator: Some(format!("line {}", i + 1)),
                ..Default::default()
            };
            row.data.insert("command".into(), line.into());
            row.data.insert("line".into(), (i as u64 + 1).into());
            row.data.insert("host".into(), host.into());
            row
        })
        .collect())
}
