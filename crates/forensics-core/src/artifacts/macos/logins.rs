//! Who was logged in, from `/private/var/run/utmpx` (the record `last` and `who`
//! read): one entry per boot, console login, terminal or remote session, with its
//! user, line, process, host and time. The file is the current boot's -- older
//! sessions are in the system logs -- but on a machine seized running it says who
//! was on the console and when they came in.
//!
//! Layout (macOS, 628 bytes a record; the first is the header `utmpx-1.00`): user
//! 256, id 4, line 32, pid i32, type i16 (+2 padding), seconds i32, microseconds
//! i32, host 256, 64 reserved. Checked on a real file (Mac Studio, macOS 26.0.1).

use super::*;

const RECORD: usize = 628;
/// A file is never read past this many records.
const MAX_RECORDS: usize = 200_000;

fn c_string(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).trim().to_string()
}

fn event(kind: i16) -> Option<&'static str> {
    Some(match kind {
        1 => "run level",
        2 => "boot",
        3 => "old time",
        4 => "new time",
        5 => "init process",
        6 => "login process",
        7 => "login",
        8 => "logout",
        9 => "accounting",
        10 => "signature",
        11 => "shutdown",
        _ => return None,
    })
}

pub(super) fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let len = input.source.len().min((RECORD * MAX_RECORDS) as u64);
    let bytes = input.source.read_range(0..len).map_err(|e| e.to_string())?;
    if !bytes.starts_with(b"utmpx-1.00") {
        return Ok(Vec::new());
    }
    let mut rows = Vec::new();
    // The header is the first record.
    for rec in bytes.chunks_exact(RECORD).skip(1) {
        let kind = i16::from_le_bytes([rec[296], rec[297]]);
        let Some(what) = event(kind) else {
            continue;
        };
        let secs = i32::from_le_bytes([rec[300], rec[301], rec[302], rec[303]]);
        let user = c_string(&rec[..256]);
        let line = c_string(&rec[260..292]);
        let host = c_string(&rec[308..564]);
        let pid = i32::from_le_bytes([rec[292], rec[293], rec[294], rec[295]]);
        let date = unix_text(i64::from(secs));
        let mut a = row("macos.logins");
        a.occurred = date.clone();
        a.title = Some(format!("{what} {user} {line}").trim().to_string());
        put(&mut a, "user", Some(user).filter(|u| !u.is_empty()));
        put(&mut a, "event", Some(what.into()));
        put(&mut a, "line", Some(line).filter(|l| !l.is_empty()));
        put_number(&mut a, "pid", Some(i64::from(pid)));
        put(&mut a, "host", Some(host).filter(|h| !h.is_empty()));
        put(&mut a, "date", date);
        rows.push(a);
    }
    Ok(rows)
}
