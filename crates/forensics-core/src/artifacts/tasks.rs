//! Scheduled tasks: one XML file per task under `Windows\System32\Tasks\`
//! (UTF-16 with a byte order mark as often as UTF-8). Malware persists with
//! them, so the whole definition is kept: who registered it and when, which
//! account it runs as, what starts it and what it runs. The last run time is
//! not in the XML (registry `TaskCache`: a later phase).
//!
//! Before Vista (Windows XP and 2003) a task is a binary `.job` file in
//! `Windows\Tasks\` (MS-TSCH "Job file format"): a 68-byte fixed part (status,
//! flags, last run as a local SYSTEMTIME), then length-prefixed UTF-16 strings
//! (program, parameters, working directory, creator, comment), user data and
//! the triggers (48 bytes each). Checked on the three jobs of a real XP SP3.

use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::viewer::xml::{self, El};

fn utf8(bytes: &[u8]) -> Vec<u8> {
    match bytes {
        [0xFF, 0xFE, rest @ ..] => encoding_rs::UTF_16LE
            .decode(rest)
            .0
            .into_owned()
            .into_bytes(),
        [0xFE, 0xFF, rest @ ..] => encoding_rs::UTF_16BE
            .decode(rest)
            .0
            .into_owned()
            .into_bytes(),
        [0xEF, 0xBB, 0xBF, rest @ ..] => rest.to_vec(),
        _ => bytes.to_vec(),
    }
}

fn text_of(parent: Option<&El>, name: &str) -> Option<String> {
    let t = parent?.child(name)?.text().trim().to_string();
    (!t.is_empty()).then_some(t)
}

/// `2023-11-14T22:13:20.1234567` -> `2023-11-14 22:13:20` (the task's own
/// clock: local time).
fn naive(date: &str) -> Option<String> {
    let d = date.trim();
    let d = d.split(['Z', '+']).next().unwrap_or(d);
    let d = d.replace('T', " ");
    let d = d.split('.').next().unwrap_or(&d).to_string();
    (d.len() >= 10 && d.as_bytes()[4] == b'-').then_some(d)
}

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(4 << 20))
        .map_err(|e| e.to_string())?;
    if input.path.to_ascii_lowercase().ends_with(".job") {
        return Ok(job(input.path, &bytes).into_iter().collect());
    }
    let bytes = utf8(&bytes);
    if !bytes.windows(5).any(|w| w == b"<Task") {
        // Not a task definition (the folder holds other files now and then).
        return Ok(Vec::new());
    }
    let root = xml::parse(&bytes).map_err(|e| e.to_string())?;
    let info = root.find("RegistrationInfo");
    let principal = root.find("Principal");
    let settings = root.find("Settings");
    let exec = root.find("Exec");

    // The task's name is its path below `Tasks\`.
    let norm = input.path.replace('\\', "/");
    let lower = norm.to_lowercase();
    let name = lower
        .find("/system32/tasks/")
        .map(|i| norm[i + "/system32/tasks/".len()..].to_string())
        .unwrap_or_else(|| norm.rsplit('/').next().unwrap_or("").to_string());

    let mut row = NewArtifact {
        kind: "scheduled_tasks".into(),
        title: Some(name.clone()),
        ..Default::default()
    };
    // Usually the writer's local time; with an offset (`+02:00`), its UTC
    // instant too; with `Z`, UTC only -- never UTC shown as local.
    let date = text_of(info, "Date");
    let stamped = date.as_deref().and_then(super::linux::stamp);
    let created = match &stamped {
        Some(s) if s.utc.is_some() => s.local.clone(),
        _ => date.as_deref().and_then(naive),
    };
    let created_utc = stamped.and_then(|s| s.utc);
    row.occurred = created.clone().or_else(|| created_utc.clone());
    let d = &mut row.data;
    d.insert("name".into(), name.into());
    let mut put = |c: &str, v: Option<String>| {
        if let Some(v) = v {
            d.insert(c.into(), v.into());
        }
    };
    put("command", text_of(exec, "Command"));
    put("arguments", text_of(exec, "Arguments"));
    put("working_dir", text_of(exec, "WorkingDirectory"));
    put("author", text_of(info, "Author"));
    put("created", created);
    put("created_utc", created_utc);
    put("description", text_of(info, "Description"));
    put(
        "run_as",
        text_of(principal, "UserId").or_else(|| text_of(principal, "GroupId")),
    );
    put("run_level", text_of(principal, "RunLevel"));
    put(
        "enabled",
        text_of(settings, "Enabled").or_else(|| Some("true".into())),
    );
    put(
        "hidden",
        text_of(settings, "Hidden").or_else(|| Some("false".into())),
    );
    if let Some(triggers) = root.find("Triggers") {
        let list: Vec<String> = triggers
            .elements()
            .map(|t| match text_of(Some(t), "StartBoundary") {
                Some(s) => format!("{} ({})", t.name, s),
                None => t.name.clone(),
            })
            .collect();
        if !list.is_empty() {
            row.data.insert("triggers".into(), list.into());
        }
    }
    Ok(vec![row])
}

fn u16_at(b: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?) as usize)
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// A length-prefixed (in characters, NUL included) UTF-16 string at `at`:
/// the text and the offset after it.
fn job_string(b: &[u8], at: usize) -> Option<(String, usize)> {
    let chars = u16_at(b, at)?;
    let end = (at + 2).checked_add(chars.checked_mul(2)?)?;
    let units: Vec<u16> = b
        .get(at + 2..end)?
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let text = String::from_utf16_lossy(&units);
    Some((text.trim_end_matches('\0').to_string(), end))
}

fn job_status(code: u32) -> String {
    match code {
        0x41300 => "ready",
        0x41301 => "running",
        0x41302 => "disabled",
        0x41303 => "has not run",
        0x41304 => "no more runs",
        0x41305 => "not scheduled",
        0x41306 => "terminated",
        0x41307 => "no valid triggers",
        0x41308 => "no trigger time",
        _ => return format!("0x{code:X}"),
    }
    .into()
}

fn job_trigger(t: &[u8]) -> Option<String> {
    // Size, reserved, begin y/m/d, end y/m/d, start h/m, duration, interval,
    // flags, type, then three type-specific words.
    let kind = match u32_at(t, 32)? {
        0 => "once".to_string(),
        1 => format!("daily, every {} day(s)", u16_at(t, 36)?),
        2 => {
            let mask = u16_at(t, 38)?;
            let days: Vec<&str> = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"]
                .iter()
                .enumerate()
                .filter(|(i, _)| mask >> i & 1 == 1)
                .map(|(_, d)| *d)
                .collect();
            format!(
                "weekly, every {} week(s) on {}",
                u16_at(t, 36)?,
                days.join(" ")
            )
        }
        3 => "monthly (days)".into(),
        4 => "monthly (weekday)".into(),
        5 => "on idle".into(),
        6 => "at system start".into(),
        7 => "at logon".into(),
        n => return Some(format!("type {n}")),
    };
    let (y, m, d) = (u16_at(t, 4)?, u16_at(t, 6)?, u16_at(t, 8)?);
    let (h, min) = (u16_at(t, 16)?, u16_at(t, 18)?);
    Some(if y == 0 {
        kind
    } else {
        format!("{kind} (from {y:04}-{m:02}-{d:02} {h:02}:{min:02})")
    })
}

/// A `.job` file (Windows XP / 2003).
fn job(path: &str, b: &[u8]) -> Option<NewArtifact> {
    // Product version 0x0400-0x0600 (NT4 to 2003), file version 1.
    if !(0x0400..=0x0600).contains(&u16_at(b, 0)?) || u16_at(b, 2)? != 1 {
        return None;
    }
    let name = path.replace('\\', "/").rsplit('/').next()?.to_string();
    let status = u32_at(b, 44)?;
    let flags = u32_at(b, 48)?;
    let last_run = {
        let w: Vec<usize> = (0..8).map(|i| u16_at(b, 52 + 2 * i).unwrap_or(0)).collect();
        (w[0] != 0).then(|| {
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                w[0], w[1], w[3], w[4], w[5], w[6]
            )
        })
    };
    let mut at = u16_at(b, 20)?;
    let mut strings = Vec::new();
    for _ in 0..5 {
        let (s, next) = job_string(b, at)?;
        strings.push(s);
        at = next;
    }
    // User data, reserved data, then the triggers.
    at += 2 + u16_at(b, at)?;
    at += 2 + u16_at(b, at)?;
    let triggers: Vec<String> = (0..u16_at(b, at).unwrap_or(0).min(64))
        .filter_map(|i| job_trigger(b.get(at + 2 + 48 * i..at + 2 + 48 * (i + 1))?))
        .collect();

    let mut row = NewArtifact {
        kind: "scheduled_tasks".into(),
        title: Some(name.clone()),
        occurred: last_run.clone(),
        ..Default::default()
    };
    let d = &mut row.data;
    d.insert("name".into(), name.into());
    let mut put = |c: &str, v: String| {
        if !v.is_empty() {
            d.insert(c.into(), v.into());
        }
    };
    put("command", strings[0].clone());
    put("arguments", strings[1].clone());
    put("working_dir", strings[2].clone());
    put("author", strings[3].clone());
    put("description", strings[4].clone());
    put("status", job_status(status));
    put("enabled", (flags & 4 == 0).to_string());
    put("hidden", (flags & 0x200 != 0).to_string());
    if let Some(l) = last_run {
        put("last_run_local", l);
    }
    if let Some(code) = u32_at(b, 40).filter(|_| u32_at(b, 52).is_some_and(|y| y & 0xFFFF != 0)) {
        put("last_result", format!("0x{code:X}"));
    }
    if !triggers.is_empty() {
        row.data.insert("triggers".into(), triggers.into());
    }
    Some(row)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The job of Windows XP's end-of-support notice (hex of the 234-byte
    /// file), with an invented identifier and last run.
    fn xp_job() -> Vec<u8> {
        let hex: String = [
        "01050100111111111111111111111111111111114600b800000000003c000a00200000000014730f0000000000130400",
        "00208021e7070b0002000e0016000d001400000000001f0043003a005c00570049004e0044004f00570053005c007300",
        "79007300740065006d00330032005c00780070005f0065006f0073002e00650078006500000003002d00630000000000",
        "0c005500740069006c00690073006100740065007500720000000000000008000000000000000000010030000000de07",
        "030008000000000000000f00000000000000000000000000000007000000010000000000000000000000",
        ]
        .concat();
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn a_job_file_gives_its_program_triggers_and_last_run() {
        let row = job("/WINDOWS/Tasks/Notification.job", &xp_job()).unwrap();
        let d = &row.data;
        assert_eq!(d["command"], r"C:\WINDOWS\system32\xp_eos.exe");
        assert_eq!(d["arguments"], "-c");
        assert_eq!(d["author"], "Utilisateur");
        assert_eq!(d["status"], "ready");
        assert_eq!(d["last_run_local"], "2023-11-14 22:13:20");
        assert_eq!(d["triggers"][0], "at logon (from 2014-03-08 15:00)");
    }

    #[test]
    fn damaged_jobs_never_panic() {
        let b = xp_job();
        for cut in 0..b.len() {
            let _ = job("x.job", &b[..cut]);
        }
        let mut c = b.clone();
        for i in (20..c.len()).step_by(3) {
            c[i] = 0xFF;
            let _ = job("x.job", &c);
        }
    }
}
