//! qTox's log (`%APPDATA%\tox\qtox.log`, read by the **Messageries** treatment with qTox's history and
//! shown under "Messageries › qTox", never by "Artefacts Windows"): what the application did, line
//! by line -- `[HH:MM:SS.mmm UTC] <source>:<line> : <Level>: <message>`. **A line has its time of day
//! (UTC), never its date.** What is kept: each run (started -- the build's commit --, the profile created
//! or opened, closed), the connections to the Tox network (the DHT), the friend requests sent, the files
//! sent, offered and accepted, the avatar requests (a friend online), the screenshots, the automatic away
//! and back (they give the local time, so the offset from UTC), and every Info, Warning and Critical line
//! but toxcore's networking (`network.c`: packets without a handler).
//! A friend is named by their number, their place in the profile's `<profile>.tox`.
//!
//! **Dates are deduced, and said so**: the lines of a run whose times never go back are one day; such a day
//! is dated when one of its events (a file sent or offered, a friend request) is in the history of the
//! same profile (`<profile>.db`) at the same second, to the same friend -- every such match of the day
//! must agree. Any other day keeps its times without a date: a day with no line at all (the computer
//! asleep) cannot be counted.

use std::collections::HashMap;

use super::{put, put_number, row, Input};
use crate::case::windows_artifacts::NewArtifact;
use crate::messenger::qtox;

pub const KIND: &str = "qtox.log";
/// A log read at most.
const MAX_LOG: u64 = 64 << 20;
/// Lines kept at most.
const MAX_ROWS: usize = 200_000;
/// Seconds between a log line and the history's message it stands for.
const MATCH_SECS: i64 = 2;

/// `[13:54:35.657 UTC] rest`: the time in milliseconds of the day, and the rest.
fn stamp(line: &str) -> Option<(u32, &str)> {
    let inner = line.strip_prefix('[')?;
    let (time, rest) = inner.split_once(" UTC] ")?;
    let (hms, ms) = time.split_once('.')?;
    let mut p = hms.split(':').map(|x| x.parse::<u32>().ok());
    let (h, m, s) = (p.next()??, p.next()??, p.next()??);
    if h > 23 || m > 59 || s > 60 || p.next().is_some() {
        return None;
    }
    Some((
        ((h * 60 + m) * 60 + s) * 1000 + ms.parse::<u32>().ok()?.min(999),
        rest,
    ))
}

/// `source:line : Level: message` -> (source, level, message).
fn parts(rest: &str) -> Option<(&str, &str, &str)> {
    let (src, tail) = rest.split_once(" : ")?;
    let (level, msg) = tail.split_once(": ")?;
    Some((src, level, msg.trim()))
}

/// A number after `key` in `msg`.
fn number_after(msg: &str, key: &str) -> Option<u32> {
    let tail = msg.split_once(key)?.1.trim_start();
    let digits: String = tail.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// What a line is, when it is kept: the event, the friend's number, the detail.
fn event(src: &str, level: &str, msg: &str) -> Option<(String, Option<u32>, Option<String>)> {
    let quoted = || {
        msg.split('"')
            .nth(1)
            .map(|p| p.rsplit(['/', '\\']).next().unwrap_or(p).to_string())
    };
    let e = |s: &str| s.to_string();
    Some(if msg.starts_with("commit:") {
        (
            e("started"),
            None,
            Some(msg.trim_start_matches("commit:").trim().to_string()),
        )
    } else if msg.starts_with("Creating new profile settings") {
        (e("profile created"), None, quoted())
    } else if msg.starts_with("Loading tox save") {
        (e("profile opened"), None, quoted())
    } else if msg.starts_with("Database created at schema version") {
        (e("history created"), None, Some(msg.to_string()))
    } else if msg == "Connected to the DHT" {
        (e("connected to the Tox network"), None, None)
    } else if msg == "Disconnected from the DHT" {
        (e("disconnected from the Tox network"), None, None)
    } else if msg.starts_with("Requested friendship of") {
        (e("friend request sent"), number_after(msg, "of"), None)
    } else if msg.contains("Received file request") {
        // `<friend>:<file> kind <k>`: 1 an avatar, else a file.
        let friend = number_after(msg, "request");
        let avatar = msg.trim_end_matches('"').ends_with("kind 1");
        if avatar {
            return None;
        }
        (e("file offered by a friend"), friend, None)
    } else if msg.contains("Received empty avatar request") {
        (
            e("avatar asked by a friend"),
            number_after(msg, "request"),
            None,
        )
    } else if msg.contains("sendFile: Created file sender") {
        (e("file sent"), number_after(msg, "with friend"), None)
    } else if msg.starts_with("onFileControlCallback: Received resume for file") {
        (
            e("file accepted by the friend"),
            number_after(msg, "for file"),
            None,
        )
    } else if msg.starts_with("Screenshot accepted") {
        (e("screenshot taken"), None, Some(msg.to_string()))
    } else if msg.starts_with("auto away activated at") {
        (
            e("away (inactive)"),
            None,
            msg.split('"').nth(1).map(str::to_string),
        )
    } else if msg.starts_with("auto away deactivated at") {
        (e("back"), None, msg.split('"').nth(1).map(str::to_string))
    } else if msg == "Cleanup success" {
        (e("closed"), None, None)
    } else if src.starts_with("network.c") {
        // toxcore's own networking (packets without a handler, address types): noise.
        return None;
    } else if matches!(level, "Info" | "Warning" | "Critical") {
        (level.to_lowercase(), None, Some(format!("{src}: {msg}")))
    } else {
        return None;
    })
}

/// A local time of day (`"16:16:56"`) against the line's UTC one: the offset, `UTC+2`.
fn offset(local: &str, utc_ms: u32) -> Option<String> {
    let mut p = local.split(':').map(|x| x.parse::<i64>().ok());
    let (h, m, s) = (p.next()??, p.next()??, p.next()??);
    let diff = h * 3600 + m * 60 + s - i64::from(utc_ms / 1000);
    // To the quarter of an hour, across midnight.
    let q = ((diff + 12 * 3600).rem_euclid(24 * 3600) - 12 * 3600) as f64 / 900.0;
    let minutes = q.round() as i64 * 15;
    Some(match (minutes / 60, (minutes % 60).abs()) {
        (h, 0) => format!("UTC{h:+}"),
        (h, m) => format!("UTC{h:+}:{m:02}"),
    })
}

/// The history of one profile, for dating: per friend's key, the seconds of the day and the date of each
/// file sent or received and each friend request.
struct History {
    friends: Vec<String>,
    names: Vec<Option<String>>,
    /// (friend's key, what, second of the day) -> dates.
    events: HashMap<(String, &'static str), Vec<(i64, String)>>,
}

fn history(input: &Input, profile: &str) -> Option<History> {
    let tox = (input.sibling)(&format!("{profile}.tox"))
        .filter(|s| s.len() <= qtox::MAX_STATE)
        .and_then(|s| s.read_range(0..s.len()).ok())
        .and_then(|b| qtox::profile(&b));
    let (friends, names) = tox
        .as_ref()
        .map(|t| {
            (
                t.friends.iter().map(|f| f.public_key.clone()).collect(),
                t.friends.iter().map(|f| f.name.clone()).collect(),
            )
        })
        .unwrap_or_default();
    let mut events: HashMap<(String, &'static str), Vec<(i64, String)>> = HashMap::new();
    let db = (input.sibling)(&format!("{profile}.db")).and_then(|s| {
        crate::sqlite::Database::open(s, (input.sibling)(&format!("{profile}.db-wal"))).ok()
    });
    if let Some(db) = db {
        let store = qtox::read(&db, profile, tox.as_ref(), &|_| false);
        for m in &store.messages {
            let Some(sent) = &m.sent else { continue };
            let (Some(date), Some(time)) = (sent.get(..10), sent.get(11..19)) else {
                continue;
            };
            let mut p = time.split(':').map(|x| x.parse::<i64>().unwrap_or(0));
            let secs =
                p.next().unwrap_or(0) * 3600 + p.next().unwrap_or(0) * 60 + p.next().unwrap_or(0);
            let what = if m.attachment.is_some() {
                if m.from_me {
                    "file sent"
                } else {
                    "file offered by a friend"
                }
            } else if m.from_me
                && m.text
                    .as_deref()
                    .is_some_and(|t| t.starts_with("/me offers friendship"))
            {
                "friend request sent"
            } else {
                continue;
            };
            events
                .entry((m.chat.clone(), what))
                .or_default()
                .push((secs, date.to_string()));
        }
    }
    (tox.is_some() || !events.is_empty()).then_some(History {
        friends,
        names,
        events,
    })
}

struct Kept {
    run: usize,
    day: usize,
    ms: u32,
    event: String,
    friend: Option<u32>,
    detail: Option<String>,
    profile: Option<String>,
}

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let len = input.source.len();
    if len > MAX_LOG {
        return Err("log too big".into());
    }
    let bytes = input.source.read_range(0..len).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&bytes);
    let mut kept: Vec<Kept> = Vec::new();
    let (mut run, mut day, mut last) = (0usize, 0usize, None::<u32>);
    let mut profile: Option<String> = None;
    for line in text.lines() {
        let Some((ms, rest)) = stamp(line) else {
            continue;
        };
        let Some((src, level, msg)) = parts(rest) else {
            continue;
        };
        if msg.starts_with("commit:") {
            run += 1;
            day += 1;
            profile = None;
        } else if last.is_some_and(|l| ms < l) {
            day += 1;
        }
        last = Some(ms);
        let Some((event, friend, detail)) = event(src, level, msg) else {
            continue;
        };
        if matches!(event.as_str(), "profile created" | "profile opened") {
            profile = detail.as_deref().map(|d| {
                d.trim_end_matches(".tox")
                    .trim_end_matches(".ini")
                    .to_string()
            });
        }
        if kept.len() >= MAX_ROWS {
            break;
        }
        kept.push(Kept {
            run,
            day,
            ms,
            event,
            friend,
            detail,
            profile: profile.clone(),
        });
    }

    // Each profile's history, once.
    let mut histories: HashMap<String, Option<History>> = HashMap::new();
    for k in &kept {
        if let Some(p) = &k.profile {
            histories
                .entry(p.clone())
                .or_insert_with(|| history(input, p));
        }
    }
    let of = |k: &Kept| k.profile.as_ref().and_then(|p| histories.get(p)?.as_ref());
    // A day's date: what its events match in the history, when they all agree.
    let mut dated: HashMap<usize, Option<(String, String)>> = HashMap::new();
    for k in &kept {
        let (Some(h), Some(f)) = (of(k), k.friend) else {
            continue;
        };
        let Some(key) = h.friends.get(f as usize) else {
            continue;
        };
        let what = match k.event.as_str() {
            "file sent" => "file sent",
            "file offered by a friend" => "file offered by a friend",
            "friend request sent" => "friend request sent",
            _ => continue,
        };
        let secs = i64::from(k.ms / 1000);
        let dates: Vec<&String> = h
            .events
            .get(&(key.clone(), what))
            .into_iter()
            .flatten()
            .filter(|(s, _)| (s - secs).abs() <= MATCH_SECS)
            .map(|(_, d)| d)
            .collect();
        let Some(first) = dates.first() else { continue };
        let why = format!(
            "deduced: the {what} at {} is in the history on {first}",
            hms(k.ms)
        );
        let agree = dates.iter().all(|d| d == first);
        match dated.get(&k.day) {
            None if agree => {
                dated.insert(k.day, Some(((*first).clone(), why)));
            }
            Some(Some((d, _))) if agree && d == *first => {}
            _ => {
                dated.insert(k.day, None);
            }
        }
    }

    let mut rows = Vec::with_capacity(kept.len());
    for k in &kept {
        let mut a = row(KIND);
        a.title = Some(k.event.clone());
        let date = dated.get(&k.day).cloned().flatten();
        let time = hms(k.ms);
        a.occurred = date.as_ref().map(|(d, _)| format!("{d} {}", &time[..8]));
        put_number(&mut a, "log_session", i64::try_from(k.run).ok());
        put(&mut a, "time_of_day", Some(time.clone()));
        put(
            &mut a,
            "deduced_date",
            date.as_ref().map(|(d, _)| d.clone()),
        );
        put(&mut a, "dated_by", date.map(|(_, why)| why));
        put(&mut a, "event", Some(k.event.clone()));
        let friend = k.friend.map(|f| {
            let name = of(k)
                .and_then(|h| h.names.get(f as usize).cloned().flatten())
                .map(|n| format!(" ({n})"))
                .unwrap_or_default();
            format!("{f}{name}")
        });
        put(&mut a, "friend", friend);
        let detail = match k.event.as_str() {
            "away (inactive)" | "back" => k.detail.as_deref().map(|local| {
                format!(
                    "local time {local}{}",
                    offset(local, k.ms)
                        .map(|o| format!(" ({o})"))
                        .unwrap_or_default()
                )
            }),
            _ => k.detail.clone(),
        };
        put(&mut a, "detail", detail);
        put(&mut a, "profile", k.profile.clone());
        rows.push(a);
    }
    Ok(rows)
}

fn hms(ms: u32) -> String {
    format!(
        "{:02}:{:02}:{:02}.{:03}",
        ms / 3_600_000,
        ms / 60_000 % 60,
        ms / 1000 % 60,
        ms % 1000
    )
}

#[cfg(test)]
mod tests;
