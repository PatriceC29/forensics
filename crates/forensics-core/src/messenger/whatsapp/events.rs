//! What the store's own records say where a message has no text of its own:
//! a call the application logged in the conversation (type 59), a group
//! invitation (27), a business template (19, 23, 38...) and the group's
//! events (6) and notifications (10). The records are WhatsApp's protobuf
//! messages in the media item's `ZMETADATA`; the codes of the events are the
//! application's own and have no lookup table in the store, so only those
//! the data supports are worded, the others keep their code.
//!
//! Untrusted bytes: every length is checked against what is left, the nesting
//! is capped, nothing panics.

use super::long_text_of;
use crate::protobuf::{bytes_of, int_of, wire, Wire};

/// How deep a record is searched for a text.
const MAX_DEPTH: usize = 6;

fn string_of(fields: &[(u64, Wire<'_>)], number: u64) -> Option<String> {
    bytes_of(fields, number).and_then(long_text_of)
}

/// A call the store logged as a message (`CallLogMessage`, field 87 of the
/// record): whether it was a video call, its outcome, how long it lasted and
/// who took part with each one's outcome.
pub(super) struct CallLog {
    video: bool,
    outcome: u64,
    seconds: i64,
    kind: u64,
    participants: Vec<String>,
}

pub(super) fn call_log(metadata: &[u8]) -> Option<CallLog> {
    let outer = wire(metadata)?;
    let wrapper = wire(bytes_of(&outer, 87)?)?;
    let log = wire(bytes_of(&wrapper, 1)?)?;
    let participants = log
        .iter()
        .filter_map(|(f, v)| match v {
            Wire::Bytes(b) if *f == 5 => wire(b).and_then(|p| string_of(&p, 1)),
            _ => None,
        })
        .collect();
    Some(CallLog {
        video: int_of(&log, 1) == Some(1),
        outcome: int_of(&log, 2).unwrap_or(0),
        seconds: int_of(&log, 3)
            .and_then(|s| i64::try_from(s).ok())
            .unwrap_or(0),
        kind: int_of(&log, 4).unwrap_or(0),
        participants,
    })
}

/// A call as the application's log words it (`call: voice, incoming, missed,
/// with Ada; Bob, 12 s`), the outcome in the words of WhatsApp's own enum.
pub(super) fn call_words(
    log: &CallLog,
    incoming: bool,
    name_of: &dyn Fn(&str) -> String,
) -> String {
    let mut parts = vec![
        if log.video { "video" } else { "voice" }.to_string(),
        if incoming { "incoming" } else { "outgoing" }.into(),
    ];
    match log.kind {
        0 => {}
        1 => parts.push("scheduled".into()),
        2 => parts.push("voice chat".into()),
        other => parts.push(format!("type {other}")),
    }
    if log.participants.len() > 1 {
        parts.push("group".into());
    }
    parts.push(match log.outcome {
        0 => "connected".to_string(),
        // Nobody answered: missed for who was called, unanswered for who called.
        1 if incoming => "missed".into(),
        1 => "not answered".into(),
        2 => "failed".into(),
        3 => "declined".into(),
        4 => "answered elsewhere".into(),
        5 => "ongoing".into(),
        6 => "silenced (do not disturb)".into(),
        7 => "silenced (unknown caller)".into(),
        // A code this does not know keeps the rest of the call.
        other => format!("outcome {other}"),
    });
    if log.participants.len() > 1 {
        let who: Vec<String> = log.participants.iter().map(|p| name_of(p)).collect();
        parts.push(format!("with {}", who.join("; ")));
    }
    super::call_text(parts, Some(log.seconds))
}

/// A group invitation sent as a message (`GroupInviteMessage`, field 28).
pub(super) struct Invite {
    group: String,
    name: Option<String>,
    caption: Option<String>,
}

pub(super) fn group_invite(metadata: &[u8]) -> Option<Invite> {
    let outer = wire(metadata)?;
    let invite = wire(bytes_of(&outer, 28)?)?;
    Some(Invite {
        group: string_of(&invite, 1)?,
        name: string_of(&invite, 4),
        caption: string_of(&invite, 6),
    })
}

pub(super) fn invite_words(invite: &Invite) -> String {
    let mut out = format!(
        "group invitation: {}",
        invite.name.as_deref().unwrap_or(&invite.group)
    );
    if invite.name.is_some() {
        out.push_str(&format!(" ({})", invite.group));
    }
    if let Some(caption) = &invite.caption {
        out.push_str(&format!(" -- {caption}"));
    }
    out
}

/// The words of a message a business sent from a template (a promotion, a
/// verification code): the longest line of text of the record, links left
/// out. A guess at which text is the message's: the one that says most.
pub(super) fn template_text(metadata: &[u8]) -> Option<String> {
    fn walk(bytes: &[u8], depth: usize, best: &mut Option<String>) {
        let Some(fields) = wire(bytes) else { return };
        for (_, value) in fields {
            let Wire::Bytes(b) = value else { continue };
            let text = std::str::from_utf8(b).ok().filter(|t| {
                t.chars().count() >= 8
                    && t.contains(' ')
                    && !t.contains("://")
                    && !t.chars().any(|c| c.is_control() && c != '\n')
            });
            match text {
                Some(t) => {
                    let t = t.trim();
                    if best.as_ref().is_none_or(|b| t.len() > b.len()) {
                        *best = Some(t.to_string());
                    }
                }
                None if depth < MAX_DEPTH => walk(b, depth + 1, best),
                None => {}
            }
        }
    }
    let mut best = None;
    walk(metadata, 0, &mut best);
    best.filter(|t| !t.is_empty())
}

/// What a group event or a notification says: `code` is the application's,
/// `actor` the member the row names (`ZGROUPMEMBER`), `text` what the row
/// carries (a subject, identifiers, or a record of the event as JSON). The
/// codes are those the parser of the iOS store in IPED gives
/// (`ExtractorIOS.decodeMessageType`), with `whatsapp_history` for 1 to 4 and
/// `mwatoi` for 9; the identifiers follow its reading: for an addition or a
/// removal the text names who did it (and, as `who;a,b`, whom), else the
/// member row is whom it was done to.
pub(super) fn group_event_text(
    message_type: i64,
    code: i64,
    actor: Option<&str>,
    text: Option<&str>,
    name_of: &dyn Fn(&str) -> String,
) -> String {
    let json = text.and_then(|t| serde_json::from_str::<serde_json::Value>(t).ok());
    let jids = |t: &str| {
        t.split([';', ',', ' '])
            .filter(|j| j.contains('@'))
            .map(name_of)
            .collect::<Vec<_>>()
    };
    let people = text
        .filter(|t| json.is_none() && t.contains('@'))
        .map(jids)
        .filter(|p| !p.is_empty())
        .map(|p| p.join(", "));
    let by = |out: String| match actor {
        Some(a) => format!("{out} (by {a})"),
        None => out,
    };
    let detail = || detail_of(json.as_ref(), people.clone(), text, name_of);
    if message_type == 10 {
        let words = match code {
            1 | 45 => "missed voice call",
            21 => "missed voice call (group)",
            4 | 46 => "missed video call",
            22 => "missed video call (group)",
            2 => "messages are now end-to-end encrypted",
            3 | 36 => "security code changed",
            5 => "number changed (chatting with the old number)",
            6 => "number changed (chatting with the new number)",
            25 | 38 => "official business account",
            26 => "chat with a business account",
            29 => "business changed its name",
            30 => "business account became a standard account",
            34 => "contact blocked",
            35 => "contact unblocked",
            39 => "payments activated",
            40 | 41 => "video call started (group)",
            47 => "disappearing messages kept",
            51 => "privacy notice added to the chat",
            56 => "sender added to your contacts",
            _ => return format!("notification (code {code}){}", detail()),
        };
        return format!("notification: {words}{}", detail());
    }
    // Whom an addition or a removal is about, and who did it.
    let who_and_whom = |default_whom: Option<&str>| -> (String, Option<String>) {
        match text {
            Some(t) if t.contains(';') => {
                let (who, whom) = t.split_once(';').unwrap_or((t, ""));
                let whom = jids(whom).join(", ");
                // No one named after the `;`: the member row is whom.
                let whom = if whom.is_empty() {
                    default_whom.unwrap_or("?").to_string()
                } else {
                    whom
                };
                (whom, jids(who).into_iter().next())
            }
            Some(t) if t.contains('@') => (
                default_whom.unwrap_or("?").to_string(),
                jids(t).into_iter().next(),
            ),
            _ => (
                default_whom.unwrap_or("?").to_string(),
                Some("this account".to_string()),
            ),
        }
    };
    let acted = |word: &str| {
        let (whom, who) = who_and_whom(actor);
        match who {
            Some(w) => format!("{word}: {whom} (by {w})"),
            None => format!("{word}: {whom}"),
        }
    };
    let plain = |words: &str| format!("{words}{}", detail());
    match code {
        // The new subject is the text.
        1 => by(format!("subject changed: {}", text.unwrap_or("?"))),
        56 => {
            let get = |k: &str| {
                json.as_ref()
                    .and_then(|j| j.get(k))
                    .and_then(|v| v.as_str())
                    .map(String::from)
            };
            let (old, new) = (get("previous_subject"), get("new_subject"));
            let said = match (old, new) {
                (Some(o), Some(n)) => format!("{o} -> {n}"),
                (None, Some(n)) => n,
                (Some(o), None) => format!("{o} -> ?"),
                (None, None) => "?".into(),
            };
            by(format!("subject changed: {said}"))
        }
        2 => acted("member added"),
        50 => acted("members added"),
        7 => acted("member removed"),
        3 => format!("member left: {}", actor.unwrap_or("?")),
        4 => by("icon changed".into()),
        5 => by("icon deleted".into()),
        // A member's number changed: the row names the member and, as text, the other number.
        9 => match people {
            Some(p) => format!("number changed: {} / {p}", actor.unwrap_or("?")),
            None => format!("number changed: {}", actor.unwrap_or("?")),
        },
        10 => "you are now an admin".into(),
        11 => "you are no longer an admin".into(),
        12 => by(plain("group created")),
        13 => by(plain("community not available")),
        15 => format!("member joined via invite link: {}", actor.unwrap_or("?")),
        23 => format!("member joined via invitation: {}", actor.unwrap_or("?")),
        30 => format!("member joined via the community: {}", actor.unwrap_or("?")),
        17 => by("description changed".into()),
        22 => by("description deleted".into()),
        18 => by("only admins can edit the group's information".into()),
        19 => by("all members can edit the group's information".into()),
        20 => by("only admins can send messages".into()),
        21 => by("all members can send messages".into()),
        26 => by("disappearing messages changed".into()),
        31 | 61 => by(plain("group added to a community")),
        33 => by(plain("group removed from a community")),
        39 => format!("member is now an admin: {}", actor.unwrap_or("?")),
        42 => by("only admins can add members".into()),
        43 => by("group is not part of the community".into()),
        51 => by(plain("community management")),
        57 => by("community description changed".into()),
        60 => by(plain("community welcome")),
        64 if text == Some("1") => by("all members can add groups to the community".into()),
        64 => by("only admins can add groups to the community".into()),
        _ => by(plain(&format!("group event (code {code})"))),
    }
}

/// A channel's notice (type 55): its code is that of the event.
pub(super) fn channel_event_text(code: i64) -> String {
    match code {
        1 => "channel created".into(),
        4 => "privacy notice of the channel".into(),
        other => format!("channel notice (code {other})"),
    }
}

/// The poll a message record (`ZRECEIPTINFO`) holds: field 8 is the poll, its
/// field 2 the question, its field 3 the options (each with the name in field 1).
pub(super) fn poll_in(receipt: &[u8]) -> Option<String> {
    let outer = wire(receipt)?;
    let poll = wire(bytes_of(&outer, 8)?)?;
    let question = string_of(&poll, 2);
    let options: Vec<String> = poll
        .iter()
        .filter_map(|(f, v)| match v {
            Wire::Bytes(b) if *f == 3 => wire(b).and_then(|o| string_of(&o, 1)),
            _ => None,
        })
        .collect();
    if question.is_none() && options.is_empty() {
        return None;
    }
    let mut out = format!("poll: {}", question.as_deref().unwrap_or("?"));
    if !options.is_empty() {
        out.push_str(&format!(" -- options: {}", options.join("; ")));
    }
    Some(out)
}

/// `: <detail>` of an event's text: the people it names, the fields of its
/// JSON record that say something, or the text itself.
fn detail_of(
    json: Option<&serde_json::Value>,
    people: Option<String>,
    text: Option<&str>,
    name_of: &dyn Fn(&str) -> String,
) -> String {
    let said = match json {
        Some(serde_json::Value::Object(map)) => map
            .iter()
            .filter_map(|(k, v)| match v {
                serde_json::Value::Bool(true) => Some(k.clone()),
                serde_json::Value::String(s) if !s.is_empty() => Some(format!(
                    "{k}={}",
                    if s.contains('@') {
                        name_of(s)
                    } else {
                        s.clone()
                    }
                )),
                serde_json::Value::Number(n) if n.as_i64() != Some(0) => Some(format!("{k}={n}")),
                serde_json::Value::Array(a) if !a.is_empty() => Some(format!("{k}: {}", a.len())),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("; "),
        _ => people
            .or_else(|| text.map(String::from))
            .unwrap_or_default(),
    };
    if said.is_empty() {
        String::new()
    } else {
        format!(": {said}")
    }
}
