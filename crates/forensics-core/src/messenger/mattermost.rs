//! Mattermost's mobile application (`com.mattermost.rn`, iOS): a team chat
//! the user reaches on a server.
//!
//! The application keeps one WatermelonDB (SQLite) per server in its app
//! group's `databases/` folder, named by the server's address in base64
//! (`aHR0cHM6Ly90YWxrcy5leGFtcGxlLm9yZw==.db` is `https://talks.example.org`), and
//! `app.db` beside them (the list of servers: nothing of the conversations):
//!
//! - `System`: `currentUserId` (a JSON string), `currentTeamId`;
//! - `User`: the people the client has met (`username`, names, `email`, `position`);
//! - `Team`, `Channel` (`type`: `O` open, `P` private, `D` direct, `G` group
//!   message), `ChannelMembership`, `MyChannel` (what the owner last saw);
//! - `Post`: a message (`message`, `create_at` in milliseconds, `root_id` of the
//!   thread it answers, `type` empty for a person's words and `system_*` for
//!   the server's notices);
//! - `File`: an attachment (`image_thumbnail` a base64 JPEG, `local_path` when
//!   the client downloaded it) and `Reaction`.
//!
//! A direct channel's `name` is `<user>__<user>`, its `display_name` the other
//! person's username. The numbers are written as reals: `1695000502604.0`.

use std::collections::{BTreeMap, HashMap};

use base64::Engine;

use super::{
    Account, Attachment, Chat, ChatKind, Contact, Fact, Member, Message, MessageKind, Store,
};
use crate::sqlite::rows::{real, text, Row};
use crate::sqlite::Database;

pub const APP: &str = "mattermost";

/// Whether `path` is the store of one server (not `app.db`, the servers' list).
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    let Some((folder, name)) = lower.rsplit_once('/') else {
        return false;
    };
    folder.ends_with("/group.com.mattermost/databases")
        && name.ends_with(".db")
        && name != "app.db"
        && server_of(path).is_some()
}

/// The server's address, which the file's name spells in base64.
pub fn server_of(path: &str) -> Option<String> {
    let name = path.rsplit(['/', '\\']).next()?;
    let stem = name
        .strip_suffix(".db")
        .or_else(|| name.strip_suffix(".DB"))?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(stem)
        .ok()?;
    let url = String::from_utf8(bytes).ok()?;
    (url.starts_with("http://") || url.starts_with("https://")).then_some(url)
}

/// A time the store writes in milliseconds, as a real.
fn when(r: &Row, col: &str) -> Option<String> {
    let ms = real(r, col).filter(|t| *t > 0.0)?;
    super::utc_millis(Some(ms as i64))
}

/// `System`'s value is JSON: a string is quoted.
fn system_value(rows: &[Row], id: &str) -> Option<String> {
    let r = rows.iter().find(|r| text(r, "id").as_deref() == Some(id))?;
    let v = text(r, "value")?;
    Some(
        serde_json::from_str::<String>(&v)
            .unwrap_or(v)
            .trim()
            .to_string(),
    )
    .filter(|v| !v.is_empty())
}

/// A person as the application shows them: their names, else their username.
fn display_name(r: &Row) -> Option<String> {
    let full = [text(r, "first_name"), text(r, "last_name")]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ");
    [
        Some(full).filter(|f| !f.is_empty()),
        text(r, "nickname"),
        text(r, "username"),
    ]
    .into_iter()
    .flatten()
    .next()
}

/// The conversations and messages of the server's store `path` names.
pub fn read(db: &Database, path: &str) -> Store {
    let system = super::store_rows(db, "System", None);
    let me = system_value(&system, "currentUserId");

    let mut users: Vec<(String, Row)> = Vec::new();
    for r in super::store_rows(db, "User", None) {
        if let Some(id) = text(&r, "id") {
            users.push((id, r));
        }
    }
    let names: HashMap<String, String> = users
        .iter()
        .filter_map(|(id, r)| Some((id.clone(), display_name(r)?)))
        .collect();
    let username = |id: &str| {
        users
            .iter()
            .find(|(u, _)| u == id)
            .and_then(|(_, r)| text(r, "username"))
    };

    let mut store = Store {
        account: Account {
            app: APP,
            id: me.clone(),
            name: me.as_deref().and_then(|m| names.get(m).cloned()),
            ..Default::default()
        },
        ..Default::default()
    };
    let facts = &mut store.account.facts;
    if let Some(url) = server_of(path) {
        facts.push(Fact {
            key: "server".into(),
            value: url,
        });
    }
    if let Some(me) = me.as_deref() {
        if let Some(u) = username(me) {
            facts.push(Fact {
                key: "username".into(),
                value: u,
            });
        }
        if let Some(e) = users
            .iter()
            .find(|(u, _)| u == me)
            .and_then(|(_, r)| text(r, "email"))
        {
            facts.push(Fact {
                key: "email".into(),
                value: e,
            });
        }
    }

    // The teams, and which one a channel belongs to.
    let teams: BTreeMap<String, String> = super::store_rows(db, "Team", None)
        .iter()
        .filter_map(|r| Some((text(r, "id")?, text(r, "display_name").or(text(r, "name"))?)))
        .collect();
    if !teams.is_empty() {
        store.account.facts.push(Fact {
            key: "workspace".into(),
            value: teams.values().cloned().collect::<Vec<_>>().join(", "),
        });
    }

    // What the owner last saw of each channel.
    let mine: HashMap<String, Row> = super::store_rows(db, "MyChannel", None)
        .into_iter()
        .filter_map(|r| Some((text(&r, "id")?, r)))
        .collect();
    let mut members: HashMap<String, Vec<Member>> = HashMap::new();
    for r in super::store_rows(db, "ChannelMembership", None) {
        let (Some(channel), Some(user)) = (text(&r, "channel_id"), text(&r, "user_id")) else {
            continue;
        };
        members.entry(channel).or_default().push(Member {
            name: names.get(&user).cloned(),
            admin: real(&r, "scheme_admin").is_some_and(|a| a != 0.0),
            id: user,
            active: true,
        });
    }

    let mut chats: Vec<Chat> = Vec::new();
    let mut by_key: HashMap<String, usize> = HashMap::new();
    for r in super::store_rows(db, "Channel", None) {
        let Some(id) = text(&r, "id") else {
            continue;
        };
        let kind = match text(&r, "type").as_deref() {
            Some("D") => ChatKind::Direct,
            _ => ChatKind::Group,
        };
        let shown = text(&r, "display_name").or_else(|| text(&r, "name"));
        let name = match (kind, shown) {
            (ChatKind::Direct, n) => n,
            (_, Some(n)) => {
                let team = text(&r, "team_id").and_then(|t| teams.get(&t));
                Some(match team.filter(|_| teams.len() > 1) {
                    Some(team) => format!("#{n} · {team}"),
                    None => format!("#{n}"),
                })
            }
            (_, None) => None,
        };
        let mut chat = Chat::new(id.clone(), kind, name);
        chat.created = when(&r, "create_at");
        chat.creator = text(&r, "creator_id").map(|c| names.get(&c).cloned().unwrap_or(c));
        // An archived channel: the server closed it.
        chat.archived = real(&r, "delete_at").is_some_and(|d| d > 0.0);
        chat.members = members.remove(&id).unwrap_or_default();
        if let Some(m) = mine.get(&id) {
            chat.last_message = when(m, "last_post_at");
            chat.unread = real(m, "mentions_count").map_or(0, |n| n.max(0.0) as u32);
        }
        by_key.insert(id, chats.len());
        chats.push(chat);
    }

    // The files and the reactions, by message.
    let mut files: HashMap<String, Vec<Row>> = HashMap::new();
    for r in super::store_rows(db, "File", None) {
        if let Some(post) = text(&r, "post_id") {
            files.entry(post).or_default().push(r);
        }
    }
    let mut said: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for r in super::store_rows(db, "Reaction", None) {
        let (Some(post), Some(emoji)) = (text(&r, "post_id"), text(&r, "emoji_name")) else {
            continue;
        };
        let who = text(&r, "user_id")
            .map(|u| names.get(&u).cloned().unwrap_or(u))
            .unwrap_or_default();
        said.entry(post)
            .or_default()
            .push((format!(":{emoji}:"), who));
    }

    // The messages, oldest first, so that a row's number is the same on every run.
    let mut posts = super::store_rows(db, "Post", None);
    posts.sort_by(|a, b| {
        let key = |r: &Row| (real(r, "create_at").unwrap_or(0.0) as i64, text(r, "id"));
        key(a).cmp(&key(b))
    });
    let words: HashMap<String, (Option<String>, String)> = posts
        .iter()
        .filter_map(|r| {
            let who = text(r, "user_id");
            Some((
                text(r, "id")?,
                (
                    who.as_ref().and_then(|u| names.get(u).cloned()),
                    text(r, "message").unwrap_or_default(),
                ),
            ))
        })
        .collect();
    for (i, r) in posts.iter().enumerate() {
        let Some(chat) = text(r, "channel_id") else {
            continue;
        };
        let id = text(r, "id");
        let user = text(r, "user_id");
        let from_me = user.is_some() && user == me;
        let system = text(r, "type").is_some_and(|t| t.starts_with("system_"));
        let deleted = real(r, "delete_at").is_some_and(|d| d > 0.0);
        let mut attachment = None;
        let mut kind = if deleted {
            MessageKind::Deleted
        } else if system {
            MessageKind::System
        } else {
            MessageKind::Text
        };
        if let Some(f) = id
            .as_ref()
            .and_then(|id| files.get(id))
            .and_then(|f| f.first())
        {
            let mime = text(f, "mime_type").unwrap_or_default();
            if !deleted && !system {
                kind = match mime.as_str() {
                    m if m.starts_with("image/") => MessageKind::Image,
                    m if m.starts_with("video/") => MessageKind::Video,
                    m if m.starts_with("audio/") => MessageKind::Audio,
                    _ => MessageKind::Document,
                };
            }
            attachment = Some(Attachment {
                path: text(f, "local_path"),
                title: text(f, "name"),
                size: real(f, "size").map(|s| s as u64),
                thumbnail_data: text(f, "image_thumbnail")
                    .and_then(|t| {
                        base64::engine::general_purpose::STANDARD
                            .decode(t.trim())
                            .ok()
                    })
                    .filter(|b| !b.is_empty())
                    .map(Into::into),
                ..Default::default()
            });
        }
        let quote = text(r, "root_id").and_then(|root| {
            let (who, said) = words.get(&root)?;
            let said: String = said.chars().take(80).collect();
            Some(match who {
                Some(who) => format!("{who}: {said}"),
                None => said,
            })
        });
        let sent = when(r, "create_at");
        if let Some(c) = by_key.get(&chat).map(|c| &mut chats[*c]) {
            if sent > c.last_message {
                c.last_message = sent.clone();
            }
        }
        store.messages.push(Message {
            chat,
            row: i as i64 + 1,
            reactions: id
                .as_ref()
                .and_then(|id| said.get(id))
                .and_then(|s| super::reactions_text(s)),
            id,
            from_me,
            sender_name: user.as_ref().and_then(|u| names.get(u).cloned()),
            sender: user,
            sent,
            kind,
            text: text(r, "message"),
            status: None,
            starred: real(r, "is_pinned").is_some_and(|p| p != 0.0),
            event: None,
            attachment,
            quote,
            edits: None,
            receipts: None,
            forwarded: None,
        });
    }
    store.chats = chats;

    store.contacts = users
        .iter()
        .map(|(id, r)| {
            let about = [text(r, "position"), text(r, "email")]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" · ");
            Contact {
                id: id.clone(),
                name: display_name(r),
                push_name: text(r, "username"),
                about: (!about.is_empty()).then_some(about),
                address_book: true,
                ..Default::default()
            }
        })
        .collect();
    store
}

#[cfg(test)]
mod tests;
