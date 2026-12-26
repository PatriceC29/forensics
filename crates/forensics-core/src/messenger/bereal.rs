//! BeReal on iOS (`AlexisBarreyat.BeReal`): the user's posts ("BeReals") and their comments, which the
//! application keeps as JSON in the caches of its data container (`Library/Caches/disk-bereal-<name>/<hash>`,
//! each `{"object": …}`); its chat store (`bereal-chat.sqlite` of its app group) was empty on the reference
//! image and is not read.
//!
//! - `disk-bereal-MemoriesRepository-subject-key`: the memories -- one per day the user posted (`momentID`,
//!   `memoryDate`, `isLate`), each with `allDetailedPosts` (`id`, `postType` `onTime`/`late`, `details`
//!   `full` or `preview`): `data` (`takenAt` seconds since 2001 UTC, `primary` the back camera's picture --
//!   **a video when the post has its "behind the scenes" clip, the picture is then its `placeholders`** --,
//!   `secondary` the front camera's, `thumbnail`) and, for a `full` post, `metadata` (`caption`,
//!   `location` `latitude`/`longitude`, `comments`: `uid`, `userName`, `text`, `creationDate` seconds since
//!   2001);
//! - `disk-bereal-ProfileRepository`: the account (`id`, `username`, `fullname`, `phoneNumber`);
//! - `disk-bereal-RelationshipsFriendsListManager`: the friends (`id`, `username`, `fullname`).
//!
//! **The media are in the application's caches, named by a digest of their address's path** (an
//! identifier the post holds): a picture is `Library/Caches/com.hackemist.SDImageCache/<cache>/<MD5 of the
//! path without its leading "/">.webp` (SDWebImage), a video `Documents/memories_video_cache/<SHA-1 of the
//! path>.mp4`.
//!
//! Each post is shown as a conversation: the post (its pictures, its clip, its caption and place), then
//! its comments.

use std::collections::HashMap;

use md5::Digest;
use serde_json::Value as Json;

use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};

pub const APP: &str = "bereal";
const COCOA: f64 = 978_307_200.0;
/// Characters of a caption or a comment kept.
const MAX_TEXT: usize = 64 * 1024;
const MEMORIES: &str = "disk-bereal-memoriesrepository-subject-key";

/// Whether `path` is BeReal's memories (a file of `disk-bereal-MemoriesRepository-subject-key/`).
pub fn is_database(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    lower
        .rsplit_once('/')
        .is_some_and(|(dir, _)| dir.ends_with(&format!("/library/caches/{MEMORIES}")))
}

/// The data container (above `Library/`).
pub fn container_of(path: &str) -> Option<&str> {
    let lower = path.to_ascii_lowercase();
    lower.rfind("/library/caches/").map(|i| &path[..i])
}

/// The folders whose files may be the media (picture caches, then the videos), under the container.
pub const MEDIA_FOLDERS: [&str; 5] = [
    "Library/Caches/com.hackemist.SDImageCache/memories_media_cache",
    "Library/Caches/com.hackemist.SDImageCache/default",
    "Library/Caches/com.hackemist.SDImageCache/upload_media_cache",
    "Library/Caches/com.hackemist.SDImageCache/memories_thumbnails_cache",
    "Documents/memories_video_cache",
];
/// The folders of the account and friends, under `Library/Caches`.
pub const PROFILE: &str = "disk-bereal-ProfileRepository";
pub const FRIENDS: &str = "disk-bereal-RelationshipsFriendsListManager";

fn when(secs: Option<f64>) -> Option<String> {
    let s = secs.filter(|s| s.is_finite() && *s > 0.0)?;
    super::utc_millis(Some(((s + COCOA) * 1000.0) as i64))
}

fn s(v: &Json, k: &str) -> Option<String> {
    v.get(k)
        .and_then(Json::as_str)
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
}

/// The path of an address (`https://host/a/b.webp` -> `/a/b.webp`).
fn url_path(url: &str) -> Option<&str> {
    let rest = url.split_once("://")?.1;
    let path = &rest[rest.find('/')?..];
    Some(path.split(['?', '#']).next().unwrap_or(path))
}

/// The name a cached file of `url` has: MD5 of its path (no leading `/`) for a picture, SHA-1 of its path
/// for a video.
fn cache_stem(url: &str, video: bool) -> Option<String> {
    let path = url_path(url)?;
    Some(if video {
        format!("{:x}", sha1::Sha1::digest(path.as_bytes()))
    } else {
        format!(
            "{:x}",
            md5::Md5::digest(path.trim_start_matches('/').as_bytes())
        )
    })
}

/// A medium of a post: its address and whether it is a video.
fn media(data: &Json) -> Vec<(&'static str, String, bool)> {
    let mut out = Vec::new();
    let is_video = |m: &Json| m.get("mediaType").and_then(|t| t.get("video")).is_some();
    if let Some(p) = data.get("primary") {
        if is_video(p) {
            // The clip; the picture is its placeholder.
            if let Some(photo) = p
                .get("placeholders")
                .and_then(Json::as_array)
                .and_then(|a| a.first())
                .and_then(|x| s(x, "url"))
            {
                out.push(("back camera", photo, false));
            }
            if let Some(u) = s(p, "url") {
                out.push(("behind the scenes", u, true));
            }
        } else if let Some(u) = s(p, "url") {
            out.push(("back camera", u, false));
        }
    }
    if let Some(u) = data.get("secondary").and_then(|x| s(x, "url")) {
        out.push(("front camera", u, false));
    }
    // The clip may be given apart (`btsMedia`).
    if let Some(u) = data.get("btsMedia").and_then(|x| s(x, "url")) {
        if !out.iter().any(|(_, x, _)| *x == u) {
            out.push(("behind the scenes", u, true));
        }
    }
    out
}

/// The posts of the memories (`memories`, the cache's JSON), the account (`profile`) and the friends
/// (`friends`); `files` are the media files of the container (their paths).
pub fn read(
    memories: &[u8],
    profile: Option<&[u8]>,
    friends: Option<&[u8]>,
    files: &[String],
) -> Store {
    let object = |b: Option<&[u8]>| -> Json {
        b.and_then(|b| serde_json::from_slice::<Json>(b).ok())
            .and_then(|j| j.get("object").cloned())
            .unwrap_or(Json::Null)
    };
    let me = object(profile);
    let my_id = s(&me, "id");
    // The media files by their name's stem.
    let mut by_stem: HashMap<String, &String> = HashMap::new();
    for f in files {
        let name = f.rsplit('/').next().unwrap_or(f);
        let stem = name.split('.').next().unwrap_or(name).to_ascii_lowercase();
        by_stem.entry(stem).or_insert(f);
    }
    let mut chats: Vec<Chat> = Vec::new();
    let mut messages: Vec<Message> = Vec::new();
    let (mut found, mut wanted, mut comments) = (0usize, 0usize, 0usize);
    let posts = object(Some(memories));
    for memory in posts.as_array().into_iter().flatten() {
        for post in memory
            .get("allDetailedPosts")
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
        {
            let Some(id) = s(post, "id") else {
                continue;
            };
            let detail = post
                .get("details")
                .and_then(|d| d.get("full").or_else(|| d.get("preview")));
            let Some(data) = detail.and_then(|d| d.get("data")) else {
                continue;
            };
            let meta = detail.and_then(|d| d.get("metadata"));
            let sent = when(data.get("takenAt").and_then(Json::as_f64));
            let caption = meta
                .and_then(|m| s(m, "caption"))
                .map(|c| c.chars().take(MAX_TEXT).collect::<String>());
            let late = match s(post, "postType").as_deref() {
                Some("late") => " (late)",
                Some("onTime") => " (on time)",
                _ => "",
            };
            let mut chat = Chat::new(
                id.clone(),
                ChatKind::Channel,
                Some(caption.clone().unwrap_or_else(|| "BeReal".into())),
            );
            chat.created = sent.clone();
            chat.last_message = sent.clone();
            let place = meta.and_then(|m| m.get("location"));
            let (lat, lon) = (
                place.and_then(|p| p.get("latitude")).and_then(Json::as_f64),
                place
                    .and_then(|p| p.get("longitude"))
                    .and_then(Json::as_f64),
            );
            let mut row = messages.len() as i64;
            for (n, (what, url, video)) in media(data).into_iter().enumerate() {
                wanted += 1;
                let path = cache_stem(&url, video)
                    .and_then(|st| by_stem.get(&st))
                    .map(|p| p.to_string());
                if path.is_some() {
                    found += 1;
                }
                let first = n == 0;
                let words = if first {
                    Some(match &caption {
                        Some(c) => format!("{c}\n[BeReal{late}, {what}]"),
                        None => format!("[BeReal{late}, {what}]"),
                    })
                } else {
                    Some(format!("[{what}]"))
                };
                row += 1;
                messages.push(Message {
                    chat: id.clone(),
                    row,
                    id: first.then(|| id.clone()),
                    from_me: true,
                    sender: None,
                    sender_name: None,
                    sent: sent.clone(),
                    kind: if video {
                        MessageKind::Video
                    } else {
                        MessageKind::Image
                    },
                    text: words,
                    status: None,
                    starred: false,
                    event: None,
                    attachment: Some(Attachment {
                        path,
                        title: url.rsplit('/').next().map(str::to_string),
                        url: Some(url),
                        latitude: if first { lat } else { None },
                        longitude: if first { lon } else { None },
                        ..Default::default()
                    }),
                    quote: None,
                    reactions: None,
                    edits: None,
                    receipts: None,
                    forwarded: None,
                });
            }
            for c in meta
                .and_then(|m| m.get("comments"))
                .and_then(Json::as_array)
                .into_iter()
                .flatten()
            {
                comments += 1;
                let uid = s(c, "uid");
                let from_me = uid.is_some() && uid == my_id;
                let at = when(c.get("creationDate").and_then(Json::as_f64));
                if at > chat.last_message {
                    chat.last_message = at.clone();
                }
                row += 1;
                messages.push(Message {
                    chat: id.clone(),
                    row,
                    id: s(c, "id"),
                    from_me,
                    sender: (!from_me).then(|| uid.clone()).flatten(),
                    sender_name: (!from_me).then(|| s(c, "userName")).flatten(),
                    sent: at,
                    kind: MessageKind::Text,
                    text: s(c, "text").map(|t| t.chars().take(MAX_TEXT).collect()),
                    status: None,
                    starred: false,
                    event: None,
                    attachment: None,
                    quote: None,
                    reactions: None,
                    edits: None,
                    receipts: None,
                    forwarded: None,
                });
            }
            chats.push(chat);
        }
    }
    messages.sort_by(|a, b| (a.sent.as_deref(), a.row).cmp(&(b.sent.as_deref(), b.row)));
    let mut contacts: Vec<Contact> = object(friends)
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| {
            Some(Contact {
                id: s(f, "id")?,
                name: s(f, "fullname"),
                push_name: s(f, "username"),
                ..Default::default()
            })
        })
        .collect();
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    let mut facts = Vec::new();
    for (key, field) in [("username", "username"), ("phone", "phoneNumber")] {
        if let Some(v) = s(&me, field) {
            facts.push(Fact {
                key: key.into(),
                value: v,
            });
        }
    }
    facts.push(Fact {
        key: "attachments".into(),
        value: format!("{found} of {wanted} media in the application's caches"),
    });
    if comments > 0 {
        facts.push(Fact {
            key: "comments".into(),
            value: comments.to_string(),
        });
    }
    Store {
        account: Account {
            app: APP,
            id: my_id,
            name: s(&me, "fullname"),
            facts,
        },
        chats,
        contacts,
        messages,
        pictures: Vec::new(),
    }
}

#[cfg(test)]
mod tests;
