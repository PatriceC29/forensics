//! Telegram on Android (`org.telegram.messenger`): `…/files/cache4.db` (and `files/account<n>/` for
//! more accounts), a plain SQLite file whose rows hold **TL**, Telegram's own serialization.
//!
//! - `messages_v2` (`mid`, `uid` the conversation -- a user's id, or a group's, negative --, `date` Unix
//!   seconds, `out`, `data` the TL message);
//! - `users` (`uid`, `data` the TL user: `user#215c4438`, a `flags`, a `flags2`, `id` as a `long`, then what
//!   the flags name -- `access_hash`, `first_name`, `last_name`, `username`, `phone`...);
//! - `dialogs` (`did`, `date`, `last_mid`, `unread_count`).
//!
//! **A TL message** (`message#76bec211`): `flags`, `id`, `from_id` (flag 8, a `Peer`), `peer_id`, `fwd_from` (flag 2),
//! `via_bot_id` (flag 11), `reply_to` (flag 3: `messageReplyHeader#afbc09db`), `date`, `message` (a string),
//! `media` (flag 9), `reply_markup` (6), `entities` (7), `views` and `forwards` (10), `replies` (23),
//! `edit_date` (15), `post_author` (16), `grouped_id` (17), `reactions` (20: who reacted, with which emoji). A
//! **service message** (`messageService#2b085862`): `flags`, `id`, `from_id`, `peer_id`, `date`, `action` -- a call
//! is `messageActionPhoneCall#80e11a7f` (video flag, `call_id`, how it ended, its duration). Strings are a
//! length byte (or `0xfe` and three), the bytes, and zeros up to a multiple of four.
//!
//! A reader that cannot follow a message to its end keeps what it has read of it and says nothing of
//! the rest: an unknown constructor ends the message, never the store.

use std::collections::HashMap;

use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::sqlite::rows::{blob, int, Row};
use crate::sqlite::Database;

pub const APP: &str = "telegram";
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;
/// A TL value read at most this big.
const MAX_BLOB: usize = 8 << 20;

const MESSAGE: u32 = 0x76be_c211;
const MESSAGE_SERVICE: u32 = 0x2b08_5862;
const PEER_USER: u32 = 0x5951_1722;
const PEER_CHAT: u32 = 0x36c6_019a;
const PEER_CHANNEL: u32 = 0xa2d3_c72f;
const REPLY_HEADER: u32 = 0xafbc_09db;
const FWD_HEADER: u32 = 0x4e4d_f4bb;
const ACTION_PHONE_CALL: u32 = 0x80e1_1a7f;
const MEDIA_EMPTY: u32 = 0x3ded_6320;
const MEDIA_PHOTO: u32 = 0x6951_50d7;
const MEDIA_DOCUMENT: u32 = 0x4cf4_d72d;
const MEDIA_GEO: u32 = 0x56e0_d474;
const MEDIA_GEO_LIVE: u32 = 0xb940_c666;
const MEDIA_CONTACT: u32 = 0x7032_2949;
const MEDIA_VENUE: u32 = 0x2ec0_533f;
const MEDIA_WEBPAGE: u32 = 0xddf1_0c3b;
const GEO_POINT: u32 = 0xb2a2_f663;
const REACTIONS: u32 = 0x4f2b_9479;
const REACTION_COUNT: u32 = 0xa3d1_cb80;
const REACTION_EMOJI: u32 = 0x1b22_86b8;
const PEER_REACTION: u32 = 0x8c79_b63c;
const VECTOR: u32 = 0x1cb5_c415;
const USER: u32 = 0x215c_4438;
// The layers of 2020 (Telegram 5.14): 32-bit ids, `messages` instead of `messages_v2`.
const OLD_MESSAGE: u32 = 0x452c_0e65;
const OLD_MESSAGE_SERVICE: u32 = 0x9e19_a1f6;
const OLD_USER: u32 = 0x9384_58c1;
const OLD_PEER_USER: u32 = 0x9db1_bc6d;
const OLD_PEER_CHAT: u32 = 0xbad0_e5bb;
const OLD_PEER_CHANNEL: u32 = 0xbddd_e532;

/// Whether `path` is the cache of Telegram on Android.
pub fn is_database(path: &str) -> bool {
    let lower = path.to_lowercase().replace('\\', "/");
    lower.ends_with("/cache4.db")
        && lower.contains("/org.telegram.messenger")
        && lower.contains("/files/")
}

/// The application's folder (above `files/`).
pub fn app_folder(path: &str) -> Option<&str> {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    let at = lower.rfind("/files/")?;
    Some(&path[..at])
}

/// A TL reader over `b`: every read is bounded, a short value is `None`.
struct Tl<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Tl<'a> {
    fn new(b: &'a [u8]) -> Self {
        Tl { b, at: 0 }
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let s = self.b.get(self.at..end)?;
        self.at = end;
        Some(s)
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn i32(&mut self) -> Option<i32> {
        self.u32().map(|v| v as i32)
    }
    fn i64(&mut self) -> Option<i64> {
        Some(i64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn f64(&mut self) -> Option<f64> {
        Some(f64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    /// A TL `bytes`/`string`: a length, the bytes, zeros up to a multiple of four.
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let first = *self.take(1)?.first()?;
        let (len, header) = if first < 254 {
            (usize::from(first), 1)
        } else {
            let l = self.take(3)?;
            (
                usize::from(l[0]) | usize::from(l[1]) << 8 | usize::from(l[2]) << 16,
                4,
            )
        };
        let data = self.take(len)?;
        let pad = (4 - (len + header) % 4) % 4;
        self.take(pad)?;
        Some(data)
    }
    fn string(&mut self) -> Option<String> {
        self.bytes()
            .map(|b| String::from_utf8_lossy(b).into_owned())
    }
    /// A `Peer`: its id.
    fn peer(&mut self) -> Option<i64> {
        match self.u32()? {
            PEER_USER => self.i64(),
            PEER_CHAT | PEER_CHANNEL => self.i64().map(|id| -id),
            OLD_PEER_USER => self.i32().map(i64::from),
            OLD_PEER_CHAT | OLD_PEER_CHANNEL => self.i32().map(|id| -i64::from(id)),
            _ => None,
        }
    }
}

/// What a message's media is.
#[derive(Debug, Default, PartialEq)]
enum Media {
    #[default]
    None,
    Photo,
    Document(Option<String>),
    Geo(f64, f64),
    Contact,
    WebPage,
    Other,
}

/// What a TL message says of itself.
#[derive(Debug, Default)]
struct Parsed {
    id: i32,
    from: Option<i64>,
    peer: Option<i64>,
    date: i32,
    reply_to: Option<i32>,
    forwarded: bool,
    text: Option<String>,
    media: Media,
    edited: Option<i32>,
    reactions: Vec<(String, Option<i64>)>,
    /// A call: video, seconds, how it ended (the reason's constructor).
    call: Option<(bool, Option<i32>, Option<u32>)>,
    service: bool,
    /// A service message's action (its constructor).
    action: Option<u32>,
}

fn media_of(t: &mut Tl) -> Media {
    match t.u32() {
        Some(MEDIA_EMPTY) => Media::None,
        Some(MEDIA_PHOTO) => Media::Photo,
        Some(MEDIA_DOCUMENT) => {
            // `flags`, then (in the layers met) a `Document`: `flags`, `id`, `access_hash`, `file_reference`,
            // `date`, `mime_type`.
            let mime = (|| {
                t.u32()?;
                let _doc = t.u32()?; // document#8fd4c4d8
                t.u32()?;
                t.i64()?;
                t.i64()?;
                t.bytes()?;
                t.i32()?;
                t.string()
            })()
            .filter(|m| m.len() < 80 && m.contains('/') && m.is_ascii());
            Media::Document(mime)
        }
        Some(live @ (MEDIA_GEO | MEDIA_GEO_LIVE)) => (|| {
            // A live location has its own `flags` before the point.
            if live == MEDIA_GEO_LIVE {
                t.u32()?;
            }
            if t.u32()? != GEO_POINT {
                return None;
            }
            t.u32()?;
            let long = t.f64()?;
            let lat = t.f64()?;
            Some(Media::Geo(lat, long))
        })()
        .unwrap_or(Media::Other),
        Some(MEDIA_VENUE) => (|| {
            if t.u32()? != GEO_POINT {
                return None;
            }
            t.u32()?;
            let long = t.f64()?;
            let lat = t.f64()?;
            Some(Media::Geo(lat, long))
        })()
        .unwrap_or(Media::Other),
        Some(MEDIA_CONTACT) => Media::Contact,
        Some(MEDIA_WEBPAGE) => Media::WebPage,
        Some(_) => Media::Other,
        None => Media::None,
    }
}

/// `messageReactions`: the emoji, and who gave them when the message says.
fn reactions_of(t: &mut Tl) -> Option<Vec<(String, Option<i64>)>> {
    if t.u32()? != REACTIONS {
        return None;
    }
    let flags = t.u32()?;
    if t.u32()? != VECTOR {
        return None;
    }
    let n = t.u32()?.min(64);
    let mut emoji: Vec<String> = Vec::new();
    for _ in 0..n {
        if t.u32()? != REACTION_COUNT {
            return None;
        }
        let f = t.u32()?;
        if f & 1 != 0 {
            t.i32()?;
        }
        if t.u32()? != REACTION_EMOJI {
            return None;
        }
        emoji.push(t.string()?);
        t.i32()?;
    }
    let mut out: Vec<(String, Option<i64>)> = Vec::new();
    if flags & 2 != 0 && t.u32()? == VECTOR {
        for _ in 0..t.u32()?.min(256) {
            if t.u32()? != PEER_REACTION {
                break;
            }
            t.u32()?;
            let who = t.peer()?;
            t.i32()?;
            if t.u32()? != REACTION_EMOJI {
                break;
            }
            out.push((t.string()?, Some(who)));
        }
    }
    if out.is_empty() {
        out = emoji.into_iter().map(|e| (e, None)).collect();
    }
    Some(out)
}

/// Reads past a `messageFwdHeader#4e4df4bb` (`flags`; `from_id` 0, `from_name` 5, `date`,
/// `channel_post` 2, `post_author` 3, `saved_from_peer` and `saved_from_msg_id` 4, `saved_from_id` 8,
/// `saved_from_name` 9, `saved_date` 10, `psa_type` 6); `false` when it is not one.
fn forward_header(t: &mut Tl) -> bool {
    (|| {
        if t.u32()? != FWD_HEADER {
            return None;
        }
        let f = t.u32()?;
        if f & 0x1 != 0 {
            t.peer()?;
        }
        if f & 0x20 != 0 {
            t.string()?;
        }
        t.i32()?;
        if f & 0x4 != 0 {
            t.i32()?;
        }
        if f & 0x8 != 0 {
            t.string()?;
        }
        if f & 0x10 != 0 {
            t.peer()?;
            t.i32()?;
        }
        if f & 0x100 != 0 {
            t.peer()?;
        }
        if f & 0x200 != 0 {
            t.string()?;
        }
        if f & 0x400 != 0 {
            t.i32()?;
        }
        if f & 0x40 != 0 {
            t.string()?;
        }
        Some(())
    })()
    .is_some()
}

/// A TL message, as far as it can be followed.
fn parse(data: &[u8]) -> Option<Parsed> {
    if data.len() > MAX_BLOB {
        return None;
    }
    let mut t = Tl::new(data);
    let constructor = t.u32()?;
    let mut p = Parsed::default();
    match constructor {
        MESSAGE => {
            let flags = t.u32()?;
            p.id = t.i32()?;
            if flags & 0x100 != 0 {
                p.from = t.peer();
                p.from?;
            }
            p.peer = Some(t.peer()?);
            // A forward: its header (`messageFwdHeader#4e4df4bb`) is followed when it is the one
            // this reads; any other, and the message ends here (its date and words are then not
            // trusted: the caller checks the date against the row's).
            if flags & 0x4 != 0 {
                p.forwarded = true;
                if !forward_header(&mut t) {
                    return Some(p);
                }
            }
            if flags & 0x800 != 0 {
                t.i64()?;
            }
            if flags & 0x8 != 0 {
                if t.u32()? != REPLY_HEADER {
                    return Some(p);
                }
                let rf = t.u32()?;
                if rf & 0x10 != 0 {
                    p.reply_to = Some(t.i32()?);
                }
                if rf & 0x1 != 0 {
                    t.peer()?;
                }
                if rf & 0x2 != 0 {
                    t.i32()?;
                }
                // A quote, a reply's own media: not followed.
                if rf & (0x20 | 0x40 | 0x80 | 0x100 | 0x400) != 0 {
                    return Some(p);
                }
            }
            p.date = t.i32()?;
            p.text = t.string().filter(|s| !s.is_empty());
            if flags & 0x200 != 0 {
                p.media = media_of(&mut t);
                if matches!(
                    p.media,
                    Media::Other
                        | Media::Photo
                        | Media::Document(_)
                        | Media::Contact
                        | Media::WebPage
                ) {
                    // What follows a media object is not followed (its size depends on its layer).
                    p.edited = None;
                    return Some(p);
                }
            }
            if flags & 0x40 != 0 || flags & 0x80 != 0 || flags & 0x400 != 0 || flags & 0x800000 != 0
            {
                return Some(p);
            }
            if flags & 0x8000 != 0 {
                p.edited = t.i32();
            }
            if flags & 0x10000 != 0 {
                t.string()?;
            }
            if flags & 0x20000 != 0 {
                t.i64()?;
            }
            if flags & 0x100000 != 0 {
                p.reactions = reactions_of(&mut t).unwrap_or_default();
            }
        }
        // `message#452c0e65` (layer 104-110): the ids are 32 bits, a reply is the bare id.
        OLD_MESSAGE => {
            let flags = t.u32()?;
            p.id = t.i32()?;
            if flags & 0x100 != 0 {
                p.from = Some(i64::from(t.i32()?));
            }
            p.peer = Some(t.peer()?);
            // A forward's header changed with the layers: not followed (the caller checks the date).
            if flags & 0x4 != 0 {
                p.forwarded = true;
                return Some(p);
            }
            if flags & 0x800 != 0 {
                t.i32()?;
            }
            if flags & 0x8 != 0 {
                p.reply_to = Some(t.i32()?);
            }
            p.date = t.i32()?;
            p.text = t.string().filter(|s| !s.is_empty());
            if flags & 0x200 != 0 {
                p.media = media_of(&mut t);
                if matches!(
                    p.media,
                    Media::Other
                        | Media::Photo
                        | Media::Document(_)
                        | Media::Contact
                        | Media::WebPage
                ) {
                    return Some(p);
                }
            }
            // A keyboard, entities: not followed.
            if flags & (0x40 | 0x80) != 0 {
                return Some(p);
            }
            if flags & 0x400 != 0 {
                t.i32()?;
            }
            if flags & 0x8000 != 0 {
                p.edited = t.i32();
            }
        }
        OLD_MESSAGE_SERVICE => {
            p.service = true;
            let flags = t.u32()?;
            p.id = t.i32()?;
            if flags & 0x100 != 0 {
                p.from = Some(i64::from(t.i32()?));
            }
            p.peer = Some(t.peer()?);
            if flags & 0x8 != 0 {
                t.i32()?;
            }
            p.date = t.i32()?;
            let action = t.u32()?;
            p.action = Some(action);
            if action == ACTION_PHONE_CALL {
                let f = t.u32()?;
                t.i64()?;
                let reason = (f & 1 != 0).then(|| t.u32()).flatten();
                let seconds = (f & 2 != 0).then(|| t.i32()).flatten();
                p.call = Some((f & 4 != 0, seconds, reason));
            }
        }
        MESSAGE_SERVICE => {
            p.service = true;
            let flags = t.u32()?;
            p.id = t.i32()?;
            if flags & 0x100 != 0 {
                p.from = t.peer();
            }
            p.peer = Some(t.peer()?);
            if flags & 0x8 != 0 {
                return Some(p);
            }
            p.date = t.i32()?;
            let action = t.u32()?;
            p.action = Some(action);
            if action == ACTION_PHONE_CALL {
                let f = t.u32()?;
                t.i64()?;
                let reason = (f & 1 != 0).then(|| t.u32()).flatten();
                let seconds = (f & 2 != 0).then(|| t.i32()).flatten();
                p.call = Some((f & 4 != 0, seconds, reason));
            }
        }
        _ => return None,
    }
    Some(p)
}

/// A user: the names the TL record holds.
#[derive(Debug, Default)]
struct User {
    first: Option<String>,
    last: Option<String>,
    username: Option<String>,
    phone: Option<String>,
}

fn parse_user(data: &[u8]) -> Option<(i64, User)> {
    let mut t = Tl::new(data.get(..MAX_BLOB.min(data.len()))?);
    let constructor = t.u32()?;
    if constructor != USER && constructor != OLD_USER {
        return None;
    }
    let flags = t.u32()?;
    let id = if constructor == USER {
        let _flags2 = t.u32()?;
        t.i64()?
    } else {
        i64::from(t.i32()?)
    };
    let mut u = User::default();
    if flags & 0x1 != 0 {
        t.i64()?;
    }
    if flags & 0x2 != 0 {
        u.first = t.string().filter(|s| !s.is_empty());
    }
    if flags & 0x4 != 0 {
        u.last = t.string().filter(|s| !s.is_empty());
    }
    if flags & 0x8 != 0 {
        u.username = t.string().filter(|s| !s.is_empty());
    }
    if flags & 0x10 != 0 {
        u.phone = t.string().filter(|s| !s.is_empty());
    }
    Some((id, u))
}

/// What a TL `chat`, `channel` or their forbidden forms says of a conversation.
#[derive(Debug, PartialEq, Eq)]
struct GroupInfo {
    title: String,
    kind: ChatKind,
}

/// How a constructor of `Chat` begins, up to its `title` (checked against the layers of Telegram's own
/// client, `TLRPC.java`): which of `flags`, `flags2` it has, how wide its `id` is, and whether an
/// `access_hash` sits before the title (always, or when `flags` bit 13 says so).
#[derive(Clone, Copy)]
struct ChatShape {
    flags: bool,
    flags2: bool,
    wide_id: bool,
    hash: Hash,
    /// A channel: `flags` bit 5 a broadcast channel, bit 8 a supergroup.
    channel: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Hash {
    No,
    Always,
    IfFlag13,
}

/// The constructors of `Chat` and the shape of their beginning.
fn chat_shape(constructor: u32) -> Option<ChatShape> {
    let shape = |flags, flags2, wide_id, hash, channel| ChatShape {
        flags,
        flags2,
        wide_id,
        hash,
        channel,
    };
    Some(match constructor {
        // chat: current (64-bit id), then layers 131, 92 and the oldest ones (32-bit id).
        0x41cb_f256 => shape(true, false, true, Hash::No, false),
        0x3bda_1bde | 0xd91c_dd54 | 0x7312_bc48 => shape(true, false, false, Hash::No, false),
        0x6e9c_9bc7 => shape(false, false, false, Hash::No, false),
        // chatForbidden
        0x6592_a1a7 => shape(false, false, true, Hash::No, false),
        0x0732_8bdb | 0xfb0c_cc41 => shape(false, false, false, Hash::No, false),
        // channelForbidden
        0x17d4_93d5 => shape(true, false, true, Hash::Always, true),
        0x289d_a732 | 0x8537_784f => shape(true, false, false, Hash::Always, true),
        0x2d85_832c => shape(false, false, false, Hash::Always, true),
        // channel: with `flags2` (layer 161 and later), 64-bit id
        0x7ad1_5240 | 0xd49f_34c6 | 0x1c32_b11c | 0xfe68_5355 | 0x7482_147e | 0xe009_98b7
        | 0xfe44_78bd | 0x0aad_fc8f | 0x8e87_ccd8 | 0x1981_ea7e | 0x94f5_92db | 0x8325_9464 => {
            shape(true, true, true, Hash::IfFlag13, true)
        }
        // layer 147: 64-bit id, no `flags2`
        0x8261_ac61 => shape(true, false, true, Hash::IfFlag13, true),
        // layers 67 to 131: 32-bit id
        0xd31a_961e | 0x4df3_0834 | 0x450b_7115 | 0x0cb4_4b1c | 0xc889_74ac | 0xa14d_ca52 => {
            shape(true, false, false, Hash::IfFlag13, true)
        }
        0x4b1b_7506 | 0x678e_9587 => shape(true, false, false, Hash::Always, true),
        _ => return None,
    })
}

/// The conversation a TL `Chat` is: its id as a dialog's (negative, as `dialogs.did`) and its title.
fn parse_chat(data: &[u8]) -> Option<(i64, GroupInfo)> {
    let mut t = Tl::new(data.get(..MAX_BLOB.min(data.len()))?);
    let shape = chat_shape(t.u32()?)?;
    let flags = if shape.flags { t.u32()? } else { 0 };
    if shape.flags2 {
        t.u32()?;
    }
    let id = if shape.wide_id {
        t.i64()?
    } else {
        i64::from(t.i32()?)
    };
    if shape.hash == Hash::Always || (shape.hash == Hash::IfFlag13 && flags & (1 << 13) != 0) {
        t.i64()?;
    }
    let title = t.string()?;
    let kind = match (shape.channel, flags & (1 << 8) != 0, flags & (1 << 5) != 0) {
        (true, false, true) => ChatKind::Channel,
        _ => ChatKind::Group,
    };
    // A conversation's id as the store keeps it: negative.
    Some((id.checked_neg()?, GroupInfo { title, kind }))
}

/// A device path (`/storage/emulated/0/Android/data/…`) a message's media was sent from or saved to,
/// among the strings of the media's TL.
fn attach_path(data: &[u8]) -> Option<String> {
    let mut best: Option<String> = None;
    let mut run: Vec<u8> = Vec::new();
    for &b in data.iter().chain(std::iter::once(&0u8)) {
        if (0x20..0x7f).contains(&b) {
            run.push(b);
            continue;
        }
        if run.len() >= 8 {
            let s = String::from_utf8_lossy(&run).into_owned();
            let at = s.find("/storage/").or_else(|| s.find("/sdcard/"));
            if let Some(at) = at {
                best = Some(s[at..].to_string());
            }
        }
        run.clear();
    }
    best
}

/// What a service message's action says, for the few met; the rest is a service message.
fn action_words(action: Option<u32>) -> &'static str {
    match action {
        Some(0xf3f2_5f76) => "joined Telegram",
        Some(0x4792_929b) => "took a screenshot",
        Some(0x3c13_4d7b) => "changed the timer of the messages",
        Some(0x9fba_b604) => "cleared the history",
        Some(0x15ce_fd00) => "added a member",
        Some(0xa43f_30cc) => "removed a member",
        Some(0x0312_24c3) => "joined by a link",
        Some(0xbd47_cbad) => "created the group",
        Some(0xb5a1_ce5a) => "changed the title",
        _ => "service message",
    }
}

fn call_words(video: bool, outgoing: bool, reason: Option<u32>) -> String {
    let way = match (reason, outgoing) {
        // phoneCallDiscardReasonMissed
        (Some(0x85e4_2301), false) => "missed",
        (Some(0x85e4_2301), true) => "unanswered",
        // phoneCallDiscardReasonBusy
        (Some(0xfaf7_e8c9), _) => "busy",
        (_, true) => "outgoing",
        (_, false) => "incoming",
    };
    format!("{way} {} call", if video { "video" } else { "audio" })
}

fn rows(db: &Database, table: &str) -> Vec<Row> {
    super::store_rows(db, table, None)
}

/// The conversations and messages of `db` (`cache4.db`).
pub fn read(db: &Database) -> Store {
    let mut users: HashMap<i64, User> = HashMap::new();
    for r in rows(db, "users") {
        if let Some((id, u)) = blob(&r, "data").and_then(parse_user) {
            users.insert(id, u);
        }
    }
    let name_of = |id: i64| -> Option<String> {
        let u = users.get(&id)?;
        let full = [u.first.clone(), u.last.clone()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
        Some(full)
            .filter(|f| !f.is_empty())
            .or_else(|| u.username.clone())
    };

    // The groups and channels, by dialog id: their titles are TL like the rest.
    let mut groups: HashMap<i64, GroupInfo> = HashMap::new();
    for r in rows(db, "chats") {
        if let Some((did, info)) = blob(&r, "data").and_then(parse_chat) {
            groups.insert(did, info);
        }
    }
    // `messages_v2` since 2022; `messages` before (Telegram 5.14 in 2020).
    let mut msgs = rows(db, "messages_v2");
    msgs.extend(super::store_rows(db, "messages", Some("mid")));
    let total_rows = msgs.len();
    let mut parsed: Vec<(Row, Parsed)> = Vec::new();
    for r in msgs {
        if let Some(mut p) = blob(&r, "data").and_then(parse) {
            // Followed past a forward's header, the message must say the row's own date: a header of
            // another layer would have left the reader in the middle of something else.
            if p.forwarded && i64::from(p.date) != int(&r, "date").unwrap_or(-1) {
                p.text = None;
                p.media = Media::None;
                p.reply_to = None;
                p.reactions.clear();
                p.edited = None;
            }
            parsed.push((r, p));
        }
    }
    // The owner: who sends what leaves (`out`).
    let mut senders: HashMap<i64, usize> = HashMap::new();
    for (r, p) in &parsed {
        if int(r, "out") == Some(1) {
            if let Some(f) = p.from {
                *senders.entry(f).or_default() += 1;
            }
        }
    }
    let owner = senders
        .into_iter()
        .max_by_key(|(id, n)| (*n, std::cmp::Reverse(*id)))
        .map(|(id, _)| id);

    // The text of a message by (conversation, id), to quote it.
    let by_id: HashMap<(i64, i32), usize> = parsed
        .iter()
        .enumerate()
        .filter_map(|(i, (r, p))| Some(((int(r, "uid")?, p.id), i)))
        .collect();

    let mut chats: Vec<Chat> = Vec::new();
    let mut at_of: HashMap<i64, usize> = HashMap::new();
    // `did` is the table's `INTEGER PRIMARY KEY`: SQLite keeps it as the row id, not in the record.
    for r in super::store_rows(db, "dialogs", Some("did")) {
        let Some(did) = int(&r, "did") else { continue };
        let mut chat = Chat::new(format!("dialog-{did}"), ChatKind::Direct, name_of(did));
        if did < 0 {
            // A group or a channel, named by the store's `chats`; a group it does not hold is a group still.
            chat.kind = groups.get(&did).map_or(ChatKind::Group, |g| g.kind);
            chat.name = groups.get(&did).map(|g| g.title.clone());
        }
        chat.unread = int(&r, "unread_count").map_or(0, |n| n.max(0) as u32);
        at_of.insert(did, chats.len());
        chats.push(chat);
    }
    let mut messages: Vec<Message> = Vec::new();
    let mut pictures = 0usize;
    for (r, p) in &parsed {
        let Some(uid) = int(r, "uid") else { continue };
        let at = *at_of.entry(uid).or_insert_with(|| {
            chats.push(Chat::new(
                format!("dialog-{uid}"),
                if uid < 0 {
                    groups.get(&uid).map_or(ChatKind::Group, |g| g.kind)
                } else {
                    ChatKind::Direct
                },
                if uid < 0 {
                    groups.get(&uid).map(|g| g.title.clone())
                } else {
                    name_of(uid)
                },
            ));
            chats.len() - 1
        });
        let out = int(r, "out") == Some(1);
        let sender = p.from.or(if out { owner } else { Some(uid) });
        let from_me = out;
        let mut m = Message {
            chat: chats[at].key.clone(),
            row: int(r, "mid").unwrap_or(i64::from(p.id)),
            id: Some(p.id.to_string()),
            from_me,
            sender: (!from_me).then(|| sender.map(|s| s.to_string())).flatten(),
            sender_name: (!from_me).then(|| sender.and_then(&name_of)).flatten(),
            sent: super::utc_millis(
                int(r, "date")
                    .filter(|d| *d > 0)
                    .and_then(|d| d.checked_mul(1000)),
            ),
            kind: MessageKind::Text,
            text: p.text.clone().map(|t| t.chars().take(MAX_TEXT).collect()),
            status: None,
            starred: false,
            event: None,
            attachment: None,
            quote: None,
            reactions: None,
            edits: p
                .edited
                .filter(|e| *e > 0)
                .and_then(|e| super::utc_millis(Some(i64::from(e) * 1000)))
                .map(|d| format!("{d} UTC: edited (the earlier text is not kept)")),
            receipts: None,
            forwarded: p.forwarded.then_some(1),
        };
        if let Some((video, seconds, reason)) = p.call {
            m.kind = MessageKind::Call;
            let words = call_words(video, out, reason);
            m.text = Some(match seconds.filter(|s| *s > 0) {
                Some(s) => format!("{words} ({}:{:02})", s / 60, s % 60),
                None => words,
            });
        } else if p.service {
            m.kind = MessageKind::System;
            m.text = Some(action_words(p.action).into());
        } else {
            match &p.media {
                Media::Photo => {
                    pictures += 1;
                    m.kind = MessageKind::Image;
                    m.attachment = Some(Attachment {
                        path: blob(r, "data").and_then(attach_path),
                        ..Default::default()
                    });
                }
                Media::Document(mime) => {
                    m.kind = match mime.as_deref() {
                        Some(x) if x.starts_with("image/") => MessageKind::Image,
                        Some(x) if x.starts_with("video/") => MessageKind::Video,
                        Some(x) if x.starts_with("audio/") => MessageKind::Audio,
                        Some("application/x-tgsticker") => MessageKind::Sticker,
                        _ => MessageKind::Document,
                    };
                    m.attachment = Some(Attachment {
                        path: blob(r, "data").and_then(attach_path),
                        ..Default::default()
                    });
                }
                Media::Geo(lat, long) => {
                    m.kind = MessageKind::Location;
                    m.attachment = Some(Attachment {
                        latitude: Some(*lat),
                        longitude: Some(*long),
                        ..Default::default()
                    });
                }
                Media::Contact => m.kind = MessageKind::Contact,
                Media::WebPage => m.kind = MessageKind::Link,
                Media::Other | Media::None => {}
            }
        }
        if let Some(to) = p.reply_to {
            if let Some(&i) = by_id.get(&(uid, to)) {
                let (qr, qp) = &parsed[i];
                let who = if int(qr, "out") == Some(1) {
                    owner.and_then(&name_of).or_else(|| Some("me".into()))
                } else {
                    qp.from.or(Some(uid)).and_then(&name_of)
                };
                let words = qp.text.clone().or_else(|| match qp.media {
                    Media::Photo => Some("[image]".into()),
                    _ => None,
                });
                m.quote = super::quote_line(who, words);
            }
        }
        if !p.reactions.is_empty() {
            let line: Vec<String> = p
                .reactions
                .iter()
                .map(|(emoji, by)| match by.and_then(&name_of) {
                    Some(n) => format!("{emoji} {n}"),
                    None => emoji.clone(),
                })
                .collect();
            m.reactions = Some(line.join("; "));
        }
        messages.push(m);
    }
    messages.sort_by(|a, b| (a.sent.as_deref(), a.row).cmp(&(b.sent.as_deref(), b.row)));
    for m in &messages {
        if let Some(c) = chats.iter_mut().find(|c| c.key == m.chat) {
            if m.sent > c.last_message {
                c.last_message = m.sent.clone();
            }
        }
    }
    let mut facts = Vec::new();
    if pictures > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!("{pictures} pictures"),
        });
    }
    let unread_total = total_rows.saturating_sub(parsed.len());
    if unread_total > 0 {
        facts.push(Fact {
            key: "unreadable".into(),
            value: format!("{unread_total} messages of a layer this reader does not follow"),
        });
    }
    let contacts: Vec<Contact> = users
        .iter()
        .filter(|(id, _)| Some(**id) != owner && **id > 1000)
        .map(|(id, u)| Contact {
            id: id.to_string(),
            name: name_of(*id),
            push_name: u.username.clone(),
            phone: u.phone.clone().map(|p| format!("+{p}")),
            address_book: false,
            ..Default::default()
        })
        .collect();
    Store {
        account: Account {
            app: APP,
            id: owner.map(|o| o.to_string()),
            name: owner.and_then(&name_of),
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
