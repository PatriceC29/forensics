use super::*;
use plist::{Dictionary, Uid};

/// A tiny `NSKeyedArchiver` writer: objects by reference.
struct Archive {
    objects: Vec<Value>,
}

impl Archive {
    fn new() -> Self {
        Archive {
            objects: vec![Value::String("$null".into())],
        }
    }
    fn push(&mut self, v: Value) -> Value {
        self.objects.push(v);
        Value::Uid(Uid::new(self.objects.len() as u64 - 1))
    }
    fn string(&mut self, s: &str) -> Value {
        self.push(Value::String(s.into()))
    }
    fn int(&mut self, n: i64) -> Value {
        self.push(Value::Integer(n.into()))
    }
    fn class(&mut self, name: &str) -> Value {
        let mut d = Dictionary::new();
        d.insert("$classname".into(), Value::String(name.into()));
        d.insert(
            "$classes".into(),
            Value::Array(vec![Value::String(name.into())]),
        );
        self.push(Value::Dictionary(d))
    }
    fn object(&mut self, class: &str, fields: Vec<(&str, Value)>) -> Value {
        let c = self.class(class);
        let mut d = Dictionary::new();
        d.insert("$class".into(), c);
        for (k, v) in fields {
            d.insert(k.into(), v);
        }
        self.push(Value::Dictionary(d))
    }
    fn array(&mut self, items: Vec<Value>) -> Value {
        let c = self.class("NSArray");
        let mut d = Dictionary::new();
        d.insert("$class".into(), c);
        d.insert("NS.objects".into(), Value::Array(items));
        self.push(Value::Dictionary(d))
    }
    fn date(&mut self, secs: f64) -> Value {
        let c = self.class("NSDate");
        let mut d = Dictionary::new();
        d.insert("$class".into(), c);
        d.insert("NS.time".into(), Value::Real(secs));
        self.push(Value::Dictionary(d))
    }
    fn finish(mut self, root: Value) -> Vec<u8> {
        let mut top = Dictionary::new();
        top.insert("root".into(), root);
        let mut d = Dictionary::new();
        d.insert("$archiver".into(), Value::String("NSKeyedArchiver".into()));
        d.insert("$top".into(), Value::Dictionary(top));
        d.insert(
            "$objects".into(),
            Value::Array(std::mem::take(&mut self.objects)),
        );
        let mut out = Vec::new();
        Value::Dictionary(d).to_writer_binary(&mut out).unwrap();
        out
    }
}

const OWNER: i64 = 1060000000000000689;
const OTHER: i64 = 1800000000000000064;
/// 2023-12-28 20:26:47 UTC, in Cocoa seconds.
const T0: f64 = 725_488_007.0;

fn inbox() -> Vec<u8> {
    let mut a = Archive::new();
    let user = |a: &mut Archive, id: i64, full: &str, name: &str| {
        let id = a.int(id);
        let full = a.string(full);
        let name = a.string(name);
        a.object(
            "TFNDirectMessageUser",
            vec![("userID", id), ("fullName", full), ("username", name)],
        )
    };
    let me = user(&mut a, OWNER, "AliceMartin", "alice");
    let other = user(&mut a, OTHER, "Chloe P", "chloe505");
    let identifier = |a: &mut Archive, id: i64| {
        let id = a.int(id);
        a.object(
            "TFNDirectMessageConversationEntryCanonicalIdentifier",
            vec![("canonicalID", id)],
        )
    };
    let text_entry = |a: &mut Archive, id: i64, secs: f64, who: Value, words: &str| {
        let ident = identifier(a, id);
        let time = a.date(secs);
        let text = a.string(words);
        a.object(
            "TFNDirectMessageEntry",
            vec![
                ("identifier", ident),
                ("time", time),
                ("sender", who),
                ("displayText", text),
            ],
        )
    };
    let first = text_entry(&mut a, 111, T0, me.clone(), "Not much. You?");
    let second = text_entry(&mut a, 112, T0 + 60.0, other.clone(), " https://t.co/abc");
    // The second one is a picture: its address on X's servers.
    let media_url = a.string("https://ton.twitter.com/1.1/ton/data/dm/112/1/x.jpg");
    let media = a.object("TFSTwitterEntityMedia", vec![("mediaURL", media_url)]);
    let attachment = a.object(
        "TFNDirectMessageMediaAttachment",
        vec![("entityMedia", media)],
    );
    if let Value::Uid(u) = &second {
        if let Some(Value::Dictionary(d)) = a.objects.get_mut(u.get() as usize) {
            d.insert("attachment".into(), attachment);
        }
    }
    // A reply, quoting the first.
    let reply = text_entry(&mut a, 113, T0 + 120.0, other.clone(), "Meh.");
    if let Value::Uid(u) = &reply {
        if let Some(Value::Dictionary(d)) = a.objects.get_mut(u.get() as usize) {
            d.insert("inReplyToMessageEntry".into(), first.clone());
        }
    }
    // A like on message 113, and an audio call of 1 min 45.
    let ident = identifier(&mut a, 200);
    let target = identifier(&mut a, 113);
    let time = a.date(T0 + 180.0);
    let emoji = a.string("❤️");
    let like = a.object(
        "TFNDirectMessageReactionCreatedEntry",
        vec![
            ("identifier", ident),
            ("message_id", target),
            ("time", time),
            ("emoji_reaction", emoji),
            ("sender", me.clone()),
        ],
    );
    let ident = identifier(&mut a, 201);
    let time = a.date(T0 + 300.0);
    let started = a.date(T0 + 200.0);
    let ended = a.date(T0 + 305.0);
    let kind = a.int(1);
    let call = a.object(
        "TFNDirectMessageEndAvBroadcastEntry",
        vec![
            ("identifier", ident),
            ("time", time),
            ("started_at", started),
            ("ended_at", ended),
            ("call_type", kind),
            ("is_caller", Value::Boolean(false)),
        ],
    );
    let entries = a.array(vec![first, second, reply, like, call]);
    let conv_id = a.string("unused");
    let _ = conv_id;
    let canonical = a.string(&format!("{OWNER}-{OTHER}"));
    let conv_ident = a.object(
        "TFNDirectMessageConversationIdentifier",
        vec![("canonicalID", canonical)],
    );
    // Participants: an ordered set, its members under `NS.object.<n>`.
    let p_me = a.object(
        "TFNDirectMessageConversationParticipant",
        vec![("participatingUser", me.clone())],
    );
    let p_other = a.object(
        "TFNDirectMessageConversationParticipant",
        vec![("participatingUser", other.clone())],
    );
    let set_class = a.class("NSMutableOrderedSet");
    let mut set = Dictionary::new();
    set.insert("$class".into(), set_class);
    set.insert("NS.object.1".into(), p_me);
    set.insert("NS.object.2".into(), p_other);
    let participants = a.push(Value::Dictionary(set));
    let conversation = a.object(
        "TFNDirectMessageConversation",
        vec![
            ("identifier", conv_ident),
            ("participants", participants),
            ("entries", entries),
        ],
    );
    let conversations = a.array(vec![conversation]);
    let timeline = a.object(
        "TFNDirectMessageInboxTimeline",
        vec![("conversations", conversations)],
    );
    let owner_id = a.int(OWNER);
    let account = a.string("alice-700000000000001");
    let context = a.object(
        "TFNDirectMessageContext",
        vec![("userID", owner_id), ("accountID", account)],
    );
    let inbox = a.object(
        "TFNDirectMessageInbox",
        vec![
            ("context", context),
            ("trusted_conversations_timeline", timeline),
        ],
    );
    // `cachedUserByUserID`: an NSDictionary, the users are its values.
    let dict_class = a.class("NSDictionary");
    let k1 = a.int(OWNER);
    let k2 = a.int(OTHER);
    let mut cached = Dictionary::new();
    cached.insert("$class".into(), dict_class);
    cached.insert("NS.keys".into(), Value::Array(vec![k1, k2]));
    cached.insert("NS.objects".into(), Value::Array(vec![me, other]));
    let cached = a.push(Value::Dictionary(cached));
    let root = a.object(
        "TFNDirectMessageContextState",
        vec![("inbox", inbox), ("cachedUserByUserID", cached)],
    );
    a.finish(root)
}

#[test]
fn the_inbox_archive_gives_messages_replies_likes_calls_and_pictures() {
    let s = read(&inbox()).expect("store");
    assert_eq!(s.account.id.as_deref(), Some(&OWNER.to_string()[..]));
    assert_eq!(s.account.name.as_deref(), Some("AliceMartin"));
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].kind, ChatKind::Direct);
    assert_eq!(s.chats[0].name.as_deref(), Some("Chloe P"));
    let by = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert!(by("111").from_me && !by("112").from_me);
    assert_eq!(by("111").sent.as_deref(), Some("2023-12-28 20:26:47"));
    // The picture keeps the address on X's servers, and no file; the link X adds to its text is dropped.
    assert_eq!(by("112").kind, MessageKind::Image);
    assert_eq!(by("112").text, None);
    let a = by("112").attachment.as_ref().unwrap();
    assert_eq!(
        a.url.as_deref(),
        Some("https://ton.twitter.com/1.1/ton/data/dm/112/1/x.jpg")
    );
    assert!(a.path.is_none());
    assert_eq!(
        by("113").quote.as_deref(),
        Some("AliceMartin: Not much. You?")
    );
    assert_eq!(by("113").reactions.as_deref(), Some("❤️ AliceMartin"));
    let call = s
        .messages
        .iter()
        .find(|m| m.kind == MessageKind::Call)
        .unwrap();
    assert_eq!(call.text.as_deref(), Some("incoming audio call (1:45)"));
    // The like was applied: no note is left for it.
    assert!(s.messages.iter().all(|m| m.kind != MessageKind::System));
    assert_eq!(s.messages.len(), 4);
    assert!(is_archive(
        "/p/Library/Caches/com.atebits.tweetie.direct-message.cache/alice-700000000000001"
    ));
    assert!(!is_archive(
        "/p/Library/Caches/com.atebits.tweetie.direct-message.cache/x.sqlite"
    ));
}

#[test]
fn damaged_archives_never_panic() {
    let original = inbox();
    let mut seed = 0x0bad_cafe_1234_5678u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for round in 0..500 {
        let mut bytes = original.clone();
        for _ in 0..1 + round % 8 {
            let at = (next() as usize) % bytes.len();
            bytes[at] = next() as u8;
        }
        if round % 5 == 0 {
            bytes.truncate((next() as usize) % bytes.len());
        }
        let _ = read(&bytes);
    }
}

/// A real archive (`FORENSICS_X_ARCHIVE`): the counts.
#[test]
#[ignore]
fn real_x_archive() {
    let Ok(path) = std::env::var("FORENSICS_X_ARCHIVE") else {
        return;
    };
    let s = read(&std::fs::read(path).unwrap()).expect("store");
    println!(
        "account {:?} {:?}: chats {} contacts {} messages {}",
        s.account.id,
        s.account.name,
        s.chats.len(),
        s.contacts.len(),
        s.messages.len()
    );
    for f in &s.account.facts {
        println!("  {} = {}", f.key, f.value);
    }
}
