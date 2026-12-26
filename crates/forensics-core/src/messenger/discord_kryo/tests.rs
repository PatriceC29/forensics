use super::*;

/// A Kryo 4 writer of what the reader takes, for invented objects.
#[derive(Default)]
struct W {
    out: Vec<u8>,
    names: HashMap<String, u64>,
}

/// A field's value to write: absent ones are written null, zero or false.
enum F {
    S(&'static str),
    I(i64),
    B(bool),
    /// An object of a class, with its fields.
    O(&'static str, Vec<(&'static str, F)>),
    /// An `ArrayList` of objects.
    L(Vec<F>),
}

impl W {
    fn varint(&mut self, mut v: u64) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                self.out.push(b);
                return;
            }
            self.out.push(b | 0x80);
        }
    }
    fn zig(&mut self, v: i64) {
        self.varint(((v << 1) ^ (v >> 63)) as u64);
    }
    fn ascii(&mut self, s: &str) {
        let mut b = s.as_bytes().to_vec();
        *b.last_mut().unwrap() |= 0x80;
        self.out.extend(b);
    }
    /// A string: ASCII when it is (2 to 63 characters), else its length and UTF-8.
    fn string(&mut self, s: &str) {
        if s.is_ascii() && (2..64).contains(&s.len()) {
            return self.ascii(s);
        }
        let units: Vec<u16> = s.encode_utf16().collect();
        let n = units.len() as u64 + 1;
        // 6 bits with the flag, then 7 per byte.
        if n < 64 {
            self.out.push(0x80 | n as u8);
        } else {
            self.out.push(0x80 | 0x40 | (n & 0x3f) as u8);
            self.out.push((n >> 6) as u8);
        }
        for u in units {
            match u {
                0..=0x7f => self.out.push(u as u8),
                0x80..=0x7ff => self
                    .out
                    .extend([0xc0 | (u >> 6) as u8, 0x80 | (u & 0x3f) as u8]),
                _ => self.out.extend([
                    0xe0 | (u >> 12) as u8,
                    0x80 | ((u >> 6) & 0x3f) as u8,
                    0x80 | (u & 0x3f) as u8,
                ]),
            }
        }
    }
    fn class(&mut self, java: &str) {
        self.varint(1);
        if let Some(id) = self.names.get(java) {
            let id = *id;
            return self.varint(id);
        }
        let id = self.names.len() as u64;
        self.names.insert(java.into(), id);
        self.varint(id);
        self.ascii(java);
    }
    fn object(&mut self, schema: &Schema, class: &str, given: Vec<(&'static str, F)>) {
        let desc = format!("L{};", class.replace('.', "/"));
        self.varint(1); // a new object
        let mut given: HashMap<&str, F> = given.into_iter().collect();
        for (name, t) in schema.fields(&desc).unwrap() {
            let v = given.remove(name.as_str());
            match (t.as_str(), v) {
                ("Z", Some(F::B(b))) => self.out.push(u8::from(b)),
                ("Ljava/lang/Boolean;", Some(F::B(b))) => {
                    self.varint(1);
                    self.out.push(u8::from(b));
                }
                ("Z", _) => self.out.push(0),
                ("I", Some(F::I(i))) | ("J", Some(F::I(i))) => self.zig(i),
                ("I" | "J", _) => self.zig(0),
                ("Ljava/lang/String;", Some(F::S(s))) => {
                    self.varint(1);
                    self.string(s);
                }
                ("Ljava/lang/Long;" | "Ljava/lang/Integer;", Some(F::I(i))) => {
                    self.varint(1);
                    self.zig(i);
                }
                ("Ljava/util/concurrent/atomic/AtomicReference;", _) => {
                    self.class("java.util.concurrent.atomic.AtomicReference");
                    self.varint(1);
                }
                (_, Some(F::L(items))) => {
                    self.class("java.util.ArrayList");
                    self.varint(1);
                    self.varint(items.len() as u64);
                    for it in items {
                        let F::O(c, f) = it else { unreachable!() };
                        self.class(c);
                        self.object(schema, c, f);
                    }
                }
                (ft, Some(F::O(c, f))) => {
                    if !schema.is_final(ft) {
                        self.class(c);
                    }
                    self.object(schema, c, f);
                }
                // Null: a final field's marker, else no class.
                _ => self.varint(0),
            }
        }
        assert!(
            given.is_empty(),
            "fields not in the class: {:?}",
            given.keys().collect::<Vec<_>>()
        );
    }
}

const MSG: &str = "com.discord.models.domain.ModelMessage";
const USER: &str = "com.discord.models.domain.ModelUser";

fn user(id: i64, name: &'static str) -> F {
    F::O(USER, vec![("id", F::I(id)), ("username", F::S(name))])
}

fn message(
    id: i64,
    author: F,
    content: &'static str,
    ts: &'static str,
    extra: Vec<(&'static str, F)>,
) -> F {
    let mut f = vec![
        ("id", F::I(id)),
        ("channelId", F::I(77)),
        ("author", author),
        ("content", F::S(content)),
        ("timestamp", F::S(ts)),
    ];
    f.extend(extra);
    F::O(MSG, f)
}

/// The messages cache: a `HashMap` of channel 77 to its messages.
fn cache(schema: &Schema, messages: Vec<F>) -> Vec<u8> {
    let mut w = W::default();
    w.class("java.util.HashMap");
    w.varint(1);
    w.varint(1);
    w.varint(7 + 2); // Long
    w.zig(77);
    w.class("java.util.ArrayList");
    w.varint(1);
    w.varint(messages.len() as u64);
    for m in messages {
        let F::O(c, f) = m else { unreachable!() };
        w.class(c);
        w.object(schema, c, f);
    }
    w.out
}

fn me(schema: &Schema) -> Vec<u8> {
    let mut w = W::default();
    w.class("com.discord.models.domain.ModelUser$Me");
    w.object(
        schema,
        "com.discord.models.domain.ModelUser$Me",
        vec![
            ("id", F::I(5)),
            ("username", F::S("Owner")),
            ("email", F::S("owner@example.org")),
        ],
    );
    w.out
}

#[test]
fn a_cached_conversation_is_read_with_its_author_pictures_and_events() {
    let schema = Schema::builtin();
    let messages = cache(
        &schema,
        vec![
            message(
                1,
                user(5, "Owner"),
                "",
                "2020-01-29T20:20:59.769000+00:00",
                vec![("type", F::I(7))],
            ),
            message(
                2,
                user(5, "Owner"),
                "Well hello there.",
                "2020-02-01T01:39:39.931000+00:00",
                vec![("pinned", F::B(true))],
            ),
            message(
                3,
                user(9, "friend"),
                "Héllo — ünïcode, long enough to need its length written first !",
                "2020-02-01T01:41:07.748000+00:00",
                vec![],
            ),
            message(
                4,
                user(9, "friend"),
                "",
                "2020-02-01T01:42:59.779000+00:00",
                vec![(
                    "attachments",
                    F::L(vec![F::O(
                        "com.discord.models.domain.ModelMessageAttachment",
                        vec![
                            ("filename", F::S("image0.jpg")),
                            ("url", F::S("https://cdn.example.org/a/image0.jpg")),
                            ("size", F::I(223936)),
                        ],
                    )]),
                )],
            ),
        ],
    );
    let files = Files {
        messages,
        me: Some(me(&schema)),
        ..Default::default()
    };
    let s = read(&files, &schema).unwrap();
    assert_eq!(s.account.id.as_deref(), Some("5"));
    assert_eq!(s.account.name.as_deref(), Some("Owner"));
    assert!(s
        .account
        .facts
        .iter()
        .any(|f| f.value == "owner@example.org"));
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].key, "77");
    assert_eq!(s.messages.len(), 4);
    let by = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert_eq!(by("1").kind, MessageKind::System);
    assert_eq!(by("1").text.as_deref(), Some("Owner joined the server"));
    assert!(by("2").from_me);
    assert_eq!(by("2").sent.as_deref(), Some("2020-02-01 01:39:39"));
    assert_eq!(by("2").text.as_deref(), Some("Well hello there."));
    assert!(by("2").starred);
    assert!(!by("3").from_me);
    assert_eq!(by("3").sender_name.as_deref(), Some("friend"));
    assert_eq!(
        by("3").text.as_deref(),
        Some("Héllo — ünïcode, long enough to need its length written first !")
    );
    let a = by("4").attachment.as_ref().unwrap();
    assert_eq!(by("4").kind, MessageKind::Image);
    assert_eq!(a.title.as_deref(), Some("image0.jpg"));
    assert_eq!(
        a.url.as_deref(),
        Some("https://cdn.example.org/a/image0.jpg")
    );
    assert_eq!(a.size, Some(223936));
    assert_eq!(s.contacts.len(), 1);
}

#[test]
fn a_stream_that_does_not_read_whole_is_not_followed() {
    let schema = Schema::builtin();
    let good = cache(
        &schema,
        vec![message(
            2,
            user(5, "Owner"),
            "hi",
            "2020-02-01T01:39:39.931000+00:00",
            vec![],
        )],
    );
    assert!(decode(&good, &schema).is_ok());
    // A byte more, a byte less, any byte changed: an error or a whole object, never a panic.
    let mut longer = good.clone();
    longer.push(0);
    assert!(decode(&longer, &schema).is_err());
    for cut in 0..good.len() {
        assert!(decode(&good[..cut], &schema).is_err());
    }
    for i in 0..good.len() {
        for x in [0x00u8, 0x01, 0x7f, 0x80, 0xff] {
            let mut bad = good.clone();
            bad[i] = x;
            let _ = decode(&bad, &schema);
        }
    }
    // A class the schema does not have.
    let mut w = W::default();
    w.class("com.example.Unknown");
    w.varint(1);
    assert!(decode(&w.out, &schema)
        .unwrap_err()
        .contains("does not know"));
    // Not a store of messages: said, not read as one.
    let files = Files {
        messages: me(&schema),
        ..Default::default()
    };
    assert!(read(&files, &schema).is_err());
}

#[test]
fn the_newest_file_of_a_kind_and_the_store_by_path() {
    let names: Vec<String> = [
        "STORE_USERS_ME_V8",
        "STORE_USERS_ME_V9",
        "STORE_USERS_ME_Vx",
        "OTHER",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert_eq!(
        newest(&names, "STORE_USERS_ME_V").map(String::as_str),
        Some("STORE_USERS_ME_V9")
    );
    assert!(is_messages_cache(
        "/x/data/data/com.discord/files/STORE_MESSAGES_CACHE_V23"
    ));
    assert!(!is_messages_cache(
        "/x/data/data/com.discord/files/STORE_USERS_ME_V9"
    ));
    assert_eq!(
        app_folder("/x/data/data/com.discord/files/STORE_MESSAGES_CACHE_V23"),
        Some("/x/data/data/com.discord")
    );
}

/// The real store (`FORENSICS_DISCORD_FILES`: the application's `files/` folder; `FORENSICS_DEX`: its code,
/// optional).
#[test]
#[ignore]
fn real_discord_kryo_store() {
    let Ok(dir) = std::env::var("FORENSICS_DISCORD_FILES") else {
        return;
    };
    let names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| Some(e.ok()?.file_name().to_string_lossy().into_owned()))
        .collect();
    let file =
        |kind: &str| newest(&names, kind).and_then(|n| std::fs::read(format!("{dir}/{n}")).ok());
    let files = Files {
        messages: file("STORE_MESSAGES_CACHE_V").unwrap(),
        me: file("STORE_USERS_ME_V"),
        channels: file("STORE_CHANNELS_V"),
        private: file("STORE_CHANNELS_PRIVATE_V"),
        guilds: file("STORE_GUILDS_V"),
    };
    let schema = std::env::var("FORENSICS_DEX")
        .ok()
        .and_then(|p| {
            Schema::from_code(
                crate::dex::classes(&std::fs::read(p).ok()?, &["Lcom/discord/models/"]),
                "the application's code",
            )
        })
        .unwrap_or_else(Schema::builtin);
    let s = read(&files, &schema).unwrap();
    println!(
        "account {:?} {:?} {:?}",
        s.account.id, s.account.name, s.account.facts
    );
    for c in &s.chats {
        println!("chat {} {:?} {:?}", c.key, c.name, c.kind);
    }
    for m in &s.messages {
        println!(
            "{:?} {} {:?} {:?} {:?}",
            m.sent,
            if m.from_me { "me" } else { "them" },
            m.kind,
            m.text,
            m.attachment.as_ref().map(|a| (&a.title, &a.url))
        );
    }
}
