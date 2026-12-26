//! Discord for Android of 2019-2020 (`com.discord`, 10.x): what it keeps in `files/STORE_*_V<n>`, **Kryo 4
//! streams** of its model objects -- the messages it cached (`STORE_MESSAGES_CACHE_V23`: a `HashMap` of a
//! channel's id to its `ArrayList` of `ModelMessage`), the account (`STORE_USERS_ME_V9`, a `ModelUser$Me`),
//! the channels (`STORE_CHANNELS_V21`, `STORE_CHANNELS_PRIVATE_V18`) and the servers (`STORE_GUILDS_V26`).
//!
//! **A Kryo stream has no schema of its own**: an object is its declared fields in the order of their names
//! (`FieldSerializer`), `transient` ones left out. The fields are the application's: they are read from its
//! code on the device (`/data/app/com.discord-*/base.apk`'s `classes*.dex`, or the `oat/<abi>/base.vdex`
//! Android 9+ keeps the code in, [`crate::dex`]), else from the table of version 10.2.8 this reader carries
//! (`discord_kryo/discord_10_2_8.txt`, made from the Pixel 3 of Hickman's Android 10 image). A stream is
//! trusted **only when it reads to its last byte**: any doubt and the store says it is not followed.
//!
//! The encoding (Kryo 4, references on): a class is `varint` -- 0 none, 1 by name (then the name's id, and
//! the name the first time), `n + 2` a registered one (0 `int`, 1 `String`, 2 `float`, 3 `boolean`, 4
//! `byte`, 5 `char`, 6 `short`, 7 `long`, 8 `double`: their wrappers too); an object that is not a wrapper
//! is preceded by `varint` 0 (null), 1 (new) or `id + 2` (one already read); a string is ASCII with the last
//! byte's bit 7 set, or a length (`varint` with bit 7 of the first byte set) and modified UTF-8; `int` and
//! `long` fields are zig-zag `varint`s; an `AtomicReference` (a lazily computed value) is written empty on
//! this device; collections and maps are a count, then their elements, each with its class.

use std::collections::HashMap;

use super::{Account, Attachment, Chat, ChatKind, Contact, Fact, Message, MessageKind, Store};
use crate::dex::ClassFields;

/// The table of Discord 10.2.8.
const BUILTIN: &str = include_str!("discord_kryo/discord_10_2_8.txt");
/// Nesting of objects read at most.
const MAX_DEPTH: usize = 64;
/// Objects read at most from one stream.
const MAX_OBJECTS: usize = 2_000_000;
/// Characters of a message kept.
const MAX_TEXT: usize = 256 * 1024;

/// The files of the store: `STORE_<what>_V<n>`.
pub fn is_messages_cache(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    lower.contains("/com.discord/files/store_messages_cache_v")
}

/// The application's folder (above `files/`).
pub fn app_folder(path: &str) -> Option<&str> {
    let at = path.to_ascii_lowercase().rfind("/files/")?;
    Some(&path[..at])
}

/// The newest file of `kind` (`STORE_USERS_ME_V`) among `names`: the highest version.
pub fn newest<'a>(names: &'a [String], kind: &str) -> Option<&'a String> {
    names
        .iter()
        .filter_map(|n| Some((n.strip_prefix(kind)?.parse::<u32>().ok()?, n)))
        .max_by_key(|(v, _)| *v)
        .map(|(_, n)| n)
}

/// The classes the streams may hold, by descriptor (`Lcom/discord/models/domain/ModelMessage;`).
#[derive(Debug, Clone, Default)]
pub struct Schema {
    classes: HashMap<String, ClassFields>,
    /// Where the classes come from, said to the examiner.
    pub origin: String,
}

impl Schema {
    /// The classes of the application's own code (`crate::dex::classes` of its `base.apk` or `base.vdex`).
    pub fn from_code(classes: HashMap<String, ClassFields>, origin: &str) -> Option<Schema> {
        classes
            .contains_key("Lcom/discord/models/domain/ModelMessage;")
            .then(|| Schema {
                classes,
                origin: origin.to_string(),
            })
    }

    /// The table of Discord 10.2.8 this reader carries.
    pub fn builtin() -> Schema {
        let mut classes = HashMap::new();
        for line in BUILTIN
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let Some((head, fields)) = line.split_once(" | ") else {
                continue;
            };
            let mut h = head.split(' ');
            let (Some(name), Some(access), Some(sup)) = (h.next(), h.next(), h.next()) else {
                continue;
            };
            let fields = fields
                .trim()
                .split(" ; ")
                .filter_map(|f| {
                    let mut p = f.trim().split(' ');
                    Some((
                        p.next()?.to_string(),
                        p.next()?.to_string(),
                        u32::from_str_radix(p.next()?, 16).ok()?,
                    ))
                })
                .collect();
            classes.insert(
                name.to_string(),
                ClassFields {
                    access: u32::from_str_radix(access, 16).unwrap_or(0),
                    superclass: Some(sup.to_string()).filter(|s| s != "None"),
                    fields,
                },
            );
        }
        Schema {
            classes,
            origin: "the table of Discord 10.2.8 (the application's code is not in the volume)"
                .into(),
        }
    }

    /// The fields an object of `class` is written with: its own and its superclasses', `transient` ones
    /// left out, by name.
    fn fields(&self, class: &str) -> Option<Vec<(String, String)>> {
        let mut out = Vec::new();
        let mut cur = Some(class.to_string());
        let mut hops = 0;
        while let Some(c) = cur.filter(|c| c != "Ljava/lang/Object;") {
            hops += 1;
            if hops > 32 {
                return None;
            }
            let info = self.classes.get(&c)?;
            out.extend(
                info.fields
                    .iter()
                    .filter(|(_, _, a)| a & 0x88 == 0)
                    .map(|(n, t, _)| (n.clone(), t.clone())),
            );
            cur = info.superclass.clone();
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Some(out)
    }

    fn is_final(&self, t: &str) -> bool {
        WRAPPERS.contains(&t)
            || t == STRING
            || self.classes.get(t).is_some_and(|c| c.access & 0x10 != 0)
    }

    fn is_enum(&self, t: &str) -> bool {
        self.classes.get(t).is_some_and(|c| c.access & 0x4000 != 0)
    }
}

const STRING: &str = "Ljava/lang/String;";
const WRAPPERS: [&str; 8] = [
    "Ljava/lang/Integer;",
    "Ljava/lang/Float;",
    "Ljava/lang/Boolean;",
    "Ljava/lang/Byte;",
    "Ljava/lang/Character;",
    "Ljava/lang/Short;",
    "Ljava/lang/Long;",
    "Ljava/lang/Double;",
];
/// The classes Kryo registers first: `int`, `String`, `float`, `boolean`, `byte`, `char`, `short`, `long`,
/// `double` (an id `n` is written `n + 2`; a primitive and its wrapper share one).
const REGISTERED: [&str; 9] = [
    "Ljava/lang/Integer;",
    STRING,
    "Ljava/lang/Float;",
    "Ljava/lang/Boolean;",
    "Ljava/lang/Byte;",
    "Ljava/lang/Character;",
    "Ljava/lang/Short;",
    "Ljava/lang/Long;",
    "Ljava/lang/Double;",
];

/// A value of the stream.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    List(Vec<Value>),
    Map(Vec<(Value, Value)>),
    /// An object of a model class: its class and its fields by name.
    Obj(String, Vec<(String, Value)>),
    /// An enum's ordinal.
    Enum(String, i64),
    /// A value computed on demand (`AtomicReference`), written empty.
    Lazy,
    /// An object already read: its place among them.
    Ref(usize),
}

impl Value {
    fn field(&self, name: &str) -> Option<&Value> {
        match self {
            Value::Obj(_, f) => f.iter().find(|(n, _)| n == name).map(|(_, v)| v),
            _ => None,
        }
    }
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
    schema: &'a Schema,
    names: HashMap<u64, String>,
    refs: Vec<Value>,
    depth: usize,
}

type R<T> = Result<T, String>;

impl<'a> Reader<'a> {
    fn byte(&mut self) -> R<u8> {
        let c = *self.b.get(self.at).ok_or("the stream ends early")?;
        self.at += 1;
        Ok(c)
    }

    fn take(&mut self, n: usize) -> R<&'a [u8]> {
        let end = self
            .at
            .checked_add(n)
            .filter(|e| *e <= self.b.len())
            .ok_or("the stream ends early")?;
        let s = &self.b[self.at..end];
        self.at = end;
        Ok(s)
    }

    fn varint(&mut self) -> R<u64> {
        let mut v = 0u64;
        for i in 0..5 {
            let c = self.byte()?;
            v |= u64::from(c & 0x7f) << (7 * i);
            if c < 0x80 {
                return Ok(v);
            }
        }
        Ok(v)
    }

    fn varlong(&mut self) -> R<u64> {
        let mut v = 0u64;
        for i in 0..9 {
            let c = self.byte()?;
            if i == 8 {
                return Ok(v | u64::from(c) << 56);
            }
            v |= u64::from(c & 0x7f) << (7 * i);
            if c < 0x80 {
                return Ok(v);
            }
        }
        Ok(v)
    }

    fn zigzag(v: u64) -> i64 {
        ((v >> 1) as i64) ^ -((v & 1) as i64)
    }

    /// A count of elements: never more than the bytes left could hold.
    fn count(&mut self) -> R<usize> {
        let n = usize::try_from(self.varint()?).map_err(|_| "a count out of range")?;
        if n > self.b.len() - self.at {
            return Err("a count larger than the stream".into());
        }
        Ok(n)
    }

    fn string(&mut self) -> R<Option<String>> {
        let first = self.byte()?;
        if first & 0x80 == 0 {
            // ASCII, the last byte's bit 7 set.
            let start = self.at - 1;
            loop {
                if self.byte()? & 0x80 != 0 {
                    break;
                }
            }
            let mut s: Vec<u8> = self.b[start..self.at].to_vec();
            if let Some(l) = s.last_mut() {
                *l &= 0x7f;
            }
            return Ok(Some(String::from_utf8_lossy(&s).into_owned()));
        }
        // A length: 6 bits, then 7 per byte while bit 6 (then 7) says more follow.
        let mut n = u64::from(first & 0x3f);
        if first & 0x40 != 0 {
            let mut shift = 6;
            loop {
                let c = self.byte()?;
                n |= u64::from(c & 0x7f) << shift;
                shift += 7;
                if c & 0x80 == 0 || shift > 34 {
                    break;
                }
            }
        }
        match n {
            0 => return Ok(None),
            1 => return Ok(Some(String::new())),
            _ => {}
        }
        let chars = usize::try_from(n - 1).map_err(|_| "a length out of range")?;
        if chars > self.b.len() - self.at {
            return Err("a string larger than the stream".into());
        }
        let mut units: Vec<u16> = Vec::with_capacity(chars);
        for _ in 0..chars {
            let c = self.byte()?;
            let u = match c >> 4 {
                0..=7 => u16::from(c),
                12 | 13 => (u16::from(c & 0x1f) << 6) | u16::from(self.byte()? & 0x3f),
                14 => {
                    let (b, d) = (self.byte()?, self.byte()?);
                    (u16::from(c & 0x0f) << 12) | (u16::from(b & 0x3f) << 6) | u16::from(d & 0x3f)
                }
                _ => return Err("not a character".into()),
            };
            units.push(u);
        }
        Ok(Some(String::from_utf16_lossy(&units)))
    }

    fn class(&mut self) -> R<Option<String>> {
        match self.varint()? {
            0 => Ok(None),
            1 => {
                let id = self.varint()?;
                if let Some(n) = self.names.get(&id) {
                    return Ok(Some(n.clone()));
                }
                let name = self.string()?.ok_or("a class without a name")?;
                let desc = format!("L{};", name.replace('.', "/"));
                self.names.insert(id, desc.clone());
                Ok(Some(desc))
            }
            n => REGISTERED
                .get(usize::try_from(n - 2).unwrap_or(usize::MAX))
                .map(|c| Some((*c).to_string()))
                .ok_or_else(|| format!("a class registered as {n}, not known")),
        }
    }

    /// The reference marker of an object of `t`: `Err` to go on with a new object (its place), `Ok` the
    /// value it stands for (null, or one already read).
    fn reference(&mut self, t: &str, may_be_null: bool) -> R<Result<Value, Option<usize>>> {
        if WRAPPERS.contains(&t) {
            // No references for a wrapper: a null is said only where one may be.
            if may_be_null && self.varint()? == 0 {
                return Ok(Ok(Value::Null));
            }
            return Ok(Err(None));
        }
        match self.varint()? {
            0 => Ok(Ok(Value::Null)),
            1 => {
                if self.refs.len() >= MAX_OBJECTS {
                    return Err("too many objects".into());
                }
                self.refs.push(Value::Null);
                Ok(Err(Some(self.refs.len() - 1)))
            }
            n => {
                let id = usize::try_from(n - 2).map_err(|_| "a reference out of range")?;
                if id >= self.refs.len() {
                    return Err("a reference to nothing read".into());
                }
                Ok(Ok(Value::Ref(id)))
            }
        }
    }

    fn class_and_object(&mut self) -> R<Value> {
        let Some(t) = self.class()? else {
            return Ok(Value::Null);
        };
        self.object(&t, false)
    }

    fn object(&mut self, t: &str, may_be_null: bool) -> R<Value> {
        let place = match self.reference(t, may_be_null)? {
            Ok(v) => return Ok(v),
            Err(p) => p,
        };
        let v = self.body(t)?;
        if let Some(p) = place {
            self.refs[p] = v.clone();
        }
        Ok(v)
    }

    fn body(&mut self, t: &str) -> R<Value> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err("objects nested too deep".into());
        }
        let v = self.body_of(t);
        self.depth -= 1;
        v
    }

    fn body_of(&mut self, t: &str) -> R<Value> {
        Ok(match t {
            STRING => self.string()?.map_or(Value::Null, Value::Str),
            "Ljava/lang/Long;" => Value::Int(Self::zigzag(self.varlong()?)),
            "Ljava/lang/Integer;" => Value::Int(Self::zigzag(self.varint()?)),
            "Ljava/lang/Short;" | "Ljava/lang/Character;" => {
                let b = self.take(2)?;
                Value::Int(i64::from(u16::from_be_bytes([b[0], b[1]])))
            }
            "Ljava/lang/Byte;" => Value::Int(i64::from(self.byte()? as i8)),
            "Ljava/lang/Boolean;" => Value::Bool(self.byte()? == 1),
            "Ljava/lang/Float;" => {
                let b = self.take(4)?;
                Value::Float(f64::from(f32::from_be_bytes([b[0], b[1], b[2], b[3]])))
            }
            "Ljava/lang/Double;" => {
                let b = self.take(8)?;
                Value::Float(f64::from_be_bytes(b.try_into().map_err(|_| "short")?))
            }
            "Ljava/util/ArrayList;"
            | "Ljava/util/LinkedList;"
            | "Ljava/util/HashSet;"
            | "Ljava/util/LinkedHashSet;"
            | "Ljava/util/concurrent/CopyOnWriteArrayList;" => {
                let n = self.count()?;
                let mut out = Vec::with_capacity(n.min(4096));
                for _ in 0..n {
                    out.push(self.class_and_object()?);
                }
                Value::List(out)
            }
            "Ljava/util/Collections$EmptyList;" | "Ljava/util/Collections$EmptySet;" => {
                Value::List(Vec::new())
            }
            "Ljava/util/Collections$EmptyMap;" => Value::Map(Vec::new()),
            "Ljava/util/HashMap;"
            | "Ljava/util/LinkedHashMap;"
            | "Ljava/util/concurrent/ConcurrentHashMap;" => {
                let n = self.count()?;
                let mut out = Vec::with_capacity(n.min(4096));
                for _ in 0..n {
                    let k = self.class_and_object()?;
                    let v = self.class_and_object()?;
                    out.push((k, v));
                }
                Value::Map(out)
            }
            "Ljava/util/concurrent/atomic/AtomicReference;" => Value::Lazy,
            _ if self.schema.is_enum(t) => Value::Enum(
                t.to_string(),
                i64::try_from(self.varint()?).unwrap_or(0) - 1,
            ),
            _ => {
                let fields = self
                    .schema
                    .fields(t)
                    .ok_or_else(|| format!("a class this reader does not know: {t}"))?;
                let mut out = Vec::with_capacity(fields.len());
                for (name, ft) in fields {
                    let v = match ft.as_str() {
                        "Z" => Value::Bool(self.byte()? == 1),
                        "B" => Value::Int(i64::from(self.byte()? as i8)),
                        "I" => Value::Int(Self::zigzag(self.varint()?)),
                        "J" => Value::Int(Self::zigzag(self.varlong()?)),
                        "S" | "C" => {
                            let b = self.take(2)?;
                            Value::Int(i64::from(u16::from_be_bytes([b[0], b[1]])))
                        }
                        "F" => {
                            let b = self.take(4)?;
                            Value::Float(f64::from(f32::from_be_bytes([b[0], b[1], b[2], b[3]])))
                        }
                        "D" => {
                            let b = self.take(8)?;
                            Value::Float(f64::from_be_bytes(b.try_into().map_err(|_| "short")?))
                        }
                        f if f.starts_with('[') => {
                            return Err(format!(
                                "an array field this reader does not follow: {name}"
                            ))
                        }
                        f if self.schema.is_final(f) => self.object(f, true)?,
                        _ => self.class_and_object()?,
                    };
                    out.push((name, v));
                }
                Value::Obj(t.to_string(), out)
            }
        })
    }
}

/// The value of `bytes`, a whole Kryo stream of one object: `Err` when it does not read to its last byte.
pub fn decode(bytes: &[u8], schema: &Schema) -> Result<(Value, Vec<Value>), String> {
    let mut r = Reader {
        b: bytes,
        at: 0,
        schema,
        names: HashMap::new(),
        refs: Vec::new(),
        depth: 0,
    };
    let v = r.class_and_object()?;
    if r.at != bytes.len() {
        return Err(format!(
            "{} bytes left after the object",
            bytes.len() - r.at
        ));
    }
    Ok((v, r.refs))
}

/// A value, an object already read followed.
fn resolve<'v>(v: &'v Value, refs: &'v [Value]) -> &'v Value {
    match v {
        Value::Ref(i) => refs.get(*i).unwrap_or(&Value::Null),
        other => other,
    }
}

fn as_int(v: Option<&Value>, refs: &[Value]) -> Option<i64> {
    match resolve(v?, refs) {
        Value::Int(i) => Some(*i),
        _ => None,
    }
}

fn as_str(v: Option<&Value>, refs: &[Value]) -> Option<String> {
    match resolve(v?, refs) {
        Value::Str(s) if !s.is_empty() => Some(s.clone()),
        _ => None,
    }
}

/// `2020-02-01T01:39:39.931000+00:00` as `2020-02-01 01:39:39` (the API's times are UTC).
fn utc_of(iso: &str) -> Option<String> {
    let head = iso.get(..19)?;
    let b = head.as_bytes();
    (b[4] == b'-' && b[10] == b'T' && b[13] == b':').then(|| head.replacen('T', " ", 1))
}

/// The files of the store, as read.
#[derive(Default)]
pub struct Files {
    pub messages: Vec<u8>,
    pub me: Option<Vec<u8>>,
    pub channels: Option<Vec<u8>>,
    pub private: Option<Vec<u8>>,
    pub guilds: Option<Vec<u8>>,
}

/// The conversations and messages of the store; `Err` when its messages do not read whole with `schema`.
pub fn read(files: &Files, schema: &Schema) -> Result<Store, String> {
    let (cache, crefs) = decode(&files.messages, schema)?;
    // The other files are optional: one that does not read is left out.
    let other = |b: &Option<Vec<u8>>| b.as_ref().and_then(|b| decode(b, schema).ok());
    let me = other(&files.me);
    let me_id = me.as_ref().and_then(|(v, r)| as_int(v.field("id"), r));
    let me_name = me
        .as_ref()
        .and_then(|(v, r)| as_str(v.field("username"), r));
    let me_mail = me.as_ref().and_then(|(v, r)| as_str(v.field("email"), r));
    let mut guilds: HashMap<i64, String> = HashMap::new();
    if let Some((Value::Map(m), r)) = other(&files.guilds) {
        for (_, g) in &m {
            let g = resolve(g, &r);
            if let (Some(id), Some(n)) = (as_int(g.field("id"), &r), as_str(g.field("name"), &r)) {
                guilds.insert(id, n);
            }
        }
    }
    // The channels: a list, or a map of id to channel.
    let mut channels: HashMap<i64, Chat> = HashMap::new();
    for decoded in [other(&files.channels), other(&files.private)]
        .into_iter()
        .flatten()
    {
        let (v, r) = decoded;
        let list: Vec<&Value> = match &v {
            Value::List(l) => l.iter().collect(),
            Value::Map(m) => m.iter().map(|(_, c)| c).collect(),
            _ => Vec::new(),
        };
        for c in list {
            let c = resolve(c, &r);
            let Some(id) = as_int(c.field("id"), &r) else {
                continue;
            };
            let kind = match as_int(c.field("type"), &r) {
                Some(1) => ChatKind::Direct,
                _ => ChatKind::Group,
            };
            let recipients: Vec<String> = match c.field("recipients").map(|x| resolve(x, &r)) {
                Some(Value::List(l)) => l
                    .iter()
                    .filter_map(|u| as_str(resolve(u, &r).field("username"), &r))
                    .collect(),
                _ => Vec::new(),
            };
            let name = as_str(c.field("name"), &r).map(|n| {
                match as_int(c.field("guildId"), &r).and_then(|g| guilds.get(&g)) {
                    Some(g) => format!("{g} › #{n}"),
                    None => format!("#{n}"),
                }
            });
            let name = name.or_else(|| (!recipients.is_empty()).then(|| recipients.join(", ")));
            channels.insert(id, Chat::new(id.to_string(), kind, name));
        }
    }
    let mut chats: Vec<Chat> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut messages: Vec<Message> = Vec::new();
    let mut people: HashMap<i64, String> = HashMap::new();
    let (mut media, mut row) = (0usize, 0i64);
    let Value::Map(by_channel) = &cache else {
        return Err("the messages are not a map of channels".into());
    };
    for (channel, list) in by_channel {
        let Some(channel) = as_int(Some(channel), &crefs) else {
            continue;
        };
        let Value::List(list) = resolve(list, &crefs) else {
            continue;
        };
        let key = channel.to_string();
        if !at.contains_key(&key) {
            at.insert(key.clone(), chats.len());
            chats.push(
                channels
                    .remove(&channel)
                    .unwrap_or_else(|| Chat::new(key.clone(), ChatKind::Group, None)),
            );
        }
        for m in list {
            let m = resolve(m, &crefs);
            row += 1;
            let author = m.field("author").map(|a| resolve(a, &crefs));
            let author_id = author.and_then(|a| as_int(a.field("id"), &crefs));
            let author_name = author.and_then(|a| as_str(a.field("username"), &crefs));
            if let (Some(id), Some(n)) = (author_id, &author_name) {
                people.insert(id, n.clone());
            }
            let from_me = author_id.is_some() && author_id == me_id;
            let code = as_int(m.field("type"), &crefs).unwrap_or(0);
            let words =
                as_str(m.field("content"), &crefs).map(|t| t.chars().take(MAX_TEXT).collect());
            let mut msg = Message {
                chat: key.clone(),
                row,
                id: as_int(m.field("id"), &crefs).map(|i| i.to_string()),
                from_me,
                sender: (!from_me)
                    .then(|| author_id.map(|a| a.to_string()))
                    .flatten(),
                sender_name: (!from_me).then(|| author_name.clone()).flatten(),
                sent: as_str(m.field("timestamp"), &crefs)
                    .as_deref()
                    .and_then(utc_of),
                kind: MessageKind::Text,
                text: words,
                status: None,
                starred: matches!(
                    m.field("pinned").map(|p| resolve(p, &crefs)),
                    Some(Value::Bool(true))
                ),
                event: Some(code),
                attachment: None,
                quote: None,
                reactions: None,
                edits: as_str(m.field("editedTimestamp"), &crefs)
                    .as_deref()
                    .and_then(utc_of)
                    .map(|t| format!("edited {t} UTC (the earlier text is not kept)")),
                receipts: None,
                forwarded: None,
            };
            // The application's own events: a member joined (7), a call (3), a pin (6)...
            match code {
                0 | 19 | 20 | 21 => {}
                3 => {
                    msg.kind = MessageKind::Call;
                    msg.text = Some("call".into());
                }
                7 => {
                    msg.kind = MessageKind::System;
                    msg.text = Some(format!(
                        "{} joined the server",
                        author_name.clone().unwrap_or_else(|| "someone".into())
                    ));
                }
                c => {
                    msg.kind = MessageKind::System;
                    msg.text = msg.text.or(Some(format!("event {c}")));
                }
            }
            if let Some(Value::List(files)) = m.field("attachments").map(|a| resolve(a, &crefs)) {
                if let Some(a) = files.first().map(|a| resolve(a, &crefs)) {
                    media += 1;
                    let name = as_str(a.field("filename"), &crefs);
                    let lower = name.clone().unwrap_or_default().to_ascii_lowercase();
                    let kind = if [".jpg", ".jpeg", ".png", ".gif", ".webp"]
                        .iter()
                        .any(|e| lower.ends_with(e))
                    {
                        MessageKind::Image
                    } else if [".mp4", ".mov", ".webm"].iter().any(|e| lower.ends_with(e)) {
                        MessageKind::Video
                    } else {
                        MessageKind::Document
                    };
                    if msg.text.is_none() && msg.kind == MessageKind::Text {
                        msg.kind = kind;
                    }
                    msg.attachment = Some(Attachment {
                        url: as_str(a.field("url"), &crefs)
                            .or_else(|| as_str(a.field("proxyUrl"), &crefs)),
                        size: as_int(a.field("size"), &crefs).and_then(|s| u64::try_from(s).ok()),
                        title: name,
                        ..Default::default()
                    });
                }
            }
            // Reactions: a map of the emoji to its reaction (count, whether the account gave it).
            if let Some(Value::Map(rs)) = m.field("reactions").map(|r| resolve(r, &crefs)) {
                let said: Vec<String> = rs
                    .iter()
                    .filter_map(|(_, r)| {
                        let r = resolve(r, &crefs);
                        let emoji = r.field("emoji").map(|e| resolve(e, &crefs))?;
                        let e = as_str(emoji.field("name"), &crefs)?;
                        Some(format!(
                            "{e} {}",
                            as_int(r.field("count"), &crefs).unwrap_or(1)
                        ))
                    })
                    .collect();
                msg.reactions = (!said.is_empty()).then(|| said.join(", "));
            }
            messages.push(msg);
        }
    }
    messages.sort_by(|a, b| (a.sent.as_deref(), a.row).cmp(&(b.sent.as_deref(), b.row)));
    for m in &messages {
        if let Some(&i) = at.get(&m.chat) {
            if m.sent > chats[i].last_message {
                chats[i].last_message = m.sent.clone();
            }
        }
    }
    // The channels the store knows that have no message cached.
    let mut rest: Vec<Chat> = channels.into_values().collect();
    rest.sort_by(|a, b| a.key.cmp(&b.key));
    chats.extend(rest);
    let mut facts = vec![Fact {
        key: "schema".into(),
        value: schema.origin.clone(),
    }];
    if let Some(e) = me_mail {
        facts.push(Fact {
            key: "email".into(),
            value: e,
        });
    }
    if media > 0 {
        facts.push(Fact {
            key: "attachments".into(),
            value: format!("{media} with the server's address only (the file is not in the cache)"),
        });
    }
    let mut contacts: Vec<Contact> = people
        .into_iter()
        .filter(|(id, _)| Some(*id) != me_id)
        .map(|(id, n)| Contact {
            id: id.to_string(),
            name: Some(n),
            ..Default::default()
        })
        .collect();
    contacts.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(Store {
        account: Account {
            app: super::discord::APP,
            id: me_id.map(|i| i.to_string()),
            name: me_name,
            facts,
        },
        chats,
        contacts,
        messages,
        pictures: Vec::new(),
    })
}

#[cfg(test)]
mod tests;
