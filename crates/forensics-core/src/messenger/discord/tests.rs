use std::io::Write;

use super::*;

fn gzip(json: &str) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(json.as_bytes()).unwrap();
    e.finish().unwrap()
}

/// A cache file: noise, a key, a gzip body, more noise (the layout does not
/// matter: the streams are found wherever they are).
fn cache_file(bodies: &[&str]) -> Vec<u8> {
    let mut out =
        b"\xc3\xca\x04\xc1 noise https://discord.com/api/v9/channels/9/messages?limit=50\0"
            .to_vec();
    for b in bodies {
        out.extend(gzip(b));
        out.extend([0u8, 0x1f, 0x8b, 0x08, 0xff, 0x00, 0x11]); // a false start
        out.extend(vec![0u8; 64]);
    }
    out
}

const ME: &str = r#"{"id":"100","username":"moi","global_name":"Moi","email":"moi@example.org","phone":"+33600000000","mfa_enabled":false}"#;
const MESSAGES: &str = r#"[
 {"id":"1100","channel_id":"900","type":0,"content":"Salut","timestamp":"2026-04-19T01:30:00.196000+00:00","edited_timestamp":null,
  "author":{"id":"200","username":"ada","global_name":"Ada"},"attachments":[],"mentions":[],"reactions":[{"emoji":{"name":"👍"},"count":2}]},
 {"id":"1101","channel_id":"900","type":0,"content":"Coucou","timestamp":"2026-04-19T01:34:00+00:00","edited_timestamp":null,
  "author":{"id":"100","username":"moi","global_name":"Moi"},
  "attachments":[{"filename":"a.png","content_type":"image/png","size":10,"url":"https://cdn.discordapp.com/a.png"},
                 {"filename":"b.pdf","content_type":"application/pdf","size":20,"url":"https://cdn.discordapp.com/b.pdf"}],
  "referenced_message":{"id":"1100","channel_id":"900","type":0,"content":"Salut","timestamp":"2026-04-19T01:30:00+00:00","author":{"id":"200","username":"ada","global_name":"Ada"}}},
 {"id":"1102","channel_id":"901","type":7,"content":"","timestamp":"2026-04-20T10:00:00+00:00","edited_timestamp":null,"author":{"id":"200","username":"ada"},"attachments":[]}
]"#;
const CHANNELS: &str = r#"[{"id":"900","type":0,"name":"general","guild_id":"50"},{"id":"901","type":1,"recipients":[{"id":"200","username":"ada","global_name":"Ada"}]}]"#;
const GUILDS: &str = r#"[{"id":"50","name":"Le serveur","owner":false,"features":[]}]"#;

#[test]
fn the_cache_is_told_by_its_path() {
    assert!(is_database(
        "/Users/a/AppData/Roaming/discord/Cache/Cache_Data/index"
    ));
    assert!(is_database(
        "C:\\Users\\a\\AppData\\Roaming\\discordptb\\Cache\\Cache_Data\\index"
    ));
    assert!(is_database(
        "/home/a/.config/discord/Cache/Cache_Data/index"
    ));
    assert!(!is_database(
        "/Users/a/AppData/Local/Google/Chrome/User Data/Default/Cache/Cache_Data/index"
    ));
    assert!(!is_database(
        "/Users/a/AppData/Roaming/discord/Cache/Cache_Data/data_1"
    ));
    // The treatment finds it, and reads the folder beside it.
    let located =
        crate::messenger::locate("/Users/alice/AppData/Roaming/discord/Cache/Cache_Data/index")
            .unwrap();
    assert_eq!(located.app, APP);
    assert_eq!(
        located.root,
        "/Users/alice/AppData/Roaming/discord/Cache/Cache_Data"
    );
    assert!(crate::messenger::PATH_PREFILTERS.contains(&"%/cache/cache_data/index"));
    assert_eq!(
        crate::messenger::Family::of(APP),
        crate::messenger::Family::Messengers
    );
}

#[test]
fn messages_channels_and_the_account_come_out_of_gzip_streams_in_any_file() {
    let s = read([
        cache_file(&[MESSAGES]),
        cache_file(&[ME, CHANNELS, GUILDS]),
        b"plain text, no stream here".to_vec(),
    ]);
    assert_eq!(s.account.id.as_deref(), Some("100"));
    assert_eq!(s.account.name.as_deref(), Some("Moi"));
    assert!(s
        .account
        .facts
        .iter()
        .any(|f| f.key == "email" && f.value == "moi@example.org"));
    assert_eq!(s.chats.len(), 2);
    let general = s.chats.iter().find(|c| c.key == "900").unwrap();
    assert_eq!(general.name.as_deref(), Some("Le serveur › #general"));
    assert_eq!(general.members.len(), 2);
    // A direct conversation is named by the other person.
    let dm = s.chats.iter().find(|c| c.key == "901").unwrap();
    assert_eq!(dm.kind, ChatKind::Direct);
    assert_eq!(dm.name.as_deref(), Some("Ada"));

    // Time order; the second file of a message is a message of its own.
    let texts: Vec<(&str, Option<&str>)> = s
        .messages
        .iter()
        .map(|m| (m.chat.as_str(), m.text.as_deref()))
        .collect();
    assert_eq!(texts[0], ("900", Some("Salut")));
    assert_eq!(texts[1], ("900", Some("Coucou")));
    assert_eq!(s.messages.len(), 4);
    let hello = &s.messages[0];
    assert!(!hello.from_me);
    assert_eq!(hello.sender_name.as_deref(), Some("Ada"));
    assert_eq!(hello.sent.as_deref(), Some("2026-04-19 01:30:00"));
    assert_eq!(hello.reactions.as_deref(), Some("👍 2"));
    let mine = &s.messages[1];
    assert!(mine.from_me);
    assert_eq!(
        mine.attachment.as_ref().unwrap().title.as_deref(),
        Some("a.png")
    );
    assert_eq!(
        mine.attachment.as_ref().unwrap().url.as_deref(),
        Some("https://cdn.discordapp.com/a.png")
    );
    assert!(mine.quote.as_deref().unwrap().contains("Salut"));
    let pdf = &s.messages[2];
    assert_eq!(pdf.kind, MessageKind::Document);
    assert_eq!(pdf.attachment.as_ref().unwrap().size, Some(20));
    // A join message is a system one.
    assert_eq!(s.messages[3].kind, MessageKind::System);
    // The people of the cache are the contacts.
    assert!(s
        .contacts
        .iter()
        .any(|c| c.id == "200" && c.name.as_deref() == Some("Ada")));
}

/// A channel the cache does not name: its server and its kind come from the
/// client's logs, and it is shown by who writes in it.
#[test]
fn a_channel_with_no_name_is_told_by_the_logs_and_by_who_writes_in_it() {
    let log = b"[info] [Routing/Utils] transitionTo - Transitioning to /channels/555000111222/900?x=1\r\n\
                [info] transitionTo - Transitioning to /channels/@me/901\r\n/channels/ no /channels/12/ /channels/@me/";
    let s = read_with_logs([cache_file(&[MESSAGES, ME])], [log.to_vec()]);
    let general = s.chats.iter().find(|c| c.key == "900").unwrap();
    // Ada writes there; the server's number is in the logs.
    assert_eq!(general.name.as_deref(), Some("Ada (server …111222)"));
    assert_eq!(general.kind, ChatKind::Group);
    let private = s.chats.iter().find(|c| c.key == "901").unwrap();
    assert_eq!(private.kind, ChatKind::Direct);
    assert_eq!(private.name.as_deref(), Some("Ada"));
    // No log, no one but the account: only the number.
    let alone = r#"[{"id":"5","channel_id":"123456789","type":0,"content":"x","timestamp":"2026-01-01T00:00:00+00:00","author":{"id":"100","username":"moi"},"attachments":[]}]"#;
    let s = read([cache_file(&[ME, alone])]);
    assert_eq!(s.chats[0].name.as_deref(), Some("channel …456789"));
    // The folders.
    assert_eq!(
        logs_folder("/Users/a/AppData/Roaming/discord/Cache/Cache_Data").as_deref(),
        Some("/Users/a/AppData/Roaming/discord/logs")
    );
    assert!(is_route_log("renderer_js.old.log") && is_route_log("discord_hook.log"));
    assert!(!is_route_log("discord-webrtc_0"));
}

#[test]
fn a_message_read_twice_is_one_and_the_edited_copy_wins() {
    let first = r#"[{"id":"7","channel_id":"1","type":0,"content":"avant","timestamp":"2026-01-01T00:00:00+00:00","edited_timestamp":null,"author":{"id":"2","username":"x"},"attachments":[]}]"#;
    let edited = r#"[{"id":"7","channel_id":"1","type":0,"content":"apres","timestamp":"2026-01-01T00:00:00+00:00","edited_timestamp":"2026-01-01T00:05:00+00:00","author":{"id":"2","username":"x"},"attachments":[]}]"#;
    for order in [[first, edited], [edited, first]] {
        let s = read([cache_file(&[order[0]]), cache_file(&[order[1]])]);
        assert_eq!(s.messages.len(), 1);
        assert_eq!(s.messages[0].text.as_deref(), Some("apres"));
        assert!(s.messages[0].edits.is_some());
    }
}

#[test]
fn damaged_caches_never_panic() {
    let good = cache_file(&[MESSAGES, ME, CHANNELS, GUILDS]);
    for cut in (0..good.len()).step_by(17) {
        let mut bytes = good[..cut].to_vec();
        if let Some(b) = bytes.get_mut(cut / 2) {
            *b ^= 0x5A;
        }
        let r = std::panic::catch_unwind(|| read_with_logs([bytes.clone()], [bytes]));
        assert!(r.is_ok(), "cut at {cut}");
    }
    // A stream that inflates to far more than it should is cut, not stored.
    let bomb = gzip(&format!("[{}]", "0,".repeat(20 << 20)));
    assert!(std::panic::catch_unwind(|| read([bomb])).is_ok());
}

/// `FORENSICS_DISCORD_DIR=<a copy of a Discord Cache_Data folder>` and
/// `FORENSICS_DISCORD_LOGS=<a copy of its logs folder>`: what the
/// real cache gives.
#[test]
#[ignore]
fn real_a_discord_cache() {
    let Ok(dir) = std::env::var("FORENSICS_DISCORD_DIR") else {
        return;
    };
    let mut files = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_file() && p.file_name().is_some_and(|n| n != "index") {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            files.push((name, std::fs::read(p).unwrap()));
        }
    }
    let mut logs = Vec::new();
    if let Ok(dir) = std::env::var("FORENSICS_DISCORD_LOGS") {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.file_name()
                .is_some_and(|n| is_route_log(&n.to_string_lossy()))
            {
                logs.push(std::fs::read(p).unwrap());
            }
        }
    }
    let mut carver = Carver::new();
    for (name, bytes) in files {
        carver.note_file(&name, bytes.len() as u64);
        carver.feed_named(&name, bytes);
    }
    for l in logs {
        carver.feed_log(&l);
    }
    let blocks = carver.blocks.keys().copied().collect::<Vec<_>>();
    let found = super::cache::attachments(&carver.blocks);
    println!(
        "blocks {blocks:?}, {} cached attachments, {} with an external file, {} of those noted, {} live",
        found.len(),
        found.iter().filter(|c| c.file.is_some()).count(),
        found.iter().filter(|c| c.file.is_some_and(|f| carver.externals.contains_key(&f))).count(),
        found.iter().filter(|c| c.live).count()
    );
    let s = carver.finish();
    let with = s.messages.iter().filter(|m| m.attachment.is_some()).count();
    let present = s
        .messages
        .iter()
        .filter(|m| m.attachment.as_ref().is_some_and(|a| a.path.is_some()))
        .count();
    let orphans = s
        .messages
        .iter()
        .filter(|m| m.id.is_none() && m.sender.is_none() && m.attachment.is_some())
        .count();
    println!("{with} messages with a file, {present} whose cached body is a file of the cache ({orphans} of them media with no message in the cache)");
    let unnamed = s
        .chats
        .iter()
        .filter(|c| {
            c.name
                .as_deref()
                .is_some_and(|n| n.starts_with("channel …"))
        })
        .count();
    println!(
        "{unnamed} channels shown by their number only; {} direct",
        s.chats
            .iter()
            .filter(|c| c.kind == ChatKind::Direct)
            .count()
    );
    println!(
        "account {:?} | {} chats, {} messages, {} contacts",
        s.account.name,
        s.chats.len(),
        s.messages.len(),
        s.contacts.len()
    );
    for c in s.chats.iter().take(14) {
        println!(
            "chat {} {:?} {:?} members {}",
            c.key,
            c.kind,
            c.name,
            c.members.len()
        );
    }
    for m in s.messages.iter().take(5) {
        println!("{:?} {:?} {:?} {:?}", m.sent, m.sender_name, m.kind, m.text);
    }
}

/// A message's attachment finds the body the cache kept for it (an external
/// file of the cache), and a media whose message is not in the cache is listed
/// in its channel.
#[test]
fn the_media_the_cache_kept_are_found_for_their_messages() {
    // The cache: `data_1` (entries) and `data_2` (headers), as `cache::tests` builds.
    let key = |chan: &str, att: &str, name: &str| {
        format!("1/0/https://media.discordapp.net/attachments/{chan}/{att}/{name}?ex=1&format=webp")
    };
    let headers = b"HTTP/1.1 200 \0Content-Type: image/webp\0\0";
    let entry = |k: String, size: i32, file: u32| {
        let mut e = vec![0u8; 256];
        e[32..36].copy_from_slice(&(k.len() as i32).to_le_bytes());
        e[40..44].copy_from_slice(&(headers.len() as i32).to_le_bytes());
        e[44..48].copy_from_slice(&size.to_le_bytes());
        e[56..60].copy_from_slice(&(0x8000_0000u32 | (3 << 28) | (2 << 16)).to_le_bytes());
        e[60..64].copy_from_slice(&(0x8000_0000u32 | file).to_le_bytes());
        e[96..96 + k.len()].copy_from_slice(k.as_bytes());
        e
    };
    let mut data1 = vec![0u8; 8192];
    // The attachment of message 1101 (a thumbnail, then a bigger copy), and a
    // media no cached message names.
    data1.extend(entry(key("900", "1103", "a.png"), 40, 0x10));
    data1.extend(entry(key("900", "1103", "a.png"), 90, 0x11));
    data1.extend(entry(key("777", "4194304000", "lost.png"), 30, 0x12));
    let mut data2 = vec![0u8; 8192 + 1024];
    data2[8192..8192 + headers.len()].copy_from_slice(headers);

    let message = r#"[{"id":"1103","channel_id":"900","type":0,"content":"photo","timestamp":"2026-04-19T01:40:00+00:00",
      "author":{"id":"200","username":"ada"},
      "attachments":[{"filename":"a.png","content_type":"image/png","size":100,
        "url":"https://cdn.discordapp.com/attachments/900/1103/a.png?ex=1&is=2&hm=3"}]}]"#;
    let mut carver = Carver::new();
    carver.feed(&cache_file(&[message]));
    carver.feed_named("data_1", data1);
    carver.feed_named("data_2", data2);
    // Only two of the three bodies are files of the volume.
    carver.note_file("f_000010", 40);
    carver.note_file("f_000011", 90);
    carver.note_file("f_000012", 30);
    let s = carver.finish();

    let photo = s
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("1103"))
        .unwrap();
    // The bigger copy is the one linked (no copy has the original's size).
    assert_eq!(
        photo.attachment.as_ref().unwrap().path.as_deref(),
        Some("f_000011")
    );
    // The media with no message: in its channel, dated by its snowflake.
    let lost = s.messages.iter().find(|m| m.chat == "777").unwrap();
    assert!(lost.id.is_none() && lost.sender.is_none());
    assert_eq!(lost.kind, MessageKind::Image);
    assert_eq!(
        lost.attachment.as_ref().unwrap().path.as_deref(),
        Some("f_000012")
    );
    assert_eq!(
        lost.attachment.as_ref().unwrap().title.as_deref(),
        Some("lost.png")
    );
    // 4194304000 >> 22 = 1000 ms after Discord's epoch (2015-01-01).
    assert_eq!(lost.sent.as_deref(), Some("2015-01-01 00:00:01"));
    assert!(s.chats.iter().any(|c| c.key == "777"));
    // A body that is not a file of the volume is not linked.
    let mut carver = Carver::new();
    carver.feed(&cache_file(&[message]));
    let s = carver.finish();
    assert!(s.messages[0].attachment.as_ref().unwrap().path.is_none());
}

/// A small body is in the block files, not a file of its own: the message
/// points at the block file, its `att_key` saying where and the bytes' digest.
#[test]
fn a_body_in_the_block_files_is_pointed_at_with_its_place_and_digest() {
    use sha2::Digest;
    let k = "1/0/https://media.discordapp.net/attachments/901/1104/b.png?ex=1&format=webp";
    let mut e = vec![0u8; 256];
    e[32..36].copy_from_slice(&(k.len() as i32).to_le_bytes());
    e[44..48].copy_from_slice(&20i32.to_le_bytes());
    // Block 1 of `data_2` (1 KiB blocks).
    e[60..64].copy_from_slice(&(0x8000_0000u32 | (3 << 28) | (2 << 16) | 1).to_le_bytes());
    e[96..96 + k.len()].copy_from_slice(k.as_bytes());
    let mut data1 = vec![0u8; 8192];
    data1.extend(e);
    let mut data2 = vec![0u8; 8192 + 2048];
    data2[8192 + 1024..8192 + 1044].copy_from_slice(b"RIFF....WEBPVP8 data");
    let message = r#"[{"id":"1104","channel_id":"901","type":0,"content":"","timestamp":"2026-04-19T01:40:00+00:00",
      "author":{"id":"200","username":"ada"},
      "attachments":[{"filename":"b.png","content_type":"image/png","size":100,
        "url":"https://cdn.discordapp.com/attachments/901/1104/b.png?ex=1"}]}]"#;
    let mut carver = Carver::new();
    carver.feed(&cache_file(&[message]));
    carver.feed_named("data_1", data1);
    carver.feed_named("data_2", data2);
    let s = carver.finish();
    let a = s.messages[0].attachment.as_ref().unwrap();
    assert_eq!(a.path.as_deref(), Some("data_2"));
    let (block, keys) =
        crate::crypto::attachment_keys::parse_block_key(a.key.as_deref().unwrap()).unwrap();
    assert!(keys.is_empty(), "Discord's body is plain");
    assert_eq!((block.start, block.len), (8192 + 1024, 20));
    assert_eq!(
        block.digest,
        <[u8; 32]>::from(sha2::Sha256::digest(b"RIFF....WEBPVP8 data"))
    );
}

fn url_cache(sql: &str) -> crate::sqlite::Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Cache.db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(sql).unwrap();
    drop(con);
    crate::sqlite::Database::open(
        std::sync::Arc::new(crate::datasource::memory::BytesSource::new(
            std::fs::read(&path).unwrap(),
        )),
        None,
    )
    .unwrap()
}

/// On iOS the replies of the API are in `NSURLCache` (`Cache.db`), decoded: the small ones in the row,
/// the big ones in `fsCachedData/<uuid>`; a picture's file is the one of the name and size the message gives.
#[test]
fn an_iphones_url_cache_gives_messages_and_pictures_by_name_and_size() {
    let message = |id: &str, file: &str, size: u64| {
        format!(
            r#"{{"id":"{id}","channel_id":"600000000000000001","timestamp":"2023-12-21T14:00:00.000000+00:00","content":"hi","type":0,
                "author":{{"id":"600000000000000002","username":"alicemartin"}},
                "attachments":[{{"id":"1","filename":"{file}","size":{size},"url":"https://cdn.discordapp.com/attachments/1/2/{file}"}}]}}"#
        )
    };
    let first = message("1200000000000000021", "IMG_2610.jpg", 52599).replace('\'', "''");
    let db = url_cache(&format!(
        "CREATE TABLE cfurl_cache_response (entry_ID INTEGER PRIMARY KEY, request_key TEXT);
         CREATE TABLE cfurl_cache_receiver_data (entry_ID INTEGER PRIMARY KEY, isDataOnFS INTEGER, receiver_data BLOB);
         INSERT INTO cfurl_cache_response VALUES (1, 'https://discord.com/api/v9/channels/600000000000000001/messages');
         INSERT INTO cfurl_cache_response VALUES (2, 'https://discord.com/api/v9/channels/600000000000000001/messages?limit=20');
         INSERT INTO cfurl_cache_response VALUES (3, 'https://example.com/not-the-api');
         INSERT INTO cfurl_cache_receiver_data VALUES (1, 0, CAST('{first}' AS BLOB));
         INSERT INTO cfurl_cache_receiver_data VALUES (2, 1, 'AAAA-BBBB');
         INSERT INTO cfurl_cache_receiver_data VALUES (3, 0, CAST('{first}' AS BLOB));",
    ));
    let mut carver = Carver::new();
    carver.feed_url_cache(&db, &|name| {
        (name == "AAAA-BBBB")
            .then(|| format!("[{}]", message("1200000000000000022", "image0.jpg", 10)).into_bytes())
    });
    let mut store = carver.finish();
    assert_eq!(store.messages.len(), 2);
    let files = vec![
        ("/c/IMG_2610.jpg".to_string(), 52599u64),
        // The same name with another size is another file; two of the name and size link nothing.
        ("/c/image0.jpg".to_string(), 11),
        ("/c/other/image0.jpg".to_string(), 10),
        ("/c/third/image0.jpg".to_string(), 10),
    ];
    link_files(&mut store, &files);
    let path_of = |id: &str| {
        store
            .messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .and_then(|m| m.attachment.as_ref()?.path.clone())
    };
    assert_eq!(
        path_of("1200000000000000021").as_deref(),
        Some("/c/IMG_2610.jpg")
    );
    assert_eq!(path_of("1200000000000000022"), None);
    assert!(is_ios_cache(
        "/p/Library/Caches/com.hammerandchisel.discord/Cache.db"
    ));
    assert!(!is_ios_cache("/p/Library/Caches/com.other/Cache.db"));
    // A body that is not JSON, or a name that leaves the folder, gives nothing.
    let mut c = Carver::new();
    c.feed_json(b"not json");
    c.feed_json(&[0x1f, 0x8b, 0x08]);
    assert!(c.finish().messages.is_empty());
}

#[test]
fn android_cache_entries_name_their_address_and_pictures_link_by_it() {
    assert!(is_android_cache(
        "/Dump/data/data/com.discord/cache/http-cache/journal"
    ));
    assert!(!is_android_cache(
        "/Dump/data/data/com.other/cache/http-cache/journal"
    ));
    let meta = b"https://discord.com/api/v9/channels/1200000000000000001/messages?limit=25\nGET\n1\nAccept-Encoding: gzip\n";
    let url = android_entry_url(meta).unwrap();
    assert!(is_api_url(&url));
    assert!(!is_api_url("https://cdn.discordapp.com/avatars/1/2.webp"));
    assert!(android_entry_url(b"not an address\nGET\n").is_none());
    assert!(android_entry_url(&[0xff, 0xfe, b'\n']).is_none());

    // A message with a picture: its address (signed, on the CDN) and the cache's copies (another host, a
    // size asked for): the same file by `attachments/<channel>/<file>/<name>`; the biggest copy wins.
    let reply = serde_json::json!([{
        "id": "1200000000000000012", "channel_id": "1200000000000000001",
        "timestamp": "2024-02-04T18:31:39.000000+00:00", "content": "", "type": 0,
        "author": {"id": "1000000000000000003", "username": "me"},
        "attachments": [{"id": "1200000000000000011", "filename": "IMG_2670.JPG", "size": 100,
            "content_type": "image/jpeg",
            "url": "https://cdn.discordapp.com/attachments/1200000000000000001/1200000000000000011/IMG_2670.JPG?ex=1&is=2&hm=3"}]
    }]);
    let mut carver = Carver::new();
    carver.feed_json(reply.to_string().as_bytes());
    // The account, as the crash reporter writes it.
    carver.feed_json(
        br#"{"email":"me@example.org","id":"1000000000000000003","username":"me","data":{}}"#,
    );
    let mut store = carver.finish();
    assert_eq!(store.account.id.as_deref(), Some("1000000000000000003"));
    assert!(store.messages[0].from_me);
    link_cached_urls(
        &mut store,
        &[
            ("https://media.discordapp.net/attachments/1200000000000000001/1200000000000000011/IMG_2670.JPG?ex=1&width=874".into(), "/c/small.1".into(), 10),
            ("https://media.discordapp.net/attachments/1200000000000000001/1200000000000000011/IMG_2670.JPG?ex=1".into(), "/c/big.1".into(), 90),
            ("https://media.discordapp.net/attachments/1200000000000000001/9999/IMG_2670.JPG".into(), "/c/other.1".into(), 999),
        ],
    );
    assert_eq!(
        store.messages[0]
            .attachment
            .as_ref()
            .unwrap()
            .path
            .as_deref(),
        Some("/c/big.1")
    );
}

/// A real OkHttp cache of Discord on Android (`FORENSICS_DISCORD_ANDROID` = its `http-cache` folder).
#[test]
#[ignore]
fn real_discord_android() {
    let Ok(dir) = std::env::var("FORENSICS_DISCORD_ANDROID") else {
        return;
    };
    let mut carver = Carver::new();
    let mut media = Vec::new();
    for e in std::fs::read_dir(&dir).unwrap().filter_map(Result::ok) {
        let name = e.file_name().to_string_lossy().to_string();
        let Some(stem) = name.strip_suffix(".0") else {
            continue;
        };
        let Some(url) = android_entry_url(&std::fs::read(e.path()).unwrap()) else {
            continue;
        };
        let body = format!("{dir}/{stem}.1");
        if is_api_url(&url) {
            if let Ok(b) = std::fs::read(&body) {
                carver.feed_json(&b);
            }
        } else if let Ok(m) = std::fs::metadata(&body) {
            media.push((url, body, m.len()));
        }
    }
    if let Ok(b) = std::fs::read(format!(
        "{dir}/../sentry/8892bffcac9cdbd8175408d066497ba42b8cefac/.scope-cache/user.json"
    )) {
        carver.feed_json(&b);
    }
    let mut s = carver.finish();
    link_cached_urls(&mut s, &media);
    println!("account {:?} {:?}", s.account.id, s.account.name);
    for c in &s.chats {
        println!("chat {} {:?} {:?}", c.key, c.name, c.kind);
    }
    for m in &s.messages {
        println!(
            "{:?} me={} {:?} {:?} q={:?} r={:?} file={:?}",
            m.sent,
            m.from_me,
            m.kind,
            m.text,
            m.quote,
            m.reactions,
            m.attachment.as_ref().and_then(|a| a.path.as_ref().map(|p| p
                .rsplit('/')
                .next()
                .unwrap()
                .to_string()))
        );
    }
}
