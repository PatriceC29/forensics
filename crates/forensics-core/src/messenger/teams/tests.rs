use super::*;
use crate::indexeddb::fixture::{database, J};

/// The folder's one account.
fn one(idb: &IndexedDb) -> Option<Store> {
    let mut stores = read(idb);
    assert!(stores.len() <= 1, "{} accounts", stores.len());
    stores.pop()
}

const ME: &str = "8:orgid:11111111-2222-3333-4444-555555555555";
const ADA: &str = "8:orgid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const DB: &str =
    "Teams:replychain-manager:react-web-client:11111111-2222-3333-4444-555555555555:fr-fr";
const CHAT: &str = "19:meeting_abc@thread.v2";

fn msg(id: &'static str, who: &'static str, kind: &'static str, content: &'static str) -> J {
    J::O(vec![
        ("id", J::S(id)),
        ("conversationId", J::S(CHAT)),
        ("messageType", J::S(kind)),
        ("content", J::S(content)),
        ("creator", J::S(who)),
        (
            "fromDisplayNameInToken",
            J::S(if who == ME { "Moi" } else { "Ada Lovelace" }),
        ),
        ("originalArrivalTime", J::S("2024-03-04T10:11:12.123Z")),
    ])
}

fn chain(messages: Vec<(&'static str, J)>) -> J {
    J::O(vec![
        ("id", J::S("1")),
        ("conversationId", J::S(CHAT)),
        ("messageMap", J::O(messages)),
    ])
}

fn store_of(chains: Vec<J>, conversations: Vec<J>, profiles: Vec<J>) -> Option<Store> {
    one(&database(
        DB,
        vec![
            ("replychains", chains),
            ("conversations", conversations),
            ("profiles", profiles),
        ],
    ))
}

#[test]
fn the_database_is_told_by_its_folder() {
    assert!(is_database(
        "/Users/a/AppData/Local/Packages/MSTeams_8wekyb3d8bbwe/LocalCache/Microsoft/MSTeams/EBWebView/WV2Profile_tfw/IndexedDB/https_teams.microsoft.com_0.indexeddb.leveldb/CURRENT"
    ));
    assert!(is_database(
        "C:\\Users\\a\\AppData\\Roaming\\Microsoft\\Teams\\IndexedDB\\https_teams.microsoft.com_0.indexeddb.leveldb\\CURRENT"
    ));
    assert!(is_database(
        "/x/IndexedDB/https_teams.live.com_0.indexeddb.leveldb/current"
    ));
    assert!(!is_database(
        "/x/IndexedDB/https_web.whatsapp.com_0.indexeddb.leveldb/CURRENT"
    ));
    assert!(!is_database(
        "/x/IndexedDB/https_teams.microsoft.com_0.indexeddb.leveldb/MANIFEST-000001"
    ));
    assert!(!is_database(
        "/x/https_teams.microsoft.com_0.indexeddb.leveldb/CURRENT"
    ));
}

#[test]
fn a_reply_chain_gives_its_messages_with_their_senders() {
    let s = store_of(
        vec![chain(vec![
            (
                "a",
                msg(
                    "1709547072123",
                    ADA,
                    "RichText/Html",
                    "<p>Salut &amp; bonjour</p><p>Ça va ?</p>",
                ),
            ),
            ("b", msg("1709547082123", ME, "Text", "Oui")),
        ])],
        vec![J::O(vec![
            ("id", J::S(CHAT)),
            (
                "threadProperties",
                J::O(vec![
                    ("topic", J::S("Projet")),
                    ("createdat", J::S("1709547000000")),
                ]),
            ),
            (
                "members",
                J::A(vec![
                    J::O(vec![("id", J::S(ME)), ("role", J::S("Admin"))]),
                    J::O(vec![("id", J::S(ADA)), ("role", J::S("User"))]),
                ]),
            ),
        ])],
        vec![J::O(vec![
            ("mri", J::S(ADA)),
            ("displayName", J::S("Ada L.")),
        ])],
    )
    .unwrap();
    assert_eq!(s.account.id.as_deref(), Some(ME));
    assert_eq!(s.account.name.as_deref(), Some("Moi"));
    assert_eq!(s.chats.len(), 1);
    let chat = &s.chats[0];
    assert_eq!(chat.key, CHAT);
    assert_eq!(chat.name.as_deref(), Some("Projet"));
    assert_eq!(chat.kind, ChatKind::Group);
    assert_eq!(chat.members.len(), 2);
    assert!(chat.members[0].admin && !chat.members[1].admin);
    assert_eq!(chat.members[1].name.as_deref(), Some("Ada L."));
    assert_eq!(chat.last_message.as_deref(), Some("2024-03-04 10:11:12"));
    assert_eq!(s.messages.len(), 2);
    let first = &s.messages[0];
    assert_eq!(first.text.as_deref(), Some("Salut & bonjour\nÇa va ?"));
    assert!(!first.from_me);
    assert_eq!(first.sender.as_deref(), Some(ADA));
    assert_eq!(first.sender_name.as_deref(), Some("Ada L."));
    assert_eq!(first.sent.as_deref(), Some("2024-03-04 10:11:12"));
    let second = &s.messages[1];
    assert!(second.from_me && second.sender.is_none());
    assert_eq!(second.text.as_deref(), Some("Oui"));
    assert!(s
        .contacts
        .iter()
        .any(|c| c.id == ADA && c.name.as_deref() == Some("Ada L.")));
}

#[test]
fn a_message_seen_twice_is_one_and_the_rows_are_unique() {
    let twice = chain(vec![("a", msg("100", ADA, "Text", "once"))]);
    let other = J::O(vec![
        ("id", J::S("19:x_y@unq.gbl.spaces")),
        ("lastMessage", msg("100", ADA, "Text", "once")),
    ]);
    // Another conversation's message with the same number is another message.
    let mut elsewhere = msg("100", ADA, "Text", "elsewhere");
    if let J::O(e) = &mut elsewhere {
        e[1] = ("conversationId", J::S("19:other@thread.v2"));
    }
    let s = store_of(vec![twice, other, elsewhere], vec![], vec![]).unwrap();
    assert_eq!(s.messages.len(), 2);
    let mut rows: Vec<i64> = s.messages.iter().map(|m| m.row).collect();
    rows.sort_unstable();
    rows.dedup();
    assert_eq!(rows.len(), 2);
}

#[test]
fn what_the_markup_says() {
    let reply = "<blockquote itemscope itemtype=\"http://schema.skype.com/Reply\" itemid=\"1\"><strong itemprop=\"mri\" itemid=\"8:orgid:x\">Ada</strong><span itemprop=\"time\" itemid=\"1\"></span><p itemprop=\"preview\">le plan</p></blockquote><p>D&#39;accord</p>";
    let call = "<ended/><partlist type=\"ended\" alt=\"\"><part identity=\"8:orgid:x\"><name>Ada</name><duration>125</duration></part></partlist>";
    let added = "<addmember><eventtime>1709547072123</eventtime><initiator>8:orgid:a</initiator><target>8:orgid:b</target></addmember>";
    let picture = "<p>Voici</p><img src=\"https://eu-api.asm.skype.com/v1/objects/0-weu-d1/views/imgo\" itemscope itemtype=\"http://schema.skype.com/AMSImage\" alt=\"photo\"><img itemtype=\"http://schema.skype.com/Emoji\" alt=\"😀\">";
    let s = store_of(
        vec![chain(vec![
            ("a", msg("1", ADA, "RichText/Html", reply)),
            ("b", msg("2", ADA, "Event/Call", call)),
            ("c", msg("3", ADA, "ThreadActivity/AddMember", added)),
            ("d", msg("4", ADA, "RichText/Html", picture)),
            ("e", msg("5", ADA, "Control/Typing", "")),
        ])],
        vec![],
        vec![],
    )
    .unwrap();
    assert_eq!(s.messages.len(), 4);
    let by = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert_eq!(by("1").text.as_deref(), Some("D'accord"));
    assert_eq!(by("1").quote.as_deref(), Some("Ada: le plan"));
    assert_eq!(by("2").kind, MessageKind::Call);
    assert_eq!(by("2").text.as_deref(), Some("call: ended, 125 s"));
    assert_eq!(by("3").kind, MessageKind::System);
    assert!(by("3").text.as_deref().unwrap().starts_with("addmember: "));
    assert_eq!(by("4").kind, MessageKind::Image);
    assert_eq!(by("4").text.as_deref(), Some("Voici\n😀"));
    assert_eq!(
        by("4").attachment.as_ref().and_then(|a| a.url.as_deref()),
        Some("https://eu-api.asm.skype.com/v1/objects/0-weu-d1/views/imgo")
    );
}

#[test]
fn files_reactions_edits_and_deletions() {
    let mut m = msg("7", ADA, "RichText/Html", "<p>Le rapport</p>");
    if let J::O(e) = &mut m {
        e.push((
            "properties",
            J::O(vec![
                (
                    "files",
                    J::S("[{\"fileName\":\"rapport.docx\",\"objectUrl\":\"https://x.sharepoint.com/rapport.docx\"},{\"title\":\"annexe.pdf\"}]"),
                ),
                (
                    "emotions",
                    J::S("[{\"key\":\"like\",\"users\":[{\"mri\":\"8:orgid:11111111-2222-3333-4444-555555555555\",\"time\":1}]}]"),
                ),
                ("edittime", J::S("1709547100000")),
            ]),
        ));
    }
    let mut gone = msg("8", ADA, "RichText/Html", "<p>oups</p>");
    if let J::O(e) = &mut gone {
        e.push((
            "properties",
            J::O(vec![("deletetime", J::S("1709547200000"))]),
        ));
    }
    let s = store_of(vec![chain(vec![("a", m), ("b", gone)])], vec![], vec![]).unwrap();
    let a = s
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("7"))
        .unwrap();
    assert_eq!(a.kind, MessageKind::Document);
    let att = a.attachment.as_ref().unwrap();
    assert_eq!(att.title.as_deref(), Some("rapport.docx"));
    assert_eq!(
        att.url.as_deref(),
        Some("https://x.sharepoint.com/rapport.docx")
    );
    assert_eq!(a.text.as_deref(), Some("Le rapport\n+ annexe.pdf"));
    // Nobody named the account in this store: the reaction keeps its identifier.
    assert_eq!(
        a.reactions.as_deref(),
        Some("👍 8:orgid:11111111-2222-3333-4444-555555555555")
    );
    assert!(a
        .edits
        .as_deref()
        .unwrap()
        .starts_with("2024-03-04 10:11:40 UTC: edited"));
    let b = s
        .messages
        .iter()
        .find(|m| m.id.as_deref() == Some("8"))
        .unwrap();
    assert_eq!(b.kind, MessageKind::Deleted);
}

#[test]
fn names_that_change_between_versions_do_not_matter() {
    // Lower-case keys, messages in a store of their own, no conversation record.
    let m = J::O(vec![
        ("id", J::S("42")),
        ("conversationid", J::S("19:a_b@unq.gbl.spaces")),
        ("messagetype", J::S("Text")),
        ("content", J::S("hello")),
        ("from", J::S("https://notifications.skype.net/v1/users/ME/contacts/8:orgid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")),
        ("originalarrivaltime", J::S("2024-03-04T10:11:12.123Z")),
    ]);
    let s = one(&database(
        "Teams:message-store:v2",
        vec![("messages", vec![m])],
    ))
    .unwrap();
    assert_eq!(s.messages[0].sender.as_deref(), Some(ADA));
    assert_eq!(s.chats[0].kind, ChatKind::Direct);
    assert!(s.account.id.is_none());
    assert!(!s.messages[0].from_me);
}

#[test]
fn a_folder_without_a_teams_database_gives_nothing() {
    assert!(read(&database("model-storage", vec![("x", vec![])])).is_empty());
    assert!(store_of(vec![], vec![], vec![]).is_none());
}

#[test]
fn odd_shapes_never_panic() {
    let huge = J::O(vec![
        ("id", J::S("99999999999999999999999999")),
        ("conversationId", J::S(CHAT)),
        ("messageType", J::S("Text")),
        ("content", J::I(5)),
        ("originalArrivalTime", J::S("not a date")),
        ("properties", J::S("{broken")),
    ]);
    let strings = J::O(vec![
        ("messageType", J::I(1)),
        ("members", J::S("[1, 2")),
        ("id", J::S("19:")),
    ]);
    let mut deep = J::O(vec![("mri", J::A(vec![]))]);
    for _ in 0..40 {
        deep = J::O(vec![("x", deep)]);
    }
    let _ = store_of(
        vec![huge, strings, deep, J::A(vec![J::I(1), J::B(true)])],
        vec![],
        vec![],
    );
}

const SETTINGS: &str =
    "/Users/alice/AppData/Local/Packages/MSTeams_8wekyb3d8bbwe/Settings/settings.dat";

#[test]
fn an_installation_without_data_is_an_account_with_nothing() {
    assert!(is_settings(SETTINGS));
    assert!(is_settings(&SETTINGS.replace('/', "\\")));
    assert!(!is_settings(
        "/Users/alice/AppData/Local/Packages/Other_1/Settings/settings.dat"
    ));
    assert_eq!(
        package_folder(SETTINGS),
        Some("/Users/alice/AppData/Local/Packages/MSTeams_8wekyb3d8bbwe")
    );
    let located = crate::messenger::locate(SETTINGS).unwrap();
    assert_eq!(
        (located.app, located.role),
        (APP, crate::messenger::Role::Store)
    );
    let s = installed(SETTINGS);
    assert_eq!(s.account.app, APP);
    assert_eq!(s.account.facts.len(), 1);
    assert_eq!(s.account.facts[0].value, "alice");
    assert!(s.chats.is_empty() && s.messages.is_empty());
}

/// The words that make a path Teams' are not found in Steam's.
#[test]
fn the_files_of_teams_are_not_the_files_of_steam() {
    let marker = crate::messenger::app_path_marker(APP);
    let words: Vec<&str> = marker.split('|').collect();
    let is = |p: &str| words.iter().any(|w| p.to_lowercase().contains(w));
    assert!(!is("/Program Files (x86)/Steam/steamservice.exe"));
    assert!(!is(
        "/Program Files (x86)/Common Files/Steam/drivers/SteamStreamingSpeakers.sys"
    ));
    assert!(is(SETTINGS));
    assert!(is("/Users/a/AppData/Roaming/Microsoft/Teams/storage.json"));
    assert!(is("/Users/a/AppData/Local/Microsoft/Edge/User Data/Default/IndexedDB/https_teams.microsoft.com_0.indexeddb.leveldb/CURRENT"));
}

/// Two accounts in one folder, a database each: two accounts, each one's
/// messages "sent" in its own, never "received" because the other sent
/// more; the rows stay unique across the folder (a mark holds a message by
/// file and row).
#[test]
fn each_accounts_messages_are_its_own() {
    let other_db =
        "Teams:replychain-manager:react-web-client:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee:fr-fr";
    let mine = chain(vec![("1", msg("m1", ME, "Text", "de moi"))]);
    let ada = J::O(vec![
        ("id", J::S("2")),
        ("conversationId", J::S("19:other@thread.v2")),
        (
            "messageMap",
            J::O(vec![
                ("1", msg("a1", ADA, "Text", "d'Ada")),
                ("2", msg("a2", ADA, "Text", "encore d'Ada")),
            ]),
        ),
    ]);
    let stores = read(&crate::indexeddb::fixture::databases(vec![
        (DB, vec![("replychains", vec![mine])]),
        (other_db, vec![("replychains", vec![ada])]),
    ]));
    let of = |who: &str| {
        stores
            .iter()
            .find(|s| s.account.id.as_deref() == Some(who))
            .unwrap()
    };
    assert_eq!(stores.len(), 2);
    let (me, ada) = (of(ME), of(ADA));
    assert_eq!(me.messages.len(), 1);
    assert_eq!(ada.messages.len(), 2);
    assert!(me.messages.iter().chain(&ada.messages).all(|m| m.from_me));
    // Each account has the conversation its own messages are in.
    assert_eq!(ada.chats.len(), 1);
    assert_eq!(me.chats.len(), 1);
    let mut rows: Vec<i64> = me
        .messages
        .iter()
        .chain(&ada.messages)
        .map(|m| m.row)
        .collect();
    rows.sort();
    rows.dedup();
    assert_eq!(rows.len(), 3);
}
