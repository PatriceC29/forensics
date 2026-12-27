use std::collections::BTreeMap;

use super::*;
use crate::case::sources::{add_source, NewSource};
use crate::case::Case;
use crate::messenger::{
    Account, Attachment, Chat, ChatKind, Contact, Fact, Member, Message, MessageKind, PictureOwner,
};

fn case_with_source() -> (tempfile::TempDir, Case, i64) {
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "MSG-1", &BTreeMap::new(), None).unwrap();
    let host = crate::case::hosts::create_host(case.connection(), "PC-A").unwrap();
    let source = add_source(
        case.connection(),
        &NewSource {
            host_id: host,
            display_name: "disk.dd",
            backend_kind: "local_file",
            origin_path: Some("/tmp/disk.dd"),
            ..Default::default()
        },
    )
    .unwrap();
    (dir, case, source)
}

fn chat(key: &str) -> Chat {
    Chat {
        key: key.into(),
        kind: ChatKind::Group,
        name: Some("Les amis".into()),
        archived: false,
        hidden: false,
        removed: false,
        unread: 1,
        last_message: Some("2026-05-09 06:21:40".into()),
        created: None,
        creator: None,
        members: vec![Member {
            id: "a@s.whatsapp.net".into(),
            name: Some("Ada".into()),
            admin: true,
            active: true,
        }],
    }
}

fn message(chat: &str, row: i64, text: &str, path: Option<&str>) -> Message {
    Message {
        chat: chat.into(),
        row,
        id: Some(format!("ID{row}")),
        from_me: row % 2 == 0,
        sender: None,
        sender_name: None,
        sent: Some("2026-05-09 06:13:20".into()),
        kind: MessageKind::Text,
        text: Some(text.into()),
        status: None,
        starred: false,
        event: None,
        quote: None,
        reactions: None,
        edits: None,
        receipts: None,
        forwarded: None,
        attachment: path.map(|p| Attachment {
            path: Some(p.into()),
            size: Some(10),
            ..Default::default()
        }),
    }
}

fn contact(id: &str, name: Option<&str>) -> Contact {
    Contact {
        id: id.into(),
        name: name.map(String::from),
        address_book: name.is_some(),
        chats: 1,
        ..Default::default()
    }
}

fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).unwrap()
}

#[test]
fn a_store_is_written_counted_linked_to_its_files_and_replaced_by_the_next_run() {
    let (_dir, case, source) = case_with_source();
    let conn = case.connection();
    // The media file of the volume a message names.
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir) VALUES
           (?1, 'a:1', 'x.jpg', '/G/Message/Media/x.jpg', 0)",
        [source],
    )
    .unwrap();
    let account = Account {
        app: "whatsapp",
        id: Some("me@s.whatsapp.net".into()),
        name: None,
        ..Default::default()
    };
    let write = || {
        replace_source(conn, source).unwrap();
        let id = add_account(conn, source, &account, 1, "/G/Message").unwrap();
        let chats = add_chats(conn, id, &[chat("g1")]).unwrap();
        let written = add_messages(
            conn,
            &chats,
            &[
                message("g1", 1, "un", Some("Media/x.jpg")),
                message("g1", 2, "deux", Some("Media/absent.jpg")),
                message("nowhere", 3, "orphan", None),
            ],
        )
        .unwrap();
        assert_eq!(written, 2);
        finish_source(&crate::case::parts::in_hand(conn), source).unwrap();
    };
    write();
    assert_eq!(count(conn, "SELECT message_count FROM messenger_chat"), 2);
    assert_eq!(count(conn, "SELECT COUNT(*) FROM messenger_member"), 1);
    assert_eq!(
        count(
            conn,
            "SELECT COUNT(*) FROM messenger_message WHERE att_file_id IS NOT NULL"
        ),
        1
    );
    // A second run replaces, never duplicates: the first run's rows are removed.
    write();
    assert_eq!(
        count(
            conn,
            "SELECT COUNT(*) FROM messenger_message WHERE deleted_on IS NULL"
        ),
        2
    );
    assert_eq!(
        count(
            conn,
            "SELECT COUNT(*) FROM messenger_account WHERE deleted_on IS NULL"
        ),
        1
    );
    assert_eq!(count(conn, "SELECT COUNT(*) FROM messenger_message"), 2);
    assert_eq!(count(conn, "SELECT COUNT(*) FROM messenger_chat"), 1);
    assert_eq!(count(conn, "SELECT COUNT(*) FROM messenger_account"), 1);
}

#[test]
fn a_reset_removes_the_messengers_of_the_source() {
    let (_dir, case, source) = case_with_source();
    let conn = case.connection();
    let account = Account {
        app: "whatsapp",
        id: None,
        name: None,
        ..Default::default()
    };
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir) VALUES
           (?1, 'a:1', 'ChatStorage.sqlite', '/G/ChatStorage.sqlite', 0)",
        [source],
    )
    .unwrap();
    let id = add_account(conn, source, &account, 1, "/G/Message").unwrap();
    let chats = add_chats(conn, id, &[chat("g1")]).unwrap();
    add_contacts(conn, id, &[contact("a@s.whatsapp.net", Some("Ada"))]).unwrap();
    add_messages(conn, &chats, &[message("g1", 1, "un", None)]).unwrap();
    let picture = StoredPicture {
        owner: PictureOwner::Chat,
        key: "g1".into(),
        path: Some("Profile/g1.jpg".into()),
        jpeg: Some(vec![1]),
    };
    add_pictures(conn, id, &[picture]).unwrap();
    crate::case::reset::purge(&crate::case::parts::in_hand(conn), &[source]).unwrap();
    for table in [
        "messenger_account",
        "messenger_chat",
        "messenger_member",
        "messenger_message",
        "messenger_contact",
        "messenger_picture",
    ] {
        assert_eq!(
            count(conn, &format!("SELECT COUNT(*) FROM {table}")),
            0,
            "{table}"
        );
    }
}

#[test]
fn conversations_and_their_messages_are_listed_in_order_with_their_files() {
    let (_dir, case, source) = case_with_source();
    let conn = case.connection();
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir, size_bytes) VALUES
           (?1, 'a:1', 'x.jpg', '/G/Message/Media/x.jpg', 0, 5)",
        [source],
    )
    .unwrap();
    let account = Account {
        app: "whatsapp",
        id: Some("me@s.whatsapp.net".into()),
        name: None,
        ..Default::default()
    };
    let id = add_account(conn, source, &account, 1, "/G/Message").unwrap();
    let mut older = chat("old");
    older.last_message = Some("2020-01-01 00:00:00".into());
    let mut never = chat("never");
    never.last_message = None;
    let chats = add_chats(conn, id, &[older, chat("new"), never]).unwrap();
    let mut late = message("new", 2, "tard", Some("Media/x.jpg"));
    late.sent = Some("2026-05-09 08:00:00".into());
    let mut early = message("new", 1, "tôt", None);
    early.sent = Some("2026-05-09 07:00:00".into());
    add_messages(conn, &chats, &[late, early]).unwrap();
    finish_source(&crate::case::parts::in_hand(conn), source).unwrap();

    let listed = super::chats(conn).unwrap();
    let keys: Vec<&str> = listed.iter().map(|c| c.key.as_str()).collect();
    // Most recent first, the one with no date last.
    assert_eq!(keys, ["new", "old", "never"]);
    assert_eq!(listed[0].messages, 2);
    assert_eq!(listed[0].account.as_deref(), Some("me@s.whatsapp.net"));

    let new = listed[0].id;
    assert_eq!(message_total(conn, new).unwrap(), 2);
    let all = super::messages(conn, new, 0, 10).unwrap();
    assert_eq!(
        all.iter()
            .map(|m| m.body.as_deref().unwrap())
            .collect::<Vec<_>>(),
        ["tôt", "tard"]
    );
    assert!(all[0].file.is_none());
    let file = all[1].file.as_ref().unwrap();
    assert_eq!(
        (file.path.as_str(), file.size),
        ("/G/Message/Media/x.jpg", Some(5))
    );
    // A page.
    let page = super::messages(conn, new, 1, 1).unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].body.as_deref(), Some("tard"));
    let people = members(conn, new).unwrap();
    assert_eq!((people.len(), people[0].admin), (1, true));
}

#[test]
fn a_removed_source_takes_its_conversations_with_it() {
    let (_dir, case, source) = case_with_source();
    let conn = case.connection();
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir)
         VALUES (?1, 'a:1', 'x.db', '/data/com.whatsapp/databases/x.db', 0)",
        [source],
    )
    .unwrap();
    let account = Account {
        app: "whatsapp",
        ..Default::default()
    };
    let id = add_account(conn, source, &account, 1, "/G/Message").unwrap();
    add_chats(conn, id, &[chat("g1")]).unwrap();
    add_contacts(conn, id, &[contact("a@s.whatsapp.net", Some("Ada"))]).unwrap();
    let shown = || {
        [
            chats(conn).unwrap().len(),
            contacts(conn).unwrap().len(),
            summaries(conn).unwrap().len(),
            app_files(conn, "whatsapp", None, "", 10)
                .unwrap()
                .rows
                .len(),
        ]
    };
    assert_eq!(shown(), [1; 4]);
    crate::case::sources::soft_delete(conn, source).unwrap();
    assert_eq!(shown(), [0; 4]);
}

/// Contacts, the files messages name (present in the volume or not), the
/// miniature kept for a file that is gone, and the summary the tree counts from.
#[test]
fn contacts_files_and_the_summary_of_an_account() {
    let (_dir, case, source) = case_with_source();
    let conn = case.connection();
    for (n, path) in [
        ("x.jpg", "/G/Message/Media/x.jpg"),
        ("y.thumb", "/G/Message/Media/y.thumb"),
        ("ChatStorage.sqlite", "/G/ChatStorage.sqlite"),
        ("ContactsV2.sqlite", "/G/ContactsV2.sqlite"),
    ] {
        conn.execute(
            "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir, size_bytes)
             VALUES (?1, ?2, ?3, ?4, 0, 5)",
            params![source, format!("a:{n}"), n, path],
        )
        .unwrap();
    }
    let store: i64 = conn
        .query_row(
            "SELECT id FROM file_ref WHERE name = 'ChatStorage.sqlite'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let account = Account {
        app: "whatsapp",
        id: None,
        name: None,
        ..Default::default()
    };
    let id = add_account(conn, source, &account, store, "/G/Message").unwrap();
    let mut status = chat("s1");
    status.kind = ChatKind::Status;
    status.name = Some("Ada".into());
    let chats = add_chats(conn, id, &[chat("g1"), status]).unwrap();
    add_contacts(
        conn,
        id,
        &[
            contact("b@s.whatsapp.net", None),
            contact("a@s.whatsapp.net", Some("Ada")),
            contact("c@s.whatsapp.net", Some("bob")),
        ],
    )
    .unwrap();
    // A file the volume has, one it lacks (with a miniature the volume has),
    // an image never downloaded.
    let mut present = message("g1", 1, "ici", Some("Media/x.jpg"));
    present.kind = MessageKind::Image;
    let mut lacking = message("g1", 2, "là", Some("Media/gone.jpg"));
    lacking.kind = MessageKind::Image;
    lacking.sent = Some("2026-06-01 10:00:00".into());
    lacking.attachment.as_mut().unwrap().thumbnail = Some("Media/y.thumb".into());
    let mut never = message("g1", 3, "jamais", None);
    never.kind = MessageKind::Image;
    add_messages(
        conn,
        &chats,
        &[present, lacking, never, message("s1", 4, "statut", None)],
    )
    .unwrap();
    finish_source(&crate::case::parts::in_hand(conn), source).unwrap();

    // The address book first, by name (case-blind), then the others.
    let people = contacts(conn).unwrap();
    assert_eq!(
        people
            .iter()
            .map(|c| c.identifier.as_str())
            .collect::<Vec<_>>(),
        ["a@s.whatsapp.net", "c@s.whatsapp.net", "b@s.whatsapp.net"]
    );
    assert!(people[0].address_book && !people[2].address_book);

    // Newest first; the lacking one has no file but its miniature is found.
    let page = media(conn, id, Presence::All, "", 100).unwrap();
    assert_eq!(page.total, 2);
    assert_eq!(page.rows[0].path, "Media/gone.jpg");
    assert!(page.rows[0].file.is_none());
    assert_eq!(
        page.rows[1].file.as_ref().unwrap().path,
        "/G/Message/Media/x.jpg"
    );
    assert_eq!(
        media(conn, id, Presence::Present, "", 100).unwrap().total,
        1
    );
    assert_eq!(
        media(conn, id, Presence::Absent, "", 100).unwrap().rows[0].path,
        "Media/gone.jpg"
    );
    assert_eq!(
        media(conn, id, Presence::All, "GONE", 100).unwrap().total,
        1
    );
    assert_eq!(media(conn, id, Presence::All, "", 1).unwrap().rows.len(), 1);
    let thumbs = super::messages(conn, chats["g1"], 0, 10).unwrap();
    let lacking = thumbs.iter().find(|m| m.row_id == 2).unwrap();
    assert!(lacking.file.is_none());
    assert_eq!(
        lacking.thumb.as_ref().unwrap().path,
        "/G/Message/Media/y.thumb"
    );

    let summary = summaries(conn).unwrap();
    assert_eq!(summary.len(), 1);
    let s = &summary[0];
    assert_eq!((s.chats, s.statuses, s.messages, s.contacts), (1, 1, 4, 3));
    assert_eq!(
        (s.files_present, s.files_absent, s.media_without_file),
        (1, 1, 1)
    );
    // The store, then the address book beside it.
    assert_eq!(
        s.databases
            .iter()
            .map(|d| d.path.as_str())
            .collect::<Vec<_>>(),
        ["/G/ChatStorage.sqlite", "/G/ContactsV2.sqlite"]
    );
}

/// The account's page: what the store says of its owner, the picture found in
/// the volume, the databases with their dates, the messages counted; and the
/// files of the application by category, a path listed twice only once.
#[test]
fn an_account_page_and_the_files_of_its_application() {
    let (_dir, case, source) = case_with_source();
    let conn = case.connection();
    for (path, modified) in [
        ("/U/Library/Group Containers/group.net.whatsapp.WhatsApp.shared/ChatStorage.sqlite", Some("2026-02-27 23:31:00")),
        ("/U/Library/Group Containers/group.net.whatsapp.WhatsApp.shared/ChatStorage.sqlite-wal", None),
        ("/U/Library/Group Containers/group.net.whatsapp.WhatsApp.shared/ContactsV2.sqlite", Some("2026-02-20 10:00:00")),
        ("/U/Library/Group Containers/group.net.whatsapp.WhatsApp.shared/LocalKeyValue.sqlite", None),
        ("/U/Library/Group Containers/group.net.whatsapp.WhatsApp.shared/Message/Media/Profile/33600000009-1234.thumb", None),
        ("/U/Library/Group Containers/group.net.whatsapp.WhatsApp.shared/Message/Media/Profile/33600000009-1234.jpg", None),
        ("/U/Library/Group Containers/group.net.whatsapp.WhatsApp.shared/Message/Media/ada/a.jpg", None),
        ("/U/Library/Group Containers/group.net.whatsapp.WhatsApp.shared/Message/Media/ada/a.thumb", None),
        ("/Applications/WhatsApp.app/Contents/Info.plist", None),
        ("/U/Library/Preferences/net.whatsapp.WhatsApp.plist", None),
        ("/U/Library/Containers/net.whatsapp.WhatsApp.ServiceExtension/Data/tmp/documents/1.jpeg", None),
        ("/U/Library/Logs/WhatsApp/session.txt", None),
        ("/U/Library/Group Containers/group.net.whatsapp.WhatsApp.shared/notes.txt", None),
        ("/elsewhere/file.txt", None),
        ("/U/Library/Group Containers/group.net.whatsapp.WhatsApp.shared/Message/Media/ada/a.jpg/:rsrc", None),
    ] {
        conn.execute(
            "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir, size_bytes, modified_s, time_basis)
             VALUES (?1, ?2, 'n', ?3, 0, 7, ?4, 'utc')",
            params![source, format!("a:{path}"), path, modified],
        )
        .unwrap();
    }
    // The same path reached twice.
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir, size_bytes)
         VALUES (?1, 'b:dup', 'n', '/U/Library/Group Containers/group.net.whatsapp.WhatsApp.shared/LocalKeyValue.sqlite', 0, 7)",
        [source],
    )
    .unwrap();
    let store: i64 = conn
        .query_row("SELECT id FROM file_ref WHERE path = '/U/Library/Group Containers/group.net.whatsapp.WhatsApp.shared/ChatStorage.sqlite'", [], |r| r.get(0))
        .unwrap();
    let account = Account {
        app: "whatsapp",
        id: Some("33600000009@s.whatsapp.net".into()),
        facts: vec![
            Fact {
                key: "jid".into(),
                value: "33600000009@s.whatsapp.net".into(),
            },
            Fact {
                key: "lid".into(),
                value: "36000000099999@lid".into(),
            },
            Fact {
                key: "profilePicture".into(),
                value: "Media/Profile/33600000009-1234".into(),
            },
        ],
        ..Default::default()
    };
    let id = add_account(
        conn,
        source,
        &account,
        store,
        "/U/Library/Group Containers/group.net.whatsapp.WhatsApp.shared/Message",
    )
    .unwrap();
    let mut group = chat("g1");
    group.members = vec![Member {
        id: "36000000099999@lid".into(),
        name: None,
        admin: true,
        active: true,
    }];
    let mut direct = chat("d1");
    direct.kind = ChatKind::Direct;
    direct.archived = true;
    let chats = add_chats(conn, id, &[group, direct]).unwrap();
    add_contacts(
        conn,
        id,
        &[
            contact("a@s.whatsapp.net", Some("Ada")),
            contact("b@s.whatsapp.net", None),
        ],
    )
    .unwrap();
    let mut early = message("g1", 1, "tôt", None);
    early.from_me = true;
    early.sent = Some("2025-01-01 10:00:00".into());
    let mut late = message("d1", 2, "tard", None);
    late.from_me = false;
    late.sent = Some("2026-02-27 23:30:00".into());
    add_messages(conn, &chats, &[early, late]).unwrap();
    finish_source(&crate::case::parts::in_hand(conn), source).unwrap();

    let info = account_info(conn, id).unwrap().unwrap();
    assert_eq!(
        info.identifier.as_deref(),
        Some("33600000009@s.whatsapp.net")
    );
    assert_eq!(info.facts.len(), 3);
    // The owner's picture is the .jpg, not the miniature beside it.
    assert_eq!(info.picture.unwrap().path, "/U/Library/Group Containers/group.net.whatsapp.WhatsApp.shared/Message/Media/Profile/33600000009-1234.jpg");
    assert_eq!(
        info.databases
            .iter()
            .map(|d| d.file.path.as_str())
            .collect::<Vec<_>>(),
        [
            "/U/Library/Group Containers/group.net.whatsapp.WhatsApp.shared/ChatStorage.sqlite",
            "/U/Library/Group Containers/group.net.whatsapp.WhatsApp.shared/ContactsV2.sqlite"
        ]
    );
    assert_eq!(
        info.databases[0].modified.as_deref(),
        Some("2026-02-27 23:31:00")
    );
    let st = &info.stats;
    assert_eq!((st.messages, st.sent, st.received), (2, 1, 1));
    assert_eq!(st.first_message.as_deref(), Some("2025-01-01 10:00:00"));
    assert_eq!(st.last_message.as_deref(), Some("2026-02-27 23:30:00"));
    assert_eq!(
        (st.direct, st.groups, st.other_chats, st.archived),
        (1, 1, 0, 1)
    );
    // The group's administrator is known by the owner's second identifier.
    assert_eq!((st.admin_of, st.address_book), (1, 1));
    assert!(account_info(conn, id + 100).unwrap().is_none());

    let all = app_files(conn, "whatsapp", None, "", 1000).unwrap();
    // Databases first, the resource fork and the unrelated file left out, the
    // path reached twice listed once.
    assert_eq!(all.rows.first().unwrap().category, "database");
    assert_eq!(
        all.counts,
        [
            ("database", 4),
            ("preferences", 1),
            ("log", 1),
            ("notification", 1),
            ("media", 2),
            ("thumbnail", 2),
            ("application", 1),
            ("other", 1),
        ]
    );
    assert_eq!(all.total, 13);
    let only = app_files(conn, "whatsapp", Some("database"), "", 1000).unwrap();
    assert_eq!(only.total, 4);
    assert!(only.rows.iter().all(|r| r.category == "database"));
    assert_eq!(only.counts.len(), 8);
    let searched = app_files(conn, "whatsapp", None, "LOCALKEY", 1000).unwrap();
    assert_eq!(searched.total, 1);
    assert_eq!(
        app_files(conn, "whatsapp", None, "", 3).unwrap().rows.len(),
        3
    );
    assert_eq!(app_files(conn, "signal", None, "", 10).unwrap().total, 0);
}

/// A tag on a message holds what holds the message across runs (the account's
/// store file and the message's row in it), never its id: a second run writes
/// it again under a new one and the mark is still on it; a message of another
/// copy of the database, or another row, is not marked; a reset takes the mark.
#[test]
fn a_tag_on_a_message_follows_it_through_a_rerun_and_goes_with_a_reset() {
    use crate::case::item_tags;
    let (_dir, case, source) = case_with_source();
    let conn = case.connection();
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir) VALUES
           (?1, 'a:1', 'ChatStorage.sqlite', '/G/ChatStorage.sqlite', 0)",
        [source],
    )
    .unwrap();
    let store: i64 = conn
        .query_row("SELECT id FROM file_ref", [], |r| r.get(0))
        .unwrap();
    let account = Account {
        app: "whatsapp",
        ..Default::default()
    };
    let write = || {
        replace_source(conn, source).unwrap();
        let id = add_account(conn, source, &account, store, "/G/Message").unwrap();
        let chats = add_chats(conn, id, &[chat("g1")]).unwrap();
        add_messages(
            conn,
            &chats,
            &[message("g1", 1, "un", None), message("g1", 2, "deux", None)],
        )
        .unwrap();
        finish_source(&crate::case::parts::in_hand(conn), source).unwrap();
        chats["g1"]
    };
    let ids_of = |chat: i64| -> Vec<(i64, i64)> {
        super::messages(conn, chat, 0, 10)
            .unwrap()
            .into_iter()
            .map(|m| (m.row_id, m.id))
            .collect()
    };
    let tag = crate::case::tags::resolve_tag(conn, "Important", None).unwrap();

    let first = write();
    let (row_two, id_two) = ids_of(first)[1];
    assert_eq!(row_two, 2);
    item_tags::tag_messenger_message(conn, id_two, tag).unwrap();
    assert_eq!(
        item_tags::messenger_tags_of(conn, &[id_two]).unwrap()[&id_two][0].name,
        "Important"
    );
    let listed = item_tags::list_messenger_messages_by_tag(conn, tag).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(
        (
            listed[0].id,
            listed[0].chat_name.as_str(),
            listed[0].text.as_deref()
        ),
        (id_two, "Les amis", Some("deux"))
    );
    // Tagging twice is one mark.
    item_tags::tag_messenger_messages(conn, &[id_two], tag).unwrap();
    assert_eq!(
        item_tags::list_messenger_messages_by_tag(conn, tag)
            .unwrap()
            .len(),
        1
    );

    // Another run: the messages have new ids, the same rows -- and the mark.
    let second = write();
    let again = ids_of(second);
    // (An id may be taken again: the mark is the row's, never the id's.)
    let tags = item_tags::messenger_tags_of(conn, &[again[0].1, again[1].1]).unwrap();
    assert!(!tags.contains_key(&again[0].1));
    assert_eq!(tags[&again[1].1][0].name, "Important");
    let listed = item_tags::list_messenger_messages_by_tag(conn, tag).unwrap();
    assert_eq!((listed.len(), listed[0].id), (1, again[1].1));

    item_tags::untag_messenger_messages(conn, &[again[1].1], tag).unwrap();
    assert!(item_tags::list_messenger_messages_by_tag(conn, tag)
        .unwrap()
        .is_empty());
    item_tags::tag_messenger_message(conn, again[0].1, tag).unwrap();
    crate::case::reset::purge(&crate::case::parts::in_hand(conn), &[source]).unwrap();
    assert_eq!(count(conn, "SELECT COUNT(*) FROM messenger_tag"), 0);
}

/// A message's place in its conversation is the one `messages` lists it in --
/// the ones with no date last.
#[test]
fn a_message_position_is_its_place_in_the_conversation() {
    let (_dir, case, source) = case_with_source();
    let conn = case.connection();
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir) VALUES
           (?1, 'a:1', 'ChatStorage.sqlite', '/G/ChatStorage.sqlite', 0)",
        [source],
    )
    .unwrap();
    let account = Account {
        app: "whatsapp",
        ..Default::default()
    };
    let id = add_account(conn, source, &account, 1, "/G/Message").unwrap();
    let chats = add_chats(conn, id, &[chat("g1")]).unwrap();
    let mut late = message("g1", 1, "tard", None);
    late.sent = Some("2026-05-09 08:00:00".into());
    let mut early = message("g1", 2, "tôt", None);
    early.sent = Some("2026-05-09 07:00:00".into());
    let mut same = message("g1", 3, "même heure", None);
    same.sent = Some("2026-05-09 07:00:00".into());
    let mut undated = message("g1", 4, "sans date", None);
    undated.sent = None;
    add_messages(conn, &chats, &[late, early, same, undated]).unwrap();
    let listed = super::messages(conn, chats["g1"], 0, 10).unwrap();
    assert_eq!(listed.len(), 4);
    for (place, m) in listed.iter().enumerate() {
        assert_eq!(
            message_position(conn, m.id).unwrap(),
            Some((chats["g1"], place as i64)),
            "{:?}",
            m.body
        );
        let (chat, row) = message_by_id(conn, m.id).unwrap().unwrap();
        assert_eq!((chat, row.id), (chats["g1"], m.id));
    }
    assert_eq!(message_position(conn, -1).unwrap(), None);
    assert!(message_by_id(conn, -1).unwrap().is_none());
}

/// The same store read from two sources (a volume and its snapshot) is two
/// accounts: their conversations, contacts and files are never mixed, so none
/// shows up twice in a list.
#[test]
fn two_accounts_of_one_application_are_told_apart() {
    let (_dir, case, first) = case_with_source();
    let conn = case.connection();
    let host: i64 = conn
        .query_row("SELECT host_id FROM source WHERE id = ?1", [first], |r| {
            r.get(0)
        })
        .unwrap();
    let second = add_source(
        conn,
        &NewSource {
            host_id: host,
            display_name: "snapshot",
            backend_kind: "local_file",
            origin_path: Some("/tmp/snapshot.dd"),
            ..Default::default()
        },
    )
    .unwrap();
    let account = Account {
        app: "whatsapp",
        id: None,
        name: None,
        ..Default::default()
    };
    for source in [first, second] {
        conn.execute(
            "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir) VALUES (?1, 'a:1', 'ChatStorage.sqlite', '/G/ChatStorage.sqlite', 0)",
            [source],
        )
        .unwrap();
        let store: i64 = conn
            .query_row(
                "SELECT id FROM file_ref WHERE source_id = ?1",
                [source],
                |r| r.get(0),
            )
            .unwrap();
        let id = add_account(conn, source, &account, store, "/G/Message").unwrap();
        let chats = add_chats(conn, id, &[chat("g1")]).unwrap();
        add_contacts(conn, id, &[contact("a@s.whatsapp.net", Some("Ada"))]).unwrap();
        add_messages(conn, &chats, &[message("g1", 1, "un", Some("Media/x.jpg"))]).unwrap();
        finish_source(&crate::case::parts::in_hand(conn), source).unwrap();
    }
    let listed = super::chats(conn).unwrap();
    assert_eq!(listed.len(), 2);
    assert_ne!(listed[0].account_id, listed[1].account_id);
    let mut names: Vec<&str> = listed.iter().map(|c| c.source_name.as_str()).collect();
    names.sort();
    assert_eq!(names, ["disk.dd", "snapshot"]);
    let summary = summaries(conn).unwrap();
    assert_eq!(summary.len(), 2);
    for s in &summary {
        assert_eq!((s.chats, s.contacts, s.files_absent), (1, 1, 1));
        assert_eq!(
            media(conn, s.account_id, Presence::All, "", 10)
                .unwrap()
                .total,
            1
        );
    }
    assert_eq!(contacts(conn).unwrap().len(), 2);
    assert_ne!(
        contacts(conn).unwrap()[0].account_id,
        contacts(conn).unwrap()[1].account_id
    );
    // Each account's contact is in that account's group (as a member), only.
    for c in contacts(conn).unwrap() {
        let chats = contact_chats(conn, c.id).unwrap();
        assert_eq!(chats.len(), 1);
        let chat = listed.iter().find(|l| l.id == chats[0]).unwrap();
        assert_eq!(chat.account_id, c.account_id);
    }
    assert!(contact_chats(conn, -1).unwrap().is_empty());
}

/// A case of the previous version (no contacts, no miniature column) is
/// brought up to date when it opens, keeping its rows.
#[test]
fn a_case_without_contacts_is_upgraded_when_opened() {
    let (dir, case, source) = case_with_source();
    let conn = case.connection();
    let account = Account {
        app: "whatsapp",
        id: None,
        name: None,
        ..Default::default()
    };
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir) VALUES
           (?1, 'a:1', 'ChatStorage.sqlite', '/G/ChatStorage.sqlite', 0)",
        [source],
    )
    .unwrap();
    let id = add_account(conn, source, &account, 1, "/G/Message").unwrap();
    let chats = add_chats(conn, id, &[chat("g1")]).unwrap();
    add_messages(conn, &chats, &[message("g1", 1, "un", None)]).unwrap();
    // v43: no contact table, no miniature column.
    conn.execute_batch(
        "PRAGMA foreign_keys = OFF;
         DROP TABLE messenger_contact;
         ALTER TABLE messenger_message RENAME TO messenger_message_new;
         CREATE TABLE messenger_message AS
           SELECT id, chat_id, row_id, message_id, from_me, sender, sender_name, sent, kind, body,
                  status, starred, event, att_path, att_thumb, att_url, att_title, att_size,
                  att_duration, att_latitude, att_longitude, att_contact, att_file_id, deleted_on
           FROM messenger_message_new;
         DROP TABLE messenger_message_new;
         PRAGMA foreign_keys = ON;",
    )
    .unwrap();
    let path = case.path().to_path_buf();
    conn.pragma_update(None, "user_version", 43).unwrap();
    case.close(true).unwrap();

    let reopened = Case::open(&path).unwrap();
    let conn = reopened.connection();
    assert_eq!(
        count(conn, "SELECT user_version FROM pragma_user_version"),
        crate::case::schema::SCHEMA_VERSION
    );
    assert_eq!(count(conn, "SELECT COUNT(*) FROM messenger_message"), 1);
    assert_eq!(count(conn, "SELECT COUNT(*) FROM messenger_contact"), 0);
    assert_eq!(
        count(
            conn,
            "SELECT COUNT(*) FROM pragma_table_info('messenger_message') WHERE name = 'att_thumb_file_id'"
        ),
        1
    );
    drop(dir);
}

/// A real WhatsApp container (`FORENSICS_WHATSAPP_DIR`, as for the reader's own
/// probe) written to a case and read back: counts and timings.
#[test]
#[ignore]
fn real_whatsapp_store_in_a_case() {
    use std::sync::Arc;
    let Ok(dir) = std::env::var("FORENSICS_WHATSAPP_DIR") else {
        return;
    };
    let open = |name: &str| {
        let main = std::fs::read(format!("{dir}/{name}")).ok()?;
        let wal = std::fs::read(format!("{dir}/{name}-wal")).ok().map(|w| {
            Arc::new(crate::datasource::memory::BytesSource::new(w))
                as Arc<dyn crate::datasource::DataSource>
        });
        crate::sqlite::Database::open(
            Arc::new(crate::datasource::memory::BytesSource::new(main)),
            wal,
        )
        .ok()
    };
    let store = crate::messenger::whatsapp::read(
        &open("ChatStorage.sqlite").unwrap(),
        open("ContactsV2.sqlite").as_ref(),
        open("CallHistory.sqlite").as_ref(),
    );
    let (_dir, case, source) = case_with_source();
    let conn = case.connection();
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir) VALUES
           (?1, 'a:1', 'ChatStorage.sqlite', '/G/ChatStorage.sqlite', 0)",
        [source],
    )
    .unwrap();
    let t = std::time::Instant::now();
    let id = add_account(conn, source, &store.account, 1, "/G/Message").unwrap();
    let chats = add_chats(conn, id, &store.chats).unwrap();
    add_contacts(conn, id, &store.contacts).unwrap();
    let mut written = 0;
    for part in store.messages.chunks(10_000) {
        written += add_messages(conn, &chats, part).unwrap();
    }
    finish_source(&crate::case::parts::in_hand(conn), source).unwrap();
    eprintln!("{written} messages written in {:?}", t.elapsed());
    let t = std::time::Instant::now();
    let listed = super::chats(conn).unwrap();
    eprintln!("{} chats listed in {:?}", listed.len(), t.elapsed());
    let biggest = listed.iter().max_by_key(|c| c.messages).unwrap();
    let t = std::time::Instant::now();
    let page = super::messages(conn, biggest.id, biggest.messages - 300, 300).unwrap();
    eprintln!(
        "chat {:?}: {} messages, a page of {} in {:?}",
        biggest.name,
        biggest.messages,
        page.len(),
        t.elapsed()
    );
    let total: i64 = listed.iter().map(|c| c.messages).sum();
    assert_eq!(total as usize, written);
    let people = contacts(conn).unwrap();
    let book = people.iter().filter(|c| c.address_book).count();
    eprintln!(
        "{} contacts ({} in the address book, {} with a push name, {} met only)",
        people.len(),
        book,
        people.iter().filter(|c| c.push_name.is_some()).count(),
        people.len() - book
    );
    for c in people.iter().take(3) {
        eprintln!(
            "  {:?} {:?} {:?} in {} chats",
            c.name, c.phone, c.lid, c.chats
        );
    }
    let s = &summaries(conn).unwrap()[0];
    eprintln!(
        "chats {} statuses {} messages {} contacts {} files present {} absent {} media without file {}",
        s.chats, s.statuses, s.messages, s.contacts, s.files_present, s.files_absent,
        s.media_without_file
    );
    let t = std::time::Instant::now();
    let page = media(conn, id, Presence::All, "", 1000).unwrap();
    eprintln!(
        "{} files named, {} listed in {:?}",
        page.total,
        page.rows.len(),
        t.elapsed()
    );
    // A status is not a conversation: none of its names is in both lists.
    let statuses: Vec<_> = listed.iter().filter(|c| c.kind == "status").collect();
    eprintln!(
        "{} statuses; first: {:?}",
        statuses.len(),
        statuses.first().map(|c| &c.name)
    );
}

/// A copy of a real case that holds messengers (`FORENSICS_MESSENGER_CASE`:
/// never the original, it is opened for writing): what the tree and the
/// lists would show.
#[test]
#[ignore]
fn real_case_summaries() {
    let Ok(path) = std::env::var("FORENSICS_MESSENGER_CASE") else {
        return;
    };
    let case = Case::open(std::path::Path::new(&path)).unwrap();
    let conn = case.connection();
    for s in summaries(conn).unwrap() {
        eprintln!(
            "account {} {} [{}]: chats {} statuses {} messages {} contacts {} files present {} absent {} without file {}\n  store {}",
            s.account_id,
            s.app,
            s.source_name,
            s.chats,
            s.statuses,
            s.messages,
            s.contacts,
            s.files_present,
            s.files_absent,
            s.media_without_file,
            s.databases.first().map_or("", |d| d.path.as_str())
        );
        let t = std::time::Instant::now();
        let page = media(conn, s.account_id, Presence::Present, "", 1000).unwrap();
        eprintln!("  {} present files listed in {:?}", page.total, t.elapsed());
    }
    let louvre = conn
        .query_row(
            "SELECT m.id, m.kind, m.att_path, m.att_thumb, m.att_latitude FROM messenger_message m
             WHERE m.body LIKE '%côté du Louvre%' AND m.deleted_on IS NULL LIMIT 1",
            [],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<f64>>(4)?,
                ))
            },
        )
        .ok();
    eprintln!("the Louvre message: {louvre:?}");
}

/// A message whose attachment the application keeps encrypted holds its key: it
/// is published for the container reader, found with the file of the volume it
/// names, and the message then points at the plain file listed under it.
#[test]
fn an_encrypted_attachment_is_keyed_published_and_linked_to_its_plain_file() {
    let _keys = crate::crypto::attachment_keys::test_lock();
    use base64::Engine;
    let (_dir, case, source) = case_with_source();
    let conn = case.connection();
    let name = "ab".repeat(32);
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir) VALUES
           (?1, 'a:1', ?2, ?3, 0)",
        rusqlite::params![source, name, format!("/S/attachments.noindex/ab/{name}")],
    )
    .unwrap();
    let encrypted: i64 = conn.last_insert_rowid();
    let key = base64::engine::general_purpose::STANDARD.encode([9u8; 64]);
    let mut keyed = message("c1", 1, "photo", Some(&format!("ab/{name}")));
    keyed.attachment = Some(Attachment {
        path: Some(format!("ab/{name}")),
        size: Some(1234),
        title: Some("photo.jpg".into()),
        key: Some(key),
        ..Default::default()
    });
    let account = Account {
        app: "signal",
        ..Default::default()
    };
    replace_source(conn, source).unwrap();
    let id = add_account(conn, source, &account, 1, "/S/attachments.noindex").unwrap();
    let chats = add_chats(conn, id, &[chat("c1")]).unwrap();
    add_messages(
        conn,
        &chats,
        &[keyed, message("c1", 2, "no key", Some("ab/other"))],
    )
    .unwrap();
    finish_source(&crate::case::parts::in_hand(conn), source).unwrap();

    let files = encrypted_attachments(conn, source).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(
        (files[0].file_id, files[0].name.as_str()),
        (encrypted, name.as_str())
    );
    assert_eq!(
        (files[0].entry.size, files[0].entry.title.as_deref()),
        (1234, Some("photo.jpg"))
    );

    publish_attachment_keys(conn);
    let entry = crate::crypto::attachment_keys::get(&name).expect("published");
    assert_eq!(entry.key, vec![9u8; 64]);
    crate::crypto::attachment_keys::clear();

    // The treatment lists the plain file under the encrypted one, then links it.
    link_plain_attachments(conn, source).unwrap();
    let before = count(
        conn,
        &format!("SELECT COUNT(*) FROM messenger_message WHERE att_file_id = {encrypted}"),
    );
    assert_eq!(before, 1, "nothing to link to yet");
    conn.execute(
        "INSERT INTO file_ref (source_id, parent_file_id, address, name_kept, path, is_dir)
         VALUES (?1, ?2, 'a:1!emb:0', 'photo.jpg', ?3, 0)",
        rusqlite::params![
            source,
            encrypted,
            format!("/S/attachments.noindex/ab/{name}/photo.jpg")
        ],
    )
    .unwrap();
    let plain = conn.last_insert_rowid();
    link_plain_attachments(conn, source).unwrap();
    assert_eq!(
        count(
            conn,
            &format!("SELECT COUNT(*) FROM messenger_message WHERE att_file_id = {plain}")
        ),
        1
    );
    // Once linked it is still found, by its encrypted file.
    assert_eq!(
        encrypted_attachments(conn, source).unwrap()[0].file_id,
        encrypted
    );
    // A second run of the link changes nothing.
    link_plain_attachments(conn, source).unwrap();
    assert_eq!(
        count(
            conn,
            &format!("SELECT COUNT(*) FROM messenger_message WHERE att_file_id = {plain}")
        ),
        1
    );
}

/// A reply's quote and the reactions to a message are kept with it and given back.
#[test]
fn a_quote_and_reactions_are_kept_with_their_message() {
    let (_dir, case, source) = case_with_source();
    let conn = case.connection();
    let account = Account {
        app: "signal",
        ..Default::default()
    };
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir) VALUES (?1, 'a:1', 'db', '/S/db', 0)",
        [source],
    )
    .unwrap();
    let file = conn.last_insert_rowid();
    replace_source(conn, source).unwrap();
    let id = add_account(conn, source, &account, file, "/S").unwrap();
    let chats = add_chats(conn, id, &[chat("c1")]).unwrap();
    let mut m = message("c1", 1, "oui", None);
    m.quote = Some("Ada: tu viens ?".into());
    m.reactions = Some("👍 Ada, Bob; ❤️ Eve".into());
    m.forwarded = Some(5);
    add_messages(conn, &chats, &[m, message("c1", 2, "plain", None)]).unwrap();
    finish_source(&crate::case::parts::in_hand(conn), source).unwrap();
    let chat_id: i64 = conn
        .query_row("SELECT id FROM messenger_chat", [], |r| r.get(0))
        .unwrap();
    let rows = messages(conn, chat_id, 0, 10).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].quote.as_deref(), Some("Ada: tu viens ?"));
    assert_eq!(rows[0].reactions.as_deref(), Some("👍 Ada, Bob; ❤️ Eve"));
    assert_eq!((rows[0].forwarded, rows[1].forwarded), (Some(5), None));
    assert_eq!(
        (rows[1].quote.clone(), rows[1].reactions.clone()),
        (None, None)
    );
}

#[test]
fn the_calls_of_an_account_are_listed_newest_first_and_counted() {
    let (_dir, case, source) = case_with_source();
    let conn = case.connection();
    let account = Account {
        app: "whatsapp",
        ..Default::default()
    };
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir)
         VALUES (?1, 'a:1', 'ChatStorage.sqlite', '/G/ChatStorage.sqlite', 0)",
        [source],
    )
    .unwrap();
    let id = add_account(conn, source, &account, 1, "/G/Message").unwrap();
    let chats = add_chats(conn, id, &[chat("g1")]).unwrap();
    let call = |row: i64, sent: &str, text: &str| Message {
        kind: MessageKind::Call,
        sent: Some(sent.into()),
        ..message("g1", row, text, None)
    };
    add_messages(
        conn,
        &chats,
        &[
            message("g1", 1, "bonjour", None),
            call(2, "2026-05-09 06:00:00", "call: voice, outgoing, 24 s"),
            call(3, "2026-05-10 06:00:00", "call: video, incoming, missed"),
        ],
    )
    .unwrap();
    finish_source(&crate::case::parts::in_hand(conn), source).unwrap();

    let page = calls(conn, id, "", 10).unwrap();
    assert_eq!(page.total, 2);
    let texts: Vec<_> = page
        .rows
        .iter()
        .map(|c| c.text.as_deref().unwrap())
        .collect();
    assert_eq!(
        texts,
        [
            "call: video, incoming, missed",
            "call: voice, outgoing, 24 s"
        ]
    );
    assert_eq!(page.rows[0].chat_name.as_deref(), Some("Les amis"));
    // A search narrows them; the page is cut at the limit, the total is not.
    assert_eq!(calls(conn, id, "MISSED", 10).unwrap().rows.len(), 1);
    assert_eq!(calls(conn, id, "", 1).unwrap().rows.len(), 1);
    assert_eq!(calls(conn, id, "", 1).unwrap().total, 2);
    assert_eq!(calls(conn, id + 1, "", 10).unwrap().total, 0);
    assert_eq!(summaries(conn).unwrap()[0].calls, 2);
}

#[test]
fn a_skype_file_is_the_one_of_the_volume_with_its_name_and_size() {
    let (_dir, case, source) = case_with_source();
    let conn = case.connection();
    for (address, name, path, size) in [
        (
            "a:1",
            "Rendezvous.JPG",
            "/U/zoe/Documents/photos.zip/rendezvous.jpg",
            390_000,
        ),
        ("a:2", "dup.pdf", "/U/zoe/a/dup.pdf", 9),
        ("a:3", "dup.pdf", "/U/zoe/b/dup.pdf", 9),
        ("a:4", "one.txt", "/U/zoe/one.txt", 5),
    ] {
        conn.execute(
            "INSERT INTO file_ref (source_id, address, name_kept, path, size_bytes, is_dir)
             VALUES (?1, ?2, ?3, ?4, ?5, 0)",
            rusqlite::params![source, address, name, path, size],
        )
        .unwrap();
    }
    let named = |row: i64, title: &str, size: u64| {
        let mut m = message("c1", row, "x", None);
        m.attachment = Some(Attachment {
            title: Some(title.into()),
            size: Some(size),
            ..Default::default()
        });
        m
    };
    let account = Account {
        app: "skype",
        ..Default::default()
    };
    replace_source(conn, source).unwrap();
    let id = add_account(conn, source, &account, 1, "/S").unwrap();
    let chats = add_chats(conn, id, &[chat("c1")]).unwrap();
    add_messages(
        conn,
        &chats,
        &[
            named(1, "rendezvous.jpg", 390_000),
            named(2, "dup.pdf", 9),
            named(3, "one.txt", 6),
            named(4, "absent.bin", 1),
        ],
    )
    .unwrap();
    finish_source(&crate::case::parts::in_hand(conn), source).unwrap();
    let file_of = |row: i64| -> Option<String> {
        conn.query_row(
            "SELECT f.address FROM messenger_message m LEFT JOIN file_ref f ON f.id = m.att_file_id
             WHERE m.row_id = ?1",
            [row],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert_eq!(
        file_of(1).as_deref(),
        Some("a:1"),
        "name without case, same size"
    );
    assert_eq!(file_of(2), None, "two files could be it");
    assert_eq!(file_of(3), None, "another size");
    assert_eq!(file_of(4), None, "no such file");
}

/// A picture is kept as a miniature, found again by its owner, linked to its
/// file when the volume has it, and flagged on the chat or the person it
/// belongs to (a person's chat takes the picture of the contact of the same key).
#[test]
fn profile_pictures_are_flagged_found_and_linked_to_their_file() {
    let (_dir, case, source) = case_with_source();
    let conn = case.connection();
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir, size_bytes)
         VALUES (?1, 'a:1', 'ada.jpg', '/G/Media/Profile/ada.jpg', 0, 5)",
        [source],
    )
    .unwrap();
    let account = Account {
        app: "whatsapp",
        id: Some("me".into()),
        ..Default::default()
    };
    let id = add_account(conn, source, &account, 1, "/G").unwrap();
    let mut private = chat("ada");
    private.kind = ChatKind::Direct;
    add_chats(conn, id, &[private, chat("club"), chat("bare")]).unwrap();
    let person = |key: &str| Contact {
        id: key.into(),
        ..Default::default()
    };
    add_contacts(conn, id, &[person("ada"), person("bob")]).unwrap();
    let picture = |owner, key: &str, path: Option<&str>, jpeg: Option<&[u8]>| StoredPicture {
        owner,
        key: key.into(),
        path: path.map(String::from),
        jpeg: jpeg.map(<[u8]>::to_vec),
    };
    add_pictures(
        conn,
        id,
        &[
            picture(
                PictureOwner::Contact,
                "ada",
                Some("Media/Profile/ada.jpg"),
                Some(b"A"),
            ),
            picture(PictureOwner::Chat, "club", None, Some(b"C")),
            // Named by the store, absent from the volume: no miniature.
            picture(
                PictureOwner::Contact,
                "bob",
                Some("Media/Profile/bob.jpg"),
                None,
            ),
            picture(PictureOwner::Account, "", None, Some(b"M")),
        ],
    )
    .unwrap();
    finish_source(&crate::case::parts::in_hand(conn), source).unwrap();

    let flagged: Vec<(String, bool)> = super::chats(conn)
        .unwrap()
        .into_iter()
        .map(|c| (c.key, c.picture))
        .collect();
    let flag = |key: &str| flagged.iter().find(|(k, _)| k == key).unwrap().1;
    assert!(flag("ada") && flag("club") && !flag("bare"));
    let people: Vec<(String, bool)> = super::contacts(conn)
        .unwrap()
        .into_iter()
        .map(|c| (c.identifier, c.picture))
        .collect();
    assert_eq!(
        people,
        [("ada".to_string(), true), ("bob".to_string(), false)]
    );

    let found = pictures_of(
        conn,
        &[
            (id, "contact".into(), "ada".into()),
            (id, "contact".into(), "bob".into()),
            (id, "account".into(), String::new()),
        ],
    )
    .unwrap();
    let keys: Vec<(&str, &[u8])> = found
        .iter()
        .map(|f| (f.2.as_str(), f.3.as_slice()))
        .collect();
    assert_eq!(keys, [("ada", b"A".as_slice()), ("", b"M".as_slice())]);

    // The picture whose file the volume holds is linked to it.
    let linked: Vec<(String, Option<i64>)> = conn
        .prepare("SELECT key, file_id FROM messenger_picture WHERE path IS NOT NULL ORDER BY key")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(linked.len(), 2);
    assert!(linked[0].1.is_some(), "ada's file is in the volume");
    assert!(linked[1].1.is_none(), "bob's is not");

    // A second run of the same store replaces, never doubles.
    add_pictures(
        conn,
        id,
        &[picture(PictureOwner::Contact, "ada", None, Some(b"B"))],
    )
    .unwrap();
    // ... and a later one with no miniature (the same owner under a second
    // row, its file gone) never erases the one already made.
    add_pictures(
        conn,
        id,
        &[picture(
            PictureOwner::Contact,
            "ada",
            Some("Other.jpg"),
            None,
        )],
    )
    .unwrap();
    let kept = pictures_of(conn, &[(id, "contact".into(), "ada".into())]).unwrap();
    assert_eq!(kept[0].3, b"B");
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM messenger_picture", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 4);

    // A new run of the source writes its pictures again, under its new
    // account: the old account's are gone, not piled up.
    replace_source(conn, source).unwrap();
    let left: i64 = conn
        .query_row("SELECT COUNT(*) FROM messenger_picture", [], |r| r.get(0))
        .unwrap();
    assert_eq!(left, 0);
}

#[test]
fn a_miniature_kept_in_the_store_comes_back_with_its_message() {
    let (_dir, case, source) = case_with_source();
    let conn = case.connection();
    let account = Account {
        app: "whatsapp",
        ..Default::default()
    };
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir) VALUES (?1, 'a:1', 'db', '/S/db', 0)",
        [source],
    )
    .unwrap();
    let file = conn.last_insert_rowid();
    replace_source(conn, source).unwrap();
    let id = add_account(conn, source, &account, file, "/S").unwrap();
    let chats = add_chats(conn, id, &[chat("c1")]).unwrap();
    let mut with = message("c1", 1, "https://example.org", None);
    with.attachment = Some(Attachment {
        url: Some("https://example.org".into()),
        thumbnail_data: Some(std::sync::Arc::from(vec![0xff, 0xd8, 0xff, 0xe0])),
        ..Default::default()
    });
    add_messages(conn, &chats, &[with, message("c1", 2, "plain", None)]).unwrap();
    finish_source(&crate::case::parts::in_hand(conn), source).unwrap();
    let chat_id: i64 = conn
        .query_row("SELECT id FROM messenger_chat", [], |r| r.get(0))
        .unwrap();
    let rows = messages(conn, chat_id, 0, 10).unwrap();
    assert_eq!(
        rows[0].thumb_data.as_deref(),
        Some(&[0xff, 0xd8, 0xff, 0xe0][..])
    );
    assert!(rows[1].thumb_data.is_none());
}

#[test]
fn an_attachment_named_by_an_absolute_path_is_linked_to_that_file() {
    let (_dir, case, source) = case_with_source();
    let conn = case.connection();
    let account = Account {
        app: "android_messages",
        ..Default::default()
    };
    for (address, path) in [("a:1", "/S/db"), ("a:2", "/T/app_parts/PART_1")] {
        conn.execute(
            "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir) VALUES (?1, ?2, 'f', ?3, 0)",
            rusqlite::params![source, address, path],
        )
        .unwrap();
    }
    let db: i64 = conn
        .query_row("SELECT id FROM file_ref WHERE address = 'a:1'", [], |r| {
            r.get(0)
        })
        .unwrap();
    replace_source(conn, source).unwrap();
    let id = add_account(conn, source, &account, db, "/S").unwrap();
    let chats = add_chats(conn, id, &[chat("c1")]).unwrap();
    add_messages(
        conn,
        &chats,
        &[
            message("c1", 1, "a", Some("/T/app_parts/PART_1")),
            message("c1", 2, "b", Some("cache/none")),
        ],
    )
    .unwrap();
    finish_source(&crate::case::parts::in_hand(conn), source).unwrap();
    let chat_id: i64 = conn
        .query_row("SELECT id FROM messenger_chat", [], |r| r.get(0))
        .unwrap();
    let rows = messages(conn, chat_id, 0, 10).unwrap();
    assert_eq!(
        rows[0].file.as_ref().map(|f| f.path.as_str()),
        Some("/T/app_parts/PART_1")
    );
    assert!(rows[1].file.is_none());
}

#[test]
fn a_kept_miniature_is_not_sent_for_a_message_whose_file_is_there() {
    let (_dir, case, source) = case_with_source();
    let conn = case.connection();
    let account = Account {
        app: "whatsapp",
        ..Default::default()
    };
    for (address, path) in [("a:1", "/S/db"), ("a:2", "/S/Media/IMG.jpg")] {
        conn.execute(
            "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir) VALUES (?1, ?2, 'f', ?3, 0)",
            rusqlite::params![source, address, path],
        )
        .unwrap();
    }
    let db: i64 = conn
        .query_row("SELECT id FROM file_ref WHERE address = 'a:1'", [], |r| {
            r.get(0)
        })
        .unwrap();
    replace_source(conn, source).unwrap();
    let id = add_account(conn, source, &account, db, "/S").unwrap();
    let chats = add_chats(conn, id, &[chat("c1")]).unwrap();
    let with_thumb = |row: i64, path: &str| {
        let mut m = message("c1", row, "x", Some(path));
        m.attachment.as_mut().unwrap().thumbnail_data =
            Some(std::sync::Arc::from(vec![0xff, 0xd8]));
        m
    };
    add_messages(
        conn,
        &chats,
        &[
            with_thumb(1, "Media/IMG.jpg"),
            with_thumb(2, "Media/gone.jpg"),
        ],
    )
    .unwrap();
    finish_source(&crate::case::parts::in_hand(conn), source).unwrap();
    let chat_id: i64 = conn
        .query_row("SELECT id FROM messenger_chat", [], |r| r.get(0))
        .unwrap();
    let rows = messages(conn, chat_id, 0, 10).unwrap();
    assert!(rows[0].file.is_some() && rows[0].thumb_data.is_none());
    assert!(rows[1].file.is_none() && rows[1].thumb_data.is_some());
    // The one a linked file makes useless is freed in the case itself.
    let kept: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM messenger_message WHERE att_thumb_data IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(kept, 1);
}

#[test]
fn a_rerun_frees_the_miniatures_of_the_messages_it_replaces() {
    let (_dir, case, source) = case_with_source();
    let conn = case.connection();
    let account = Account {
        app: "whatsapp",
        ..Default::default()
    };
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir) VALUES (?1, 'a:1', 'db', '/S/db', 0)",
        [source],
    )
    .unwrap();
    let file = conn.last_insert_rowid();
    let run = || {
        replace_source(conn, source).unwrap();
        let id = add_account(conn, source, &account, file, "/S").unwrap();
        let chats = add_chats(conn, id, &[chat("c1")]).unwrap();
        let mut m = message("c1", 1, "x", None);
        m.attachment = Some(Attachment {
            thumbnail_data: Some(std::sync::Arc::from(vec![0xffu8; 64])),
            ..Default::default()
        });
        add_messages(conn, &chats, &[m]).unwrap();
    };
    run();
    run();
    let kept: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM messenger_message WHERE att_thumb_data IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(kept, 1, "only the live message keeps its miniature");
}

#[test]
fn a_miniature_stays_when_its_file_is_only_a_deleted_entry() {
    let (_dir, case, source) = case_with_source();
    let conn = case.connection();
    let account = Account {
        app: "whatsapp",
        ..Default::default()
    };
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir) VALUES (?1, 'a:1', 'db', '/S/db', 0)",
        [source],
    )
    .unwrap();
    let db = conn.last_insert_rowid();
    // The picture's path names a deleted entry only (overwritten, emptied).
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir, is_deleted)
         VALUES (?1, 'a:2', 'IMG.jpg', '/S/Media/IMG.jpg', 0, 1)",
        [source],
    )
    .unwrap();
    replace_source(conn, source).unwrap();
    let id = add_account(conn, source, &account, db, "/S").unwrap();
    let chats = add_chats(conn, id, &[chat("c1")]).unwrap();
    let mut m = message("c1", 1, "x", Some("Media/IMG.jpg"));
    m.attachment.as_mut().unwrap().thumbnail_data = Some(std::sync::Arc::from(vec![0xff, 0xd8]));
    add_messages(conn, &chats, &[m]).unwrap();
    finish_source(&crate::case::parts::in_hand(conn), source).unwrap();
    let chat_id: i64 = conn
        .query_row("SELECT id FROM messenger_chat", [], |r| r.get(0))
        .unwrap();
    let rows = messages(conn, chat_id, 0, 10).unwrap();
    assert!(rows[0].file.is_some(), "linked to the deleted entry");
    assert!(
        rows[0].thumb_data.is_some(),
        "the kept miniature is still drawn"
    );
}

#[test]
fn the_figure_beside_a_contact_is_the_length_of_its_conversation_list() {
    let (_dir, case, source) = case_with_source();
    let conn = case.connection();
    let account = Account {
        app: "android_messages",
        ..Default::default()
    };
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir) VALUES (?1, 'a:1', 'db', '/S/db', 0)",
        [source],
    )
    .unwrap();
    let file = conn.last_insert_rowid();
    replace_source(conn, source).unwrap();
    let id = add_account(conn, source, &account, file, "/S").unwrap();
    // A direct conversation keyed by something of its own, its person only a
    // member; one keyed by the person's hidden identifier; a group.
    let direct = |key: &str, who: &str| {
        let mut c = chat(key);
        c.kind = ChatKind::Direct;
        c.members = vec![Member {
            id: who.into(),
            name: None,
            admin: false,
            active: true,
        }];
        c
    };
    let mut by_lid = chat("999@lid");
    by_lid.kind = ChatKind::Direct;
    by_lid.members = Vec::new();
    let mut group = chat("g1");
    group.members = vec![Member {
        id: "+33600000001".into(),
        name: None,
        admin: false,
        active: true,
    }];
    add_chats(
        conn,
        id,
        &[direct("conversation:1", "+33600000001"), by_lid, group],
    )
    .unwrap();
    let mut ada = contact("+33600000001", Some("Ada"));
    ada.lid = Some("999@lid".into());
    // The reader counted 1: the figure is the list's anyway.
    add_contacts(conn, id, &[ada, contact("+33600000002", None)]).unwrap();
    finish_source(&crate::case::parts::in_hand(conn), source).unwrap();
    for c in contacts(conn).unwrap() {
        let listed = contact_chats(conn, c.id).unwrap().len() as i64;
        assert_eq!(c.chats, listed, "{}", c.identifier);
    }
    let ada = contacts(conn)
        .unwrap()
        .into_iter()
        .find(|c| c.identifier == "+33600000001")
        .unwrap();
    assert_eq!(ada.chats, 3);
}

#[test]
fn a_rerun_forgets_what_the_content_index_held_of_the_replaced_messages() {
    let (_dir, case, source) = case_with_source();
    let conn = case.connection();
    let account = Account {
        app: "whatsapp",
        ..Default::default()
    };
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir) VALUES (?1, 'a:1', 'db', '/S/db', 0)",
        [source],
    )
    .unwrap();
    let file = conn.last_insert_rowid();
    replace_source(conn, source).unwrap();
    let id = add_account(conn, source, &account, file, "/S").unwrap();
    let chats = add_chats(conn, id, &[chat("c1")]).unwrap();
    add_messages(conn, &chats, &[message("c1", 1, "x", None)]).unwrap();
    // The index has covered this source's messages, and another kind's.
    conn.execute(
        "INSERT INTO fulltext_doc (source_id, kind, ref, title, created_on) VALUES (?1, 'messenger', '1', 'x', 'now')",
        [source],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO fulltext_doc (source_id, kind, ref, title, created_on) VALUES (?1, 'mail', '1', 'm', 'now')",
        [source],
    )
    .unwrap();
    for kind in ["messenger", "mail"] {
        conn.execute(
            "INSERT INTO fulltext_run (source_id, kind, through, indexed_on) VALUES (?1, ?2, 99, 'now')",
            rusqlite::params![source, kind],
        )
        .unwrap();
    }
    replace_source(conn, source).unwrap();
    assert_eq!(
        count(
            conn,
            "SELECT COUNT(*) FROM fulltext_doc WHERE kind = 'messenger'"
        ),
        0
    );
    assert_eq!(
        count(
            conn,
            "SELECT COUNT(*) FROM fulltext_run WHERE kind = 'messenger'"
        ),
        0
    );
    // The other kinds are not this run's.
    assert_eq!(
        count(
            conn,
            "SELECT COUNT(*) FROM fulltext_doc WHERE kind = 'mail'"
        ),
        1
    );
    assert_eq!(
        count(
            conn,
            "SELECT COUNT(*) FROM fulltext_run WHERE kind = 'mail'"
        ),
        1
    );
}

/// A Silent Phone attachment names its SCloud objects by their locators: each is keyed under its
/// locator, with no file of the message's own, so that an object found in any source of the case opens.
#[test]
fn silent_phone_objects_are_keyed_by_their_locators() {
    let (_dir, case, source) = case_with_source();
    let conn = case.connection();
    let hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let mut m = message("c1", 1, "", None);
    m.attachment = Some(Attachment {
        title: Some("cat.jpeg".into()),
        size: Some(64185),
        key: Some(format!("scloud:o:LOCMAIN={hex},0:LOCSEG0={hex}")),
        ..Default::default()
    });
    let account = Account {
        app: "silent_phone",
        ..Default::default()
    };
    conn.execute(
        "INSERT INTO file_ref (source_id, address, name_kept, path, is_dir) VALUES
           (?1, 'a:1', 'ChatMessages_cipher.db', '/G/Chat/ChatMessages_cipher.db', 0)",
        rusqlite::params![source],
    )
    .unwrap();
    replace_source(conn, source).unwrap();
    let id = add_account(conn, source, &account, 1, "/G").unwrap();
    let chats = add_chats(conn, id, &[chat("c1")]).unwrap();
    add_messages(conn, &chats, &[m]).unwrap();
    finish_source(&crate::case::parts::in_hand(conn), source).unwrap();
    let keyed = super::keyed_attachments(conn, None).unwrap();
    let by_name = |n: &str| keyed.iter().find(|k| k.name == n).unwrap();
    assert_eq!(keyed.len(), 2);
    assert_eq!(by_name("LOCSEG0").entry.title.as_deref(), Some("cat.jpeg"));
    assert_eq!(
        by_name("LOCMAIN").entry.title.as_deref(),
        Some("cat.jpeg (metadata and segments)")
    );
    assert_eq!(by_name("LOCSEG0").entry.key.len(), 34);
    assert_eq!(&by_name("LOCSEG0").entry.key[..2], b"SC");
    // Not a file of this source: nothing is listed under a file of its volume by the treatment.
    assert!(encrypted_attachments(conn, source).unwrap().is_empty());
}

/// Private Photo Vault's pictures are opened with the item key of their artefact row: each of the
/// row's files (picture, thumbnail) is keyed by its name; a row without a key, or a key that is not
/// 32 bytes, gives none.
#[test]
fn a_photo_vault_rows_item_key_opens_its_files_by_name() {
    use base64::Engine;
    let (_dir, case, source) = case_with_source();
    let item = |key: Option<Vec<u8>>, file: &str, thumb: Option<&str>| {
        let mut a = crate::case::windows_artifacts::NewArtifact {
            kind: "ios.photo_vault".into(),
            ..Default::default()
        };
        a.data.insert("vault_entry".into(), "photo".into());
        if let Some(k) = key {
            a.data.insert(
                "item_key".into(),
                base64::engine::general_purpose::STANDARD.encode(k).into(),
            );
        }
        a.data
            .insert("file".into(), format!("/Library/PPV_Pics/{file}").into());
        if let Some(t) = thumb {
            a.data
                .insert("thumbnail".into(), format!("/Library/PPV_Pics/{t}").into());
        }
        a
    };
    crate::case::windows_artifacts::insert(
        case.connection(),
        source,
        &[
            item(Some(vec![5; 32]), "A1.jpeg", Some("A1_th.jpg")),
            item(None, "B2.jpeg", None),
            item(Some(vec![5; 16]), "C3.jpeg", None),
        ],
    )
    .unwrap();
    let mut keys = artifact_file_keys(
        case.connection(),
        crate::artifacts::ios_photo_vault::KIND,
        crate::artifacts::ios_photo_vault::KEY_COLUMN,
        &crate::artifacts::ios_photo_vault::FILE_COLUMNS,
        32,
        "Private Photo Vault",
    )
    .unwrap();
    keys.sort_by(|a, b| a.0.cmp(&b.0));
    let names: Vec<&str> = keys.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["A1.jpeg", "A1_th.jpg"]);
    assert!(keys
        .iter()
        .all(|(_, e)| e.key == vec![5; 32] && e.block.is_none()));
}

#[test]
fn an_iphone_backups_app_without_a_store_is_an_account_that_says_why() {
    use crate::case::file_refs::{upsert_files, NewFile};
    let (_d, case, disk) = case_with_source();
    let conn = case.connection();
    let host: i64 = conn
        .query_row("SELECT host_id FROM source WHERE id = ?1", [disk], |r| {
            r.get(0)
        })
        .unwrap();
    let backup = add_source(
        conn,
        &NewSource {
            host_id: host,
            display_name: "iPhone",
            backend_kind: "ios_backup",
            ..Default::default()
        },
    )
    .unwrap();
    let folder = |p: &str| NewFile {
        address: format!("ibkd:{p}"),
        name: p.rsplit('/').next().unwrap().into(),
        path: p.into(),
        is_dir: true,
        ..Default::default()
    };
    let base = "/private/var/mobile/Containers/Data/Application";
    for source in [backup, disk] {
        upsert_files(
            conn,
            source,
            None,
            &[
                folder(&format!("{base}/com.toyopagroup.picaboo")),
                folder(&format!("{base}/com.toyopagroup.picaboo/Documents")),
                folder(&format!("{base}/net.whatsapp.WhatsApp")),
                // Facebook's family group: not Messenger.
                folder("/private/var/mobile/Containers/Shared/AppGroup/group.com.facebook.family"),
            ],
        )
        .unwrap();
    }
    // WhatsApp was read; Snapchat's store is not in the backup.
    let read = Account {
        app: "whatsapp",
        id: None,
        name: None,
        facts: Vec::new(),
    };
    add_account(conn, backup, &read, 1, "").unwrap();
    let apps = crate::messenger::Family::Messengers.apps();
    assert_eq!(note_apps_without_store(conn, backup, apps).unwrap(), 1);
    let (app, name, details): (String, String, String) = conn
        .query_row(
            "SELECT app, name, details FROM messenger_account WHERE source_id = ?1 AND app <> 'whatsapp'",
            [backup],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        (app.as_str(), name.as_str()),
        ("snapchat", "com.toyopagroup.picaboo")
    );
    assert!(details.contains("notInBackup"));
    // Not a backup: nothing said.
    assert_eq!(note_apps_without_store(conn, disk, apps).unwrap(), 0);
}

/// `FORENSICS_CASE_DB` (a copy of a case: it is written to) and `FORENSICS_SOURCE`: the applications of an iPhone
/// backup noted as present without a store.
#[test]
#[ignore]
fn real_apps_without_store() {
    let (Ok(db), Ok(source)) = (
        std::env::var("FORENSICS_CASE_DB"),
        std::env::var("FORENSICS_SOURCE"),
    ) else {
        return;
    };
    let conn = Connection::open(db).unwrap();
    let source: i64 = source.parse().unwrap();
    let apps = crate::messenger::Family::Messengers.apps();
    println!(
        "noted {}",
        note_apps_without_store(&conn, source, apps).unwrap()
    );
    let mut stmt = conn
        .prepare("SELECT app, name, details FROM messenger_account WHERE source_id = ?1 AND deleted_on IS NULL")
        .unwrap();
    for row in stmt
        .query_map([source], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        })
        .unwrap()
    {
        println!("{:?}", row.unwrap());
    }
}
