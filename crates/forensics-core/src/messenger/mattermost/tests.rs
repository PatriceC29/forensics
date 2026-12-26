use std::sync::Arc;

use super::*;

fn database(sql: &str) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.db");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch(sql).unwrap();
    drop(conn);
    Database::open(
        Arc::new(crate::datasource::memory::BytesSource::new(
            std::fs::read(path).unwrap(),
        )),
        None,
    )
    .unwrap()
}

const PATH: &str = "/private/var/mobile/Containers/Shared/AppGroup/group.com.mattermost/databases/aHR0cHM6Ly90YWxrcy5leGFtcGxlLm9yZw==.db";

// The columns of the real store (WatermelonDB: numbers are reals).
const STORE: &str = r#"
CREATE TABLE System (id primary key, _changed, _status, value);
CREATE TABLE User (id primary key, _changed, _status, auth_service, delete_at, email, first_name, is_bot, is_guest, last_name,
  last_picture_update, locale, nickname, notify_props, position, props, remote_id, roles, status, timezone, update_at, username);
CREATE TABLE Team (id primary key, _changed, _status, allowed_domains, description, display_name, name, type);
CREATE TABLE Channel (id primary key, _changed, _status, create_at, creator_id, delete_at, display_name, name, team_id, type);
CREATE TABLE ChannelMembership (id primary key, _changed, _status, channel_id, user_id, scheme_admin);
CREATE TABLE MyChannel (id primary key, _changed, _status, is_unread, last_post_at, last_viewed_at, mentions_count);
CREATE TABLE Post (id primary key, _changed, _status, channel_id, create_at, delete_at, edit_at, is_pinned, message, metadata,
  props, root_id, type, update_at, user_id);
CREATE TABLE File (id primary key, _changed, _status, extension, height, image_thumbnail, local_path, mime_type, name, post_id, size, width);
CREATE TABLE Reaction (id primary key, _changed, _status, create_at, emoji_name, post_id, user_id);
INSERT INTO System (id, value) VALUES ('currentUserId', '"u1"'), ('currentTeamId', '"t1"');
INSERT INTO User (id, email, first_name, last_name, nickname, position, username) VALUES
  ('u1', 'moi@example.org', '', '', '', '', 'moi'),
  ('u2', 'ada@example.org', 'Ada', 'Lovelace', '', 'Coordination', 'ada'),
  ('u3', '', '', '', 'Bob', '', 'bob');
INSERT INTO Team (id, display_name, name) VALUES ('t1', 'Les Halles', 'les-halles'), ('t2', 'Nord', 'nord');
INSERT INTO Channel (id, create_at, creator_id, delete_at, display_name, name, team_id, type) VALUES
  ('c1', 1695000000000.0, 'u2', 0.0, 'Apéros', 'aperos', 't1', 'O'),
  ('c2', 1695000001000.0, 'u1', 0.0, 'ada', 'u1__u2', '', 'D'),
  ('c3', 1695000002000.0, 'u2', 1695999999000.0, 'Vieux', 'vieux', 't2', 'O');
INSERT INTO ChannelMembership (id, channel_id, user_id, scheme_admin) VALUES
  ('m1', 'c1', 'u1', 0.0), ('m2', 'c1', 'u2', 1.0), ('m3', 'c2', 'u1', 0.0), ('m4', 'c2', 'u2', 0.0);
INSERT INTO MyChannel (id, last_post_at, mentions_count) VALUES ('c1', 1695000600000.0, 2.0);
INSERT INTO Post (id, channel_id, create_at, delete_at, edit_at, is_pinned, message, root_id, type, user_id) VALUES
  ('p1', 'c1', 1695000500000.0, 0.0, 0.0, 1, 'Hello :wave:', '', '', 'u2'),
  ('p2', 'c1', 1695000560000.0, 0.0, 0.0, 0, 'Salut', 'p1', '', 'u1'),
  ('p3', 'c1', 1695000600000.0, 0.0, 0.0, 0, 'bob joined the channel.', '', 'system_join_channel', 'u3'),
  ('p4', 'c2', 1695000700000.0, 0.0, 0.0, 0, 'Photo', '', '', 'u1'),
  ('p5', 'c2', 1695000800000.0, 1695000900000.0, 0.0, 0, 'Oups', '', '', 'u2');
INSERT INTO File (id, image_thumbnail, local_path, mime_type, name, post_id, size) VALUES
  ('f1', 'iVBORw0KGgo=', '', 'image/png', 'photo.png', 'p4', 1234.0);
INSERT INTO Reaction (id, create_at, emoji_name, post_id, user_id) VALUES
  ('r1', 1695000510000.0, 'fire', 'p1', 'u1'), ('r2', 1695000511000.0, 'fire', 'p1', 'u3');
"#;

#[test]
fn the_server_is_in_the_file_name() {
    assert_eq!(
        server_of(PATH).as_deref(),
        Some("https://talks.example.org")
    );
    assert!(is_database(PATH));
    assert!(!is_database(
        &PATH.replace("aHR0cHM6Ly90YWxrcy5leGFtcGxlLm9yZw==", "app")
    ));
    assert!(!is_database(
        "/x/databases/aHR0cHM6Ly90YWxrcy5leGFtcGxlLm9yZw==.db"
    ));
    assert!(server_of("/x/notbase64!.db").is_none());
}

#[test]
fn reads_the_account_the_channels_and_the_people() {
    let s = read(&database(STORE), PATH);
    assert_eq!(s.account.id.as_deref(), Some("u1"));
    let fact = |k: &str| {
        s.account
            .facts
            .iter()
            .find(|f| f.key == k)
            .map(|f| f.value.as_str())
    };
    assert_eq!(fact("server"), Some("https://talks.example.org"));
    assert_eq!(fact("username"), Some("moi"));
    assert_eq!(fact("email"), Some("moi@example.org"));
    assert_eq!(fact("workspace"), Some("Les Halles, Nord"));

    assert_eq!(s.chats.len(), 3);
    let open = s.chats.iter().find(|c| c.key == "c1").unwrap();
    // Two teams: the channel says which one it is in.
    assert_eq!(open.name.as_deref(), Some("#Apéros · Les Halles"));
    assert_eq!(open.kind, ChatKind::Group);
    assert_eq!(open.unread, 2);
    assert_eq!(open.members.len(), 2);
    assert!(open.members.iter().any(|m| m.id == "u2" && m.admin));
    assert_eq!(open.creator.as_deref(), Some("Ada Lovelace"));
    let direct = s.chats.iter().find(|c| c.key == "c2").unwrap();
    assert_eq!(direct.kind, ChatKind::Direct);
    assert_eq!(direct.name.as_deref(), Some("ada"));
    assert!(s.chats.iter().find(|c| c.key == "c3").unwrap().archived);

    let ada = s.contacts.iter().find(|c| c.id == "u2").unwrap();
    assert_eq!(ada.name.as_deref(), Some("Ada Lovelace"));
    assert_eq!(ada.push_name.as_deref(), Some("ada"));
    assert_eq!(ada.about.as_deref(), Some("Coordination · ada@example.org"));
    assert_eq!(
        s.contacts
            .iter()
            .find(|c| c.id == "u3")
            .unwrap()
            .name
            .as_deref(),
        Some("Bob")
    );
}

#[test]
fn reads_the_messages_with_their_replies_reactions_and_files() {
    let s = read(&database(STORE), PATH);
    assert_eq!(s.messages.len(), 5);
    let by = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };

    let first = by("p1");
    assert_eq!(first.row, 1);
    assert_eq!(first.sent.as_deref(), Some("2023-09-18 01:28:20"));
    assert_eq!(first.sender_name.as_deref(), Some("Ada Lovelace"));
    assert!(!first.from_me);
    assert!(first.starred);
    assert_eq!(first.reactions.as_deref(), Some(":fire: moi, Bob"));

    let reply = by("p2");
    assert!(reply.from_me);
    assert_eq!(reply.quote.as_deref(), Some("Ada Lovelace: Hello :wave:"));

    assert_eq!(by("p3").kind, MessageKind::System);

    let photo = by("p4");
    assert_eq!(photo.kind, MessageKind::Image);
    let a = photo.attachment.as_ref().unwrap();
    assert_eq!(a.title.as_deref(), Some("photo.png"));
    assert_eq!(a.size, Some(1234));
    assert_eq!(a.path, None);
    assert_eq!(
        a.thumbnail_data.as_deref().map(|b| &b[..4]),
        Some(&b"\x89PNG"[..])
    );

    assert_eq!(by("p5").kind, MessageKind::Deleted);
    // The channel's last message is its last post.
    let direct = s.chats.iter().find(|c| c.key == "c2").unwrap();
    assert_eq!(direct.last_message.as_deref(), Some("2023-09-18 01:33:20"));
}

#[test]
fn a_damaged_store_gives_what_it_can() {
    let s = read(
        &database("CREATE TABLE Post (id, channel_id, create_at, message);"),
        PATH,
    );
    assert!(s.messages.is_empty() && s.chats.is_empty());
}
