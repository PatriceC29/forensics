use super::*;
use crate::datasource::memory::BytesSource;
use std::sync::Arc;

fn open(sql: &str) -> Database {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(sql).unwrap();
    drop(con);
    Database::open(
        Arc::new(BytesSource::new(std::fs::read(&path).unwrap())),
        None,
    )
    .unwrap()
}

const STORE: &str = r#"
CREATE TABLE ZSTATUS (Z_PK INTEGER PRIMARY KEY, ZAUTHOR INTEGER, ZCREATEDAT TIMESTAMP, ZEDITEDAT TIMESTAMP, ZCONTENT VARCHAR, ZID VARCHAR, ZVISIBILITYRAW VARCHAR, ZATTACHMENTS BLOB, ZMENTIONS BLOB);
CREATE TABLE ZMASTODONUSER (Z_PK INTEGER PRIMARY KEY, ZACCT VARCHAR, ZDISPLAYNAME VARCHAR, ZID VARCHAR);
CREATE TABLE ZNOTIFICATION (Z_PK INTEGER PRIMARY KEY, ZUSERID VARCHAR);
INSERT INTO ZMASTODONUSER VALUES (1, 'me', 'Me Here', '100'), (2, 'friend', NULL, '200');
INSERT INTO ZNOTIFICATION VALUES (1, '100'), (2, '100'), (3, '200');
INSERT INTO ZSTATUS VALUES (1, 1, 726000000, NULL, '<p><span class="h-card"><a href="https://x/@friend">@<span>friend</span></a></span> Hi there.</p>', 'S1', 'direct', NULL, '[{"id":"200","acct":"friend"}]');
INSERT INTO ZSTATUS VALUES (2, 2, 726000060, 726000100, '<p><span class="h-card"><a href="https://x/@me">@<span>me</span></a></span> Hello back</p>', 'S2', 'direct', NULL, '[{"id":"100","acct":"me"}]');
INSERT INTO ZSTATUS VALUES (3, 2, 726000120, NULL, '<p>@me</p>', 'S3', 'direct', '[{"kind":"image","assetURL":"https://m/a.png","previewURL":"https://m/s.png"}]', '[{"id":"100"}]');
INSERT INTO ZSTATUS VALUES (4, 2, 726000180, NULL, '<p>public post</p>', 'S4', 'public', NULL, NULL);
"#;

#[test]
fn direct_statuses_are_a_conversation_and_the_account_is_the_notifications() {
    let cached: HashMap<String, String> = [(
        "https://m/a.png".to_string(),
        "/c/fsCachedData/F1".to_string(),
    )]
    .into();
    let s = read(&open(STORE), &cached);
    assert_eq!(s.account.id.as_deref(), Some("100"));
    assert_eq!(s.account.name.as_deref(), Some("Me Here"));
    // Only the direct ones; one conversation, the other person's.
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].key, "200");
    assert_eq!(s.chats[0].name.as_deref(), Some("friend"));
    assert_eq!(s.messages.len(), 3);
    let by = |id: &str| {
        s.messages
            .iter()
            .find(|m| m.id.as_deref() == Some(id))
            .unwrap()
    };
    assert!(by("S1").from_me);
    assert_eq!(by("S1").text.as_deref(), Some("@friend Hi there."));
    assert!(!by("S2").from_me);
    assert!(by("S2").edits.is_some());
    assert_eq!(by("S3").kind, MessageKind::Image);
    assert!(by("S3").text.is_none());
    let a = by("S3").attachment.as_ref().unwrap();
    assert_eq!(a.path.as_deref(), Some("/c/fsCachedData/F1"));
    assert_eq!(a.url.as_deref(), Some("https://m/a.png"));
    assert!(a.thumbnail.is_none());
    assert_eq!(
        s.account.facts[0].value,
        "1 of 1 with a file in the application's URL cache"
    );
}

#[test]
fn the_url_cache_names_the_files_and_junk_never_panics() {
    let cache = open(
        "CREATE TABLE cfurl_cache_response (entry_ID INTEGER PRIMARY KEY, request_key TEXT);
         CREATE TABLE cfurl_cache_receiver_data (entry_ID INTEGER PRIMARY KEY, isDataOnFS INTEGER, receiver_data BLOB);
         INSERT INTO cfurl_cache_response VALUES (1, 'https://m/a.png'), (2, 'https://m/b.png'), (3, 'https://m/c.png');
         INSERT INTO cfurl_cache_receiver_data VALUES (1, 1, X'4631'), (2, 0, X'ffd8'), (3, 1, X'2e2e2f78');",
    );
    let files = cached_files(&cache, "/d/fsCachedData");
    assert_eq!(
        files.get("https://m/a.png").map(String::as_str),
        Some("/d/fsCachedData/F1")
    );
    // A body kept in the database has no file; a name that leaves the folder is refused.
    assert!(!files.contains_key("https://m/b.png") && !files.contains_key("https://m/c.png"));
    assert!(is_database(
        "/x/Containers/Shared/AppGroup/U/Databases/shared.sqlite"
    ));
    assert!(!is_database(
        "/x/Containers/Data/Application/U/Databases/shared.sqlite"
    ));
    assert_eq!(
        data_containers("/x/Containers/Shared/AppGroup/U/Databases/shared.sqlite").as_deref(),
        Some("/x/Containers/Data/Application")
    );
    assert!(read(&open("CREATE TABLE ZSTATUS (a);"), &HashMap::new())
        .messages
        .is_empty());
    assert!(!is_store(&open("CREATE TABLE other (a);")));
}

/// A real store (`FORENSICS_MASTODON_DB`: a `shared.sqlite`, its `-wal` beside it; `FORENSICS_MASTODON_CACHE`: the
/// `Cache.db` of the application, its `fsCachedData/` beside it).
#[test]
#[ignore]
fn real_mastodon_store() {
    let Ok(path) = std::env::var("FORENSICS_MASTODON_DB") else {
        return;
    };
    let src: Arc<dyn crate::datasource::DataSource> = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let wal = crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&format!(
        "{path}-wal"
    )))
    .ok()
    .map(|w| Arc::new(w) as Arc<dyn crate::datasource::DataSource>);
    let cached = std::env::var("FORENSICS_MASTODON_CACHE")
        .ok()
        .and_then(|c| {
            let dir = std::path::Path::new(&c).parent()?.join("fsCachedData");
            let f = crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&c))
                .ok()?;
            let wal = crate::datasource::file_source::FileDataSource::open(std::path::Path::new(
                &format!("{c}-wal"),
            ))
            .ok()
            .map(|w| Arc::new(w) as Arc<dyn crate::datasource::DataSource>);
            let db = Database::open(Arc::new(f), wal).ok()?;
            Some(cached_files(&db, &dir.to_string_lossy()))
        })
        .unwrap_or_default();
    let s = read(&Database::open(src, wal).unwrap(), &cached);
    println!(
        "account {:?} {:?} {:?}",
        s.account.id, s.account.name, s.account.facts
    );
    for m in &s.messages {
        println!(
            "{:?} {} {:?} {:?} {:?}",
            m.sent,
            if m.from_me { "me" } else { "them" },
            m.kind,
            m.text,
            m.attachment.as_ref().map(|a| &a.path)
        );
    }
}
