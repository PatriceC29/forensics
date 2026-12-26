use super::*;

fn entry(url: &str, body: &str) -> Entry {
    Entry {
        url: url.into(),
        body: Some(body.as_bytes().to_vec()),
        ..Default::default()
    }
}

#[test]
fn the_conversation_and_its_voice_messages_both_ways() {
    let conversation = r#"{"conversation_id":"c-1","title":"Them","time_created":"2024-01-09T23:20:28.353736Z",
      "privacy_settings":{"type":"DM"},
      "creator_user_profile":{"user_id":200,"name":"Other","username":"other_one"},
      "pending_participants":[{"user_id":100,"name":"Me","username":"me_here"}],
      "segments":[{"segment_id":"1704842769528785#0200","creator_user_profile":{"user_id":200,"name":"Other","username":"other_one"},
        "time_created":"2024-01-09T23:26:09.528785Z","segment_audio_url":"https://cdn.example.org/c-1%2F200%2Fseg.m4a?Expires=1&Signature=x"}]}"#;
    let mut sent = entry(
        "https://api.example.org/api/add_conversation_segment",
        r#"{"success":true,"segment_id":"1704842891874342#0100"}"#,
    );
    sent.request = Some(
        b"bplist..--B\r\nContent-Disposition: form-data; name=\"conversation_id\"\r\n\r\nc-1\r\n--B\r\nContent-Disposition: form-data; name=\"duration\"\r\n\r\n7105\r\n--B--"
            .to_vec(),
    );
    let audio = Entry {
        url: "https://cdn.example.org/c-1%2F200%2Fseg.m4a?Expires=2&Signature=y".into(),
        file: Some("/c/fsCachedData/F1".into()),
        ..Default::default()
    };
    let s = read(&[
        entry(
            "https://api.example.org/api/me",
            r#"{"user_profile":{"user_id":100,"name":"Me","username":"me_here"},"phone_number":"+15550001"}"#,
        ),
        entry("https://api.example.org/api/get_conversation", conversation),
        sent,
        audio,
    ]);
    assert_eq!(s.account.id.as_deref(), Some("100"));
    assert_eq!(s.account.name.as_deref(), Some("Me (@me_here)"));
    assert_eq!(s.account.facts[0].value, "+15550001");
    assert_eq!(s.chats.len(), 1);
    assert_eq!(s.chats[0].kind, ChatKind::Direct);
    assert_eq!(s.messages.len(), 2);
    let got = &s.messages[0];
    assert!(!got.from_me);
    assert_eq!(got.kind, MessageKind::Audio);
    assert_eq!(got.sent.as_deref(), Some("2024-01-09 23:26:09"));
    assert_eq!(got.sender_name.as_deref(), Some("Other (@other_one)"));
    // The recording is found by its address, whatever the signature.
    assert_eq!(
        got.attachment.as_ref().unwrap().path.as_deref(),
        Some("/c/fsCachedData/F1")
    );
    let mine = &s.messages[1];
    assert!(mine.from_me);
    assert_eq!(mine.chat, "c-1");
    assert_eq!(mine.sent.as_deref(), Some("2024-01-09 23:28:11"));
    assert_eq!(mine.attachment.as_ref().unwrap().duration_s, Some(7));
    assert_eq!(
        s.account.facts[1].value,
        "1 of 1 received recordings in the URL cache"
    );
}

#[test]
fn junk_never_panics_and_the_store_is_found_by_path() {
    let s = read(&[
        entry("https://x/api/me", "not json"),
        entry("https://x/api/get_conversation", r#"{"segments":[{}]}"#),
        Entry {
            url: "https://x/api/add_conversation_segment".into(),
            body: Some(br#"{"segment_id":"x"}"#.to_vec()),
            request: Some(b"name=\"conversation_id\"\r\n\r\n".to_vec()),
            ..Default::default()
        },
    ]);
    assert!(s.messages.is_empty());
    assert_eq!(segment_parts("abc#0"), (None, None));
    assert!(is_database(
        "/x/Library/Caches/co.alphaexploration.clubhouse/Cache.db"
    ));
    assert_eq!(
        files_folder("/x/Library/Caches/co.alphaexploration.clubhouse/Cache.db").as_deref(),
        Some("/x/Library/Caches/co.alphaexploration.clubhouse/fsCachedData")
    );
}

/// A real cache (`FORENSICS_CLUBHOUSE_CACHE`: its `Cache.db`, `-wal` and `fsCachedData/` beside it).
#[test]
#[ignore]
fn real_clubhouse_cache() {
    let Ok(path) = std::env::var("FORENSICS_CLUBHOUSE_CACHE") else {
        return;
    };
    let src: std::sync::Arc<dyn crate::datasource::DataSource> = std::sync::Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let wal = crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&format!(
        "{path}-wal"
    )))
    .ok()
    .map(|w| std::sync::Arc::new(w) as std::sync::Arc<dyn crate::datasource::DataSource>);
    let db = Database::open(src, wal).unwrap();
    let e = entries(
        &db,
        &files_folder(&path).unwrap(),
        &|u| u.contains("/api/"),
        &|p| std::fs::read(p).ok(),
    );
    let s = read(&e);
    println!(
        "account {:?} {:?} {:?}",
        s.account.id, s.account.name, s.account.facts
    );
    for m in &s.messages {
        println!(
            "{:?} {} {:?} {:?}",
            m.sent,
            if m.from_me { "me" } else { "them" },
            m.sender_name,
            m.attachment
        );
    }
}
