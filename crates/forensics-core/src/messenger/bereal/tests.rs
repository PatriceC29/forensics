use super::*;

/// 2026-01-01 12:00:00 UTC, in seconds since 2001.
const T0: f64 = 788_961_600.0;

fn memories() -> String {
    format!(
        r#"{{"object":[{{"isLate":false,"momentID":"MO1","allDetailedPosts":[{{"id":"P1","momentID":"MO1","postType":"late",
            "details":{{"full":{{
              "data":{{"hasBTS":true,
                "primary":{{"mediaType":{{"video":{{}}}},"url":"https://cdn.example.org/Photos/U1/post/clip1.mp4",
                  "placeholders":[{{"mediaType":{{"photo":{{}}}},"url":"https://cdn.example.org/Photos/U1/post/back1.webp"}}]}},
                "secondary":{{"mediaType":{{"photo":{{}}}},"url":"https://cdn.example.org/Photos/U1/post/front1.webp"}},
                "takenAt":{T0}}},
              "metadata":{{"caption":"Au marché","location":{{"latitude":48.85,"longitude":2.35}},
                "comments":[{{"uid":"U2","userName":"bob","id":"C1","creationDate":{c},"text":"Joli !"}},
                            {{"uid":"U1","userName":"ada","id":"C2","creationDate":{d},"text":"Merci"}}]}}}}}}}}]}},
          {{"momentID":"MO0","allDetailedPosts":[{{"id":"P0","postType":"onTime","details":{{"preview":{{"data":{{
              "primary":{{"mediaType":{{"photo":{{}}}},"url":"https://cdn.example.org/Photos/U1/post/old.webp"}},
              "takenAt":{e}}}}}}}}}]}}]}}"#,
        c = T0 + 300.0,
        d = T0 + 600.0,
        e = T0 - 86_400.0,
    )
}

const PROFILE_JSON: &str =
    r#"{"object":{"id":"U1","username":"ada","fullname":"Ada L.","phoneNumber":"+33600000001"}}"#;
const FRIENDS_JSON: &str = r#"{"object":[{"id":"U2","username":"bob","fullname":"Bob M."}]}"#;

#[test]
fn a_post_is_read_with_its_pictures_clip_caption_place_and_comments() {
    // The cached files are named by digests of their address's path.
    let back = format!("{:x}", md5::Md5::digest(b"Photos/U1/post/back1.webp"));
    let clip = format!("{:x}", sha1::Sha1::digest(b"/Photos/U1/post/clip1.mp4"));
    let files = vec![
        format!("/c/Library/Caches/com.hackemist.SDImageCache/memories_media_cache/{back}.webp"),
        format!("/c/Documents/memories_video_cache/{clip}.mp4"),
    ];
    let s = read(
        memories().as_bytes(),
        Some(PROFILE_JSON.as_bytes()),
        Some(FRIENDS_JSON.as_bytes()),
        &files,
    );
    assert_eq!(s.account.id.as_deref(), Some("U1"));
    assert_eq!(s.account.name.as_deref(), Some("Ada L."));
    assert_eq!(s.contacts.len(), 1);
    assert_eq!(s.contacts[0].push_name.as_deref(), Some("bob"));
    assert_eq!(s.chats.len(), 2);
    let p1: Vec<&Message> = s.messages.iter().filter(|m| m.chat == "P1").collect();
    // Back camera, behind the scenes, front camera, then two comments.
    assert_eq!(p1.len(), 5);
    assert_eq!(p1[0].kind, MessageKind::Image);
    assert_eq!(
        p1[0].text.as_deref(),
        Some("Au marché\n[BeReal (late), back camera]")
    );
    assert_eq!(p1[0].sent.as_deref(), Some("2026-01-01 12:00:00"));
    let a = p1[0].attachment.as_ref().unwrap();
    assert_eq!(a.path.as_deref(), Some(files[0].as_str()));
    assert_eq!((a.latitude, a.longitude), (Some(48.85), Some(2.35)));
    assert_eq!(p1[1].kind, MessageKind::Video);
    assert_eq!(
        p1[1].attachment.as_ref().unwrap().path.as_deref(),
        Some(files[1].as_str())
    );
    // The front camera's picture is not cached: its address, no file.
    assert!(p1[2].attachment.as_ref().unwrap().path.is_none());
    assert_eq!(p1[3].sender_name.as_deref(), Some("bob"));
    assert_eq!(p1[3].text.as_deref(), Some("Joli !"));
    assert!(p1[4].from_me);
    assert_eq!(
        s.chats
            .iter()
            .find(|c| c.key == "P1")
            .unwrap()
            .last_message
            .as_deref(),
        Some("2026-01-01 12:10:00")
    );
    // A post the cache keeps only in preview: its picture, no caption.
    let p0: Vec<&Message> = s.messages.iter().filter(|m| m.chat == "P0").collect();
    assert_eq!(p0.len(), 1);
    assert_eq!(
        p0[0].text.as_deref(),
        Some("[BeReal (on time), back camera]")
    );
    assert!(s
        .account
        .facts
        .iter()
        .any(|f| f.value == "2 of 4 media in the application's caches"));
}

#[test]
fn junk_or_another_files_json_never_panics_and_gives_nothing() {
    for bad in [
        &b""[..],
        b"{}",
        b"not json",
        br#"{"object":[{"allDetailedPosts":[{"id":1}]}]}"#,
    ] {
        assert!(read(bad, Some(b"[]"), None, &[]).messages.is_empty());
    }
    assert!(is_database(
        "/x/Library/Caches/disk-bereal-MemoriesRepository-subject-key/2C43A7"
    ));
    assert!(!is_database(
        "/x/Library/Caches/disk-bereal-ProfileRepository/A1B45C"
    ));
}

/// A real container (`FORENSICS_BEREAL_CONTAINER`: the data container): every post.
#[test]
#[ignore]
fn real_bereal() {
    let Ok(c) = std::env::var("FORENSICS_BEREAL_CONTAINER") else {
        return;
    };
    let first = |dir: &str| {
        std::fs::read_dir(format!("{c}/Library/Caches/{dir}"))
            .ok()?
            .filter_map(|e| e.ok())
            .find(|e| e.path().is_file())
            .and_then(|e| std::fs::read(e.path()).ok())
    };
    let memories = first("disk-bereal-MemoriesRepository-subject-key").unwrap();
    let mut files = Vec::new();
    for d in MEDIA_FOLDERS {
        for e in std::fs::read_dir(format!("{c}/{d}"))
            .into_iter()
            .flatten()
            .flatten()
        {
            files.push(e.path().to_string_lossy().into_owned());
        }
    }
    let s = read(
        &memories,
        first(PROFILE).as_deref(),
        first(FRIENDS).as_deref(),
        &files,
    );
    println!(
        "{:?} {:?} {:?}",
        s.account.id, s.account.name, s.account.facts
    );
    for m in &s.messages {
        println!(
            "{:?} {} {} {:?} {:?} {:?}",
            m.sent,
            m.chat,
            if m.from_me { "me" } else { "them" },
            m.kind,
            m.text.as_deref().map(|t| t.replace('\n', " | ")),
            m.attachment.as_ref().and_then(|a| a.path.as_ref().map(|p| p
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_string()))
        );
    }
}
