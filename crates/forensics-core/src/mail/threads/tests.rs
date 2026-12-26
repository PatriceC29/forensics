use super::*;

fn m(id: i64, mid: &str, reply: &str, refs: &[&str], date: &str) -> Input {
    Input {
        id,
        message_id: mid.into(),
        in_reply_to: reply.into(),
        references: refs.iter().map(|s| s.to_string()).collect(),
        date: Some(date.into()),
    }
}

fn by_id(p: &[Placed], id: i64) -> &Placed {
    p.iter().find(|x| x.id == id).unwrap()
}

#[test]
fn replies_are_grouped_by_their_headers() {
    let msgs = [
        m(1, "<a@x>", "", &[], "2024-01-01 10:00:00"),
        m(2, "<b@x>", "<a@x>", &["<a@x>"], "2024-01-01 11:00:00"),
        m(
            3,
            "<c@x>",
            "<b@x>",
            &["<a@x>", "<b@x>"],
            "2024-01-01 12:00:00",
        ),
        // A second reply to the root, older than message 3.
        m(4, "<d@x>", "<a@x>", &["<a@x>"], "2024-01-01 10:30:00"),
        // Same subject, no link: another discussion.
        m(5, "<e@x>", "", &[], "2024-01-02 09:00:00"),
    ];
    let p = thread(&msgs);
    assert_eq!(p.len(), 5);
    assert!(p
        .iter()
        .all(|x| [1, 5].contains(&x.thread) || x.thread == 1));
    assert_eq!(by_id(&p, 3).thread, 1);
    assert_eq!(by_id(&p, 5).thread, 5);
    // Depth-first, oldest child first: 1, 4, 2, 3.
    let mut walk: Vec<_> = p.iter().filter(|x| x.thread == 1).collect();
    walk.sort_by_key(|x| x.pos);
    assert_eq!(walk.iter().map(|x| x.id).collect::<Vec<_>>(), [1, 4, 2, 3]);
    assert_eq!(
        walk.iter().map(|x| x.depth).collect::<Vec<_>>(),
        [0, 1, 1, 2]
    );
    assert_eq!(by_id(&p, 2).latest.as_deref(), Some("2024-01-01 12:00:00"));
}

#[test]
fn a_missing_parent_leaves_a_root_and_references_are_the_fallback() {
    let msgs = [
        // Replies to a message that isn't there.
        m(1, "<a@x>", "<gone@x>", &["<gone@x>"], "2024-02-01 10:00:00"),
        // No In-Reply-To: the last present reference is the parent.
        m(
            2,
            "<b@x>",
            "",
            &["<gone@x>", "<a@x>"],
            "2024-02-01 11:00:00",
        ),
    ];
    let p = thread(&msgs);
    assert_eq!(by_id(&p, 1).depth, 0);
    assert_eq!((by_id(&p, 2).thread, by_id(&p, 2).depth), (1, 1));
}

#[test]
fn cycles_and_self_references_never_hang() {
    let msgs = [
        m(1, "<a@x>", "<b@x>", &[], "2024-03-01 10:00:00"),
        m(2, "<b@x>", "<a@x>", &[], "2024-03-01 11:00:00"),
        m(3, "<c@x>", "<c@x>", &[], "2024-03-01 12:00:00"),
        m(4, "", "", &[], "2024-03-01 13:00:00"),
    ];
    let p = thread(&msgs);
    assert_eq!(p.len(), 4, "every message is placed exactly once");
    assert_eq!(p.iter().filter(|x| x.depth == 0).count(), 3);
}

#[test]
fn the_subject_alone_never_links_and_ids_ignore_brackets_and_case() {
    let msgs = [
        m(1, "A@X", "", &[], "2024-04-01 10:00:00"),
        m(2, "b@x", "<a@x>", &[], "2024-04-01 11:00:00"),
    ];
    let p = thread(&msgs);
    assert_eq!(by_id(&p, 2).thread, 1);
    assert!(thread(&[]).is_empty());
}
