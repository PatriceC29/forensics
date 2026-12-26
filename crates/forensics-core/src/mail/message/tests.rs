use super::*;

const SIMPLE: &str = "From: =?UTF-8?Q?Ann_=C3=89xample?= <ann@example.org>\r\n\
To: Bob <bob@example.org>, carol@example.org\r\n\
Cc: dave@example.org\r\n\
Subject: =?UTF-8?B?w4l0w6k=?= 2026\r\n\
Date: Wed, 7 Oct 2026 12:03:11 +0200\r\n\
Message-ID: <m1@example.org>\r\n\
In-Reply-To: <m0@example.org>\r\n\
References: <m-1@example.org> <m0@example.org>\r\n\
X-Mozilla-Status: 0009\r\n\
X-Mozilla-Status2: 00010000\r\n\
Received: from a.example.org\r\n\tby b.example.org; Wed, 7 Oct 2026 12:03:12 +0200\r\n\
Content-Type: text/plain; charset=utf-8\r\n\r\nBonjour\r\n";

#[test]
fn a_summary_decodes_headers_and_normalizes_the_date() {
    let s = summarize(SIMPLE.as_bytes());
    assert_eq!(s.subject, "Été 2026");
    assert_eq!(
        (s.from_name.as_str(), s.from_addr.as_str()),
        ("Ann Éxample", "ann@example.org")
    );
    assert_eq!(s.to, "Bob <bob@example.org>, carol@example.org");
    assert_eq!(s.cc, "dave@example.org");
    // +02:00 -> UTC.
    assert_eq!(s.date.as_deref(), Some("2026-10-07 10:03:11"));
    assert_eq!(s.message_id, "m1@example.org");
    assert_eq!(s.in_reply_to, "m0@example.org");
    assert_eq!(s.references, ["m-1@example.org", "m0@example.org"]);
    // Low and high flag words together: read + expunged + new.
    assert_eq!(s.status, 0x0001_0009);
    assert_eq!(s.attachments, 0);
    assert_eq!(s.pgp, None);
    // Garbage is an empty summary, not a panic.
    assert_eq!(summarize(b"").subject, "");
    let _ = summarize(&[0xFF; 300]);
}

const MIXED: &str = "From: a@example.org\r\nTo: b@example.org\r\nSubject: pics\r\n\
MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"B\"\r\n\r\n\
--B\r\nContent-Type: multipart/alternative; boundary=\"A\"\r\n\r\n\
--A\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nplain text\r\n\
--A\r\nContent-Type: text/html; charset=utf-8\r\n\r\n\
<html><head><style>p{background:url(http://evil.example/x)}</style><script>alert(1)</script></head>\
<body onload=\"steal()\"><p style=\"color:red\">Hello <a href=\"http://evil.example/\">link</a></p>\
<img src=\"http://evil.example/track.gif\"><img src=\"cid:logo@x\"><iframe src=\"http://evil.example\"></iframe></body></html>\r\n\
--A--\r\n\
--B\r\nContent-Type: image/png; name=\"logo.png\"\r\nContent-Disposition: inline; filename=\"logo.png\"\r\n\
Content-ID: <logo@x>\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgo=\r\n\
--B\r\nContent-Type: application/pdf; name=\"report.pdf\"\r\nContent-Disposition: attachment; filename=\"report.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\nSGVsbG8gUERG\r\n\
--B--\r\n";

#[test]
fn the_reader_gets_text_sanitized_html_and_attachments() {
    let d = detail(MIXED.as_bytes()).unwrap();
    assert_eq!(d.text.as_deref().map(str::trim), Some("plain text"));
    let html = d.html.unwrap();
    // Nothing that runs, loads or links survives.
    for bad in [
        "script",
        "alert",
        "onload",
        "style",
        "evil.example",
        "iframe",
        "href",
        "http://",
    ] {
        assert!(!html.contains(bad), "{bad} in {html}");
    }
    assert!(html.contains("Hello"));
    // The embedded picture is kept, as a data URI.
    assert!(
        html.contains("src=\"data:image/png;base64,iVBORw0KGgo=\""),
        "{html}"
    );
    assert_eq!(d.attachments.len(), 2);
    let logo = &d.attachments[0];
    assert!(logo.inline && logo.content_id.as_deref() == Some("logo@x"));
    let pdf = &d.attachments[1];
    assert_eq!(
        (pdf.name.as_str(), pdf.mime.as_str(), pdf.size),
        ("report.pdf", "application/pdf", 9)
    );
    assert!(!pdf.inline);
    let (name, mime, bytes) = attachment_bytes(MIXED.as_bytes(), 1).unwrap();
    assert_eq!(
        (name.as_str(), mime.as_str(), bytes.as_slice()),
        ("report.pdf", "application/pdf", &b"Hello PDF"[..])
    );
    assert_eq!(summarize(MIXED.as_bytes()).attachments, 2);
    assert!(attachment_bytes(MIXED.as_bytes(), 9).is_none());
}

#[test]
fn headers_are_shown_decoded_and_as_stored() {
    let d = detail(SIMPLE.as_bytes()).unwrap();
    let h = |name: &str| {
        d.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .unwrap()
    };
    assert_eq!(h("Subject").value, "Été 2026");
    assert_eq!(
        h("Subject").original.as_deref(),
        Some("=?UTF-8?B?w4l0w6k=?= 2026")
    );
    assert_eq!(h("From").value, "Ann Éxample <ann@example.org>");
    // A header that decodes to itself carries no second copy.
    assert_eq!(h("X-Mozilla-Status").original, None);
    // The folded Received line is whole.
    assert!(
        h("Received").value.contains("by b.example.org"),
        "{:?}",
        h("Received")
    );
    assert!(d.headers.iter().any(|h| h.name == "Message-ID"));
}

#[test]
fn openpgp_is_recognized_in_its_two_forms() {
    let encrypted = "From: a@x\r\nSubject: s\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"E\"\r\n\r\n\
--E\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\
--E\r\nContent-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\nhQEM\r\n-----END PGP MESSAGE-----\r\n--E--\r\n";
    assert_eq!(
        summarize(encrypted.as_bytes()).pgp,
        Some(PgpKind::Encrypted)
    );
    let d = detail(encrypted.as_bytes()).unwrap();
    assert_eq!((d.pgp.kind, d.pgp.form), (Some(PgpKind::Encrypted), "mime"));

    let signed = "From: a@x\r\nSubject: s\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; micalg=pgp-sha256; boundary=\"S\"\r\n\r\n\
--S\r\nContent-Type: text/plain\r\n\r\nsigned text\r\n\
--S\r\nContent-Type: application/pgp-signature\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\n\r\nabc\r\n-----END PGP SIGNATURE-----\r\n--S--\r\n";
    assert_eq!(summarize(signed.as_bytes()).pgp, Some(PgpKind::Signed));

    let inline = "From: a@x\r\nSubject: s\r\nAutocrypt: addr=a@x; keydata=AAAA\r\nContent-Type: text/plain\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\nhQEM\r\n-----END PGP MESSAGE-----\r\n";
    let d = detail(inline.as_bytes()).unwrap();
    assert_eq!(
        (d.pgp.kind, d.pgp.form),
        (Some(PgpKind::Encrypted), "inline")
    );
    assert!(d.pgp.notes[0].starts_with("Autocrypt:"));
    assert_eq!(summarize(SIMPLE.as_bytes()).pgp, None);
}

#[test]
fn a_damaged_message_never_panics() {
    let good = MIXED.as_bytes();
    let mut x = 0x9E37_79B9u32;
    for cut in (0..good.len()).step_by(37) {
        let _ = summarize(&good[..cut]);
        let _ = detail(&good[..cut]);
    }
    for _ in 0..200 {
        let mut bad = good.to_vec();
        for _ in 0..6 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let i = x as usize % bad.len();
            bad[i] = (x >> 24) as u8;
        }
        let _ = summarize(&bad);
        let _ = detail(&bad);
    }
}

#[test]
fn no_markup_can_make_the_reader_fetch_anything() {
    // Every way a page names a resource to load: none survives, with or
    // without the scheme being obvious.
    let vectors = [
        r#"<img src="http://e.example/a.gif">"#,
        r#"<img src="//e.example/a.gif">"#,
        r#"<img src="https://e.example/a.gif" srcset="https://e.example/b.gif 2x">"#,
        r#"<img src=" javascript:alert(1)">"#,
        r#"<table background="http://e.example/bg.png"><tr><td>x</td></tr></table>"#,
        r#"<body background="http://e.example/bg.png">x</body>"#,
        r#"<video poster="http://e.example/p.png" src="http://e.example/v.mp4"></video>"#,
        r#"<audio src="http://e.example/a.mp3"></audio>"#,
        r#"<object data="http://e.example/o.swf"></object>"#,
        r#"<embed src="http://e.example/o.swf">"#,
        r#"<link rel="stylesheet" href="http://e.example/s.css">"#,
        r#"<style>@import url(http://e.example/s.css);</style>"#,
        r#"<div style="background:url(http://e.example/x.png)">x</div>"#,
        r#"<svg><image href="http://e.example/a.png"/><use xlink:href="http://e.example/s.svg#a"/></svg>"#,
        r#"<a href="http://e.example/">x</a><area href="http://e.example/">"#,
        r#"<meta http-equiv="refresh" content="0;url=http://e.example/">"#,
        r#"<base href="http://e.example/"><img src="a.gif">"#,
        r#"<form action="http://e.example/"><input type="image" src="http://e.example/i.png"></form>"#,
    ];
    for v in vectors {
        let html = sanitize_html(v, &HashMap::new());
        for bad in [
            "e.example",
            "http",
            "//",
            "javascript",
            "srcset",
            "background",
            "poster",
        ] {
            assert!(!html.contains(bad), "{bad} survives in {html} (from {v})");
        }
    }
}

/// A message too big to be read whole by the list (a mailbox of photographs): its
/// headers say "mixed", so the list guessed one attachment; read whole, it counts them.
#[test]
fn a_big_message_has_its_attachments_counted_not_guessed() {
    let mut raw = String::from(
        "From: a@example.org\nSubject: Photos\nMIME-Version: 1.0\n\
         Content-Type: multipart/mixed; boundary=\"XX\"\n\n--XX\nContent-Type: text/plain\n\nBonjour\n",
    );
    let blob = "QUJD".repeat(19) + "\n";
    for n in 1..=3 {
        raw.push_str(&format!(
            "--XX\nContent-Type: image/jpeg; name=\"p{n}.jpg\"\nContent-Transfer-Encoding: base64\n\
             Content-Disposition: attachment; filename=\"p{n}.jpg\"\n\n"
        ));
        // About 3 MB of base64 each.
        raw.push_str(&blob.repeat(3_000_000 / blob.len()));
    }
    raw.push_str("--XX--\n");
    assert!(raw.len() > FULL_PARSE_MAX);
    assert_eq!(summarize(raw.as_bytes()).attachments, 1);
    assert_eq!(summarize_whole(raw.as_bytes()).attachments, 3);
    assert_eq!(attachment_list(raw.as_bytes()).len(), 3);
}

/// A reply rewritten by a webmail: its HTML names the pictures with other `cid:` than the
/// parts carry. The pictures show all the same (by position, and said so); a reference
/// that does name its part keeps its picture.
#[test]
fn pictures_the_html_names_with_another_cid_are_shown_by_position() {
    let raw = "From: a@example.org\nSubject: Photos\nMIME-Version: 1.0\n\
Content-Type: multipart/related; boundary=\"R\"\n\n--R\nContent-Type: text/html\n\n\
<p>un</p><img src=\"cid:WEBMAIL-1@host\"><p>deux</p><img src=\"cid:WEBMAIL-2@host\"><img src=\"cid:named\">\n\
--R\nContent-Type: image/jpeg; name=\"a.jpg\"\nContent-Disposition: inline; filename=\"a.jpg\"\nContent-ID: <first>\n\
Content-Transfer-Encoding: base64\n\nQUFB\n\
--R\nContent-Type: image/jpeg; name=\"b.jpg\"\nContent-Disposition: inline; filename=\"b.jpg\"\nContent-ID: <second>\n\
Content-Transfer-Encoding: base64\n\nQkJC\n\
--R\nContent-Type: image/png; name=\"n.png\"\nContent-Disposition: inline; filename=\"n.png\"\nContent-ID: <named>\n\
Content-Transfer-Encoding: base64\n\nQ0ND\n--R--\n";
    let html = detail(raw.as_bytes()).unwrap().html.unwrap();
    // The three pictures are drawn: the two unmatched ones from the two spare parts, in order.
    assert_eq!(html.matches("src=\"data:image/").count(), 3, "{html}");
    let a = html
        .find("data:image/jpeg;base64,QUFB")
        .expect("the first spare");
    let b = html
        .find("data:image/jpeg;base64,QkJC")
        .expect("the second spare");
    assert!(a < b);
    assert!(html.contains("data:image/png;base64,Q0ND"));
    assert_eq!(html.matches("shown here by position").count(), 2);
    // A reference that names its part is left alone.
    let fine = raw
        .replace("WEBMAIL-1@host", "first")
        .replace("WEBMAIL-2@host", "second");
    let html = detail(fine.as_bytes()).unwrap().html.unwrap();
    assert_eq!(html.matches("shown here by position").count(), 0);
    assert_eq!(html.matches("src=\"data:image/").count(), 3);
}

/// Apple Mail's rich text with attachments: the HTML alternative is a `multipart/mixed` of
/// chunks with the attachments between them, and the first chunk alone is an empty `<div>`.
/// The message showed a blank HTML view; the chunks are put end to end and the inline
/// picture between two of them is drawn where it lies.
#[test]
fn an_html_body_split_over_several_parts_is_shown_whole() {
    let raw = "From: a@example.org\nSubject: Plan\nMIME-Version: 1.0\n\
Content-Type: multipart/alternative; boundary=\"ALT\"\n\n--ALT\nContent-Type: text/plain\n\nHello texte\n\
--ALT\nContent-Type: multipart/mixed; boundary=\"MIX\"\n\n\
--MIX\nContent-Type: text/html\n\n<div></div>\n\
--MIX\nContent-Type: application/msword; name=\"plan.doc\"\nContent-Disposition: attachment; filename=\"plan.doc\"\n\
Content-Transfer-Encoding: base64\n\nQUFB\n\
--MIX\nContent-Type: text/html\n\n<p>Voici le plan</p>\n\
--MIX\nContent-Type: image/png; name=\"capture.png\"\nContent-Disposition: inline; filename=\"capture.png\"\n\
Content-Transfer-Encoding: base64\n\nQ0ND\n\
--MIX\nContent-Type: text/html\n\n<p>Bien a vous</p>\n--MIX--\n--ALT--\n";
    let d = detail(raw.as_bytes()).unwrap();
    let html = d.html.unwrap();
    let (a, b, c) = (
        html.find("Voici le plan").expect("the second chunk"),
        html.find("data:image/png;base64,Q0ND")
            .expect("the picture between"),
        html.find("Bien a vous").expect("the last chunk"),
    );
    assert!(a < b && b < c, "{html}");
    assert!(
        !html.contains("QUFB"),
        "an attachment is not drawn in the text"
    );
    assert_eq!(d.text.as_deref().map(str::trim), Some("Hello texte"));
}
