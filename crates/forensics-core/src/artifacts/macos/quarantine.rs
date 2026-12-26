//! Quarantined files: every file a program downloaded or received that macOS
//! marked (`com.apple.quarantine`), as `QuarantineEventsV2` records them -- what
//! program, from which address, when, and for an attachment the sender and the
//! message. The database outlives the files.

use super::*;

pub(super) fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let build = |r: &BTreeMap<String, Value>| {
        let mut a = row("macos.quarantine");
        a.occurred = real_of(r, "lsquarantinetimestamp").and_then(cocoa);
        let url = text_of(r, "lsquarantinedataurlstring");
        a.title = text_of(r, "lsquarantineagentname").or_else(|| url.clone());
        let when = a.occurred.clone();
        put(&mut a, "timestamp", when);
        put(&mut a, "application", text_of(r, "lsquarantineagentname"));
        put(
            &mut a,
            "bundle",
            text_of(r, "lsquarantineagentbundleidentifier"),
        );
        put(&mut a, "download_url", url);
        put(
            &mut a,
            "origin_url",
            text_of(r, "lsquarantineoriginurlstring"),
        );
        put(
            &mut a,
            "origin_title",
            text_of(r, "lsquarantineorigintitle"),
        );
        put(&mut a, "sender_name", text_of(r, "lsquarantinesendername"));
        put(
            &mut a,
            "sender_address",
            text_of(r, "lsquarantinesenderaddress"),
        );
        put(
            &mut a,
            "event_id",
            text_of(r, "lsquarantineeventidentifier"),
        );
        put(
            &mut a,
            "origin_kind",
            int_of(r, "lsquarantinetypenumber").map(|n| origin_kind(n).to_string()),
        );
        a
    };
    let mut rows: Vec<NewArtifact> = table_rows(&db, "LSQuarantineEvent", None)
        .iter()
        .map(build)
        .collect();
    // The events deleted and still in the file, after the rows that are there:
    // the database outlives the files, and these outlive the database's rows.
    for (r, origin) in deleted_table_rows(&db, "LSQuarantineEvent", None) {
        let mut a = build(&r);
        put(&mut a, "deleted", Some(origin.to_string()));
        rows.push(a);
    }
    Ok(rows)
}

/// `LSQuarantineType`.
fn origin_kind(n: i64) -> &'static str {
    match n {
        0 => "web download",
        1 => "other download",
        2 => "e-mail attachment",
        3 => "message attachment",
        4 => "calendar attachment",
        5 => "other attachment",
        _ => "unknown",
    }
}
