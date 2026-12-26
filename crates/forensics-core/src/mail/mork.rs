//! Thunderbird's folder indexes (`*.msf`): Mork, the text database format of
//! Mozilla's old stack. Each mail folder has one next to its mbox, with a row
//! per message -- subject, sender, recipients, dates, size, flags, the
//! first lines of the body (`preview`) -- and for an **IMAP** folder it is the
//! only trace of a message whose body was never downloaded. Messages the user
//! deleted can leave their rows behind: Mork only ever appends.
//!
//! The format, as far as an index needs it (read from real files; Mozilla's
//! own parser is the reference, nothing copied):
//! * `// ...` and `/* ... */` comments;
//! * dictionaries `< <(a=c)> (HEX=text)(HEX=text) >`: atoms, by hexadecimal
//!   id. The first one says `(a=c)`: its atoms are **column names**; the
//!   others hold **values**, in a namespace of their own;
//! * rows `[ID:scope (^COL^VAL)(^COL=literal) ...]`: a cell names its column
//!   and gives its value by reference (`^HEX`) or inline, a later row of the
//!   same id adds to or replaces cells of the earlier one; `[-ID` deletes;
//! * tables `{ID:^SCOPE {meta} [rows] ... }` hold rows (a message row is in
//!   its thread's table) and `-ID` inside one removes a row;
//! * text escapes: `\)` `\\` and `\` + newline (a continued line), `$XX` a byte.
//!
//! Everything comes from evidence: the walk is iterative (nothing recurses),
//! atoms, rows, cells per row and text lengths are capped, a damaged file
//! gives the rows read until the damage, and nothing panics.

use std::collections::{BTreeMap, HashMap};

/// Atoms read from the dictionaries at most.
const MAX_ATOMS: usize = 8_000_000;
/// Rows kept at most.
const MAX_ROWS: usize = 3_000_000;
/// Cells of a row at most.
const MAX_CELLS: usize = 512;
/// Bytes of a text at most (the rest is dropped).
const MAX_TEXT: usize = 64 * 1024;
/// Braces of a table's meta data followed at most.
const MAX_DEPTH: usize = 16;

/// The scope Thunderbird gives a message's rows.
const MESSAGES: &str = "ns:msg:db:row:scope:msgs:all";

/// A row: its id and scope, the cells by column name.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Row {
    pub id: u64,
    /// `""` for a message (the scope of the messages is not repeated),
    /// else the scope's name (`m` for a thread, a folder's own info...).
    pub scope: String,
    pub cells: BTreeMap<String, String>,
    /// A later `-ID` removed it: its cells are what it held when it was.
    pub deleted: bool,
}

struct Parser<'a> {
    d: &'a [u8],
    i: usize,
    columns: HashMap<u64, String>,
    values: HashMap<u64, String>,
    rows: Vec<Row>,
    index: HashMap<(String, u64), usize>,
}

fn hex_digit(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// The text of `bytes`: UTF-8, else Windows-1252 (the index says iso-8859-1
/// in its header and writes UTF-8 in practice).
fn text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => crate::viewer::decode_codepage(bytes, 1252),
    }
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.d.get(self.i).copied()
    }

    fn skip_white(&mut self) {
        while let Some(b) = self.peek() {
            if b.is_ascii_whitespace() {
                self.i += 1;
            } else if b == b'/' && self.d.get(self.i + 1) == Some(&b'/') {
                while self.peek().is_some_and(|b| b != b'\n') {
                    self.i += 1;
                }
            } else if b == b'/' && self.d.get(self.i + 1) == Some(&b'*') {
                self.i += 2;
                while self.i < self.d.len() && !self.d[self.i..].starts_with(b"*/") {
                    self.i += 1;
                }
                self.i = (self.i + 2).min(self.d.len());
            } else {
                break;
            }
        }
    }

    /// A hexadecimal number (at most 16 digits).
    fn hex(&mut self) -> Option<u64> {
        let mut n: u64 = 0;
        let mut digits = 0;
        while let Some(d) = self.peek().and_then(hex_digit) {
            if digits < 16 {
                n = n << 4 | u64::from(d);
            }
            digits += 1;
            self.i += 1;
        }
        (digits > 0).then_some(n)
    }

    /// A text up to the `)` that closes it (consumed), escapes undone.
    fn value(&mut self) -> String {
        let mut out: Vec<u8> = Vec::new();
        while let Some(b) = self.peek() {
            self.i += 1;
            match b {
                b')' => break,
                b'\\' => match self.peek() {
                    Some(b'\r') => {
                        self.i += 1;
                        if self.peek() == Some(b'\n') {
                            self.i += 1;
                        }
                    }
                    Some(b'\n') => self.i += 1,
                    Some(c) => {
                        self.i += 1;
                        if out.len() < MAX_TEXT {
                            out.push(c);
                        }
                    }
                    None => break,
                },
                b'$' => {
                    let h = self
                        .d
                        .get(self.i..self.i + 2)
                        .and_then(|p| Some(hex_digit(p[0])? << 4 | hex_digit(p[1])?));
                    match h {
                        Some(byte) => {
                            self.i += 2;
                            if out.len() < MAX_TEXT {
                                out.push(byte);
                            }
                        }
                        None => {
                            if out.len() < MAX_TEXT {
                                out.push(b'$');
                            }
                        }
                    }
                }
                _ => {
                    if out.len() < MAX_TEXT {
                        out.push(b);
                    }
                }
            }
        }
        text(&out)
    }

    /// Past the `)` that closes the cell being read.
    fn skip_to_close(&mut self) {
        let _ = self.value();
    }

    fn name_of(&self, id: u64) -> String {
        self.columns
            .get(&id)
            .or_else(|| self.values.get(&id))
            .cloned()
            .unwrap_or_else(|| format!("{id:X}"))
    }

    /// `< <(a=c)> (HEX=text) ... >`, `i` just after the `<`.
    fn dictionary(&mut self) {
        let mut as_columns = false;
        loop {
            self.skip_white();
            match self.peek() {
                None => return,
                Some(b'>') => {
                    self.i += 1;
                    return;
                }
                // Meta data: `<(a=c)>` says what the atoms are.
                Some(b'<') => {
                    self.i += 1;
                    loop {
                        self.skip_white();
                        match self.peek() {
                            None => return,
                            Some(b'>') => {
                                self.i += 1;
                                break;
                            }
                            Some(b'(') => {
                                self.i += 1;
                                let start = self.i;
                                while self.peek().is_some_and(|b| b != b'=' && b != b')') {
                                    self.i += 1;
                                }
                                let key = self.d[start..self.i].to_vec();
                                if self.peek() == Some(b'=') {
                                    self.i += 1;
                                    let v = self.value();
                                    if key == b"a" {
                                        as_columns = v == "c";
                                    }
                                } else {
                                    self.i += 1;
                                }
                            }
                            Some(_) => self.i += 1,
                        }
                    }
                }
                Some(b'(') => {
                    self.i += 1;
                    let id = self.hex();
                    self.skip_white();
                    if let (Some(id), Some(b'=')) = (id, self.peek()) {
                        self.i += 1;
                        let v = self.value();
                        let map = if as_columns {
                            &mut self.columns
                        } else {
                            &mut self.values
                        };
                        if map.len() < MAX_ATOMS {
                            map.insert(id, v);
                        }
                    } else {
                        self.skip_to_close();
                    }
                }
                Some(_) => self.i += 1,
            }
        }
    }

    /// A scope after `:`: `^HEX` (an atom) or a bare token.
    fn scope(&mut self) -> String {
        if self.peek() == Some(b'^') {
            self.i += 1;
            return self.hex().map(|id| self.name_of(id)).unwrap_or_default();
        }
        let start = self.i;
        while self.peek().is_some_and(|b| {
            !b.is_ascii_whitespace() && !matches!(b, b'(' | b'[' | b']' | b'{' | b'}')
        }) {
            self.i += 1;
        }
        text(&self.d[start..self.i])
    }

    /// `[ID:scope cells]`, `i` just after the `[`; `table`: the scope of the
    /// table it is in.
    fn row(&mut self, table: &str, in_table: bool) {
        self.skip_white();
        let mut deleted = false;
        if self.peek() == Some(b'-') {
            deleted = true;
            self.i += 1;
        }
        let id = self.hex();
        let mut scope = table.to_string();
        if self.peek() == Some(b':') {
            self.i += 1;
            scope = self.scope();
        }
        if scope == MESSAGES {
            scope.clear();
        }
        let mut cells: Vec<(String, String)> = Vec::new();
        loop {
            self.skip_white();
            match self.peek() {
                None => break,
                Some(b']') => {
                    self.i += 1;
                    break;
                }
                // A row that never closed: the next one starts here.
                Some(b'[') | Some(b'{') | Some(b'<') => break,
                Some(b'(') => {
                    self.i += 1;
                    if self.peek() == Some(b'-') {
                        self.skip_to_close();
                        continue;
                    }
                    if self.peek() != Some(b'^') {
                        self.skip_to_close();
                        continue;
                    }
                    self.i += 1;
                    let Some(col) = self.hex() else {
                        self.skip_to_close();
                        continue;
                    };
                    let name = self.name_of(col);
                    let value = match self.peek() {
                        Some(b'^') => {
                            self.i += 1;
                            let v = self.hex().and_then(|id| self.values.get(&id).cloned());
                            self.skip_to_close();
                            v
                        }
                        Some(b'=') => {
                            self.i += 1;
                            Some(self.value())
                        }
                        _ => {
                            self.skip_to_close();
                            None
                        }
                    };
                    if let Some(v) = value {
                        if cells.len() < MAX_CELLS {
                            cells.push((name, v));
                        }
                    }
                }
                Some(_) => self.i += 1,
            }
        }
        let Some(id) = id else { return };
        let key = (scope.clone(), id);
        let at = match self.index.get(&key) {
            Some(&at) => at,
            None => {
                if !crate::job::room(self.rows.len(), MAX_ROWS, "rows") {
                    return;
                }
                self.rows.push(Row {
                    id,
                    scope,
                    ..Default::default()
                });
                self.index.insert(key, self.rows.len() - 1);
                self.rows.len() - 1
            }
        };
        let row = &mut self.rows[at];
        for (k, v) in cells {
            row.cells.insert(k, v);
        }
        // `[-ID` deletes; a row written again inside a table is back.
        if deleted {
            row.deleted = true;
        } else if in_table {
            row.deleted = false;
        }
    }

    /// `{ID:^SCOPE {meta} rows ... }`, `i` just after the `{`.
    fn table(&mut self) {
        self.skip_white();
        let _ = self.hex();
        let mut scope = String::new();
        if self.peek() == Some(b':') {
            self.i += 1;
            scope = self.scope();
        }
        loop {
            self.skip_white();
            match self.peek() {
                None => return,
                Some(b'}') => {
                    self.i += 1;
                    return;
                }
                // The table's meta data: skipped, braces counted.
                Some(b'{') => {
                    let mut depth = 0usize;
                    while let Some(b) = self.peek() {
                        self.i += 1;
                        match b {
                            b'{' => {
                                depth += 1;
                                if depth > MAX_DEPTH {
                                    return;
                                }
                            }
                            b'}' => {
                                depth -= 1;
                                if depth == 0 {
                                    break;
                                }
                            }
                            b'(' => self.skip_to_close(),
                            _ => {}
                        }
                    }
                }
                Some(b'[') => {
                    self.i += 1;
                    let table = if scope == MESSAGES {
                        ""
                    } else {
                        scope.as_str()
                    };
                    let table = table.to_string();
                    self.row(&table, true);
                }
                // `-ID`: the row leaves the table.
                Some(b'-') => {
                    self.i += 1;
                    if let Some(id) = self.hex() {
                        let key = (String::new(), id);
                        if let Some(&at) = self.index.get(&key) {
                            self.rows[at].deleted = true;
                        }
                    }
                }
                Some(b'@') => self.group(),
                // A row named without being written here.
                Some(b) if hex_digit(b).is_some() => {
                    let _ = self.hex();
                    if self.peek() == Some(b':') {
                        self.i += 1;
                        let _ = self.scope();
                    }
                }
                Some(_) => self.i += 1,
            }
        }
    }

    /// `@$${ID{@` and `@$$}ID}@`: the marks of a transaction, passed over.
    fn group(&mut self) {
        self.i += 1;
        while self.peek().is_some_and(|b| b != b'@') {
            self.i += 1;
        }
        self.i = (self.i + 1).min(self.d.len());
    }

    fn run(&mut self) {
        while self.i < self.d.len() {
            self.skip_white();
            match self.peek() {
                None => break,
                Some(b'<') => {
                    self.i += 1;
                    self.dictionary();
                }
                Some(b'{') => {
                    self.i += 1;
                    self.table();
                }
                Some(b'[') => {
                    self.i += 1;
                    self.row("", false);
                }
                Some(b'@') => self.group(),
                Some(_) => self.i += 1,
            }
        }
    }
}

/// Every row of the Mork file `data`, in the order first written.
pub fn parse(data: &[u8]) -> Vec<Row> {
    let mut p = Parser {
        d: data,
        i: 0,
        columns: HashMap::new(),
        values: HashMap::new(),
        rows: Vec::new(),
        index: HashMap::new(),
    };
    p.run();
    p.rows
}

/// The artefact kind of an index's rows.
pub const KIND: &str = "thunderbird.index";

/// `flags` bits of a message the index names (Thunderbird's `nsMsgMessageFlags`).
const FLAGS: &[(u32, &str)] = &[
    (0x0000_0001, "read"),
    (0x0000_0002, "replied"),
    (0x0000_0004, "marked"),
    (0x0000_0008, "expunged"),
    (0x0000_0010, "has re"),
    (0x0000_0020, "elided"),
    (0x0000_0040, "feed"),
    (0x0000_1000, "forwarded"),
    (0x0001_0000, "new"),
    (0x0080_0000, "offline"),
    (0x0020_0000, "imap deleted"),
    (0x1000_0000, "attachment"),
];
const OFFLINE: u32 = 0x0080_0000;
const EXPUNGED: u32 = 0x0000_0008;
const IMAP_DELETED: u32 = 0x0020_0000;

fn hex_of(row: &Row, col: &str) -> Option<u64> {
    u64::from_str_radix(row.cells.get(col)?.trim(), 16).ok()
}

/// Seconds since 1970 (UTC) as `YYYY-MM-DD HH:MM:SS`; 0 is no date.
fn when(seconds: Option<u64>) -> Option<String> {
    let s = i64::try_from(seconds.filter(|&s| s != 0)?).ok()?;
    crate::dates::text(s)
}

/// What the index alone says of a message the mailbox may not hold.
/// `imap`: the folder is an IMAP one (its bodies are downloaded only for
/// offline use); a local folder's messages are all in its mbox.
fn state(row: &Row, flags: u32, imap: bool) -> &'static str {
    if row.deleted {
        "removed from the index"
    } else if flags & (EXPUNGED | IMAP_DELETED) != 0 {
        "deleted on the server"
    } else if imap && flags & OFFLINE == 0 && hex_of(row, "msgOffset").is_none() {
        "header only"
    } else {
        "stored"
    }
}

/// The messages of the index `data` as artefacts, each with what the index
/// alone says of it (`state`): an IMAP message never downloaded (*header only*:
/// the headers and the start of its text are all there is), one the server or
/// the user deleted, one whose row was removed from the index, or one the index
/// says is *stored*. What the mailbox next to it really holds is only known once
/// that is read: `Case::reconcile_folder_indexes` drops the rows of the
/// messages it has and marks the others.
pub fn artifacts(
    data: &[u8],
    account: &str,
    folder: &str,
    imap: bool,
) -> Vec<crate::case::windows_artifacts::NewArtifact> {
    use serde_json::{json, Value};
    let mut out = Vec::new();
    for row in parse(data) {
        let c = |k: &str| row.cells.get(k).filter(|v| !v.is_empty()).cloned();
        let is_message = row.scope.is_empty()
            && (c("subject").is_some() || c("message-id").is_some() || c("sender").is_some());
        if !is_message {
            continue;
        }
        let flags = hex_of(&row, "flags").map_or(0, |f| f as u32);
        let state = state(&row, flags, imap);
        // The values are as the message carried them: encoded words, addresses.
        let line = |v: Option<String>| v.map(|v| v.replace(['\r', '\n'], " ")).unwrap_or_default();
        let head = format!(
            "Subject: {}\r\nFrom: {}\r\nTo: {}\r\nCc: {}\r\n\r\n",
            line(c("subject")),
            line(c("sender")),
            line(c("recipients")),
            line(c("ccList")),
        );
        let read = super::message::summarize_head(head.as_bytes());
        let from = match (read.from_name.is_empty(), read.from_addr.is_empty()) {
            (false, false) => format!("{} <{}>", read.from_name, read.from_addr),
            (true, false) => read.from_addr.clone(),
            _ => read.from_name.clone(),
        };
        let date = when(hex_of(&row, "date"));
        let mut a = crate::case::windows_artifacts::NewArtifact {
            kind: KIND.into(),
            title: Some(read.subject.clone()).filter(|s| !s.is_empty()),
            occurred: date.clone().or_else(|| when(hex_of(&row, "dateReceived"))),
            origin_locator: Some(format!("row {:X}", row.id)),
            ..Default::default()
        };
        let d = &mut a.data;
        let mut put = |k: &str, v: Option<String>| {
            if let Some(v) = v.filter(|v| !v.is_empty()) {
                d.insert(k.into(), Value::String(v));
            }
        };
        put("subject", Some(read.subject));
        put("from", Some(from));
        put("to", Some(read.to));
        put("cc", Some(read.cc));
        put("date", date);
        put("received", when(hex_of(&row, "dateReceived")));
        put("message_id", c("message-id"));
        put("flags", Some(format!("{flags:X}")).filter(|_| flags != 0));
        put(
            "flag_names",
            Some(
                FLAGS
                    .iter()
                    .filter(|(bit, _)| flags & bit != 0)
                    .map(|(_, n)| *n)
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
        );
        put("state", Some(state.into()));
        put("keywords", c("keywords"));
        put("preview", c("preview"));
        put("account", Some(account.to_string()));
        put("folder", Some(folder.to_string()));
        if let Some(size) = hex_of(&row, "size") {
            d.insert("size".into(), json!(size));
        }
        out.push(a);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A trimmed folder index in the shape of a real one: the column names,
    /// values, a thread table holding a message row, a message row at top
    /// level, an update of it, a thread row and a deleted message.
    const MSF: &str = "// <!-- <mdb:mork:z v=\"1.4\"/> -->\n\
< <(a=c)> // (f=iso-8859-1)\n\
  (81=subject)(82=sender)(83=message-id)(85=recipients)(86=date)(87=size)\n\
  (88=flags)(9D=msgOffset)(BE=dateReceived)(CD=preview)\n\
  (80=ns:msg:db:row:scope:msgs:all)(9C=threadRoot)>\n\
<(A3=Fwd: =?UTF-8?B?w4l0w6k=?= \\\n\
suite)(A4=Ann <ann@x.org>)(A5=<id1@x.org>)(A6=6553f100)(A7=1f4)(A8=Bob <bob@x.org>)\n\
 (A9=Le d$C3$A9but du message \\) fin)>\n\
{1:^80 {(k^97:c)(s=9)}\n\
  [1C6A(^88=1)(^82^A4)(^85^A8)(^81^A3)(^83^A5)(^86^A6)(^BE^A6)(^87^A7)(^CD^A9)]\n\
  [1C6B(^88=0)(^9D=2a0)(^81=stored)]\n\
}\n\
@$${4FAF8{@\n\
[1C6A(^88=3)]\n\
<(B0=other)>\n\
[C5:m(^9C^B0)]\n\
@$$}4FAF8}@\n\
{1E99:^80 {(k^98:c)(s=9)D1:m } [1C6C(^88=1)(^81=gone)] 1C6D }\n\
{1E99:^80 -1C6C }\n";

    fn find<'a>(rows: &'a [Row], id: u64, scope: &str) -> Option<&'a Row> {
        rows.iter().find(|r| r.id == id && r.scope == scope)
    }

    #[test]
    fn cells_are_read_by_reference_and_inline_with_their_escapes() {
        let rows = parse(MSF.as_bytes());
        let m = find(&rows, 0x1C6A, "").expect("the message");
        assert_eq!(m.cells["subject"], "Fwd: =?UTF-8?B?w4l0w6k=?= suite");
        assert_eq!(m.cells["sender"], "Ann <ann@x.org>");
        assert_eq!(m.cells["recipients"], "Bob <bob@x.org>");
        assert_eq!(m.cells["message-id"], "<id1@x.org>");
        assert_eq!(m.cells["date"], "6553f100");
        assert_eq!(m.cells["size"], "1f4");
        // `$C3$A9` is a byte and `\)` a parenthesis.
        assert_eq!(m.cells["preview"], "Le début du message ) fin");
        let s = find(&rows, 0x1C6B, "").unwrap();
        assert_eq!(
            (s.cells["subject"].as_str(), s.cells["msgOffset"].as_str()),
            ("stored", "2a0")
        );
    }

    #[test]
    fn a_later_row_updates_the_cells_and_scopes_are_kept_apart() {
        let rows = parse(MSF.as_bytes());
        // The update `[1C6A(^88=3)]` replaced the flags, kept the rest.
        let m = find(&rows, 0x1C6A, "").unwrap();
        assert_eq!(m.cells["flags"], "3");
        assert!(m.cells.contains_key("subject"));
        // A thread row (scope `m`) is not a message.
        let t = find(&rows, 0xC5, "m").unwrap();
        assert_eq!(t.cells["threadRoot"], "other");
        assert!(find(&rows, 0xC5, "").is_none());
    }

    #[test]
    fn a_row_removed_from_its_table_is_kept_flagged() {
        let rows = parse(MSF.as_bytes());
        let gone = find(&rows, 0x1C6C, "").expect("kept");
        assert!(gone.deleted);
        assert_eq!(gone.cells["subject"], "gone");
        assert!(!find(&rows, 0x1C6A, "").unwrap().deleted);
    }

    #[test]
    fn a_damaged_index_never_panics() {
        let data = MSF.as_bytes();
        for cut in 0..data.len() {
            let _ = parse(&data[..cut]);
        }
        let mut bad = data.to_vec();
        for at in (0..bad.len()).step_by(7) {
            let old = bad[at];
            bad[at] = b"()[]{}<>^$\\@-:= \n"[at % 17];
            let _ = parse(&bad);
            bad[at] = old;
        }
        let _ = parse(&[]);
        let _ = parse(&vec![b'('; 10_000]);
        let _ = parse(&vec![b'{'; 10_000]);
        let _ = parse(&b"[A(^1=".repeat(5_000));
    }

    #[test]
    fn every_message_row_is_an_artefact_with_what_the_index_says_of_it() {
        let imap = artifacts(MSF.as_bytes(), "imap.x.org", "INBOX", true);
        let states: Vec<_> = imap
            .iter()
            .map(|a| {
                (
                    a.title.clone().unwrap_or_default(),
                    a.data["state"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        // 1C6A: no offset, not offline: headers only. 1C6B has an offset:
        // stored. 1C6C was removed from its table.
        assert_eq!(
            states,
            [
                ("Fwd: Été suite".to_string(), "header only".to_string()),
                ("stored".to_string(), "stored".to_string()),
                ("gone".to_string(), "removed from the index".to_string()),
            ]
        );
        let m = &imap[0];
        assert_eq!(m.data["from"], "Ann <ann@x.org>");
        assert_eq!(m.data["date"], "2023-11-14 22:13:20");
        assert_eq!(m.data["size"], 500);
        assert_eq!(m.data["preview"], "Le début du message ) fin");
        assert_eq!(m.data["flag_names"], "read, replied");
        assert_eq!(m.data["message_id"], "<id1@x.org>");
        // A local folder holds its bodies: its rows are stored, the removed one is told.
        let local = artifacts(MSF.as_bytes(), "Local Folders", "Inbox", false);
        assert_eq!(local.len(), 3);
        assert_eq!(local[0].data["state"], "stored");
        assert_eq!(local[2].data["state"], "removed from the index");
    }

    /// `FORENSICS_MSF=<a .msf file>`: what a real index gives.
    #[test]
    #[ignore]
    fn real_index_reads() {
        let Ok(path) = std::env::var("FORENSICS_MSF") else {
            return;
        };
        let data = std::fs::read(path).unwrap();
        let started = std::time::Instant::now();
        let rows = parse(&data);
        let messages = rows.iter().filter(|r| r.scope.is_empty()).count();
        let removed = rows
            .iter()
            .filter(|r| r.scope.is_empty() && r.deleted)
            .count();
        println!(
            "{} bytes, {} rows ({messages} messages, {removed} removed) in {:?}",
            data.len(),
            rows.len(),
            started.elapsed()
        );
        for imap in [true, false] {
            let found = artifacts(&data, "acct", "folder", imap);
            let mut by_state: BTreeMap<String, usize> = BTreeMap::new();
            for a in &found {
                *by_state
                    .entry(a.data["state"].as_str().unwrap().to_string())
                    .or_default() += 1;
            }
            println!("imap={imap}: {} artefacts {by_state:?}", found.len());
            for a in found.iter().take(3) {
                println!("   {:?}", a.data);
            }
        }
    }
}
