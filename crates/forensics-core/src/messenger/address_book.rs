//! The phone's own address book (`Library/AddressBook/AddressBook.sqlitedb` of
//! an iPhone), which names the numbers and the addresses that the applications
//! of the phone only know by identifier: the Messages (`ios_messages`) and
//! WhatsApp use it.

use std::collections::HashMap;

use crate::sqlite::rows::{int, table_rows_up_to, text};
use crate::sqlite::Database;

/// Rows read of a table at most.
const MAX_ROWS: usize = 3_000_000;

/// The key a phone number is told by: its last nine digits.
pub(super) fn phone_key(number: &str) -> Option<String> {
    let digits: Vec<char> = number.chars().filter(char::is_ascii_digit).collect();
    (digits.len() >= 7).then(|| digits[digits.len().saturating_sub(9)..].iter().collect())
}

/// The people of the phone's address book: their name and, by number (the last
/// nine digits) or by e-mail address (lower case), the row they are.
#[derive(Default)]
pub struct AddressBook {
    pub(super) names: HashMap<i64, String>,
    by_number: HashMap<String, i64>,
    by_email: HashMap<String, i64>,
}

impl AddressBook {
    pub fn read(book: &Database) -> Self {
        let mut out = AddressBook::default();
        for r in table_rows_up_to(book, "ABPerson", Some("ROWID"), MAX_ROWS) {
            let name = [text(&r, "First"), text(&r, "Last")]
                .into_iter()
                .flatten()
                .map(|n| n.trim().to_string())
                .filter(|n| !n.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            let name = if name.is_empty() {
                text(&r, "Organization").map(|o| o.trim().to_string())
            } else {
                Some(name)
            };
            if let (Some(id), Some(name)) = (int(&r, "ROWID"), name.filter(|n| !n.is_empty())) {
                out.names.insert(id, name);
            }
        }
        for r in table_rows_up_to(book, "ABMultiValue", Some("UID"), MAX_ROWS) {
            let (Some(person), Some(value)) = (int(&r, "record_id"), text(&r, "value")) else {
                continue;
            };
            if !out.names.contains_key(&person) {
                continue;
            }
            match int(&r, "property") {
                Some(3) => {
                    if let Some(key) = phone_key(&value) {
                        out.by_number.entry(key).or_insert(person);
                    }
                }
                Some(4) => {
                    out.by_email
                        .entry(value.trim().to_lowercase())
                        .or_insert(person);
                }
                _ => {}
            }
        }
        out
    }

    /// The row of the person a handle (a number or an e-mail address) is.
    pub(super) fn person(&self, handle: &str) -> Option<i64> {
        if handle.contains('@') {
            self.by_email.get(&handle.trim().to_lowercase()).copied()
        } else {
            self.by_number.get(&phone_key(handle)?).copied()
        }
    }

    /// Whether the address book names no one.
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// The name of a WhatsApp identifier (`33…@s.whatsapp.net`), by its number.
    pub fn name_of_whatsapp(&self, jid: &str) -> Option<&String> {
        self.name_of(jid.strip_suffix("@s.whatsapp.net")?)
    }

    pub fn name_of(&self, handle: &str) -> Option<&String> {
        self.names.get(&self.person(handle)?)
    }
}
