//! `browsers.addresses`, "Adresses enregistrées": the addresses a Chromium
//! profile fills forms with (`Web Data`), one row an address -- names, e-mail,
//! telephone, company, street, city, postcode, region, country, how often and
//! when it was used. Three generations of tables:
//!
//! - since 2024: `local_addresses` (and Edge's `edge_server_addresses`) with
//!   their `..._type_tokens` (`guid`, `type`: Chromium's field type, `value`);
//! - 2023: `addresses` and `address_type_tokens`, the same shape;
//! - before: `autofill_profiles` (street, city... in columns) and
//!   `autofill_profile_names`, `_emails`, `_phones` by `guid`.
//!
//! Format: Chromium's `components/autofill/core/browser/webdata/` and
//! `field_types.h` (described, not copied). Checked on a real Edge profile
//! (an address of an e-mail and a country); the older tables on constructed
//! ones.

use std::collections::BTreeMap;

use super::{each_row, get, put, small_row, text, unix_secs, Input, NewArtifact, Value, MAX_SMALL};

const KIND: &str = "browsers.addresses";

/// The column a Chromium field type goes to (`field_types.h`); the others are
/// kept in `other_fields` with their number.
fn column_of(field_type: i64) -> Option<&'static str> {
    Some(match field_type {
        3 => "first_name",
        4 => "middle_name",
        5 => "last_name",
        7 => "full_name",
        9 => "email",
        14 => "phone",
        30 => "address_line1",
        31 => "address_line2",
        33 => "city",
        34 => "region",
        35 => "postcode",
        36 => "country",
        60 => "company",
        77 => "street_address",
        81 => "dependent_locality",
        _ => return None,
    })
}

/// An address being gathered: its columns, its other fields.
#[derive(Default)]
struct Address {
    fields: BTreeMap<&'static str, String>,
    other: Vec<String>,
    use_count: Option<i64>,
    used: Option<String>,
    modified: Option<String>,
    origin: &'static str,
}

/// The addresses of a `Web Data` database.
pub(super) fn chromium(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let mut addresses: BTreeMap<String, Address> = BTreeMap::new();
    // The two later generations: an address's row, its tokens.
    for (table, tokens, origin) in [
        ("local_addresses", "local_addresses_type_tokens", "local"),
        (
            "edge_server_addresses",
            "edge_server_addresses_type_tokens",
            "Edge account",
        ),
        ("addresses", "address_type_tokens", "local"),
    ] {
        each_row(input, table, &mut |c, _, v| {
            let g = |n: &str| get(v, c.at(n));
            if let Some(guid) = text(g("guid")) {
                let a = addresses.entry(guid).or_default();
                a.use_count = g("use_count").and_then(Value::as_int);
                a.used = unix_secs(g("use_date"));
                a.modified = unix_secs(g("date_modified"));
                a.origin = origin;
            }
            addresses.len() < MAX_SMALL
        })?;
        each_row(input, tokens, &mut |c, _, v| {
            let g = |n: &str| get(v, c.at(n));
            let (Some(guid), Some(t), Some(value)) = (
                text(g("guid")),
                g("type").and_then(Value::as_int),
                text(g("value")),
            ) else {
                return true;
            };
            let a = addresses.entry(guid).or_default();
            if a.origin.is_empty() {
                a.origin = origin;
            }
            match column_of(t) {
                Some(col) => {
                    a.fields.entry(col).or_insert(value);
                }
                None if a.other.len() < 64 => a.other.push(format!("{t} = {value}")),
                None => {}
            }
            true
        })?;
    }
    // The oldest: the profile's columns, then its names, e-mails, telephones.
    each_row(input, "autofill_profiles", &mut |c, _, v| {
        let g = |n: &str| get(v, c.at(n));
        let Some(guid) = text(g("guid")) else {
            return true;
        };
        let a = addresses.entry(guid).or_default();
        for (col, name) in [
            ("company_name", "company"),
            ("street_address", "street_address"),
            ("dependent_locality", "dependent_locality"),
            ("city", "city"),
            ("state", "region"),
            ("zipcode", "postcode"),
            ("country_code", "country"),
        ] {
            if let Some(value) = text(g(col)) {
                a.fields.insert(name, value);
            }
        }
        a.use_count = g("use_count").and_then(Value::as_int);
        a.used = unix_secs(g("use_date"));
        a.modified = unix_secs(g("date_modified"));
        a.origin = "local";
        addresses.len() < MAX_SMALL
    })?;
    for (table, cols) in [
        (
            "autofill_profile_names",
            &[
                ("first_name", "first_name"),
                ("middle_name", "middle_name"),
                ("last_name", "last_name"),
                ("full_name", "full_name"),
            ][..],
        ),
        ("autofill_profile_emails", &[("email", "email")][..]),
        ("autofill_profile_phones", &[("number", "phone")][..]),
    ] {
        each_row(input, table, &mut |c, _, v| {
            let g = |n: &str| get(v, c.at(n));
            let Some(guid) = text(g("guid")) else {
                return true;
            };
            if let Some(a) = addresses.get_mut(&guid) {
                for (col, name) in cols {
                    if let Some(value) = text(g(col)) {
                        a.fields.entry(name).or_insert(value);
                    }
                }
            }
            true
        })?;
    }
    let mut rows = Vec::new();
    for (guid, a) in addresses {
        if a.fields.is_empty() && a.other.is_empty() {
            continue;
        }
        let mut r = small_row(KIND, b, p);
        r.title = a
            .fields
            .get("full_name")
            .or_else(|| a.fields.get("email"))
            .or_else(|| a.fields.get("street_address"))
            .cloned();
        r.occurred = a.used.clone().or_else(|| a.modified.clone());
        r.origin_locator = Some(format!("address {guid}"));
        for (k, v) in a.fields {
            put(&mut r, k, Some(v));
        }
        put(&mut r, "other_fields", Some(a.other.join("\n")));
        if let Some(n) = a.use_count {
            r.data.insert("times_used".into(), n.into());
        }
        put(&mut r, "date_last_used", a.used);
        put(&mut r, "date_modified", a.modified);
        put(&mut r, "source", Some(a.origin.to_string()));
        rows.push(r);
    }
    Ok(rows)
}

const CARDS: &str = "browsers.payment_cards";

/// The payment cards of a `Web Data` database: the cards of the Google account
/// (`masked_credit_cards`: holder, network, last four digits, expiry, product
/// -- the device never has their number; `server_card_metadata`: use) and the
/// ones saved on the device (`credit_cards`: holder, expiry, nickname, use, and
/// the number, sealed like the profile's passwords and opened the same way --
/// the profile's key, the case's secrets; Chrome for Android keeps it plain).
pub(super) fn cards(input: &Input, b: &str, p: &str) -> Result<Vec<NewArtifact>, String> {
    let mut used: BTreeMap<String, (Option<i64>, Option<String>)> = BTreeMap::new();
    each_row(input, "server_card_metadata", &mut |c, _, v| {
        let g = |n: &str| get(v, c.at(n));
        if let Some(id) = text(g("id")) {
            used.insert(
                id,
                (
                    g("use_count").and_then(Value::as_int),
                    unix_secs(g("use_date")),
                ),
            );
        }
        used.len() < MAX_SMALL
    })?;
    let expiry = |m: Option<i64>, y: Option<i64>| match (m, y) {
        (Some(m), Some(y)) if m > 0 && y > 0 => Some(format!("{m:02}/{y}")),
        _ => None,
    };
    let keys = super::ValueKeys::new(input, b);
    let mut rows = Vec::new();
    each_row(input, "masked_credit_cards", &mut |c, _, v| {
        let g = |n: &str| get(v, c.at(n));
        let mut r = small_row(CARDS, b, p);
        let last_four = text(g("last_four"));
        r.title = text(g("name_on_card")).or_else(|| last_four.clone());
        put(&mut r, "name_on_card", text(g("name_on_card")));
        put(&mut r, "network", text(g("network")));
        put(&mut r, "last_four", last_four);
        put(
            &mut r,
            "expiration",
            expiry(
                g("exp_month").and_then(Value::as_int),
                g("exp_year").and_then(Value::as_int),
            ),
        );
        put(&mut r, "nickname", text(g("nickname")));
        put(
            &mut r,
            "issuer",
            text(g("product_description")).or_else(|| text(g("bank_name"))),
        );
        put(&mut r, "source", Some("Google account".into()));
        if let Some((count, date)) = text(g("id")).and_then(|id| used.get(&id).cloned()) {
            if let Some(n) = count {
                r.data.insert("times_used".into(), n.into());
            }
            r.occurred = date.clone();
            put(&mut r, "date_last_used", date);
        }
        rows.push(r);
        rows.len() < MAX_SMALL
    })?;
    each_row(input, "credit_cards", &mut |c, _, v| {
        let g = |n: &str| get(v, c.at(n));
        let mut r = small_row(CARDS, b, p);
        r.title = text(g("name_on_card")).or_else(|| text(g("nickname")));
        r.occurred = unix_secs(g("use_date")).or_else(|| unix_secs(g("date_modified")));
        put(&mut r, "name_on_card", text(g("name_on_card")));
        put(
            &mut r,
            "expiration",
            expiry(
                g("expiration_month").and_then(Value::as_int),
                g("expiration_year").and_then(Value::as_int),
            ),
        );
        put(&mut r, "nickname", text(g("nickname")));
        if let Some(sealed) = g("card_number_encrypted")
            .and_then(Value::as_blob)
            .filter(|b| !b.is_empty())
        {
            // Plain digits (Android), else opened with the profile's key.
            let plain = std::str::from_utf8(sealed)
                .ok()
                .filter(|t| t.len() >= 8 && t.bytes().all(|c| c.is_ascii_digit()))
                .map(String::from)
                .or_else(|| keys.decrypt(sealed));
            match plain {
                Some(number) => {
                    let last = number
                        .get(number.len().saturating_sub(4)..)
                        .map(String::from);
                    put(&mut r, "last_four", last);
                    put(&mut r, "card_number", Some(number));
                }
                None => put(&mut r, "protected", Some(keys.why(sealed).into())),
            }
        }
        if let Some(n) = g("use_count").and_then(Value::as_int) {
            r.data.insert("times_used".into(), n.into());
        }
        put(&mut r, "date_last_used", unix_secs(g("use_date")));
        put(&mut r, "date_modified", unix_secs(g("date_modified")));
        put(&mut r, "source", Some("this device".into()));
        rows.push(r);
        rows.len() < MAX_SMALL
    })?;
    Ok(rows)
}
