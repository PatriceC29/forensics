//! The places an iPhone's applications kept: what Apple Maps was asked, the
//! locations the "Personalization Portrait" learned from the applications, and
//! the cities of the Weather application. One table of the iOS catalogue
//! (`ios.locations`), the origin of each row in its `source` column.
//!
//! The formats are the ones iLEAPP documents (`mapsSync`,
//! `personalizationPortrait`, `weatherAppLocations`); no code of it is used.

use super::*;

pub(crate) const MAPS: &str = "Apple Maps search history";
pub(crate) const PORTRAIT: &str = "Personalization Portrait";
pub(crate) const WEATHER: &str = "Weather";

fn place(source: &str) -> NewArtifact {
    let mut a = row("ios.locations");
    put(&mut a, "source", Some(source.to_string()));
    a
}

/// A coordinate as text, when it is one (a store writes 0 or a huge
/// placeholder for a place it does not know).
fn degrees(v: Option<f64>, limit: f64) -> Option<String> {
    v.filter(|d| d.is_finite() && d.abs() <= limit && *d != 0.0)
        .map(|d| format!("{d:.6}"))
}

fn join(parts: &[Option<String>], sep: &str) -> Option<String> {
    let v: Vec<&str> = parts
        .iter()
        .filter_map(|p| p.as_deref())
        .filter(|p| !p.is_empty())
        .collect();
    (!v.is_empty()).then(|| v.join(sep))
}

/// `Maps/MapsSync_0.0.1`: what the user searched, and the place the search
/// led to (`ZHISTORYITEM`: the query, the name shown, the coordinates).
pub(crate) fn maps_history(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let mut rows = Vec::new();
    for r in table_rows(&db, "ZHISTORYITEM", Some("z_pk")) {
        let query = text_of(&r, "zquery");
        let shown = text_of(&r, "zlocationdisplay");
        let (lat, lon) = (
            degrees(real_of(&r, "zlatitude"), 90.0),
            degrees(real_of(&r, "zlongitude"), 180.0),
        );
        if query.is_none() && shown.is_none() && lat.is_none() {
            continue;
        }
        let mut a = place(MAPS);
        let time = real_of(&r, "zcreatetime").and_then(cocoa);
        a.occurred = time.clone();
        a.title = shown.clone().or_else(|| query.clone());
        put(&mut a, "time", time);
        put(&mut a, "name", shown);
        put(&mut a, "detail", query.map(|q| format!("search: {q}")));
        put(&mut a, "latitude", lat);
        put(&mut a, "longitude", lon);
        rows.push(a);
    }
    Ok(rows)
}

/// `PersonalizationPortrait/PPSQLDatabase.db`: the places the system learned
/// from the applications (`loc_records`, with the application and the time in
/// `sources`).
pub(crate) fn portrait(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let sources: std::collections::HashMap<i64, (Option<String>, Option<String>)> =
        table_rows(&db, "sources", Some("id"))
            .iter()
            .filter_map(|r| {
                Some((
                    int_of(r, "id")?,
                    (
                        int_of(r, "seconds_from_1970").and_then(crate::util::unix_seconds_text),
                        text_of(r, "bundle_id"),
                    ),
                ))
            })
            .collect();
    let mut rows = Vec::new();
    for r in table_rows(&db, "loc_records", Some("id")) {
        let (time, bundle) = int_of(&r, "source_id")
            .and_then(|s| sources.get(&s).cloned())
            .unwrap_or_default();
        let (lat, lon) = (
            degrees(real_of(&r, "cll_latitude_degrees"), 90.0),
            degrees(real_of(&r, "cll_longitude_degrees"), 180.0),
        );
        let name = text_of(&r, "clp_name");
        let street = join(
            &[
                text_of(&r, "clp_subthoroughfare"),
                text_of(&r, "clp_thoroughfare"),
            ],
            " ",
        );
        let town = join(
            &[text_of(&r, "clp_postalcode"), text_of(&r, "clp_locality")],
            " ",
        );
        let address = join(&[street, town, text_of(&r, "clp_country")], ", ");
        if name.is_none() && address.is_none() && lat.is_none() {
            continue;
        }
        let mut a = place(PORTRAIT);
        a.occurred = time.clone();
        a.title = name.clone().or_else(|| address.clone());
        put(&mut a, "time", time);
        put(&mut a, "name", name);
        put(&mut a, "address", address);
        put(&mut a, "latitude", lat);
        put(&mut a, "longitude", lon);
        put(&mut a, "bundle_id", bundle);
        put(
            &mut a,
            "category",
            int_of(&r, "category").map(|c| c.to_string()),
        );
        rows.push(a);
    }
    Ok(rows)
}

/// `group.com.apple.weather.plist`: the cities the user follows, and the
/// "local" weather -- the place the phone was in when it last looked.
pub(crate) fn weather(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(d) = doc.as_dictionary() else {
        return Ok(Vec::new());
    };
    let updated = plist_date(d.get("LastUpdated"));
    let mut rows = Vec::new();
    let mut city = |c: &plist::Dictionary, local: bool| {
        let (lat, lon) = (
            degrees(show(c.get("Lat")).and_then(|v| v.parse().ok()), 90.0),
            degrees(show(c.get("Lon")).and_then(|v| v.parse().ok()), 180.0),
        );
        let name = show(c.get("Name"));
        if name.is_none() && lat.is_none() {
            return;
        }
        let time = plist_date(c.get("UpateTime"))
            .or_else(|| plist_date(c.get("UpdateTime")))
            .or_else(|| updated.clone());
        let mut a = place(WEATHER);
        a.occurred = time.clone();
        a.title = name.clone();
        put(&mut a, "time", time);
        put(&mut a, "name", name);
        put(&mut a, "address", show(c.get("Country")));
        put(&mut a, "latitude", lat);
        put(&mut a, "longitude", lon);
        put(
            &mut a,
            "detail",
            Some(if local { "local weather" } else { "saved city" }.to_string()),
        );
        rows.push(a);
    };
    if let Some(cities) = d.get("Cities").and_then(Plist::as_array) {
        for c in cities.iter().filter_map(Plist::as_dictionary) {
            city(c, false);
        }
    }
    if let Some(local) = d.get("LocalWeather").and_then(Plist::as_dictionary) {
        city(local, true);
    }
    Ok(rows)
}

pub(crate) const UBER_SEARCH: &str = "Uber: place searched";
pub(crate) const UBER_PLACE: &str = "Uber: place saved";
pub(crate) const UBER_POSITION: &str = "Uber: position of the phone";

/// A JSON value's text (a string, or a number as written).
fn json_text(v: Option<&serde_json::Value>) -> Option<String> {
    match v? {
        serde_json::Value::String(s) if !s.is_empty() => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn json_degrees(v: Option<&serde_json::Value>, limit: f64) -> Option<String> {
    degrees(v.and_then(serde_json::Value::as_f64), limit)
}

fn ms_text(ms: Option<i64>) -> Option<String> {
    crate::util::unix_millis_text(ms.filter(|t| *t > 0)?)
}

/// Uber's `Documents/database.db`: the places the user searched (`hits`, with
/// their time) and the places the application kept (`place`: name, address and
/// categories in the JSON `place_result`).
pub(crate) fn uber_places(input: &Input) -> Result<Vec<NewArtifact>, String> {
    // Any application's `Documents/database.db` comes here in a full
    // extraction: one that is not Uber's (another format, encrypted, no
    // `place` table) gives nothing, never a failure.
    let Some(db) = open_db(input)
        .ok()
        .filter(|d| matches!(d.table("place"), Ok(Some(_))))
    else {
        return Ok(Vec::new());
    };
    let coordinates = |r: &BTreeMap<String, Value>| {
        (
            degrees(
                real_of(r, "latitude").or_else(|| real_of(r, "latitude_v2")),
                90.0,
            ),
            degrees(
                real_of(r, "longitude").or_else(|| real_of(r, "longitude_v2")),
                180.0,
            ),
        )
    };
    let places = table_rows(&db, "place", Some("_id"));
    let by_id: std::collections::HashMap<i64, &BTreeMap<String, Value>> = places
        .iter()
        .filter_map(|p| Some((int_of(p, "_id")?, p)))
        .collect();
    let mut rows = Vec::new();
    for h in table_rows(&db, "hits", Some("_id")) {
        let time = ms_text(int_of(&h, "timestamp_ms"));
        let Some(p) = int_of(&h, "fk_place_row_id").and_then(|id| by_id.get(&id)) else {
            continue;
        };
        let (lat, lon) = coordinates(p);
        let name = text_of(p, "title_segment");
        let mut a = place(UBER_SEARCH);
        a.occurred = time.clone();
        a.title = name.clone();
        put(&mut a, "time", time);
        put(&mut a, "name", name);
        put(&mut a, "address", text_of(p, "subtitle_segment"));
        put(&mut a, "latitude", lat);
        put(&mut a, "longitude", lon);
        put(&mut a, "category", text_of(p, "tag"));
        rows.push(a);
    }
    for p in &places {
        let result: Option<serde_json::Value> =
            text_of(p, "place_result").and_then(|j| serde_json::from_str(&j).ok());
        let loc = result.as_ref().and_then(|r| r.get("location"));
        let name = json_text(loc.and_then(|l| l.get("addressLine1")));
        let address = json_text(loc.and_then(|l| l.get("fullAddress")));
        let (lat, lon) = coordinates(p);
        if name.is_none() && address.is_none() && lat.is_none() {
            continue;
        }
        let time = ms_text(int_of(p, "timestamp_ms"));
        let categories = loc
            .and_then(|l| l.get("categories"))
            .and_then(|c| c.as_array())
            .map(|c| {
                c.iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|c| !c.is_empty());
        let mut a = place(UBER_PLACE);
        a.occurred = time.clone();
        a.title = name.clone().or_else(|| address.clone());
        put(&mut a, "time", time);
        put(&mut a, "name", name);
        put(&mut a, "address", address);
        put(&mut a, "latitude", lat);
        put(&mut a, "longitude", lon);
        put(&mut a, "category", text_of(p, "tag"));
        put(&mut a, "detail", categories);
        rows.push(a);
    }
    Ok(rows)
}

/// Uber's `Documents/ur_message.db`: the messages the application queued, each
/// carrying where the phone was (`meta.location`: time, city, coordinates,
/// accuracy and speed) -- a trail of the phone's positions.
pub(crate) fn uber_positions(input: &Input) -> Result<Vec<NewArtifact>, String> {
    // As `uber_places`: another application's file of that name gives nothing.
    let Some(db) = open_db(input)
        .ok()
        .filter(|d| matches!(d.table("message"), Ok(Some(_))))
    else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    // The queue can be large (12 MB in a case): two columns read, each message
    // turned into its row (or nothing) as it is read.
    scan_columns(
        &db,
        "message",
        "auto_row_id",
        &["message_type", "content"],
        &mut |v| {
            if room(rows.len(), MAX_ROWS, "positions") {
                rows.extend(uber_position(&v[0], &v[1]));
            }
        },
    );
    Ok(rows)
}

/// The position one queued message carries, if it carries one.
fn uber_position(kind: &Value, content: &Value) -> Option<NewArtifact> {
    let content: serde_json::Value = match content {
        Value::Text(t) => serde_json::from_str(t).ok()?,
        Value::Blob(b) => serde_json::from_slice(b).ok()?,
        _ => return None,
    };
    let meta = content.pointer("/jsonConformingObject/meta")?;
    let loc = meta.get("location");
    let lat = json_degrees(loc.and_then(|l| l.get("latitude")), 90.0)?;
    let lon = json_degrees(loc.and_then(|l| l.get("longitude")), 180.0)?;
    let time = ms_text(
        loc.and_then(|l| l.get("gps_time_ms"))
            .and_then(serde_json::Value::as_i64)
            .or_else(|| meta.get("time_ms").and_then(serde_json::Value::as_i64)),
    );
    let detail = join(
        &[
            json_text(loc.and_then(|l| l.get("horizontal_accuracy")))
                .map(|a| format!("accuracy {a} m")),
            json_text(loc.and_then(|l| l.get("speed"))).map(|s| format!("speed {s}")),
            kind.as_text()
                .filter(|t| !t.is_empty())
                .map(|t| format!("message {t}")),
        ],
        ", ",
    );
    let city = json_text(loc.and_then(|l| l.get("city")));
    let mut a = place(UBER_POSITION);
    a.occurred = time.clone();
    a.title = city.clone();
    put(&mut a, "time", time);
    put(&mut a, "name", city);
    put(&mut a, "latitude", Some(lat));
    put(&mut a, "longitude", Some(lon));
    put(&mut a, "detail", detail);
    Some(a)
}
