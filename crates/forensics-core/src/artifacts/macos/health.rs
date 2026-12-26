//! The Health application's store of an iPhone (`Library/Health/healthdb_secure.sqlite`,
//! with the sources and devices of `healthdb.sqlite` beside it): the quantities
//! the phone and its watch measured (heart rate, steps, distance...), the
//! nights, the workouts. One table of the iOS catalogue, `ios.health`.
//!
//! `samples` says what and when (`data_type`, `start_date`, `end_date`, Core
//! Data seconds), `quantity_samples` the measure, `category_samples` the sleep
//! stage, `workouts` a session; `objects` and `data_provenances` say which
//! source, device and time zone recorded it. The format is the one iLEAPP
//! documents (`health`); no code of it is used.
//!
//! The tables hold a row per measure -- tens of millions on a phone used for
//! years. They are read column by column into one compact record per sample
//! kept (no map keyed by every row of `objects`), joined by binary search on
//! the sample's id, and the rows go out in parts.

use std::collections::HashMap;

use super::*;

/// Samples kept at most (about 48 bytes each); the others are counted and said.
const MAX_SAMPLES: usize = 2_000_000;
/// Rows handed out at a time.
const PART: usize = 10_000;

/// `(data_type, label, unit, factor)`: the value shown is the stored one times
/// the factor (a heart rate is stored in hertz, a height in meters).
const QUANTITIES: &[(i64, &str, &str, f64)] = &[
    (2, "Height", "cm", 100.0),
    (3, "Weight", "kg", 1.0),
    (5, "Heart rate", "bpm", 60.0),
    (7, "Steps", "steps", 1.0),
    (8, "Walking + running distance", "m", 1.0),
    (12, "Flights climbed", "flights", 1.0),
    (118, "Resting heart rate", "bpm", 60.0),
    (173, "Headphone audio level", "dB", 1.0),
    (256, "Wrist temperature", "°C", 1.0),
];
const SLEEP: i64 = 63;

/// `HKWorkoutActivityType`.
fn workout_name(n: i64) -> String {
    match n {
        13 => "Cycling",
        16 => "Elliptical",
        20 => "Functional strength training",
        24 => "Hiking",
        35 => "Rowing",
        37 => "Running",
        46 => "Swimming",
        50 => "Traditional strength training",
        52 => "Walking",
        57 => "Yoga",
        63 => "High intensity interval training",
        66 => "Pilates",
        3000 => "Other",
        n => return format!("activity {n}"),
    }
    .to_string()
}

/// `HKCategoryValueSleepAnalysis`.
fn sleep_stage(n: i64) -> String {
    match n {
        0 => "in bed",
        1 => "asleep",
        2 => "awake",
        3 => "asleep (core)",
        4 => "asleep (deep)",
        5 => "asleep (REM)",
        n => return format!("stage {n}"),
    }
    .to_string()
}

fn int(v: &Value) -> Option<i64> {
    v.as_int()
}

fn real(v: &Value) -> Option<f64> {
    v.as_f64()
}

fn text(v: &Value) -> Option<String> {
    v.as_text().filter(|s| !s.is_empty()).map(str::to_string)
}

/// A number with no useless digits.
fn number(v: f64) -> String {
    let t = format!("{v:.2}");
    t.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// A sample, or a workout, kept: what the other tables add to it is filled in
/// place (`NAN` and -1 for what none gave).
struct Kept {
    id: i64,
    kind: i64,
    start: f64,
    end: f64,
    value: f64,
    provenance: i64,
}

impl Kept {
    fn new(id: i64, kind: i64) -> Self {
        Kept {
            id,
            kind,
            start: f64::NAN,
            end: f64::NAN,
            value: f64::NAN,
            provenance: -1,
        }
    }
}

/// The record of `id` in `list` (sorted by id).
fn find(list: &mut [Kept], id: i64) -> Option<&mut Kept> {
    list.binary_search_by_key(&id, |k| k.id)
        .ok()
        .map(|i| &mut list[i])
}

struct Workout {
    id: i64,
    kind: i64,
    duration: Option<f64>,
    distance: Option<f64>,
    energy: Option<f64>,
}

/// Who recorded: source, device, version and time zone of a provenance.
#[derive(Default)]
struct Provenance {
    source: Option<String>,
    device: Option<String>,
    hardware: Option<String>,
    version: Option<String>,
    timezone: Option<String>,
}

/// All the rows at once (what the tests and a caller without parts use).
pub(crate) fn health(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let mut all = Vec::new();
    let rest = health_parts(input, &mut |rows| all.extend(rows))?;
    all.extend(rest);
    Ok(all)
}

/// The rows, handed to `part` [`PART`] at a time; the last ones are returned.
pub(crate) fn health_parts(
    input: &Input,
    part: &mut dyn FnMut(Vec<NewArtifact>),
) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let side = (input.sibling)("healthdb.sqlite")
        .and_then(|s| Database::open(s, (input.sibling)("healthdb.sqlite-wal")).ok());

    // The sources and the devices (`healthdb.sqlite`): a few rows.
    let mut sources: HashMap<i64, String> = HashMap::new();
    let mut devices: HashMap<i64, (Option<String>, Option<String>)> = HashMap::new();
    if let Some(side) = &side {
        scan_columns(side, "sources", "rowid", &["rowid", "name"], &mut |v| {
            if let (Some(id), Some(n)) = (int(&v[0]), text(&v[1])) {
                sources.insert(id, n);
            }
        });
        scan_columns(
            side,
            "source_devices",
            "rowid",
            &["rowid", "name", "hardware"],
            &mut |v| {
                if let Some(id) = int(&v[0]) {
                    let name = text(&v[1]).filter(|n| n != "__NONE__");
                    devices.insert(id, (name, text(&v[2])));
                }
            },
        );
    }
    let mut provenances: HashMap<i64, Provenance> = HashMap::new();
    scan_columns(
        &db,
        "data_provenances",
        "rowid",
        &[
            "rowid",
            "source_id",
            "device_id",
            "source_version",
            "tz_name",
            "origin_product_type",
        ],
        &mut |v| {
            let Some(id) = int(&v[0]) else { return };
            let (device, hardware) = int(&v[2])
                .and_then(|d| devices.get(&d).cloned())
                .unwrap_or_default();
            provenances.insert(
                id,
                Provenance {
                    source: int(&v[1]).and_then(|s| sources.get(&s).cloned()),
                    device,
                    hardware: hardware.or_else(|| text(&v[5])),
                    version: text(&v[3]),
                    timezone: text(&v[4]),
                },
            );
        },
    );

    // The workouts first: their times are in `samples`, read once below.
    let mut workouts: Vec<Workout> = Vec::new();
    // Rows past the caps: counted, and said.
    let mut beyond = 0u64;
    scan_columns(
        &db,
        "workouts",
        "data_id",
        &[
            "data_id",
            "activity_type",
            "duration",
            "total_distance",
            "total_energy_burned",
        ],
        &mut |v| {
            if let (Some(id), Some(kind)) = (int(&v[0]), int(&v[1])) {
                if workouts.len() >= MAX_SAMPLES {
                    beyond += 1;
                } else {
                    workouts.push(Workout {
                        id,
                        kind,
                        duration: real(&v[2]),
                        distance: real(&v[3]),
                        energy: real(&v[4]),
                    });
                }
            }
        },
    );
    workouts.sort_unstable_by_key(|w| w.id);
    let mut workout_times: Vec<Kept> = workouts.iter().map(|w| Kept::new(w.id, 0)).collect();

    // The samples of the kinds known: one compact record each.
    let mut samples: Vec<Kept> = Vec::new();
    scan_columns(
        &db,
        "samples",
        "data_id",
        &["data_id", "data_type", "start_date", "end_date"],
        &mut |v| {
            let (Some(id), Some(kind)) = (int(&v[0]), int(&v[1])) else {
                return;
            };
            let (start, end) = (
                real(&v[2]).unwrap_or(f64::NAN),
                real(&v[3]).unwrap_or(f64::NAN),
            );
            if let Some(w) = find(&mut workout_times, id) {
                (w.start, w.end) = (start, end);
            }
            if kind == SLEEP || QUANTITIES.iter().any(|q| q.0 == kind) {
                if samples.len() < MAX_SAMPLES {
                    let mut k = Kept::new(id, kind);
                    (k.start, k.end) = (start, end);
                    samples.push(k);
                } else {
                    beyond += 1;
                }
            }
        },
    );
    // A table is read in the order of its keys; sorted all the same.
    samples.sort_unstable_by_key(|k| k.id);
    scan_columns(
        &db,
        "quantity_samples",
        "data_id",
        &["data_id", "quantity"],
        &mut |v| {
            if let (Some(id), Some(q)) = (int(&v[0]), real(&v[1])) {
                if let Some(k) = find(&mut samples, id) {
                    k.value = q;
                }
            }
        },
    );
    scan_columns(
        &db,
        "category_samples",
        "data_id",
        &["data_id", "value"],
        &mut |v| {
            if let (Some(id), Some(c)) = (int(&v[0]), int(&v[1])) {
                if let Some(k) = find(&mut samples, id) {
                    k.value = c as f64;
                }
            }
        },
    );
    scan_columns(
        &db,
        "objects",
        "data_id",
        &["data_id", "provenance"],
        &mut |v| {
            if let (Some(id), Some(p)) = (int(&v[0]), int(&v[1])) {
                if let Some(k) = find(&mut samples, id) {
                    k.provenance = p;
                } else if let Some(w) = find(&mut workout_times, id) {
                    w.provenance = p;
                }
            }
        },
    );

    let none = Provenance::default();
    let make = |k: &Kept, kind: &str, value: String, unit: Option<&str>, detail: Option<String>| {
        let start = cocoa(k.start);
        let mut a = row("ios.health");
        a.occurred = start.clone();
        a.title = Some(kind.to_string());
        put(&mut a, "start", start);
        put(&mut a, "end", cocoa(k.end));
        put(&mut a, "type", Some(kind.to_string()));
        put(&mut a, "value", Some(value));
        put(&mut a, "unit", unit.map(str::to_string));
        put(&mut a, "detail", detail);
        let p = provenances.get(&k.provenance).unwrap_or(&none);
        put(&mut a, "source", p.source.clone());
        put(&mut a, "device", p.device.clone());
        put(&mut a, "hardware", p.hardware.clone());
        put(&mut a, "source_version", p.version.clone());
        put(&mut a, "timezone", p.timezone.clone());
        a
    };
    let mut rows = Vec::with_capacity(PART);
    let mut out = |a: NewArtifact, rows: &mut Vec<NewArtifact>| {
        rows.push(a);
        if rows.len() >= PART {
            part(std::mem::replace(rows, Vec::with_capacity(PART)));
        }
    };
    for k in &samples {
        if k.value.is_nan() {
            continue;
        }
        let a = if k.kind == SLEEP {
            make(k, "Sleep", sleep_stage(k.value as i64), None, None)
        } else {
            let Some((_, label, unit, factor)) = QUANTITIES.iter().find(|q| q.0 == k.kind) else {
                continue;
            };
            make(k, label, number(k.value * factor), Some(unit), None)
        };
        out(a, &mut rows);
    }
    for (w, k) in workouts.iter().zip(&workout_times) {
        let detail = [
            w.duration.map(|d| format!("{} min", number(d / 60.0))),
            w.distance
                .filter(|d| *d > 0.0)
                .map(|d| format!("{} km", number(d))),
            w.energy
                .filter(|e| *e > 0.0)
                .map(|e| format!("{} kcal", number(e))),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(", ");
        let a = make(
            k,
            "Workout",
            workout_name(w.kind),
            None,
            (!detail.is_empty()).then_some(detail),
        );
        out(a, &mut rows);
    }
    // What the cap left out is said, never silently dropped.
    if beyond > 0 {
        let mut a = row("ios.health");
        a.title = Some("Samples not read".into());
        put(&mut a, "type", Some("(not read)".into()));
        put(&mut a, "value", Some(beyond.to_string()));
        put(
            &mut a,
            "detail",
            Some(format!(
                "{beyond} samples or workouts beyond the first {MAX_SAMPLES} of each were not read"
            )),
        );
        rows.push(a);
    }
    Ok(rows)
}
