//! WMI event subscriptions, the persistence mechanism that needs neither a
//! scheduled task nor a registry run key: a **filter** (`__EventFilter`, a WQL
//! query for an event -- a logon, a process start, a clock tick), a
//! **consumer** (what to do when it fires: `CommandLineEventConsumer` runs a
//! program, `ActiveScriptEventConsumer` runs a script, and a few that only log
//! or mail) and a **binding** (`__FilterToConsumerBinding`) tying one to the
//! other. They live in the WMI repository (`Windows\System32\wbem\Repository`,
//! read by [`crate::cim`]); Windows itself registers one (`SCM Event Log
//! Filter`), anything else is worth a look.
//!
//! A subscription is shown **joined**: one row per binding, with the filter's
//! query and the consumer's command or script beside it; a filter or consumer no
//! binding refers to has a row of its own. Looked for in the namespaces
//! subscriptions are registered in (`root\subscription`, the usual one, and
//! `root\default`, `root\cimv2`).
//!
//! The artefact is read from `INDEX.BTR`; `OBJECTS.DATA` and `MAPPING1..3.MAP`
//! are the files beside it.
//!
//! A property a record leaves at its class's default value is not shown (the
//! default is not decoded).

use std::collections::{HashMap, HashSet};

use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::cim::{Cim, Value};

/// A file of the repository read at most.
const MAX_FILE: u64 = 512 << 20;
/// Characters of a script's text kept.
const MAX_SCRIPT: usize = 4_000;

const NAMESPACES: [&str; 3] = ["root\\subscription", "root\\default", "root\\cimv2"];
/// The consumer classes Windows ships; a custom one is not read.
const CONSUMERS: [&str; 5] = [
    "CommandLineEventConsumer",
    "ActiveScriptEventConsumer",
    "NTEventLogEventConsumer",
    "SMTPEventConsumer",
    "LogFileEventConsumer",
];

type Props = HashMap<String, Value>;

/// `INDEX.BTR` of the WMI repository (also in a shadow copy's tree).
pub(super) fn is_index(lower: &str) -> bool {
    lower.ends_with("/wbem/repository/index.btr")
}

fn read_whole(input: &Input, name: &str) -> Option<Vec<u8>> {
    let file = (input.sibling)(name)?;
    let len = file.len();
    (len <= MAX_FILE)
        .then(|| file.read_range(0..len).ok())
        .flatten()
}

fn text(p: &Props, key: &str) -> Option<String> {
    p.get(key)
        .and_then(Value::as_text)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn creator(p: &Props) -> Option<String> {
    let Value::List(items) = p.get("CreatorSID")? else {
        return None;
    };
    let bytes: Vec<u8> = items
        .iter()
        .filter_map(|v| v.as_int().and_then(|i| u8::try_from(i).ok()))
        .collect();
    super::srum::sid(&bytes)
}

/// `Class.Name="value"` -> (`Class`, `value`).
fn reference(r: &str) -> Option<(&str, &str)> {
    let (class, rest) = r.split_once(".Name=\"")?;
    Some((class, rest.strip_suffix('"')?))
}

struct Consumer {
    class: &'static str,
    props: Props,
}

/// What a consumer does, in one line.
fn action(c: &Consumer) -> Option<String> {
    let p = &c.props;
    match c.class {
        "CommandLineEventConsumer" => {
            text(p, "CommandLineTemplate").or_else(|| text(p, "ExecutablePath"))
        }
        "ActiveScriptEventConsumer" => text(p, "ScriptText")
            .map(|s| s.chars().take(MAX_SCRIPT).collect())
            .or_else(|| text(p, "ScriptFilename")),
        "SMTPEventConsumer" => Some(format!(
            "mail to {} via {}",
            text(p, "ToLine").unwrap_or_default(),
            text(p, "SMTPServer").unwrap_or_default()
        )),
        "LogFileEventConsumer" => text(p, "Filename").map(|f| format!("write to {f}")),
        "NTEventLogEventConsumer" => {
            text(p, "SourceName").map(|s| format!("event log, source {s}"))
        }
        _ => None,
    }
}

fn row(entry_type: &str, namespace: &str, title: String, locator: String) -> NewArtifact {
    let mut a = NewArtifact {
        kind: "wmi_subscriptions".into(),
        origin_locator: Some(format!("{namespace} {locator}")),
        title: Some(title),
        ..Default::default()
    };
    a.data.insert("entry_type".into(), entry_type.into());
    a.data
        .insert("wmi_namespace".into(), namespace.to_string().into());
    a
}

fn put_filter(a: &mut NewArtifact, f: &Props) {
    for (k, v) in [
        ("trigger", text(f, "Query")),
        ("trigger_language", text(f, "QueryLanguage")),
        ("event_namespace", text(f, "EventNamespace")),
    ] {
        if let Some(v) = v {
            a.data.insert(k.into(), v.into());
        }
    }
}

fn put_consumer(a: &mut NewArtifact, c: &Consumer) {
    let p = &c.props;
    a.data
        .insert("consumer_type".into(), c.class.to_string().into());
    for (k, v) in [
        ("action", action(c)),
        ("executable", text(p, "ExecutablePath")),
        ("working_directory", text(p, "WorkingDirectory")),
        ("script_file", text(p, "ScriptFilename")),
        ("scripting_engine", text(p, "ScriptingEngine")),
    ] {
        if let Some(v) = v {
            a.data.insert(k.into(), v.into());
        }
    }
}

/// One namespace's filters, consumers and bindings, joined into rows.
fn join(
    ns: &str,
    filters: &HashMap<String, Props>,
    consumers: &HashMap<(&'static str, String), Consumer>,
    bindings: &[Props],
) -> Vec<NewArtifact> {
    let mut rows = Vec::new();
    let (mut used_filters, mut used_consumers) = (HashSet::new(), HashSet::new());
    for b in bindings {
        let f_ref = text(b, "Filter");
        let c_ref = text(b, "Consumer");
        let f_name = f_ref
            .as_deref()
            .and_then(reference)
            .map(|(_, n)| n.to_string());
        let c_ref_parts = c_ref.as_deref().and_then(reference);
        let mut a = row(
            "binding",
            ns,
            format!(
                "{} -> {}",
                f_name.as_deref().unwrap_or("?"),
                c_ref_parts.map_or("?", |(_, n)| n)
            ),
            format!(
                "binding {} {}",
                f_ref.as_deref().unwrap_or(""),
                c_ref.as_deref().unwrap_or("")
            ),
        );
        if let Some(name) = &f_name {
            a.data.insert("filter_name".into(), name.clone().into());
            if let Some(f) = filters.get(name) {
                put_filter(&mut a, f);
                used_filters.insert(name.clone());
            }
        }
        if let Some((class, name)) = c_ref_parts {
            a.data
                .insert("consumer_name".into(), name.to_string().into());
            if let Some(c) = CONSUMERS
                .iter()
                .find(|k| **k == class)
                .and_then(|k| consumers.get(&(*k, name.to_string())))
            {
                put_consumer(&mut a, c);
                used_consumers.insert((c.class, name.to_string()));
            }
        }
        if let Some(sid) = creator(b) {
            a.data.insert("creator".into(), sid.into());
        }
        rows.push(a);
    }
    for (name, f) in filters {
        if used_filters.contains(name) {
            continue;
        }
        let mut a = row(
            "filter (unbound)",
            ns,
            name.clone(),
            format!("filter {name}"),
        );
        a.data.insert("filter_name".into(), name.clone().into());
        put_filter(&mut a, f);
        if let Some(sid) = creator(f) {
            a.data.insert("creator".into(), sid.into());
        }
        rows.push(a);
    }
    for ((class, name), c) in consumers {
        if used_consumers.contains(&(*class, name.clone())) {
            continue;
        }
        let mut a = row(
            "consumer (unbound)",
            ns,
            name.clone(),
            format!("consumer {class} {name}"),
        );
        a.data.insert("consumer_name".into(), name.clone().into());
        put_consumer(&mut a, c);
        if let Some(sid) = creator(&c.props) {
            a.data.insert("creator".into(), sid.into());
        }
        rows.push(a);
    }
    rows
}

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let len = input.source.len();
    if len > MAX_FILE {
        return Ok(Vec::new());
    }
    let index = input.source.read_range(0..len).map_err(|e| e.to_string())?;
    let (Some(objects), mappings) = (
        read_whole(input, "OBJECTS.DATA"),
        ["MAPPING1.MAP", "MAPPING2.MAP", "MAPPING3.MAP"].map(|n| read_whole(input, n)),
    ) else {
        return Ok(Vec::new());
    };
    let maps: Vec<&[u8]> = mappings.iter().flatten().map(Vec::as_slice).collect();
    let Some(cim) = Cim::open(&index, &objects, &maps) else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    for ns in NAMESPACES {
        let filters: HashMap<String, Props> = cim
            .instances(ns, "__EventFilter")
            .into_iter()
            .filter_map(|p| Some((text(&p, "Name")?, p)))
            .collect();
        let mut consumers: HashMap<(&'static str, String), Consumer> = HashMap::new();
        for class in CONSUMERS {
            for p in cim.instances(ns, class) {
                if let Some(name) = text(&p, "Name") {
                    consumers.insert((class, name), Consumer { class, props: p });
                }
            }
        }
        let bindings = cim.instances(ns, "__FilterToConsumerBinding");
        rows.extend(join(ns, &filters, &consumers, &bindings));
    }
    // A stable order: the HashMaps above would otherwise reorder between runs.
    rows.sort_by(|a, b| a.origin_locator.cmp(&b.origin_locator));
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reference_names_its_class_and_object() {
        assert_eq!(
            reference("NTEventLogEventConsumer.Name=\"SCM Event Log Consumer\""),
            Some(("NTEventLogEventConsumer", "SCM Event Log Consumer"))
        );
        assert_eq!(
            reference("__EventFilter.Name=\"a \\\"b\\\"\""),
            Some(("__EventFilter", "a \\\"b\\\""))
        );
        assert!(reference("no name here").is_none());
        assert!(reference("X.Name=\"unterminated").is_none());
    }

    #[test]
    fn a_consumer_says_what_it_does() {
        let mut p = Props::new();
        p.insert(
            "CommandLineTemplate".into(),
            Value::Text("cmd /c evil.exe".into()),
        );
        let c = Consumer {
            class: "CommandLineEventConsumer",
            props: p,
        };
        assert_eq!(action(&c).as_deref(), Some("cmd /c evil.exe"));
        let mut p = Props::new();
        p.insert("ScriptText".into(), Value::Text("x".repeat(10_000)));
        let c = Consumer {
            class: "ActiveScriptEventConsumer",
            props: p,
        };
        assert_eq!(action(&c).unwrap().chars().count(), MAX_SCRIPT);
    }

    #[test]
    fn a_creator_sid_is_formatted() {
        let mut p = Props::new();
        let bytes = [1u8, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
        p.insert(
            "CreatorSID".into(),
            Value::List(bytes.iter().map(|b| Value::Int(i64::from(*b))).collect()),
        );
        assert_eq!(creator(&p).as_deref(), Some("S-1-5-32-544"));
    }

    fn props(pairs: &[(&str, &str)]) -> Props {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), Value::Text((*v).to_string())))
            .collect()
    }

    #[test]
    fn a_binding_is_joined_with_its_filter_and_consumer_and_the_rest_stands_alone() {
        let filters = HashMap::from([
            (
                "Evil".to_string(),
                props(&[
                    ("Name", "Evil"),
                    ("Query", "SELECT * FROM __InstanceModificationEvent"),
                    ("QueryLanguage", "WQL"),
                    ("EventNamespace", "root\\cimv2"),
                ]),
            ),
            (
                "Orphan".to_string(),
                props(&[("Name", "Orphan"), ("Query", "q")]),
            ),
        ]);
        let consumers = HashMap::from([
            (
                ("CommandLineEventConsumer", "Run".to_string()),
                Consumer {
                    class: "CommandLineEventConsumer",
                    props: props(&[("Name", "Run"), ("CommandLineTemplate", "cmd /c x")]),
                },
            ),
            (
                ("LogFileEventConsumer", "Lost".to_string()),
                Consumer {
                    class: "LogFileEventConsumer",
                    props: props(&[("Name", "Lost"), ("Filename", "C:\\log.txt")]),
                },
            ),
        ]);
        let bindings = [props(&[
            ("Filter", "__EventFilter.Name=\"Evil\""),
            ("Consumer", "CommandLineEventConsumer.Name=\"Run\""),
        ])];
        let rows = join("root\\subscription", &filters, &consumers, &bindings);
        assert_eq!(rows.len(), 3);
        let bound = rows
            .iter()
            .find(|r| r.data["entry_type"] == "binding")
            .unwrap();
        assert_eq!(
            bound.data["trigger"],
            "SELECT * FROM __InstanceModificationEvent"
        );
        assert_eq!(bound.data["action"], "cmd /c x");
        assert_eq!(bound.data["consumer_type"], "CommandLineEventConsumer");
        assert_eq!(bound.title.as_deref(), Some("Evil -> Run"));
        let lone: Vec<_> = rows
            .iter()
            .filter(|r| r.data["entry_type"] != "binding")
            .map(|r| r.title.clone().unwrap())
            .collect();
        assert!(lone.contains(&"Orphan".to_string()) && lone.contains(&"Lost".to_string()));
    }

    #[test]
    fn a_binding_to_a_missing_filter_still_names_it() {
        let rows = join(
            "root\\subscription",
            &HashMap::new(),
            &HashMap::new(),
            &[props(&[
                ("Filter", "__EventFilter.Name=\"Gone\""),
                ("Consumer", "ActiveScriptEventConsumer.Name=\"S\""),
            ])],
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].data["filter_name"], "Gone");
        assert_eq!(rows[0].data["consumer_name"], "S");
        assert!(!rows[0].data.contains_key("trigger"));
    }

    #[test]
    fn damaged_input_never_panics() {
        use crate::datasource::memory::BytesSource;
        let none = |_: &str| None;
        for bytes in [
            vec![],
            vec![0u8; 64],
            (0..=255u8).cycle().take(9000).collect(),
        ] {
            let input = Input {
                path: "/Windows/System32/wbem/Repository/INDEX.BTR",
                source: std::sync::Arc::new(BytesSource::new(bytes)),
                sibling: &none,
            };
            assert!(read(&input).unwrap().is_empty());
        }
    }

    /// `FORENSICS_CIM_DIR`: a folder with a real repository.
    #[test]
    #[ignore]
    fn real_repository_rows() {
        use crate::datasource::memory::BytesSource;
        let Ok(dir) = std::env::var("FORENSICS_CIM_DIR") else {
            return;
        };
        let open = |n: &str| -> Option<std::sync::Arc<dyn crate::datasource::DataSource>> {
            let bytes = std::fs::read(format!("{dir}/{n}")).ok()?;
            Some(std::sync::Arc::new(BytesSource::new(bytes)))
        };
        let sibling = |n: &str| open(n);
        let input = Input {
            path: "/Windows/System32/wbem/Repository/INDEX.BTR",
            source: open("INDEX.BTR").unwrap(),
            sibling: &sibling,
        };
        for r in read(&input).unwrap() {
            eprintln!("{:?} {:?}", r.title, r.data);
        }
    }
}
