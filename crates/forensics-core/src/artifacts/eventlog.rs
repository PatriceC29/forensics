//! "Windows Event Logs": every event of the `.evtx` logs found in the
//! volume, one row each. What to keep is the examiner's choice (a channel
//! and event id filter given with the treatment), never a built-in list.

use serde_json::Value;

use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::evtx::{Event, Evtx};

/// Which events a run keeps; empty = all.
#[derive(Debug, Clone, Default)]
pub struct EventFilter {
    /// Lowercased channel names; a trailing `*` is a prefix.
    channels: Vec<String>,
    /// Inclusive id ranges.
    ids: Vec<(u32, u32)>,
    /// The texts of the events, from the volume's message files: none
    /// asked for when absent.
    messages: Option<std::sync::Arc<crate::event_messages::MessageCache>>,
}

impl EventFilter {
    /// `channels`: names separated by `,` `;` or newlines (`Security`,
    /// `Microsoft-Windows-PowerShell/*`); `ids`: numbers and ranges
    /// (`4624, 4720-4730`).
    pub fn parse(channels: &str, ids: &str) -> Result<Self, String> {
        let parts = |s: &str| -> Vec<String> {
            s.split([',', ';', '\n'])
                .map(|p| p.trim().to_lowercase())
                .filter(|p| !p.is_empty())
                .collect()
        };
        let ids = parts(ids)
            .iter()
            .map(|p| {
                let bad = || format!("identifiant d'événement invalide : « {p} »");
                let (a, b) = p.split_once('-').unwrap_or((p, p));
                let (a, b) = (
                    a.trim().parse::<u32>().map_err(|_| bad())?,
                    b.trim().parse::<u32>().map_err(|_| bad())?,
                );
                Ok((a.min(b), a.max(b)))
            })
            .collect::<Result<_, String>>()?;
        Ok(Self {
            channels: parts(channels),
            ids,
            messages: None,
        })
    }

    /// The same filter, the events' texts taken from `cache` (one a volume).
    pub fn with_messages(
        &self,
        cache: std::sync::Arc<crate::event_messages::MessageCache>,
    ) -> Self {
        Self {
            messages: Some(cache),
            ..self.clone()
        }
    }

    fn accepts(&self, ev: &Event) -> bool {
        let channel = ev.channel.to_lowercase();
        (self.channels.is_empty()
            || self.channels.iter().any(|c| match c.strip_suffix('*') {
                Some(prefix) => channel.starts_with(prefix),
                None => *c == channel,
            }))
            && (self.ids.is_empty()
                || self
                    .ids
                    .iter()
                    .any(|&(a, b)| (a..=b).contains(&ev.event_id)))
    }

    /// Every id or channel is kept.
    pub fn is_all(&self) -> bool {
        self.channels.is_empty() && self.ids.is_empty()
    }
}

/// The level's name (`System/Level`).
fn level_name(level: u32) -> &'static str {
    match level {
        0 => "LogAlways",
        1 => "Critical",
        2 => "Error",
        3 => "Warning",
        4 => "Information",
        5 => "Verbose",
        _ => "",
    }
}

/// Rows of a log handed on at a time: a log can hold millions of events.
pub(super) const BATCH: usize = 2_000;

/// The log's events `filter` keeps, `BATCH` at a time through `part`; the
/// last ones (fewer than a batch) are returned.
pub(super) fn read(
    input: &Input,
    filter: &EventFilter,
    part: &mut dyn FnMut(Vec<NewArtifact>),
) -> Result<Vec<NewArtifact>, String> {
    read_batched(input, filter, BATCH, part)
}

pub(super) fn read_batched(
    input: &Input,
    filter: &EventFilter,
    batch: usize,
    part: &mut dyn FnMut(Vec<NewArtifact>),
) -> Result<Vec<NewArtifact>, String> {
    let head = input.source.read_range(0..8).unwrap_or_default();
    if crate::evt::sniff(&head) {
        return read_evt(input, filter, batch, part);
    }
    let log = Evtx::open(input.source.clone()).map_err(|e| e.to_string())?;
    let messages = filter.messages.as_ref().map(|c| c.get(input.sibling));
    let mut rows = Vec::new();
    let skipped = log.records(&mut |record| {
        let ev = record.event();
        if filter.accepts(&ev) {
            let text = messages.and_then(|m| m.evtx(input.sibling, &ev));
            let mut r = row(record.record_id, ev, record.written);
            if let Some(t) = text {
                r.data.insert("message".into(), t.into());
            }
            rows.push(r);
            if rows.len() >= batch {
                part(std::mem::take(&mut rows));
            }
        }
        true
    });
    if skipped > 0 {
        tracing::warn!(
            path = input.path,
            skipped,
            "event log: damaged records skipped"
        );
    }
    Ok(rows)
}

fn row(record_id: u64, ev: Event, written: Option<String>) -> NewArtifact {
    let time = ev.time.clone().or(written);
    let mut row = NewArtifact {
        kind: "event_logs".into(),
        occurred: time.clone(),
        title: Some(format!("{} {}", ev.event_id, ev.provider)),
        origin_locator: Some(format!("record {record_id}")),
        ..Default::default()
    };
    let d = &mut row.data;
    if let Some(t) = time {
        d.insert("time".into(), t.into());
    }
    d.insert("event_id".into(), ev.event_id.into());
    d.insert("channel".into(), ev.channel.into());
    d.insert("provider".into(), ev.provider.into());
    if let Some(l) = ev.level {
        d.insert("level".into(), level_name(l).into());
    }
    d.insert("record_id".into(), record_id.into());
    d.insert("computer".into(), ev.computer.into());
    if !ev.user_sid.is_empty() {
        d.insert("user_sid".into(), ev.user_sid.into());
    }
    if let Some(p) = ev.process_id {
        d.insert("process_id".into(), p.into());
    }
    d.insert(
        "details".into(),
        Value::from(
            ev.data
                .into_iter()
                .map(|(k, v)| if k.is_empty() { v } else { format!("{k}={v}") })
                .collect::<Vec<_>>(),
        ),
    );
    row
}

/// The log's name for a legacy file (`AppEvent.Evt` is "Application").
fn legacy_channel(path: &str) -> String {
    let name = path.rsplit(['/', '\\']).next().unwrap_or("");
    let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
    match stem.to_ascii_lowercase().as_str() {
        "appevent" => "Application".into(),
        "secevent" => "Security".into(),
        "sysevent" => "System".into(),
        _ => stem.to_string(),
    }
}

/// A pre-Vista `.evt` log (`crate::evt`): the same rows, the event id being the
/// identifier's low 16 bits, the strings the details; records the ring had
/// not overwritten yet are kept and told apart by `state`.
fn read_evt(
    input: &Input,
    filter: &EventFilter,
    batch: usize,
    part: &mut dyn FnMut(Vec<NewArtifact>),
) -> Result<Vec<NewArtifact>, String> {
    let log = crate::evt::Evt::open(input.source.clone()).map_err(|e| e.to_string())?;
    let channel = legacy_channel(input.path);
    let messages = filter.messages.as_ref().map(|c| c.get(input.sibling));
    let mut rows = Vec::new();
    let broken = log.records(&mut |r| {
        let probe = Event {
            event_id: r.event_id(),
            channel: channel.clone(),
            ..Default::default()
        };
        if filter.accepts(&probe) {
            let text = messages
                .and_then(|m| m.evt(input.sibling, &channel, &r.source, r.identifier, &r.strings));
            let mut row = evt_row(&channel, r);
            if let Some(t) = text {
                row.data.insert("message".into(), t.into());
            }
            rows.push(row);
            if rows.len() >= batch {
                part(std::mem::take(&mut rows));
            }
        }
        true
    });
    if broken > 0 {
        tracing::warn!(path = input.path, broken, "event log: record chain broken");
    }
    Ok(rows)
}

fn evt_row(channel: &str, r: crate::evt::EvtRecord) -> NewArtifact {
    let time = r.generated.clone().or_else(|| r.written.clone());
    let mut row = NewArtifact {
        kind: "event_logs".into(),
        occurred: time.clone(),
        title: Some(format!("{} {}", r.event_id(), r.source)),
        origin_locator: Some(format!("record {}", r.number)),
        ..Default::default()
    };
    let d = &mut row.data;
    if let Some(t) = time {
        d.insert("time".into(), t.into());
    }
    d.insert("event_id".into(), r.event_id().into());
    d.insert("channel".into(), channel.into());
    d.insert("provider".into(), r.source.clone().into());
    if !r.kind_name().is_empty() {
        d.insert("level".into(), r.kind_name().into());
    }
    d.insert("record_id".into(), r.number.into());
    d.insert("computer".into(), r.computer.clone().into());
    if !r.user_sid.is_empty() {
        d.insert("user_sid".into(), r.user_sid.clone().into());
    }
    if !r.live {
        d.insert("state".into(), "recovered (no longer in the log)".into());
    }
    let mut details: Vec<String> = r.strings.clone();
    if r.category != 0 {
        details.push(format!("category={}", r.category));
    }
    details.push(format!("identifier=0x{:08X}", r.identifier));
    if let Some(w) = r.written.filter(|w| Some(w) != r.generated.as_ref()) {
        details.push(format!("written={w}"));
    }
    if !r.data.is_empty() {
        let hex: String = r.data.iter().take(64).map(|b| format!("{b:02x}")).collect();
        let more = if r.data.len() > 64 { "…" } else { "" };
        details.push(format!("data={hex}{more}"));
    }
    d.insert("details".into(), Value::from(details));
    row
}
