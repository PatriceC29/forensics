//! Discussions: messages grouped by what they say about each other -- the
//! `Message-ID`, `In-Reply-To` and `References` headers, as Thunderbird
//! threads them. **The subject is never a link**: two messages titled
//! "Re: invoice" are not one discussion unless the headers say so.
//!
//! A message's parent is the message its `In-Reply-To` names, else the
//! last of its `References` that is in the mailbox. A parent that is
//! missing from the mailbox (deleted, in another folder not read) leaves
//! the reply a root; a cycle is cut where it closes. Each message gets its
//! discussion (the id of the root), its position in a depth-first walk
//! (children by date) and its depth, so a list ordered by
//! `(discussion's latest date, discussion, position)` shows each
//! discussion as an indented tree.

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};

/// One message to place.
#[derive(Debug, Clone, Default)]
pub struct Input {
    pub id: i64,
    pub message_id: String,
    pub in_reply_to: String,
    pub references: Vec<String>,
    /// UTC text, comparable as is.
    pub date: Option<String>,
}

/// Where a message sits in its discussion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    pub id: i64,
    /// The root message's id.
    pub thread: i64,
    pub pos: u32,
    pub depth: u32,
    /// The newest date in the discussion.
    pub latest: Option<String>,
}

/// A message id, whatever its brackets and case.
fn key(id: &str) -> Option<u64> {
    let id = id.trim().trim_matches(['<', '>']).trim();
    if id.is_empty() {
        return None;
    }
    let mut h = DefaultHasher::new();
    id.to_ascii_lowercase().hash(&mut h);
    Some(h.finish())
}

/// Groups `messages` into discussions.
pub fn thread(messages: &[Input]) -> Vec<Placed> {
    let n = messages.len();
    let mut by_id: HashMap<u64, usize> = HashMap::with_capacity(n);
    for (i, m) in messages.iter().enumerate() {
        if let Some(k) = key(&m.message_id) {
            by_id.entry(k).or_insert(i);
        }
    }
    let mut parent: Vec<Option<usize>> = vec![None; n];
    for (i, m) in messages.iter().enumerate() {
        let found = key(&m.in_reply_to)
            .and_then(|k| by_id.get(&k))
            .or_else(|| {
                m.references
                    .iter()
                    .rev()
                    .find_map(|r| key(r).and_then(|k| by_id.get(&k)))
            })
            .copied()
            .filter(|&p| p != i);
        parent[i] = found;
    }
    // Cut every cycle: walk up from each message; a message met twice on
    // one walk closes a cycle, which is opened at that message.
    let mut state = vec![0u8; n]; // 0 new, 1 on this walk, 2 done
    for start in 0..n {
        let mut path = Vec::new();
        let mut at = Some(start);
        while let Some(i) = at {
            match state[i] {
                2 => break,
                1 => {
                    parent[i] = None;
                    break;
                }
                _ => {
                    state[i] = 1;
                    path.push(i);
                    at = parent[i];
                }
            }
        }
        for i in path {
            state[i] = 2;
        }
    }
    // Children, oldest first.
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&a, &b| {
        (&messages[a].date, messages[a].id).cmp(&(&messages[b].date, messages[b].id))
    });
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut roots = Vec::new();
    for &i in &order {
        match parent[i] {
            Some(p) => children[p].push(i),
            None => roots.push(i),
        }
    }
    let mut out = vec![None; n];
    for root in roots {
        let mut members = Vec::new();
        let mut stack = vec![(root, 0u32)];
        while let Some((i, depth)) = stack.pop() {
            members.push((i, depth));
            // Reversed: the oldest child is walked first.
            for &c in children[i].iter().rev() {
                stack.push((c, depth + 1));
            }
        }
        let latest = members
            .iter()
            .filter_map(|&(i, _)| messages[i].date.as_ref())
            .max()
            .cloned();
        for (pos, (i, depth)) in members.into_iter().enumerate() {
            out[i] = Some(Placed {
                id: messages[i].id,
                thread: messages[root].id,
                pos: pos as u32,
                depth,
                latest: latest.clone(),
            });
        }
    }
    out.into_iter().flatten().collect()
}

#[cfg(test)]
mod tests;
