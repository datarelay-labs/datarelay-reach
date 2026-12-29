//! What was administered on this Reach: accounts, teams, the network, backups. One line per action, refused ones too.
//!
//! An event is written in the same transaction as the change it tells of, so neither is there without the other. It names
//! people, teams and settings, never a password, a code or a token.
use reach_state::{StateStore, Txn};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io};

pub const NAMESPACE: &str = "administration";
const KEY: &str = "journal.json";
/// Refusals have a bound of their own, so that repeating one does not push what was done out of the journal.
const DONE: usize = 5000;
const REFUSED: usize = 500;
/// Control of a browser or a desktop going from the AI to a person and back. It happens many times a day, so it has a bound of its
/// own too and pushes nothing else out.
pub const CONTROL: &str = "control";
const CONTROLS: usize = 2000;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Event {
    pub id: u64,
    pub time: u64,
    pub actor: String,
    /// `account_created`, `network_applied`, …
    pub action: String,
    /// `account`, `team`, `network`, `certificate`, `backup`, `retention`, `control` or `sign_in`.
    pub kind: String,
    pub target: String,
    /// The team whose administrators may read it. Without one only platform administrators do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team: Option<String>,
    pub success: bool,
    pub summary: String,
}

#[derive(Default, Serialize, Deserialize)]
struct Book {
    next: u64,
    events: Vec<Event>,
    /// What a later version wrote and this one does not know; kept as it is.
    #[serde(flatten)]
    later: BTreeMap<String, serde_json::Value>,
}

/// An event that is not written yet.
#[derive(Clone, Debug)]
pub struct Entry<'a> {
    pub actor: &'a str,
    pub action: &'a str,
    pub kind: &'a str,
    pub target: &'a str,
    pub team: Option<&'a str>,
    pub success: bool,
    pub summary: String,
}

fn read(txn: &Txn) -> io::Result<Book> {
    match txn.get(NAMESPACE, KEY)? {
        None => Ok(Book::default()),
        Some(bytes) => {
            serde_json::from_slice(bytes).map_err(|_| io::Error::other("invalid journal"))
        }
    }
}

fn write(txn: &mut Txn, book: &Book) -> io::Result<()> {
    txn.put(NAMESPACE, KEY, serde_json::to_vec(book)?)
}

fn bounded(text: &str, limit: usize) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .take(limit)
        .collect()
}

/// Adds an event to the transaction that makes the change. Returns the name it can be found by.
pub fn append(txn: &mut Txn, now: u64, entry: Entry<'_>) -> io::Result<String> {
    let mut book = read(txn)?;
    book.next += 1;
    let id = book.next;
    book.events.push(Event {
        id,
        time: now,
        actor: bounded(entry.actor, 64),
        action: entry.action.to_owned(),
        kind: entry.kind.to_owned(),
        target: bounded(entry.target, 253),
        team: entry.team.map(|team| bounded(team, 64)),
        success: entry.success,
        summary: bounded(&entry.summary, 500),
    });
    let class = |event: &Event| match (event.kind == CONTROL, event.success) {
        (true, _) => 0,
        (_, true) => 1,
        _ => 2,
    };
    for (own, limit) in [(0, CONTROLS), (1, DONE), (2, REFUSED)] {
        let count = book.events.iter().filter(|e| class(e) == own).count();
        let mut extra = count.saturating_sub(limit);
        book.events.retain(|event| {
            let old = class(event) == own && extra > 0;
            extra -= usize::from(old);
            !old
        });
    }
    write(txn, &book)?;
    Ok(format!("audit-{id}"))
}

/// Writes one event by itself: what it tells of is not kept in the state.
pub fn record(store: &StateStore, now: u64, entry: Entry<'_>) -> io::Result<String> {
    let mut txn = store.begin()?;
    let id = append(&mut txn, now, entry)?;
    txn.commit()?;
    Ok(id)
}

/// Everything that is kept, the oldest first.
pub fn events(store: &StateStore) -> io::Result<Vec<Event>> {
    Ok(read(&*store.begin_read()?)?.events)
}

/// How many events are older than `before`.
pub fn older(store: &StateStore, before: u64) -> io::Result<usize> {
    Ok(events(store)?.iter().filter(|e| e.time < before).count())
}

/// Removes the events older than `before`. Returns how many there were.
pub fn forget(txn: &mut Txn, before: u64) -> io::Result<usize> {
    let mut book = read(txn)?;
    let count = book.events.len();
    book.events.retain(|event| event.time >= before);
    let gone = count - book.events.len();
    if gone > 0 {
        write(txn, &book)?;
    }
    Ok(gone)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (std::path::PathBuf, StateStore) {
        let root = std::env::temp_dir().join(format!("reach-journal-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let store = StateStore::open(root.join("metadata")).unwrap();
        (root, store)
    }

    fn entry(success: bool) -> Entry<'static> {
        Entry {
            actor: "rick",
            action: "account_created",
            kind: "account",
            target: "uat1",
            team: Some("soc"),
            success,
            summary: "line\nbreak".into(),
        }
    }

    #[test]
    fn refusals_do_not_push_out_what_was_done_and_names_stay_unique() {
        let (root, store) = store();
        let mut txn = store.begin().unwrap();
        append(&mut txn, 1, entry(true)).unwrap();
        for _ in 0..REFUSED + 20 {
            append(&mut txn, 2, entry(false)).unwrap();
        }
        txn.commit().unwrap();
        let all = events(&store).unwrap();
        assert_eq!(all.len(), REFUSED + 1);
        assert_eq!((all[0].id, all[0].success), (1, true));
        assert_eq!(all[0].summary, "linebreak");
        let mut txn = store.begin().unwrap();
        assert_eq!(forget(&mut txn, 2).unwrap(), 1);
        txn.commit().unwrap();
        assert_eq!(
            record(&store, 3, entry(true)).unwrap(),
            format!("audit-{}", REFUSED + 22),
            "a name is never given twice, whatever was removed"
        );
        std::fs::remove_dir_all(root).unwrap();
    }
}
