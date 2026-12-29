//! Which Work a write request was sent from.
//!
//! The authenticated native history names its owner only as a keyed digest, and a closed Work is forgotten after a day. A
//! request whose outcome is still unknown has to stay reachable for longer than both, so its origin is written down before
//! the request can be sent. A settled one is kept as long as there is room, so that asking again still finds its record.
//!
//! Beside where it came from, a row keeps what became of the request: which connection asked for which operation on which
//! tenant, when it was sent, how it ended and how often that was looked at again. It holds identifiers and one-word results,
//! never what was written or read.
//!
//! An entry grants nothing. The history is sealed to the original owner, so a wrong or altered entry only fails to open it,
//! and an older Reach that does not know the file ignores it.
use crate::openings::{self, Refusal};
use reach_state::{StateStore, Txn};
use serde::{Deserialize, Serialize};
use std::io;
use uuid::Uuid;

const NAMESPACE: &str = "reach-lease";
const KEY: &str = "native-origins.json";
const LIMIT: usize = 1024;
/// The open requests of one member. Open rows are never given up for room, so without a share of its own one member whose
/// outcomes stay unknown would in the end stop every other member's writes too.
const OPEN_PER_MEMBER: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Origin {
    pub request: Uuid,
    pub member: String,
    pub site: String,
    pub work: String,
    /// What the request is about (`case:<id>`), so that the one holding an object can be named to its own member.
    pub object: Option<String>,
    /// Nothing is open under this request any more.
    #[serde(default)]
    pub settled: bool,
    /// Rows from before this was kept have none of it.
    #[serde(default)]
    pub trail: Trail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The product has it: it was read back.
    Confirmed,
    /// The product answered with a refusal, and the object was read again unchanged.
    RefusedByProduct,
    /// It never left.
    NotSent,
    /// It may have been sent, and nothing has confirmed it yet.
    Unknown,
}

impl Outcome {
    pub fn word(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::RefusedByProduct => "refused_by_product",
            Self::NotSent => "not_sent",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Trail {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    /// The opening that let it through. None where the deployment opens the tenant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opening: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opening_until_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asked_ms: Option<u64>,
    /// When the request was marked as sent. The mark is made before it leaves, once.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sent_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<Outcome>,
    /// The one-word answer the caller got, when the request did not succeed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The ID the product gave to what it created.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assigned_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_ms: Option<u64>,
    /// How often somebody asked again what became of it.
    pub checks: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked_ms: Option<u64>,
}

/// Whether a request may go on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    Kept,
    /// No room: nothing may be sent then, because it could not be found again.
    NoRoom,
    /// The opening it names does not cover it any more.
    Refused(Refusal),
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn decode(bytes: Option<&[u8]>) -> io::Result<Vec<Origin>> {
    let rows: Vec<Origin> = match bytes {
        Some(bytes) => serde_json::from_slice(bytes)?,
        None => Vec::new(),
    };
    if rows.len() > LIMIT || rows.iter().any(|r| !crate::work::valid_id(&r.work)) {
        return Err(invalid("inconsistent native origins"));
    }
    Ok(rows)
}

pub(crate) fn rows(txn: &Txn) -> io::Result<Vec<Origin>> {
    decode(txn.get(NAMESPACE, KEY)?)
}

/// Changes the rows when `edit` says so. What it answers is handed on either way.
fn change<T>(
    store: &StateStore,
    edit: impl FnOnce(&Txn, &mut Vec<Origin>) -> io::Result<(bool, T)>,
) -> io::Result<T> {
    let mut txn = store.begin()?;
    let mut rows = rows(&txn)?;
    let (changed, answer) = edit(&txn, &mut rows)?;
    if changed {
        txn.put(NAMESPACE, KEY, serde_json::to_vec(&rows)?)?;
        txn.commit()?;
    }
    Ok(answer)
}

/// Writes the request down before it can be sent. One that names an opening takes one of its uses in the same step.
pub fn record(store: &StateStore, origin: &Origin, now: u64) -> io::Result<Recorded> {
    record_with_limit(store, origin, now, OPEN_PER_MEMBER)
}

pub fn record_with_limit(
    store: &StateStore,
    origin: &Origin,
    now: u64,
    limit: usize,
) -> io::Result<Recorded> {
    change(store, |txn, rows| {
        if let Some(id) = origin.trail.opening {
            let word = |value: &Option<String>| value.clone().unwrap_or_default();
            let wanted = openings::Wanted {
                member: origin.member.clone(),
                connection: word(&origin.trail.connection),
                work: origin.work.clone(),
                site: origin.site.clone(),
                tenant: word(&origin.trail.tenant),
                operation: word(&origin.trail.operation),
                object: word(&origin.object),
            };
            let covered = openings::find_in(txn, &wanted, Some(origin.request), now)?;
            match covered {
                Ok(opening) if opening.id == id => {}
                Ok(_) => return Ok((false, Recorded::Refused(Refusal::NotOpen))),
                Err(why) => return Ok((false, Recorded::Refused(why))),
            }
        }
        rows.retain(|r| r.request != origin.request);
        let open = |r: &&Origin| !r.settled && r.member == origin.member;
        if rows.iter().filter(open).count() >= limit.min(OPEN_PER_MEMBER) {
            return Ok((false, Recorded::NoRoom));
        }
        if rows.len() >= LIMIT {
            // The oldest settled one makes room. An open one never does, and neither does one that still counts as a use.
            let spare = |r: &Origin| r.settled && r.trail.opening_until_ms.is_none_or(|t| t <= now);
            let Some(at) = rows.iter().position(spare) else {
                return Ok((false, Recorded::NoRoom));
            };
            rows.remove(at);
        }
        rows.push(origin.clone());
        Ok((true, Recorded::Kept))
    })
}

/// The row of one request, after `edit` when there is one.
fn edited(
    store: &StateStore,
    request: Uuid,
    edit: impl FnOnce(&mut Origin) -> bool,
) -> io::Result<Option<Origin>> {
    change(store, |_, rows| {
        let Some(row) = rows.iter_mut().find(|r| r.request == request) else {
            return Ok((false, None));
        };
        let changed = edit(row);
        Ok((changed, Some(row.clone())))
    })
}

/// The request was marked as sent. What was concluded about it before was about a request that had not left yet.
pub fn sent(store: &StateStore, request: Uuid, now: u64) -> io::Result<Option<Origin>> {
    edited(store, request, |row| {
        row.trail.sent_ms.is_none() && {
            row.trail.sent_ms = Some(now);
            row.settled = false;
            (row.trail.outcome, row.trail.reason, row.trail.ended_ms) = (None, None, None);
            true
        }
    })
}

/// What became of the request. A settled one keeps its first outcome.
pub fn conclude(
    store: &StateStore,
    request: Uuid,
    outcome: Outcome,
    reason: Option<&str>,
    assigned_id: Option<&str>,
    now: u64,
) -> io::Result<Option<Origin>> {
    edited(store, request, |row| {
        if row.settled {
            return false;
        }
        row.settled = outcome != Outcome::Unknown;
        row.trail.outcome = Some(outcome);
        row.trail.reason = reason.map(str::to_owned);
        row.trail.assigned_id = assigned_id.map(str::to_owned);
        row.trail.ended_ms = row.settled.then_some(now);
        true
    })
}

/// Somebody asked what became of the request.
pub fn checked(store: &StateStore, request: Uuid, now: u64) -> io::Result<Option<Origin>> {
    edited(store, request, |row| {
        row.trail.checks = row.trail.checks.saturating_add(1);
        row.trail.checked_ms = Some(now);
        true
    })
}

/// Every request on record, the oldest first.
pub fn list(store: &StateStore) -> io::Result<Vec<Origin>> {
    rows(&*store.begin_read()?)
}

/// For a backup that is being restored: what was sent since does not become unsent. The rows stay as they are now.
pub fn carry(now: &Txn, restored: &mut Txn) -> io::Result<()> {
    match now.get(NAMESPACE, KEY)?.map(<[u8]>::to_vec) {
        Some(bytes) => {
            rows(now)?;
            restored.put(NAMESPACE, KEY, bytes)
        }
        None => restored.delete(NAMESPACE, KEY),
    }
}

pub fn find(
    store: &StateStore,
    member: &str,
    site: &str,
    request: Uuid,
) -> io::Result<Option<Origin>> {
    let txn = store.begin_read()?;
    Ok(decode(txn.get(NAMESPACE, KEY)?)?
        .into_iter()
        .find(|r| r.request == request && r.member == member && r.site == site))
}

/// The unsettled requests of this member about one object of this site.
pub fn about(store: &StateStore, member: &str, site: &str, object: &str) -> io::Result<Vec<Uuid>> {
    let txn = store.begin_read()?;
    Ok(decode(txn.get(NAMESPACE, KEY)?)?
        .into_iter()
        .filter(|r| {
            !r.settled
                && r.member == member
                && r.site == site
                && r.object.as_deref() == Some(object)
        })
        .map(|r| r.request)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_members_open_requests_never_take_the_room_of_another() {
        let dir = std::env::temp_dir().join(format!("reach-origins-{}", Uuid::new_v4()));
        let store = StateStore::open(&dir).unwrap();
        let origin = |member: &str| Origin {
            request: Uuid::new_v4(),
            member: member.into(),
            site: "site".into(),
            work: format!("ws_{}", Uuid::new_v4().simple()),
            object: None,
            settled: false,
            trail: Trail::default(),
        };
        let record = |store: &StateStore, origin: &Origin| {
            Ok::<_, io::Error>(super::record(store, origin, 1)? == Recorded::Kept)
        };
        let settle = |store: &StateStore, request| {
            conclude(store, request, Outcome::Confirmed, None, None, 1).map(|_| ())
        };
        let first = origin("busy");
        assert!(record(&store, &first).unwrap());
        assert!(matches!(
            record_with_limit(&store, &origin("busy"), 1, 1).unwrap(),
            Recorded::NoRoom
        ));
        for _ in 1..OPEN_PER_MEMBER {
            assert!(record(&store, &origin("busy")).unwrap());
        }
        assert!(!record(&store, &origin("busy")).unwrap());
        assert!(record(&store, &origin("other")).unwrap());
        settle(&store, first.request).unwrap();
        assert!(record(&store, &origin("busy")).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_origin_is_found_by_its_own_member_and_site_until_it_is_settled() {
        let dir = std::env::temp_dir().join(format!("reach-origins-{}", Uuid::new_v4()));
        let store = StateStore::open(&dir).unwrap();
        let work = format!("ws_{}", Uuid::new_v4().simple());
        let origin = Origin {
            request: Uuid::new_v4(),
            member: "member".into(),
            site: "site".into(),
            work,
            object: Some("case:1".into()),
            settled: false,
            trail: Trail::default(),
        };
        let record = |store: &StateStore, origin: &Origin| {
            Ok::<_, io::Error>(super::record(store, origin, 1)? == Recorded::Kept)
        };
        let settle = |store: &StateStore, request| {
            conclude(store, request, Outcome::Confirmed, None, None, 1).map(|_| ())
        };
        assert!(record(&store, &origin).unwrap());
        assert!(record(&store, &origin).unwrap());
        let again = StateStore::open(&dir).unwrap();
        assert_eq!(
            find(&again, "member", "site", origin.request).unwrap(),
            Some(origin.clone())
        );
        assert_eq!(
            about(&again, "member", "site", "case:1").unwrap(),
            [origin.request]
        );
        for (member, site) in [("other", "site"), ("member", "other")] {
            assert_eq!(find(&again, member, site, origin.request).unwrap(), None);
            assert!(about(&again, member, site, "case:1").unwrap().is_empty());
        }
        settle(&again, origin.request).unwrap();
        settle(&again, origin.request).unwrap();
        assert!(
            find(&again, "member", "site", origin.request)
                .unwrap()
                .unwrap()
                .settled
        );
        assert!(about(&again, "member", "site", "case:1")
            .unwrap()
            .is_empty());
        // Room is made by settled requests only, the oldest first.
        change(&again, |_, rows| {
            rows.extend((1..LIMIT).map(|index| Origin {
                request: Uuid::new_v4(),
                member: format!("other-{}", index % 16),
                ..origin.clone()
            }));
            Ok((true, ()))
        })
        .unwrap();
        let next = |request| Origin {
            request,
            ..origin.clone()
        };
        assert!(record(&again, &next(Uuid::new_v4())).unwrap());
        assert_eq!(
            find(&again, "member", "site", origin.request).unwrap(),
            None
        );
        assert!(!record(&again, &next(Uuid::new_v4())).unwrap());
        let held = about(&again, "other-1", "site", "case:1").unwrap();
        assert_eq!(held.len(), LIMIT / 16);
        settle(&again, held[0]).unwrap();
        assert!(record(&again, &next(Uuid::new_v4())).unwrap());
        change(&again, |_, rows| {
            rows.clear();
            Ok((true, ()))
        })
        .unwrap();
        let mut bad = origin;
        bad.work = "elsewhere".into();
        record(&again, &bad).unwrap();
        assert!(find(&again, "member", "site", bad.request).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_row_tells_what_became_of_a_request_and_an_older_row_still_reads() {
        let dir = std::env::temp_dir().join(format!("reach-origins-{}", Uuid::new_v4()));
        let store = StateStore::open(&dir).unwrap();
        // As the version before this one wrote it.
        let old = Uuid::new_v4();
        let work = format!("ws_{}", Uuid::new_v4().simple());
        let mut txn = store.begin().unwrap();
        let bytes = serde_json::json!([{"request": old, "member": "m", "site": "s", "work": work,
            "object": "case:1", "settled": true}]);
        txn.put(NAMESPACE, KEY, bytes.to_string().into_bytes())
            .unwrap();
        txn.commit().unwrap();
        let mut next = list(&store).unwrap().remove(0);
        assert_eq!(next.trail, Trail::default());
        next.request = Uuid::new_v4();
        next.settled = false;
        next.trail.operation = Some("case.comment".into());
        assert_eq!(record(&store, &next, 5).unwrap(), Recorded::Kept);
        sent(&store, next.request, 6).unwrap();
        sent(&store, next.request, 7).unwrap();
        let id = next.request;
        let unknown = conclude(
            &store,
            id,
            Outcome::Unknown,
            Some("OUTCOME_UNKNOWN"),
            None,
            8,
        );
        let row = unknown.unwrap().unwrap();
        assert_eq!((row.settled, row.trail.ended_ms), (false, None));
        checked(&store, id, 9).unwrap();
        conclude(&store, id, Outcome::Confirmed, None, Some("c-1"), 9).unwrap();
        // Later answers do not rewrite it.
        conclude(&store, id, Outcome::NotSent, Some("CANCELLED"), None, 10).unwrap();
        let row = list(&store).unwrap().remove(1);
        assert_eq!(row.trail.sent_ms, Some(6), "sent once");
        assert_eq!(row.trail.outcome, Some(Outcome::Confirmed));
        assert_eq!(row.trail.assigned_id.as_deref(), Some("c-1"));
        assert_eq!((row.settled, row.trail.ended_ms), (true, Some(9)));
        assert_eq!((row.trail.checks, row.trail.checked_ms), (1, Some(9)));
        assert!(checked(&store, Uuid::new_v4(), 9).unwrap().is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
