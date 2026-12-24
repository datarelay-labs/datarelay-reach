//! Which Work a write request was sent from.
//!
//! The authenticated native history names its owner only as a keyed digest, and a closed Work is forgotten after a day. A
//! request whose outcome is still unknown has to stay reachable for longer than both, so its origin is written down before
//! the request can be sent. A settled one is kept as long as there is room, so that asking again still finds its record.
//!
//! An entry grants nothing. The history is sealed to the original owner, so a wrong or altered entry only fails to open it,
//! and an older Reach that does not know the file ignores it.
use reach_state::StateStore;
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

fn change(store: &StateStore, edit: impl FnOnce(&mut Vec<Origin>) -> bool) -> io::Result<bool> {
    let mut txn = store.begin()?;
    let mut rows = decode(txn.get(NAMESPACE, KEY)?)?;
    if !edit(&mut rows) {
        return Ok(false);
    }
    txn.put(NAMESPACE, KEY, serde_json::to_vec(&rows)?)?;
    txn.commit()?;
    Ok(true)
}

/// `false` when there is no room: nothing may be sent then, because it could not be found again.
pub fn record(store: &StateStore, origin: &Origin) -> io::Result<bool> {
    change(store, |rows| {
        rows.retain(|r| r.request != origin.request);
        let open = |r: &&Origin| !r.settled && r.member == origin.member;
        if rows.iter().filter(open).count() >= OPEN_PER_MEMBER {
            return false;
        }
        if rows.len() >= LIMIT {
            // The oldest settled one makes room. An open one never does.
            let Some(at) = rows.iter().position(|r| r.settled) else {
                return false;
            };
            rows.remove(at);
        }
        rows.push(origin.clone());
        true
    })
}

pub fn settle(store: &StateStore, request: Uuid) -> io::Result<()> {
    change(store, |rows| {
        rows.iter_mut()
            .find(|r| r.request == request && !r.settled)
            .is_some_and(|r| {
                r.settled = true;
                true
            })
    })
    .map(|_| ())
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
        };
        let first = origin("busy");
        assert!(record(&store, &first).unwrap());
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
        change(&again, |rows| {
            rows.extend((1..LIMIT).map(|index| Origin {
                request: Uuid::new_v4(),
                member: format!("other-{}", index % 16),
                ..origin.clone()
            }));
            true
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
        change(&again, |rows| {
            rows.clear();
            true
        })
        .unwrap();
        let mut bad = origin;
        bad.work = "elsewhere".into();
        record(&again, &bad).unwrap();
        assert!(find(&again, "member", "site", bad.request).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
