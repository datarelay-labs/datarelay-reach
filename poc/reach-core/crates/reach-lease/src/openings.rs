//! A write the operator opens for one piece of work, where the deployment does not open the tenant for everybody.
//!
//! It names the member, the connection, the Work, the site, the tenant, the operation and the object, how many requests
//! it covers and when it ends. The member and the connection are the Work's own, taken when it is opened. Another Work of
//! the same member, another connection and another member do not match it, so nothing is inherited. It lasts over a
//! reconnection and a restart exactly as long as the Work and its time do, and it ends with either.
//!
//! It is one more row of the state that already says which Work may do what: the operator's command writes it, and the
//! transaction that marks a request as sent reads it again. A withdrawal that is written before that mark stops the
//! request. An opening adds nothing to what the product lets the signed-in user do.
use crate::origins::{self, Outcome};
use reach_state::{StateStore, Txn};
use serde::{Deserialize, Serialize};
use std::io;
use uuid::Uuid;

const NAMESPACE: &str = "reach-lease";
const KEY: &str = "native-openings.json";
/// Ended ones are kept as a record while there is room.
const LIMIT: usize = 256;
pub const MAX_MS: u64 = 24 * 60 * 60 * 1000;
pub const MAX_USES: u32 = 100;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Opening {
    pub id: Uuid,
    #[serde(default)]
    pub target: String,
    pub member: String,
    pub connection: String,
    pub work: String,
    pub site: String,
    pub tenant: String,
    /// `case.comment`, `ath.create` or one exact object change such as `case.tags`.
    pub operation: String,
    pub object: String,
    pub uses: u32,
    pub opened_ms: u64,
    pub until_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdrawn_ms: Option<u64>,
}

/// The write somebody asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    pub member: String,
    pub connection: String,
    pub work: String,
    pub site: String,
    pub tenant: String,
    pub operation: String,
    pub object: String,
}

/// Why no opening covers a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    NotOpen,
    Expired,
    Withdrawn,
    Used,
}

impl Refusal {
    pub fn word(self) -> &'static str {
        match self {
            Self::NotOpen => "write_not_open",
            Self::Expired => "write_opening_expired",
            Self::Withdrawn => "write_opening_withdrawn",
            Self::Used => "write_opening_used",
        }
    }
}

impl Opening {
    fn sound(&self) -> bool {
        let word = |value: &str, max: usize| {
            !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
        };
        crate::work::valid_id(&self.work)
            && word(&self.member, 256)
            && word(&self.connection, 256)
            && word(&self.site, 64)
            && word(&self.tenant, 128)
            && word(&self.operation, 64)
            && word(&self.object, 256)
            && (1..=MAX_USES).contains(&self.uses)
            && self.opened_ms < self.until_ms
            && self.until_ms - self.opened_ms <= MAX_MS
    }

    pub fn covers(&self, wanted: &Wanted) -> bool {
        self.member == wanted.member
            && self.connection == wanted.connection
            && self.work == wanted.work
            && self.site == wanted.site
            && self.tenant == wanted.tenant
            && self.operation == wanted.operation
            && self.object == wanted.object
    }

    /// A clock that was set back does not make an opening last longer: before its own start it is not open either.
    pub fn standing(&self, now: u64) -> Result<(), Refusal> {
        if self.withdrawn_ms.is_some() {
            Err(Refusal::Withdrawn)
        } else if now < self.opened_ms || now >= self.until_ms {
            Err(Refusal::Expired)
        } else {
            Ok(())
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn rows(txn: &Txn) -> io::Result<Vec<Opening>> {
    let rows: Vec<Opening> = match txn.get(NAMESPACE, KEY)? {
        Some(bytes) => serde_json::from_slice(bytes)?,
        None => Vec::new(),
    };
    if rows.len() > LIMIT || !rows.iter().all(Opening::sound) {
        return Err(invalid("inconsistent write openings"));
    }
    Ok(rows)
}

/// The requests that count against an opening: all that were let through, except those known never to have been sent.
fn used(txn: &Txn, id: Uuid, except: Option<Uuid>) -> io::Result<u32> {
    let used = origins::rows(txn)?
        .iter()
        .filter(|row| {
            row.trail.opening == Some(id)
                && Some(row.request) != except
                && row.trail.outcome != Some(Outcome::NotSent)
        })
        .count();
    Ok(used.try_into().unwrap_or(u32::MAX))
}

/// The opening that covers `wanted` now, for the request `request` when it is one already let through. When there is none,
/// the newest that did cover it says why.
pub fn find_in(
    txn: &Txn,
    wanted: &Wanted,
    request: Option<Uuid>,
    now: u64,
) -> io::Result<Result<Opening, Refusal>> {
    let mut refusal = Refusal::NotOpen;
    for row in rows(txn)?.into_iter().filter(|row| row.covers(wanted)) {
        match row.standing(now) {
            Err(why) => refusal = why,
            Ok(()) if used(txn, row.id, request)? >= row.uses => refusal = Refusal::Used,
            Ok(()) => return Ok(Ok(row)),
        }
    }
    Ok(Err(refusal))
}

pub fn bound_in(txn: &Txn, id: Uuid, target: &str) -> io::Result<bool> {
    Ok(rows(txn)?
        .iter()
        .any(|row| row.id == id && !target.is_empty() && row.target == target))
}

/// Whether this opening still covers a request it let through. Asked in the transaction that marks it as sent. The uses are
/// counted again: whatever else was let through since, the opening never sends more than it was made for.
pub fn check_in(
    txn: &Txn,
    id: Uuid,
    wanted: &Wanted,
    request: Uuid,
    now: u64,
) -> io::Result<Result<(), Refusal>> {
    let rows = rows(txn)?;
    let Some(row) = rows.iter().find(|row| row.id == id && row.covers(wanted)) else {
        return Ok(Err(Refusal::NotOpen));
    };
    if let Err(why) = row.standing(now) {
        return Ok(Err(why));
    }
    Ok(match used(txn, id, Some(request))? < row.uses {
        true => Ok(()),
        false => Err(Refusal::Used),
    })
}

/// The openings of one Work that have neither ended nor been withdrawn, used up or not.
pub fn of_work(store: &StateStore, member: &str, work: &str, now: u64) -> io::Result<Vec<Opening>> {
    let txn = store.begin_read()?;
    let mut rows = rows(&txn)?;
    rows.retain(|row| row.member == member && row.work == work && row.standing(now).is_ok());
    Ok(rows)
}

/// Every opening on record with the requests it has let through, the newest last.
pub fn list(store: &StateStore) -> io::Result<Vec<(Opening, u32)>> {
    let txn = store.begin_read()?;
    rows(&txn)?
        .into_iter()
        .map(|row| used(&txn, row.id, None).map(|used| (row, used)))
        .collect()
}

/// Opens a write. The Work has to be open now, and the member and the connection are the ones it belongs to.
#[allow(clippy::too_many_arguments)]
#[cfg(test)]
fn open(
    store: &StateStore,
    work: &str,
    site: &str,
    tenant: &str,
    operation: &str,
    object: &str,
    uses: u32,
    lasts_ms: u64,
    now: u64,
) -> io::Result<Opening> {
    open_in(
        store.begin()?,
        work,
        site,
        tenant,
        operation,
        object,
        uses,
        lasts_ms,
        now,
        String::new(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn open_in(
    mut txn: Txn,
    work: &str,
    site: &str,
    tenant: &str,
    operation: &str,
    object: &str,
    uses: u32,
    lasts_ms: u64,
    now: u64,
    target: String,
) -> io::Result<Opening> {
    let record = crate::work::WorkRegistry::record_in(&txn, work)?
        .filter(|record| record.state == crate::work::State::Open)
        .ok_or_else(|| invalid("this Work is not open"))?;
    let opening = Opening {
        id: Uuid::new_v4(),
        target,
        member: record.member,
        connection: record.principal,
        work: record.id,
        site: site.to_owned(),
        tenant: tenant.to_owned(),
        operation: operation.to_owned(),
        object: object.to_owned(),
        uses,
        opened_ms: now,
        until_ms: now.saturating_add(lasts_ms),
        withdrawn_ms: None,
    };
    if !opening.sound() {
        return Err(invalid("this opening is not valid"));
    }
    let mut rows = rows(&txn)?;
    if rows.len() >= LIMIT {
        let mut ended = rows.iter().position(|row| row.standing(now).is_err());
        if ended.is_none() {
            let mut counts = std::collections::HashMap::new();
            for origin in origins::rows(&txn)? {
                if let Some(id) = origin
                    .trail
                    .opening
                    .filter(|_| origin.trail.outcome != Some(Outcome::NotSent))
                {
                    *counts.entry(id).or_insert(0u32) += 1;
                }
            }
            for (index, row) in rows.iter().enumerate() {
                if counts.get(&row.id).copied().unwrap_or(0) >= row.uses
                    || crate::work::WorkRegistry::record_in(&txn, &row.work)?
                        .is_none_or(|work| work.state != crate::work::State::Open)
                {
                    ended = Some(index);
                    break;
                }
            }
        }
        rows.remove(ended.ok_or_else(|| invalid("too many writes are open"))?);
    }
    rows.push(opening.clone());
    txn.put(NAMESPACE, KEY, serde_json::to_vec(&rows)?)?;
    txn.commit()?;
    Ok(opening)
}

/// The registry and the approvals it retires must commit together, including on a change back.
pub fn end_site(txn: &mut Txn, member: &str, site: Uuid) -> io::Result<()> {
    let mut entries = rows(txn)?;
    let before = entries.len();
    let site = site.to_string();
    entries.retain(|r| r.member != member || r.site != site);
    if before != entries.len() {
        txn.put(NAMESPACE, KEY, serde_json::to_vec(&entries)?)?;
    }
    Ok(())
}

/// Native API was taken away from the person: what was opened for them ends with it, also when they get it back.
pub fn end_member(store: &StateStore, member: &str, now: u64) -> io::Result<()> {
    let mut txn = store.begin()?;
    let mut rows = rows(&txn)?;
    let mut changed = false;
    for row in rows.iter_mut().filter(|row| row.member == member) {
        changed |= row.withdrawn_ms.is_none();
        row.withdrawn_ms.get_or_insert(now);
    }
    if changed {
        txn.put(NAMESPACE, KEY, serde_json::to_vec(&rows)?)?;
        txn.commit()?;
    }
    Ok(())
}

/// Withdraws an opening for good. `None` when there is none with this ID.
pub fn withdraw(store: &StateStore, id: Uuid, now: u64) -> io::Result<Option<Opening>> {
    let mut txn = store.begin()?;
    let mut rows = rows(&txn)?;
    let Some(row) = rows.iter_mut().find(|row| row.id == id) else {
        return Ok(None);
    };
    row.withdrawn_ms.get_or_insert(now);
    let row = row.clone();
    txn.put(NAMESPACE, KEY, serde_json::to_vec(&rows)?)?;
    txn.commit()?;
    Ok(Some(row))
}

/// For a backup that is being restored: what is open and what was withdrawn stays as it is now. An opening that only the
/// backup knows does not come back.
pub fn carry(now: &Txn, restored: &mut Txn) -> io::Result<()> {
    match now.get(NAMESPACE, KEY)?.map(<[u8]>::to_vec) {
        Some(bytes) if rows(now).is_ok() => restored.put(NAMESPACE, KEY, bytes),
        _ if restored.get(NAMESPACE, KEY)?.is_some() => restored.delete(NAMESPACE, KEY),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        origins::{Origin, Recorded, Trail},
        work::WorkRegistry,
    };

    const SITE: &str = "site";
    const HOUR: u64 = 3_600_000;

    struct Place {
        dir: std::path::PathBuf,
        store: StateStore,
        works: WorkRegistry,
    }

    impl Drop for Place {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn place() -> Place {
        let dir = std::env::temp_dir().join(format!("reach-openings-{}", Uuid::new_v4()));
        let store = StateStore::open(&dir).unwrap();
        let works = WorkRegistry::new(store.clone(), 12, None).unwrap();
        Place { dir, store, works }
    }

    fn wanted(record: &crate::work::Record, object: &str) -> Wanted {
        Wanted {
            member: record.member.clone(),
            connection: record.principal.clone(),
            work: record.id.clone(),
            site: SITE.into(),
            tenant: "tenant".into(),
            operation: "case.comment".into(),
            object: object.into(),
        }
    }

    fn opened(place: &Place, work: &str, uses: u32, now: u64) -> Opening {
        open(
            &place.store,
            work,
            SITE,
            "tenant",
            "case.comment",
            "case:1",
            uses,
            HOUR,
            now,
        )
        .unwrap()
    }

    fn found(place: &Place, wanted: &Wanted, now: u64) -> Result<Uuid, Refusal> {
        find_in(&place.store.begin_read().unwrap(), wanted, None, now)
            .unwrap()
            .map(|row| row.id)
    }

    fn origin(wanted: &Wanted, opening: &Opening) -> Origin {
        Origin {
            request: Uuid::new_v4(),
            member: wanted.member.clone(),
            site: wanted.site.clone(),
            work: wanted.work.clone(),
            object: Some(wanted.object.clone()),
            settled: false,
            trail: Trail {
                opening: Some(opening.id),
                opening_until_ms: Some(opening.until_ms),
                connection: Some(wanted.connection.clone()),
                tenant: Some(wanted.tenant.clone()),
                operation: Some(wanted.operation.clone()),
                ..Trail::default()
            },
        }
    }

    #[test]
    fn an_opening_covers_its_own_work_object_and_time_and_nothing_beside() {
        let place = place();
        let mine = place.works.open("rick", "chat", "one").unwrap();
        let beside = place.works.open("rick", "chat", "two").unwrap();
        let elsewhere = place.works.open("rick", "other chat", "three").unwrap();
        let other = place.works.open("kim", "chat", "four").unwrap();
        let opening = opened(&place, &mine.id, 1, 1_000);
        assert_eq!((&*opening.member, &*opening.connection), ("rick", "chat"));
        let want = wanted(&mine, "case:1");
        assert_eq!(found(&place, &want, 1_000), Ok(opening.id));
        for record in [&beside, &elsewhere, &other] {
            let want = wanted(record, "case:1");
            assert_eq!(found(&place, &want, 1_000), Err(Refusal::NotOpen));
            // Not even with the ID of the opening in hand.
            let txn = place.store.begin_read().unwrap();
            assert_eq!(
                check_in(&txn, opening.id, &want, Uuid::new_v4(), 1_000).unwrap(),
                Err(Refusal::NotOpen)
            );
        }
        for change in [
            |w: &mut Wanted| w.site = "another".into(),
            |w: &mut Wanted| w.tenant = "another".into(),
            |w: &mut Wanted| w.operation = "case.tags".into(),
            |w: &mut Wanted| w.object = "case:2".into(),
            |w: &mut Wanted| w.connection = "another".into(),
            |w: &mut Wanted| w.member = "another".into(),
        ] {
            let mut want = want.clone();
            change(&mut want);
            assert_eq!(
                found(&place, &want, 1_000),
                Err(Refusal::NotOpen),
                "{want:?}"
            );
        }
        let end = 1_000 + HOUR;
        assert_eq!(found(&place, &want, end - 1), Ok(opening.id));
        assert_eq!(found(&place, &want, end), Err(Refusal::Expired));
        assert_eq!(found(&place, &want, 999), Err(Refusal::Expired));
        assert_eq!(
            of_work(&place.store, "rick", &mine.id, end - 1)
                .unwrap()
                .len(),
            1
        );
        assert!(of_work(&place.store, "rick", &beside.id, end - 1)
            .unwrap()
            .is_empty());
        assert!(of_work(&place.store, "rick", &mine.id, end)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_withdrawn_opening_is_over_for_every_reader_of_the_state() {
        let place = place();
        let mine = place.works.open("rick", "chat", "one").unwrap();
        let opening = opened(&place, &mine.id, 1, 1_000);
        // As the operator's command does it: another process, while this one runs.
        let command = StateStore::open_existing(&place.dir).unwrap();
        assert!(withdraw(&command, Uuid::new_v4(), 2_000).unwrap().is_none());
        assert_eq!(
            withdraw(&command, opening.id, 2_000)
                .unwrap()
                .unwrap()
                .withdrawn_ms,
            Some(2_000)
        );
        assert_eq!(
            withdraw(&command, opening.id, 3_000)
                .unwrap()
                .unwrap()
                .withdrawn_ms,
            Some(2_000)
        );
        let want = wanted(&mine, "case:1");
        assert_eq!(found(&place, &want, 2_000), Err(Refusal::Withdrawn));
        let txn = place.store.begin_read().unwrap();
        assert_eq!(
            check_in(&txn, opening.id, &want, Uuid::new_v4(), 2_000).unwrap(),
            Err(Refusal::Withdrawn)
        );
        drop(txn);
        // Opened again on purpose, it is a new one.
        let again = opened(&place, &mine.id, 1, 2_000);
        assert_eq!(found(&place, &want, 2_000), Ok(again.id));
    }

    #[test]
    fn each_request_let_through_is_one_use_unless_it_never_left() {
        let place = place();
        let mine = place.works.open("rick", "chat", "one").unwrap();
        let opening = opened(&place, &mine.id, 2, 1_000);
        let want = wanted(&mine, "case:1");
        let (first, second, third) = (
            origin(&want, &opening),
            origin(&want, &opening),
            origin(&want, &opening),
        );
        let record = |row: &Origin| origins::record(&place.store, row, 1_000).unwrap();
        assert_eq!(record(&first), Recorded::Kept);
        assert_eq!(
            record(&first),
            Recorded::Kept,
            "the same request is one use"
        );
        assert_eq!(record(&second), Recorded::Kept);
        assert_eq!(record(&third), Recorded::Refused(Refusal::Used));
        assert_eq!(found(&place, &want, 1_000), Err(Refusal::Used));
        // An unknown outcome may have been sent, so it stays a use. One that never left gives it back.
        origins::conclude(
            &place.store,
            first.request,
            Outcome::Unknown,
            None,
            None,
            1_100,
        )
        .unwrap();
        assert_eq!(record(&third), Recorded::Refused(Refusal::Used));
        origins::conclude(
            &place.store,
            second.request,
            Outcome::NotSent,
            Some("REVISION_CHANGED"),
            None,
            1_100,
        )
        .unwrap();
        assert_eq!(record(&third), Recorded::Kept);
        assert_eq!(list(&place.store).unwrap()[0].1, 2);
        // The time counts for the request too, and so does a withdrawal.
        withdraw(&place.store, opening.id, 1_200).unwrap();
        assert_eq!(
            record(&origin(&want, &opening)),
            Recorded::Refused(Refusal::Withdrawn)
        );
    }

    /// Somebody asks what became of a request while it still waits to leave. It is not on record as sent, so the answer says
    /// it never left, and gives its use back. Neither may stand once it does leave.
    #[test]
    fn asking_about_a_waiting_request_neither_doubles_its_use_nor_hides_that_it_was_sent() {
        let place = place();
        let mine = place.works.open("rick", "chat", "one").unwrap();
        let opening = opened(&place, &mine.id, 1, 1_000);
        let want = wanted(&mine, "case:1");
        let (waiting, late) = (origin(&want, &opening), origin(&want, &opening));
        let record = |row: &Origin| origins::record(&place.store, row, 1_000).unwrap();
        let may_leave = |row: &Origin| {
            let txn = place.store.begin_read().unwrap();
            check_in(&txn, opening.id, &want, row.request, 1_000).unwrap()
        };
        let early = || {
            let reason = Some("NOT_OBSERVED");
            origins::conclude(
                &place.store,
                waiting.request,
                Outcome::NotSent,
                reason,
                None,
                1_000,
            )
            .unwrap();
        };
        assert_eq!(record(&waiting), Recorded::Kept);
        early();
        // The other one takes the use, and the first does not leave as well.
        assert_eq!(record(&late), Recorded::Kept);
        assert_eq!(may_leave(&late), Ok(()));
        assert_eq!(may_leave(&waiting), Err(Refusal::Used));
        // Without another one it leaves, and the record says so again.
        origins::conclude(
            &place.store,
            late.request,
            Outcome::NotSent,
            None,
            None,
            1_000,
        )
        .unwrap();
        assert_eq!(may_leave(&waiting), Ok(()));
        let row = origins::sent(&place.store, waiting.request, 1_100)
            .unwrap()
            .unwrap();
        assert_eq!((row.settled, row.trail.outcome), (false, None));
        assert_eq!((row.trail.sent_ms, row.trail.ended_ms), (Some(1_100), None));
        assert_eq!(
            record(&origin(&want, &opening)),
            Recorded::Refused(Refusal::Used)
        );
    }

    #[test]
    fn two_requests_for_the_last_use_do_not_both_get_it() {
        let place = place();
        let mine = place.works.open("rick", "chat", "one").unwrap();
        let opening = opened(&place, &mine.id, 1, 1_000);
        let want = wanted(&mine, "case:1");
        let kept = std::thread::scope(|threads| {
            let tries: Vec<_> = (0..8)
                .map(|_| {
                    threads.spawn(|| {
                        let store = StateStore::open_existing(&place.dir).unwrap();
                        origins::record(&store, &origin(&want, &opening), 1_000).unwrap()
                    })
                })
                .collect();
            tries
                .into_iter()
                .map(|one| one.join().unwrap())
                .filter(|answer| *answer == Recorded::Kept)
                .count()
        });
        assert_eq!(kept, 1);
    }

    #[test]
    fn only_an_open_work_can_be_given_one_and_only_within_the_limits() {
        let place = place();
        let mine = place.works.open("rick", "chat", "one").unwrap();
        let try_open = |work: &str, uses, lasts| {
            open(
                &place.store,
                work,
                SITE,
                "tenant",
                "case.comment",
                "case:1",
                uses,
                lasts,
                1_000,
            )
        };
        assert!(try_open(&mine.id, 0, HOUR).is_err());
        assert!(try_open(&mine.id, MAX_USES + 1, HOUR).is_err());
        assert!(try_open(&mine.id, 1, 0).is_err());
        assert!(try_open(&mine.id, 1, MAX_MS + 1).is_err());
        assert!(try_open(&format!("ws_{}", "0".repeat(32)), 1, HOUR).is_err());
        assert!(try_open(&mine.id, 1, MAX_MS).is_ok());
        place.works.close("rick", "chat", &mine.id).unwrap();
        assert!(try_open(&mine.id, 1, HOUR).is_err());
        // Ended ones make room, open ones do not.
        let next = place.works.open("rick", "chat", "two").unwrap();
        for _ in 0..LIMIT {
            opened(&place, &next.id, 1, 1_001);
        }
        assert_eq!(list(&place.store).unwrap().len(), LIMIT);
        assert!(open(
            &place.store,
            &next.id,
            SITE,
            "tenant",
            "case.comment",
            "case:1",
            1,
            HOUR,
            1_001
        )
        .is_err());
        let first = list(&place.store).unwrap()[0].0.clone();
        let request = origin(&wanted(&next, "case:1"), &first);
        origins::record(&place.store, &request, 1_002).unwrap();
        origins::conclude(
            &place.store,
            request.request,
            Outcome::Unknown,
            None,
            None,
            1_003,
        )
        .unwrap();
        opened(&place, &next.id, 1, 1_004);
        assert!(!list(&place.store)
            .unwrap()
            .iter()
            .any(|(row, _)| row.id == first.id));
        assert!(origins::list(&place.store)
            .unwrap()
            .iter()
            .any(|r| r.request == request.request));
        // Expiry also returns a place while the Work remains open.
        opened(&place, &next.id, 1, 1_000 + MAX_MS);
    }

    #[test]
    fn a_restored_backup_brings_no_opening_back() {
        let place = place();
        let mine = place.works.open("rick", "chat", "one").unwrap();
        let opening = opened(&place, &mine.id, 1, 1_000);
        let backup = place.dir.with_extension("backup");
        place.store.snapshot_backup(&backup).unwrap();
        withdraw(&place.store, opening.id, 2_000).unwrap();
        place
            .store
            .restore_backup_carrying(&backup, |_| Ok(()), carry)
            .unwrap();
        let want = wanted(&mine, "case:1");
        assert_eq!(found(&place, &want, 2_000), Err(Refusal::Withdrawn));
        std::fs::remove_dir_all(&backup).unwrap();
    }
}
