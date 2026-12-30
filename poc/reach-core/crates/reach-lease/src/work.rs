//! Application-level work sessions: the one execution scope every browser, page, reference and artifact of an AI job
//! belongs to.
//!
//! A work session is not an OAuth client, an OAuth grant, an MCP transport session or a chat. Those carry who may talk
//! to the Core and over which channel; none of them says which *job* a call belongs to, and a client that serves several
//! chats through one grant cannot be told apart by them. The AI opens a work session explicitly, receives an opaque
//! identifier and passes it on every call of that job.
//!
//! | Work session | From | Event | To |
//! | --- | --- | --- | --- |
//! | Work | absent | open for member and principal | open |
//! | Work | open | resolve by the member and principal that opened it | open (last use moves) |
//! | Work | open | resolve by the same member and another principal | refused, the work is untouched |
//! | Work | open | resolve by another member | refused as unknown |
//! | Work | open | close, revoke the member or idle past the limit | closed (kept as a short-lived tombstone) |
//! | Work | closed | resolve | refused as closed |
//! | Work | closed | tombstone older than a day | absent |
//!
//! A work session binds to the member and to the principal (the OAuth connection) that opened it, so a different
//! connection of the same member cannot drive it, and nobody can reach it by guessing: an identifier of another member is
//! answered exactly as an identifier that does not exist. The `default` work session is the one a call without any
//! identifier lands in (see the migration note in `docs/WORK_SESSION_CONTRACT.md`); it is the connection's own, never
//! another job's.
//!
//! The registry owns identity and lifetime only. The browsers, pages and artifacts of a work session live where they always
//! lived (the Core's workers); the registry's `generation` is what fences them: it moves forward whenever the Core's
//! contexts for the work are known to be gone (a Core restart), so a result produced for an older generation is never
//! delivered as the work's own.

use reach_state::{StateStore, Txn};
use reach_sync::Mutex;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    io,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

const NAMESPACE: &str = "reach-lease";
const KEY: &str = "works.json";
/// The longest label a client may give its work session, in characters.
pub const LABEL_LIMIT: usize = 64;
/// How long a closed work session is remembered, so that a late call is told it is closed rather than unknown.
const TOMBSTONE_MS: u64 = 24 * 60 * 60 * 1000;
const PREFIX: &str = "ws_";

pub type WorkId = String;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Opened by the AI with `work_open`.
    Explicit,
    /// The connection's own work session for calls that carry no identifier.
    Default,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Open,
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team: Option<String>,
    pub id: WorkId,
    pub member: String,
    /// The OAuth connection that opened it: the only principal that may use it.
    pub principal: String,
    pub label: String,
    pub kind: Kind,
    pub state: State,
    pub created_ms: u64,
    pub last_used_ms: u64,
    pub closed_ms: Option<u64>,
    /// Moves forward whenever the contexts the Core held for this work are gone.
    pub generation: u64,
    /// What a later version wrote and this one does not know. It is kept, so that going back a version loses nothing.
    #[serde(flatten)]
    pub later: BTreeMap<String, serde_json::Value>,
}

/// Why a work session was refused. The first three answer a caller; none of them tells another member that an
/// identifier exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No such work session for this member (also what another member's identifier is).
    Unknown,
    /// The member's own work session, opened by another connection.
    Forbidden,
    Closed,
    /// The member holds as many open work sessions as it may.
    Capacity,
    InvalidLabel,
}

#[derive(Debug)]
pub enum Error {
    State(io::Error),
    Refused(Refusal),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::State(error)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::State(error) => write!(f, "work state: {error}"),
            Self::Refused(refusal) => write!(f, "work session refused: {refusal:?}"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
struct Book {
    #[serde(default)]
    work_format: Option<u32>,
    works: BTreeMap<WorkId, Record>,
    #[serde(flatten)]
    later: BTreeMap<String, serde_json::Value>,
}

impl Book {
    fn valid(&self) -> bool {
        matches!(self.work_format, None | Some(2))
            && self.works.iter().all(|(id, record)| {
                id == &record.id
                    && id.starts_with(PREFIX)
                    && !record.member.is_empty()
                    && !record.principal.is_empty()
                    && record.label.chars().count() <= LABEL_LIMIT
                    && (record.state == State::Open) == record.closed_ms.is_none()
            })
            && {
                // At most one open default work session per member and principal.
                let mut seen = std::collections::BTreeSet::new();
                self.works
                    .values()
                    .filter(|record| record.kind == Kind::Default && record.state == State::Open)
                    .all(|record| seen.insert((&record.member, &record.principal)))
            }
    }

    fn open_count(&self, member: &str) -> usize {
        self.works
            .values()
            .filter(|record| record.member == member && record.state == State::Open)
            .count()
    }
}

/// What a call executes under: the member, the work session and the generation it was admitted at. Whatever serves the
/// call (the browser plane, a native operation) carries it end to end, binds what it reads and writes to it, and asks
/// `WorkRegistry::current` before it delivers an answer or dispatches an effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub member: String,
    pub work: WorkId,
    pub generation: u64,
}

impl From<&Record> for Scope {
    fn from(record: &Record) -> Self {
        Self {
            member: record.member.clone(),
            work: record.id.clone(),
            generation: record.generation,
        }
    }
}

pub struct WorkRegistry {
    store: StateStore,
    limits: Arc<dyn Fn() -> (usize, Option<u64>) + Send + Sync>,
    clock: Clock,
    /// The calls running in each work session, and when the last one ended. Only this process has calls, so it is kept here.
    calls: Arc<Mutex<HashMap<WorkId, Calls>>>,
}

#[derive(Default)]
struct Calls {
    running: usize,
    ended_ms: u64,
}

/// A call running in a work session. A work session with one is not idle, however long the call takes.
pub struct Running {
    calls: Arc<Mutex<HashMap<WorkId, Calls>>>,
    clock: Clock,
    id: WorkId,
}

impl Drop for Running {
    fn drop(&mut self) {
        let now = (self.clock)();
        if let Some(calls) = self.calls.lock().unwrap().get_mut(&self.id) {
            calls.running = calls.running.saturating_sub(1);
            calls.ended_ms = now;
        }
    }
}

type Clock = std::sync::Arc<dyn Fn() -> u64 + Send + Sync>;

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

fn new_id() -> WorkId {
    format!("{PREFIX}{}", Uuid::new_v4().simple())
}

/// Whether `id` has the form of a work session identifier (`ws_` and 32 lowercase hexadecimal digits): the one shape
/// a caller may present, whatever the registry knows of it.
pub fn valid_id(id: &str) -> bool {
    id.strip_prefix(PREFIX).is_some_and(|hex| {
        hex.len() == 32
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn clean_label(label: &str) -> Result<String, Error> {
    let label = label.trim();
    if label.chars().count() > LABEL_LIMIT || label.chars().any(char::is_control) {
        return Err(Error::Refused(Refusal::InvalidLabel));
    }
    Ok(label.to_owned())
}

impl WorkRegistry {
    pub fn new(store: StateStore, per_member: usize, ttl_ms: Option<u64>) -> Result<Self, Error> {
        Self::with_clock(store, per_member, ttl_ms, std::sync::Arc::new(unix_ms))
    }

    pub fn with_clock(
        store: StateStore,
        per_member: usize,
        ttl_ms: Option<u64>,
        clock: Clock,
    ) -> Result<Self, Error> {
        if !(1..=256).contains(&per_member) || ttl_ms == Some(0) {
            return Err(Error::State(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid work session limits",
            )));
        }
        let registry = Self {
            store,
            limits: Arc::new(move || (per_member, ttl_ms)),
            clock,
            calls: Arc::default(),
        };
        registry.book()?;
        Ok(registry)
    }

    fn decode(bytes: Option<&[u8]>) -> Result<Book, Error> {
        let book: Book = match bytes {
            Some(bytes) => serde_json::from_slice(bytes).map_err(io::Error::from)?,
            None => Book::default(),
        };
        if !book.valid() {
            return Err(
                io::Error::new(io::ErrorKind::InvalidData, "inconsistent work state").into(),
            );
        }
        Ok(book)
    }

    // Serialized with membership changes. A dispatch admitted before removal
    // cannot create a new Work after the revocation transaction commits.
    fn owner_team(tx: &Txn, owner: &str) -> Result<Option<String>, Error> {
        let Some(data) = tx.get("team", "directory.json")? else {
            return Ok(None);
        };
        #[derive(Deserialize)]
        struct Owners {
            memberships: Vec<Owner>,
        }
        #[derive(Deserialize)]
        struct Owner {
            owner: String,
            team: String,
            removed: Option<(String, u64)>,
        }
        let directory: Owners = serde_json::from_slice(data).map_err(io::Error::from)?;
        match directory.memberships.into_iter().find(|x| x.owner == owner) {
            Some(x) if x.removed.is_none() => Ok(Some(x.team)),
            Some(_) => Err(Error::Refused(Refusal::Forbidden)),
            None if owner.starts_with('@') => Err(Error::Refused(Refusal::Forbidden)),
            None => Ok(None),
        }
    }

    /// For a backup that is being restored: a work session that was closed after the backup was taken stays closed.
    /// Where they cannot be read any more, none goes on (`false`).
    pub fn carry(now: &Txn, restored: &mut Txn, at: u64) -> io::Result<bool> {
        let Some(bytes) = now.get(NAMESPACE, KEY)? else {
            restored.delete(NAMESPACE, KEY)?;
            return Ok(true);
        };
        let Ok(current) = Self::decode(Some(bytes)) else {
            restored.delete(NAMESPACE, KEY)?;
            return Ok(false);
        };
        let old = restored.get(NAMESPACE, KEY)?.map(<[u8]>::to_vec);
        let mut book = Self::decode(old.as_deref()).map_err(io::Error::other)?;
        if old.is_none() || book.work_format == current.work_format {
            restored.put(NAMESPACE, KEY, serde_json::to_vec(&current)?)?;
            return Ok(true);
        }
        // The backup is in the form of an older version, which is kept for it.
        for record in book.works.values_mut().filter(|r| r.state == State::Open) {
            if !current
                .works
                .get(&record.id)
                .is_some_and(|r| r.state == State::Open)
            {
                record.state = State::Closed;
                record.closed_ms = Some(at);
            }
        }
        restored.put(NAMESPACE, KEY, serde_json::to_vec(&book)?)?;
        Ok(true)
    }

    /// Bind pre-upgrade Works once, or end every open Work of this exact
    /// storage owner as part of the membership tombstone transaction.
    pub fn update_scope_in(
        tx: &mut Txn,
        owner: &str,
        team: &str,
        removed: Option<u64>,
    ) -> io::Result<()> {
        let Some(data) = tx.get(NAMESPACE, KEY)? else {
            return Ok(());
        };
        let mut book = Self::decode(Some(data)).map_err(io::Error::other)?;
        let mut changed = false;
        for r in book
            .works
            .values_mut()
            .filter(|r| r.member == owner && r.state == State::Open)
        {
            if r.team.as_deref().is_some_and(|t| t != team) {
                return Err(io::Error::other("Work team mismatch"));
            }
            r.team = Some(team.to_owned());
            if let Some(at) = removed {
                r.state = State::Closed;
                r.closed_ms = Some(at)
            }
            changed = true;
        }
        if changed {
            tx.put(NAMESPACE, KEY, serde_json::to_vec(&book)?)?
        }
        Ok(())
    }

    fn book(&self) -> Result<Book, Error> {
        let txn = self.store.begin_read()?;
        Self::decode(txn.get(NAMESPACE, KEY)?)
    }

    fn transition<T>(
        &self,
        change: impl FnOnce(&mut Book, u64, &Txn) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let now = (self.clock)();
        let mut txn = self.store.begin()?;
        let mut book = Self::decode(txn.get(NAMESPACE, KEY)?)?;
        let outcome = change(&mut book, now, &txn);
        // A refusal leaves the book as it was; a success is written only when something changed.
        let outcome = outcome?;
        book.works.retain(|_, record| {
            record
                .closed_ms
                .is_none_or(|closed| now.saturating_sub(closed) < TOMBSTONE_MS)
        });
        book.work_format = Some(2);
        let bytes = serde_json::to_vec(&book).map_err(io::Error::from)?;
        if txn.get(NAMESPACE, KEY)? != Some(&bytes) {
            txn.put(NAMESPACE, KEY, bytes)?;
        }
        txn.commit()?;
        Ok(outcome)
    }

    /// How far the recorded last use may lag behind the real one. The last use says how long a work session has been idle
    /// and which is the least recently used, and a call that follows another by less than this does not move it: a busy
    /// work session costs a durable write per grain and not one per call, which every other call of the Core would
    /// otherwise wait behind. A work session is then closed for being idle at most one grain earlier than the limit says.
    fn touch_grain_ms(&self) -> u64 {
        (self.limits)()
            .1
            .map_or(60_000, |ttl| (ttl / 100).clamp(1, 60_000))
    }

    fn touch(record: &mut Record, now: u64, grain: u64) {
        if now.saturating_sub(record.last_used_ms) >= grain {
            record.last_used_ms = now;
        }
    }

    /// How many work sessions a member may hold open at once.
    pub fn limit(&self) -> usize {
        (self.limits)().0
    }

    pub fn with_limits(
        mut self,
        limits: impl Fn() -> (usize, Option<u64>) + Send + Sync + 'static,
    ) -> Self {
        self.limits = Arc::new(limits);
        self
    }

    /// Opens a new work session for the member, bound to the principal.
    pub fn open(&self, member: &str, principal: &str, label: &str) -> Result<Record, Error> {
        if member.is_empty() || principal.is_empty() {
            return Err(Error::Refused(Refusal::Unknown));
        }
        let label = clean_label(label)?;
        self.transition(|book, now, txn| {
            let team = Self::owner_team(txn, member)?;
            if book.open_count(member) >= self.limit() {
                return Err(Error::Refused(Refusal::Capacity));
            }
            let record = Record {
                team,
                id: new_id(),
                member: member.to_owned(),
                principal: principal.to_owned(),
                label,
                kind: Kind::Explicit,
                state: State::Open,
                created_ms: now,
                last_used_ms: now,
                closed_ms: None,
                generation: 1,
                later: BTreeMap::new(),
            };
            book.works.insert(record.id.clone(), record.clone());
            Ok(record)
        })
    }

    /// The connection's own work session for calls without an identifier; created on first use. It is never another
    /// job's: an explicit work session is only ever reached by its identifier.
    pub fn default_for(&self, member: &str, principal: &str) -> Result<Record, Error> {
        if member.is_empty() || principal.is_empty() {
            return Err(Error::Refused(Refusal::Unknown));
        }
        let grain = self.touch_grain_ms();
        {
            // The usual call finds its work session used a moment ago and changes nothing.
            let txn = self.store.begin_read()?;
            Self::owner_team(&txn, member)?;
            let book = Self::decode(txn.get(NAMESPACE, KEY)?)?;
            let now = (self.clock)();
            if let Some(record) = book.works.into_values().find(|record| {
                record.kind == Kind::Default
                    && record.state == State::Open
                    && record.member == member
                    && record.principal == principal
                    && now.saturating_sub(record.last_used_ms) < grain
            }) {
                return Ok(record);
            }
        }
        self.transition(|book, now, txn| {
            let team = Self::owner_team(txn, member)?;
            if let Some(record) = book.works.values_mut().find(|record| {
                record.kind == Kind::Default
                    && record.state == State::Open
                    && record.member == member
                    && record.principal == principal
            }) {
                Self::touch(record, now, grain);
                return Ok(record.clone());
            }
            if book.open_count(member) >= self.limit() {
                return Err(Error::Refused(Refusal::Capacity));
            }
            let record = Record {
                team,
                id: new_id(),
                member: member.to_owned(),
                principal: principal.to_owned(),
                label: "default".to_owned(),
                kind: Kind::Default,
                state: State::Open,
                created_ms: now,
                last_used_ms: now,
                closed_ms: None,
                generation: 1,
                later: BTreeMap::new(),
            };
            book.works.insert(record.id.clone(), record.clone());
            Ok(record)
        })
    }

    fn check<'a>(
        book: &'a mut Book,
        member: &str,
        principal: &str,
        id: &str,
    ) -> Result<&'a mut Record, Error> {
        let record = book
            .works
            .get_mut(id)
            .filter(|record| record.member == member)
            .ok_or(Error::Refused(Refusal::Unknown))?;
        if record.principal != principal {
            return Err(Error::Refused(Refusal::Forbidden));
        }
        if record.state == State::Closed {
            return Err(Error::Refused(Refusal::Closed));
        }
        Ok(record)
    }

    /// The open work session `id` of this member and principal; using it moves its last use.
    pub fn resolve(&self, member: &str, principal: &str, id: &str) -> Result<Record, Error> {
        let grain = self.touch_grain_ms();
        let record = self.peek(member, principal, id)?;
        if (self.clock)().saturating_sub(record.last_used_ms) < grain {
            return Ok(record);
        }
        self.transition(|book, now, _| {
            let record = Self::check(book, member, principal, id)?;
            Self::touch(record, now, grain);
            Ok(record.clone())
        })
    }

    /// The same check without moving the last use (a status read keeps nothing alive).
    pub fn peek(&self, member: &str, principal: &str, id: &str) -> Result<Record, Error> {
        let mut book = self.book()?;
        Self::check(&mut book, member, principal, id).map(|record| record.clone())
    }

    /// The execution scope of a call: the work session it names, or the connection's own default one.
    pub fn scope(
        &self,
        member: &str,
        principal: &str,
        given: Option<&str>,
    ) -> Result<Scope, Error> {
        match given {
            Some(id) => self.resolve(member, principal, id),
            None => self.default_for(member, principal),
        }
        .map(|record| Scope::from(&record))
    }

    /// Whether the scope's work session is still open at the generation the call was admitted at.
    pub fn current(&self, scope: &Scope) -> bool {
        self.book().ok().is_some_and(|book| {
            book.works.get(&scope.work).is_some_and(|record| {
                record.member == scope.member
                    && record.state == State::Open
                    && record.generation == scope.generation
            })
        })
    }
    /// Check the admitted scope under the caller's existing StateStore transaction.
    pub fn check_current_in(&self, txn: &Txn, scope: &Scope) -> io::Result<()> {
        let book = Self::decode(txn.get(NAMESPACE, KEY)?).map_err(io::Error::other)?;
        if book.works.get(&scope.work).is_some_and(|r| {
            r.member == scope.member && r.state == State::Open && r.generation == scope.generation
        }) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "work session ended",
            ))
        }
    }

    /// The work session with this identifier, whoever it belongs to. For the operator's own commands and for a check inside
    /// a transaction of the caller.
    pub fn record_in(txn: &Txn, id: &str) -> io::Result<Option<Record>> {
        let mut book = Self::decode(txn.get(NAMESPACE, KEY)?).map_err(io::Error::other)?;
        Ok(book.works.remove(id))
    }

    /// The connection this scope's work session belongs to.
    pub fn connection_of(&self, scope: &Scope) -> Option<String> {
        let record = self.book().ok()?.works.remove(&scope.work)?;
        (record.member == scope.member).then_some(record.principal)
    }

    /// Whether `id` is still open at `generation`: what a call that was admitted earlier checks before it delivers.
    pub fn is_current(&self, id: &str, generation: u64) -> bool {
        self.book().ok().is_some_and(|book| {
            book.works.get(id).is_some_and(|record| {
                record.state == State::Open && record.generation == generation
            })
        })
    }

    /// The member's work sessions this principal opened, open ones first by last use, closed ones after.
    pub fn list(&self, member: &str, principal: &str) -> Result<Vec<Record>, Error> {
        let book = self.book()?;
        let mut records: Vec<Record> = book
            .works
            .values()
            .filter(|record| record.member == member && record.principal == principal)
            .cloned()
            .collect();
        records.sort_by(|a, b| {
            (b.state == State::Open, b.last_used_ms).cmp(&(a.state == State::Open, a.last_used_ms))
        });
        Ok(records)
    }

    /// Portal projection. Never expose the connection principal.
    pub fn owner_projection(&self, member: &str) -> Result<Vec<serde_json::Value>, Error> {
        Ok(self
            .book()?
            .works
            .values()
            .filter(|r| r.member == member)
            .map(|r| {
                serde_json::json!({
                    "work_session":r.id,"generation":r.generation,"label":r.label,"state":r.state,
                    "created_ms":r.created_ms,"last_used_ms":r.last_used_ms,"closed_ms":r.closed_ms
                })
            })
            .collect())
    }

    /// The member's work sessions that have ended and are still remembered, whoever opened them.
    pub fn closed_of(&self, member: &str) -> Result<Vec<WorkId>, Error> {
        Ok(self
            .book()?
            .works
            .values()
            .filter(|record| record.member == member && record.state == State::Closed)
            .map(|record| record.id.clone())
            .collect())
    }

    /// Whether this is an open work session of the member. A forgotten one is not.
    pub fn is_open(&self, member: &str, id: &str) -> Result<bool, Error> {
        Ok(self
            .book()?
            .works
            .get(id)
            .is_some_and(|record| record.member == member && record.state == State::Open))
    }

    /// Every open work session of the member, whoever opened it: what ending the member's access walks through.
    pub fn open_of(&self, member: &str) -> Result<Vec<Record>, Error> {
        Ok(self
            .book()?
            .works
            .values()
            .filter(|record| record.member == member && record.state == State::Open)
            .cloned()
            .collect())
    }

    /// Closes the work session. Closing one that is already closed answers as closed, so a repeated close is visible.
    pub fn close(&self, member: &str, principal: &str, id: &str) -> Result<Record, Error> {
        self.transition(|book, now, _| {
            let record = Self::check(book, member, principal, id)?;
            record.state = State::Closed;
            record.closed_ms = Some(now);
            Ok(record.clone())
        })
    }

    /// Closes every open work session of the member (revocation, member removal).
    pub fn revoke_member(&self, member: &str) -> Result<Vec<WorkId>, Error> {
        self.transition(|book, now, _| {
            let mut ended = Vec::new();
            for record in book
                .works
                .values_mut()
                .filter(|record| record.member == member && record.state == State::Open)
            {
                record.state = State::Closed;
                record.closed_ms = Some(now);
                ended.push(record.id.clone());
            }
            Ok(ended)
        })
    }

    /// Marks a call as running in the work session until the returned guard is dropped.
    pub fn running(&self, id: &str) -> Running {
        self.calls
            .lock()
            .unwrap()
            .entry(id.to_owned())
            .or_default()
            .running += 1;
        Running {
            calls: self.calls.clone(),
            clock: self.clock.clone(),
            id: id.to_owned(),
        }
    }

    /// Closes the open work sessions of members who are not in `owners`. The end of a membership closes them too; this
    /// finds what a Core that was stopped in the middle of that left open.
    pub fn close_unowned(&self, owners: &[String]) -> Result<usize, Error> {
        let unowned =
            |record: &Record| record.state == State::Open && !owners.contains(&record.member);
        if !self.book()?.works.values().any(unowned) {
            return Ok(0);
        }
        self.transition(|book, now, _| {
            let mut ended = 0;
            for record in book.works.values_mut().filter(|record| unowned(record)) {
                record.state = State::Closed;
                record.closed_ms = Some(now);
                ended += 1;
            }
            Ok(ended)
        })
    }

    /// Closes the work sessions idle past the limit; the caller closes their contexts.
    pub fn expire(&self) -> Result<Vec<Record>, Error> {
        let Some(ttl) = (self.limits)().1 else {
            return Ok(Vec::new());
        };
        let now = (self.clock)();
        let open: Vec<WorkId> = self
            .book()?
            .works
            .into_values()
            .filter(|record| record.state == State::Open)
            .map(|record| record.id)
            .collect();
        let calls: HashMap<WorkId, u64> = {
            let mut calls = self.calls.lock().unwrap();
            calls.retain(|id, calls| calls.running > 0 || open.contains(id));
            calls
                .iter()
                .map(|(id, calls)| {
                    let last = if calls.running > 0 {
                        now
                    } else {
                        calls.ended_ms
                    };
                    (id.clone(), last)
                })
                .collect()
        };
        let idle = |record: &Record, now: u64| {
            let last = calls.get(&record.id).copied().unwrap_or(0);
            record.state == State::Open && now.saturating_sub(record.last_used_ms.max(last)) >= ttl
        };
        if !self.book()?.works.values().any(|record| idle(record, now)) {
            return Ok(Vec::new());
        }
        self.transition(|book, now, _| {
            let mut ended = Vec::new();
            for record in book.works.values_mut().filter(|record| idle(record, now)) {
                record.state = State::Closed;
                record.closed_ms = Some(now);
                ended.push(record.clone());
            }
            Ok(ended)
        })
    }

    /// Moves every open work session to a new generation: the Core has just started, so none of the contexts, pages or
    /// references it handed out before exist any more. The identifiers and bindings are what survive.
    pub fn renew_all(&self) -> Result<usize, Error> {
        self.transition(|book, _, _| {
            let mut count = 0;
            for record in book
                .works
                .values_mut()
                .filter(|record| record.state == State::Open)
            {
                record.generation = record.generation.saturating_add(1);
                count += 1;
            }
            Ok(count)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        path::PathBuf,
        sync::{
            atomic::{AtomicU64, Ordering},
            Arc,
        },
    };

    struct Directory(PathBuf, Arc<AtomicU64>);

    impl Directory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("reach-work-test-{}", Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self(path, Arc::new(AtomicU64::new(1_000)))
        }

        fn at(&self, now: u64) {
            self.1.store(now, Ordering::SeqCst);
        }

        fn registry(&self, per_member: usize, ttl: Option<u64>) -> WorkRegistry {
            let now = self.1.clone();
            WorkRegistry::with_clock(
                StateStore::open(self.0.join("state")).unwrap(),
                per_member,
                ttl,
                Arc::new(move || now.load(Ordering::SeqCst)),
            )
            .unwrap()
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn refusal<T: std::fmt::Debug>(result: Result<T, Error>) -> Refusal {
        match result {
            Err(Error::Refused(refusal)) => refusal,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_scope_is_current_until_its_work_session_ends_or_the_core_restarts() {
        let directory = Directory::new();
        let registry = directory.registry(4, None);
        let record = registry.open("alice", "c1", "job").unwrap();
        let scope = registry.scope("alice", "c1", Some(&record.id)).unwrap();
        assert_eq!(scope, Scope::from(&record));
        assert!(registry.current(&scope));
        for invalid in [
            Scope {
                member: "bob".into(),
                ..scope.clone()
            },
            Scope {
                work: String::new(),
                ..scope.clone()
            },
            Scope {
                generation: 0,
                ..scope.clone()
            },
        ] {
            assert!(!registry.current(&invalid));
        }
        // Another member or connection never gets a scope of it; no identifier is the connection's own default.
        assert!(matches!(
            registry.scope("bob", "c1", Some(&record.id)),
            Err(Error::Refused(Refusal::Unknown))
        ));
        assert!(matches!(
            registry.scope("alice", "c2", Some(&record.id)),
            Err(Error::Refused(Refusal::Forbidden))
        ));
        let default = registry.scope("alice", "c1", None).unwrap();
        assert_ne!(default.work, scope.work);
        // A restart moves the generation: what was admitted before is not current any more.
        registry.renew_all().unwrap();
        assert!(!registry.current(&scope));
        let renewed = registry.scope("alice", "c1", Some(&record.id)).unwrap();
        assert_eq!(renewed.generation, scope.generation + 1);
        registry.close("alice", "c1", &record.id).unwrap();
        assert!(!registry.current(&renewed));
    }

    #[test]
    fn only_the_issued_shape_is_an_identifier() {
        let directory = Directory::new();
        let registry = directory.registry(4, None);
        let record = registry.open("alice", "c1", "job").unwrap();
        assert!(valid_id(&record.id), "{}", record.id);
        for bad in [
            "",
            "ws_",
            "ws_0123",
            "WS_0123456789abcdef0123456789abcdef",
            "ws_0123456789ABCDEF0123456789ABCDEF",
            "ws_0123456789abcdef0123456789abcdeg",
            "ws_0123456789abcdef0123456789abcdef0",
            " ws_0123456789abcdef0123456789abcdef",
        ] {
            assert!(!valid_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_work_session_belongs_to_its_member_and_principal() {
        let dir = Directory::new();
        let work = dir.registry(4, None);
        let mine = work.open("alice", "chatgpt", "reach dev").unwrap();
        assert!(mine.id.starts_with("ws_") && mine.id.len() == 35);
        assert_eq!(
            work.resolve("alice", "chatgpt", &mine.id).unwrap().id,
            mine.id
        );
        // The member's other connection is told whose it is not; another member is told nothing exists.
        assert_eq!(
            refusal(work.resolve("alice", "claude", &mine.id)),
            Refusal::Forbidden
        );
        assert_eq!(
            refusal(work.resolve("bob", "chatgpt", &mine.id)),
            Refusal::Unknown
        );
        assert_eq!(
            refusal(work.resolve("alice", "chatgpt", "ws_00000000000000000000000000000000")),
            Refusal::Unknown
        );
        // Neither refusal touched the work.
        assert_eq!(work.peek("alice", "chatgpt", &mine.id).unwrap(), mine);
    }

    #[test]
    fn two_opens_are_two_jobs_and_the_default_is_the_connections_own() {
        let dir = Directory::new();
        let work = dir.registry(8, None);
        let a = work.open("alice", "chatgpt", "a").unwrap();
        let b = work.open("alice", "chatgpt", "b").unwrap();
        assert_ne!(a.id, b.id);
        let d1 = work.default_for("alice", "chatgpt").unwrap();
        let d2 = work.default_for("alice", "chatgpt").unwrap();
        let other = work.default_for("alice", "claude").unwrap();
        assert_eq!(d1.id, d2.id);
        assert_ne!(d1.id, a.id);
        assert_ne!(d1.id, other.id);
        assert_eq!(d1.kind, Kind::Default);
        // The listing shows only what the principal opened.
        let mine = work.list("alice", "chatgpt").unwrap();
        assert_eq!(mine.len(), 3);
        assert!(work
            .list("alice", "claude")
            .unwrap()
            .iter()
            .all(|r| r.id == other.id));
    }

    #[test]
    fn closing_keeps_a_tombstone_for_a_day_and_never_reopens() {
        let dir = Directory::new();
        let work = dir.registry(4, None);
        dir.at(10_000);
        let record = work.open("alice", "chatgpt", "").unwrap();
        let closed = work.close("alice", "chatgpt", &record.id).unwrap();
        assert_eq!(closed.state, State::Closed);
        assert_eq!(
            refusal(work.resolve("alice", "chatgpt", &record.id)),
            Refusal::Closed
        );
        assert_eq!(
            refusal(work.close("alice", "chatgpt", &record.id)),
            Refusal::Closed
        );
        dir.at(10_000 + TOMBSTONE_MS + 1);
        // Any write sweeps the tombstone away: the identifier is now simply unknown.
        work.open("alice", "chatgpt", "next").unwrap();
        assert_eq!(
            refusal(work.resolve("alice", "chatgpt", &record.id)),
            Refusal::Unknown
        );
    }

    #[test]
    fn the_member_may_hold_only_so_many_open_work_sessions() {
        let dir = Directory::new();
        let work = dir.registry(2, None);
        let first = work.open("alice", "chatgpt", "1").unwrap();
        work.open("alice", "chatgpt", "2").unwrap();
        assert_eq!(
            refusal(work.open("alice", "claude", "3")),
            Refusal::Capacity
        );
        // Another member has its own room, and closing frees one.
        work.open("bob", "chatgpt", "1").unwrap();
        work.close("alice", "chatgpt", &first.id).unwrap();
        work.open("alice", "claude", "3").unwrap();
    }

    #[test]
    fn labels_are_short_plain_text() {
        let dir = Directory::new();
        let work = dir.registry(4, None);
        assert_eq!(
            refusal(work.open("alice", "chatgpt", &"x".repeat(LABEL_LIMIT + 1))),
            Refusal::InvalidLabel
        );
        assert_eq!(
            refusal(work.open("alice", "chatgpt", "line\nbreak")),
            Refusal::InvalidLabel
        );
        assert_eq!(
            work.open("alice", "chatgpt", "  spaced  ").unwrap().label,
            "spaced"
        );
    }

    #[test]
    fn idle_work_sessions_expire_and_use_keeps_them_alive() {
        let dir = Directory::new();
        let work = dir.registry(4, Some(100));
        dir.at(50_000);
        let used = work.open("alice", "chatgpt", "used").unwrap();
        let idle = work.open("alice", "chatgpt", "idle").unwrap();
        dir.at(50_080);
        work.resolve("alice", "chatgpt", &used.id).unwrap();
        dir.at(50_150);
        let ended = work.expire().unwrap();
        assert_eq!(
            ended.iter().map(|r| r.id.clone()).collect::<Vec<_>>(),
            std::slice::from_ref(&idle.id)
        );
        assert_eq!(
            refusal(work.resolve("alice", "chatgpt", &idle.id)),
            Refusal::Closed
        );
        assert!(work.peek("alice", "chatgpt", &used.id).is_ok());
    }

    #[test]
    fn a_long_call_keeps_its_work_session_and_its_end_is_the_last_use() {
        let dir = Directory::new();
        let work = dir.registry(4, Some(100));
        dir.at(50_000);
        let id = work.open("alice", "chatgpt", "long").unwrap().id;
        let (first, second) = (work.running(&id), work.running(&id));
        dir.at(50_500);
        assert!(work.expire().unwrap().is_empty());
        drop(first);
        assert!(work.expire().unwrap().is_empty());
        drop(second);
        dir.at(50_599);
        assert!(work.expire().unwrap().is_empty());
        dir.at(50_600);
        assert_eq!(work.expire().unwrap()[0].id, id);
        assert!(work.expire().unwrap().is_empty());
        assert!(work.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn what_a_later_version_wrote_is_kept() {
        let dir = Directory::new();
        let work = dir.registry(4, None);
        let id = work.open("alice", "p", "a").unwrap().id;
        let read = || -> serde_json::Value {
            let txn = work.store.begin_read().unwrap();
            serde_json::from_slice(txn.get(NAMESPACE, KEY).unwrap().unwrap()).unwrap()
        };
        let mut book = read();
        book["policy"] = serde_json::json!({"a": 1});
        book["works"][&id]["color"] = serde_json::json!("red");
        let mut txn = work.store.begin().unwrap();
        txn.put(NAMESPACE, KEY, serde_json::to_vec(&book).unwrap())
            .unwrap();
        txn.commit().unwrap();
        work.open("alice", "p", "b").unwrap();
        let now = read();
        assert_eq!(now["policy"], book["policy"]);
        assert_eq!(now["works"][&id]["color"], "red");
    }

    #[test]
    fn work_sessions_of_people_who_are_gone_are_closed() {
        let dir = Directory::new();
        let work = dir.registry(4, None);
        let gone = work.open("gone", "p", "a").unwrap().id;
        let kept = work.open("alice", "p", "b").unwrap().id;
        let owners = ["alice".to_owned()];
        assert_eq!(work.close_unowned(&owners).unwrap(), 1);
        assert_eq!(work.close_unowned(&owners).unwrap(), 0);
        assert!(!work.is_open("gone", &gone).unwrap());
        assert!(work.is_open("alice", &kept).unwrap());
    }

    #[test]
    fn a_work_session_used_again_within_the_grain_is_not_written_again() {
        let dir = Directory::new();
        // A grain of 100 ms: the idle limit is 10 s.
        let work = dir.registry(4, Some(10_000));
        dir.at(50_000);
        let job = work.open("alice", "chatgpt", "job").unwrap();
        dir.at(50_060);
        work.resolve("alice", "chatgpt", &job.id).unwrap();
        assert_eq!(
            work.peek("alice", "chatgpt", &job.id).unwrap().last_used_ms,
            50_000,
            "a use within the grain moved the recorded last use"
        );
        dir.at(50_100);
        work.resolve("alice", "chatgpt", &job.id).unwrap();
        assert_eq!(
            work.peek("alice", "chatgpt", &job.id).unwrap().last_used_ms,
            50_100
        );
        // The connection's own work session behaves the same.
        let own = work.default_for("alice", "claude").unwrap();
        dir.at(50_150);
        work.default_for("alice", "claude").unwrap();
        assert_eq!(
            work.peek("alice", "claude", &own.id).unwrap().last_used_ms,
            50_100
        );
        // Without an idle limit the grain is a minute.
        let unlimited = dir.registry(4, None);
        assert_eq!(unlimited.touch_grain_ms(), 60_000);
    }

    #[test]
    fn ending_a_member_closes_every_one_of_its_work_sessions_and_only_its_own() {
        let dir = Directory::new();
        let work = dir.registry(4, None);
        let a1 = work.open("alice", "chatgpt", "").unwrap();
        let a2 = work.open("alice", "claude", "").unwrap();
        let b = work.open("bob", "chatgpt", "").unwrap();
        let mut ended = work.revoke_member("alice").unwrap();
        ended.sort();
        let mut expected = vec![a1.id.clone(), a2.id.clone()];
        expected.sort();
        assert_eq!(ended, expected);
        assert!(work.peek("bob", "chatgpt", &b.id).is_ok());
        assert!(work.open_of("alice").unwrap().is_empty());
    }

    #[test]
    fn identity_survives_a_restart_and_the_generation_fences_what_the_core_held() {
        let dir = Directory::new();
        let id = {
            let work = dir.registry(4, None);
            work.open("alice", "chatgpt", "survivor").unwrap().id
        };
        let work = dir.registry(4, None);
        let before = work.peek("alice", "chatgpt", &id).unwrap();
        assert_eq!(before.generation, 1);
        assert!(work.is_current(&id, 1));
        assert_eq!(work.renew_all().unwrap(), 1);
        let after = work.peek("alice", "chatgpt", &id).unwrap();
        assert_eq!((after.label.as_str(), after.generation), ("survivor", 2));
        assert!(!work.is_current(&id, 1) && work.is_current(&id, 2));
        work.close("alice", "chatgpt", &id).unwrap();
        assert!(!work.is_current(&id, 2));
    }

    #[test]
    fn a_state_that_contradicts_itself_is_refused_not_repaired() {
        let dir = Directory::new();
        let store = StateStore::open(dir.0.join("state")).unwrap();
        let mut txn = store.begin().unwrap();
        txn.put(
            NAMESPACE,
            KEY,
            br#"{"works":{"ws_1":{"id":"ws_other","member":"a","principal":"p","label":"","kind":"explicit","state":"open","created_ms":1,"last_used_ms":1,"closed_ms":null,"generation":1}}}"#.to_vec(),
        )
        .unwrap();
        txn.commit().unwrap();
        assert!(WorkRegistry::with_clock(store, 4, None, Arc::new(|| 1)).is_err());
    }
}
