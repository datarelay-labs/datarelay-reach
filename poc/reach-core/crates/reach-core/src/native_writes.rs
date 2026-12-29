//! Which writes to a product this deployment lets through, and what is noted of each.
//!
//! There is one decision. A write goes on when the configuration opens its tenant (`native_write_tenants`, and
//! `native_change_actions` for an object change), which is the everyday case and asks nothing of anybody. Where it does
//! not, the operator can open one write for one Work (`reach-core native-writes`, see `reach_lease::openings`). Both are
//! asked again in the transaction that marks the request as sent, so what was closed in the meantime stops it.
//!
//! Neither gives a right. The product's own roles, the build approval, the plan and the readback stay as they are.
use crate::{
    config::{invalid, Config},
    observe,
};
use reach_lease::{
    openings::{self, Opening, Refusal, Wanted},
    origins::{self, Origin},
    work::WorkRegistry,
    SendGate,
};
use reach_state::{StateStore, Txn};
use reach_sync::Mutex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use uuid::Uuid;

pub(crate) const COMMENT: &str = "case.comment";
pub(crate) const ATH_CREATE: &str = "ath.create";

/// What the configuration opens for everybody who works on a tenant.
#[derive(Clone, Default, PartialEq, Eq)]
struct Standing {
    tenants: Vec<String>,
    changes: Vec<String>,
}

impl Standing {
    fn of(config: &Config) -> Self {
        Self {
            tenants: config.native_write_tenants.clone(),
            changes: config.native_change_actions.clone(),
        }
    }
    fn tenant(&self, tenant: &str) -> bool {
        self.tenants.iter().any(|t| t == tenant)
    }
    /// A tenant alone never opens an object change. That is listed by its own name too.
    fn opens(&self, tenant: &str, operation: &str) -> bool {
        self.tenant(tenant)
            && (matches!(operation, COMMENT | ATH_CREATE)
                || self.changes.iter().any(|c| c == operation))
    }
}

/// The write policy in force. The configuration file is read again with SIGHUP; openings are read where they are asked.
pub(crate) struct NativeWrites {
    path: Option<PathBuf>,
    standing: Mutex<Standing>,
    pub(crate) uncertain_limit: usize,
    /// The requests a call of this Core still works on, each with how many calls.
    underway: Mutex<HashMap<Uuid, usize>>,
}

/// While it lives, its call may still send the request.
pub(crate) struct Underway(Arc<NativeWrites>, Uuid);

impl Drop for Underway {
    fn drop(&mut self) {
        let mut calls = self.0.underway.lock().unwrap();
        if let Some(count) = calls.get_mut(&self.1) {
            *count -= 1;
            if *count == 0 {
                calls.remove(&self.1);
            }
        }
    }
}

impl NativeWrites {
    /// Notes that a call works on this request, before the request is on record.
    pub(crate) fn begin(self: &Arc<Self>, request: Uuid) -> Underway {
        *self.underway.lock().unwrap().entry(request).or_insert(0) += 1;
        Underway(self.clone(), request)
    }

    /// Whether some call may still send it. Only one Core has the state, so no other can.
    pub(crate) fn underway(&self, request: Uuid) -> bool {
        self.underway.lock().unwrap().contains_key(&request)
    }

    pub(crate) fn new(config: &Config) -> Self {
        Self {
            path: config.source.clone(),
            uncertain_limit: config.native_uncertain_per_person.unwrap_or(16),
            standing: Mutex::new(Standing::of(config)),
            underway: Mutex::default(),
        }
    }

    /// Takes the two settings from the configuration file as it is now, and nothing else of it. A file that does not
    /// load changes nothing. Answers how many tenants and changes are open.
    pub(crate) fn reload(&self) -> io::Result<(usize, usize)> {
        let mut standing = match &self.path {
            Some(path) => Standing::of(&Config::load(path)?),
            // Configured by the environment, which does not change while it runs.
            None => return Ok(self.count()),
        };
        std::mem::swap(&mut *self.standing.lock().unwrap(), &mut standing);
        Ok(self.count())
    }

    fn count(&self) -> (usize, usize) {
        let standing = self.standing.lock().unwrap();
        (standing.tenants.len(), standing.changes.len())
    }

    pub(crate) fn tenant(&self, tenant: &str) -> bool {
        self.standing.lock().unwrap().tenant(tenant)
    }

    fn opens(&self, tenant: &str, operation: &str) -> bool {
        self.standing.lock().unwrap().opens(tenant, operation)
    }

    /// The operations everybody may use on this tenant, for a read to tell.
    pub(crate) fn operations(&self, tenant: &str) -> Vec<String> {
        let standing = self.standing.lock().unwrap();
        if !standing.tenant(tenant) {
            return Vec::new();
        }
        let always = [COMMENT, ATH_CREATE].map(str::to_owned);
        always.into_iter().chain(standing.changes.clone()).collect()
    }

    /// What lets `wanted` through now: the configuration (`None`) or an opening of its own Work.
    pub(crate) fn decide(
        &self,
        store: &StateStore,
        wanted: &Wanted,
    ) -> io::Result<Result<Option<Opening>, Refusal>> {
        if self.opens(&wanted.tenant, &wanted.operation) {
            return Ok(Ok(None));
        }
        tokio::task::block_in_place(|| {
            let txn = store.begin_read()?;
            let found = openings::find_in(&txn, wanted, None, crate::now())?;
            Ok::<_, io::Error>(found.and_then(|row| {
                if reach_gateway::sites::target_in(&txn, &wanted.member, &wanted.site).as_ref()
                    == Ok(&row.target)
                {
                    Ok(row)
                } else {
                    Err(Refusal::NotOpen)
                }
            }))
        })
        .map(|answer| answer.map(Some))
    }
}

/// The object of a planned request, as an opening and the record name it. The name of something new is kept as a digest: it
/// is the caller's own text.
pub(crate) fn object(operation: &str, parameters: &Value) -> Option<String> {
    let text = |key: &str| parameters[key].as_str();
    let kind = operation.split('.').next()?;
    if operation == ATH_CREATE || crate::native::change_creates(parameters) {
        let digest = format!("{:x}", Sha256::digest(text("name")?.as_bytes()));
        return Some(format!("{kind}:new:{}", &digest[..16]));
    }
    Some(match text("index") {
        Some(index) => format!("{kind}:{index}/{}", text("id")?),
        None => format!("{kind}:{}", text("id")?),
    })
}

/// `object.action` of a planned change.
pub(crate) fn change(parameters: &Value) -> String {
    let word = |key: &str| parameters[key].as_str().unwrap_or_default().to_owned();
    format!("{}.{}", word("object"), word("action"))
}

/// The answer to a write that is not open. Nothing was sent.
pub(crate) fn refused(why: Refusal, wanted: Option<&Wanted>) -> Value {
    let mut answer =
        json!({"status":"WRITE_NOT_ENABLED","data":{"reason":why.word(),"effect":"none"}});
    if let Some(wanted) = wanted {
        answer["data"]["write_target"] = target(wanted);
    }
    answer
}

/// What the operator needs to open this write, besides the Work and the site the caller named.
pub(crate) fn target(wanted: &Wanted) -> Value {
    json!({"operation": wanted.operation, "object": wanted.object})
}

fn short(id: &str) -> String {
    id.trim_start_matches("ws_").chars().take(8).collect()
}

/// One line of the journal about one request. The connection and the Work are named by their start only, as elsewhere.
pub(crate) fn note(kind: &str, request: Option<Uuid>, wanted: &Wanted, more: &[(&str, &str)]) {
    let request = request.map_or_else(|| "none".to_owned(), |id| id.to_string());
    let (connection, work) = (short(&wanted.connection), short(&wanted.work));
    let mut fields: Vec<(&str, &dyn std::fmt::Display)> = vec![
        ("request", &request),
        ("member", &wanted.member),
        ("connection", &connection),
        ("work", &work),
        ("site", &wanted.site),
        ("tenant", &wanted.tenant),
        ("operation", &wanted.operation),
        ("object", &wanted.object),
    ];
    for (name, value) in more {
        fields.push((name, value));
    }
    observe::event(kind, &fields);
}

/// The same line, from the row that was kept.
pub(crate) fn note_row(kind: &str, row: &Origin) {
    let word = |value: &Option<String>| value.clone().unwrap_or_else(|| "none".to_owned());
    let wanted = Wanted {
        member: row.member.clone(),
        connection: word(&row.trail.connection),
        work: row.work.clone(),
        site: row.site.clone(),
        tenant: word(&row.trail.tenant),
        operation: word(&row.trail.operation),
        object: word(&row.object),
    };
    let checks = row.trail.checks.to_string();
    let more = [
        ("outcome", row.trail.outcome.map_or("none", |o| o.word())),
        ("reason", row.trail.reason.as_deref().unwrap_or("none")),
        ("checks", &checks),
    ];
    note(kind, Some(row.request), &wanted, &more);
}

/// Asked in the transaction that marks the request as sent.
pub(crate) struct Gate {
    pub policy: Arc<NativeWrites>,
    pub store: StateStore,
    pub request: Uuid,
    pub wanted: Wanted,
    pub opening: Option<Uuid>,
    refused: AtomicBool,
    _underway: Underway,
}

impl Gate {
    pub(crate) fn new(
        policy: Arc<NativeWrites>,
        store: StateStore,
        request: Uuid,
        wanted: Wanted,
        opening: Option<Uuid>,
        underway: Underway,
    ) -> Self {
        Self {
            _underway: underway,
            policy,
            store,
            request,
            wanted,
            opening,
            refused: AtomicBool::new(false),
        }
    }
}

impl SendGate for Gate {
    fn admits(&self, txn: &Txn) -> io::Result<()> {
        let open = match self.opening {
            // What let the request through is what is asked. The other way in was not chosen for it.
            None => self
                .policy
                .opens(&self.wanted.tenant, &self.wanted.operation),
            Some(id) => {
                let target =
                    reach_gateway::sites::target_in(txn, &self.wanted.member, &self.wanted.site);
                target.is_ok_and(|target| openings::bound_in(txn, id, &target).unwrap_or(false))
                    && openings::check_in(txn, id, &self.wanted, self.request, crate::now())?
                        .is_ok()
            }
        };
        if open {
            return Ok(());
        }
        self.refused.store(true, Ordering::Release);
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "this write was closed",
        ))
    }
    fn refused(&self) -> bool {
        self.refused.load(Ordering::Acquire)
    }
    fn sent(&self) {
        let opening = self.opening.map_or("none".to_owned(), |id| id.to_string());
        let more = [("opening", opening.as_str())];
        note("native_write_sent", Some(self.request), &self.wanted, &more);
        // The sealed history holds the mark itself. This row is for whoever asks later when it was.
        if origins::sent(&self.store, self.request, crate::now()).is_err() {
            note(
                "native_write_row_not_written",
                Some(self.request),
                &self.wanted,
                &[],
            );
        }
    }
}

/// What the operator asks for on the command line.
pub enum Request<'a> {
    List,
    History {
        last: usize,
    },
    Open {
        work: &'a str,
        site: &'a str,
        tenant: &'a str,
        operation: &'a str,
        object: &'a str,
        minutes: u64,
        uses: u32,
    },
    Withdraw {
        id: &'a str,
    },
}

/// Shows, opens or withdraws writes. The Core may run, and a change counts from the next request on, without a signal.
pub fn command(config: &Config, request: Request<'_>) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = config.state_dir.join("metadata");
    // A file written here by another user could not be read by the Core any more.
    if std::fs::metadata(&metadata)?.uid() != reach_supervisor::current_uid() {
        return Err(invalid("run this as the user the Core runs as"));
    }
    let store = StateStore::open_existing(&metadata)?;
    let now = crate::now();
    let show = |opening: &Opening, used: u32| {
        let state = match opening.standing(now) {
            Err(Refusal::Withdrawn) => "withdrawn",
            Err(_) => "expired",
            Ok(()) if used >= opening.uses => "used",
            Ok(()) => "open",
        };
        let mut row = json!(opening);
        row["state"] = json!(state);
        row["used"] = json!(used);
        println!("{row}");
    };
    match request {
        Request::List => {
            for (opening, used) in openings::list(&store)? {
                show(&opening, used);
            }
        }
        Request::History { last } => {
            let rows = origins::list(&store)?;
            for row in &rows[rows.len().saturating_sub(last)..] {
                println!("{}", json!(row));
            }
        }
        Request::Open {
            work,
            site,
            tenant,
            operation,
            object,
            minutes,
            uses,
        } => {
            if !matches!(operation, COMMENT | ATH_CREATE)
                && !crate::native::CHANGE_ACTIONS.contains(&operation)
            {
                return Err(invalid("this is not a write Reach knows"));
            }
            let kind = operation.split('.').next().unwrap_or_default();
            let named = object
                .strip_prefix(kind)
                .and_then(|rest| rest.strip_prefix(':'));
            if named.is_none_or(|name| name.trim().is_empty()) {
                return Err(invalid("the object has to be the write_target of the plan"));
            }
            if !crate::native::valid_selected_tenant(tenant) {
                return Err(invalid("the tenant has to be its exact ID"));
            }
            let txn = store.begin()?;
            let member = WorkRegistry::record_in(&txn, work)?
                .ok_or_else(|| invalid("there is no such Work"))?
                .member;
            let target = reach_gateway::sites::target_in(&txn, &member, site)
                .map_err(|_| invalid("the site cannot be verified"))?;
            let lasts = minutes.saturating_mul(60_000);
            let opening = openings::open_in(
                txn, work, site, tenant, operation, object, uses, lasts, now, target,
            )?;
            show(&opening, 0);
        }
        Request::Withdraw { id } => {
            let id = Uuid::parse_str(id).map_err(|_| invalid("an opening is named by its ID"))?;
            let opening = openings::withdraw(&store, id, now)?
                .ok_or_else(|| invalid("there is no such opening"))?;
            show(&opening, 0);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_object_is_named_exactly_and_a_new_name_only_by_its_digest() {
        let named = |operation: &str, p: Value| object(operation, &p);
        assert_eq!(
            named(COMMENT, json!({"id":"c1"})).as_deref(),
            Some("case:c1")
        );
        assert_eq!(
            named(
                "alert.tag",
                json!({"object":"alert","action":"tag","id":"a","index":"aella-ser-1"})
            )
            .as_deref(),
            Some("alert:aella-ser-1/a")
        );
        let new = named(ATH_CREATE, json!({"name":"Customer name"})).unwrap();
        assert!(new.starts_with("ath:new:") && !new.contains("Customer"));
        // Two copies of one source are told apart, and a copy is not its source.
        let copy = |name: &str| {
            named(
                "ath.clone",
                json!({"object":"ath","action":"clone","id":"a1","name":name}),
            )
        };
        assert_ne!(copy("one"), copy("two"));
        assert_ne!(copy("a1").as_deref(), Some("ath:a1"));
        assert_eq!(named(COMMENT, json!({})), None);
        assert_eq!(
            change(&json!({"object":"case","action":"tags"})),
            "case.tags"
        );
    }

    #[test]
    fn a_reload_takes_the_two_settings_and_a_bad_file_changes_nothing() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("core.json");
        let write = |tenants: Value, changes: Value| {
            std::fs::write(
                &path,
                json!({"listen":"127.0.0.1:0","origin":"https://reach.example","state_dir":root.path().join("state"),
                    "state_key_file":root.path().join("key"),"members_file":root.path().join("members"),"node":"/bin/sh",
                    "openssl":"/bin/sh","worker_script":"/bin/sh","native_reads":true,
                    "native_write_tenants":tenants,"native_change_actions":changes})
                .to_string(),
            )
            .unwrap();
        };
        write(json!([]), json!([]));
        let policy = NativeWrites::new(&Config::load(&path).unwrap());
        assert!(!policy.opens("t1", COMMENT));
        write(json!(["t1"]), json!(["case.tags"]));
        assert_eq!(policy.reload().unwrap(), (1, 1));
        assert!(policy.opens("t1", COMMENT) && policy.opens("t1", "case.tags"));
        assert!(!policy.opens("t1", "alert.tag") && !policy.opens("t2", COMMENT));
        assert_eq!(policy.operations("t1"), [COMMENT, ATH_CREATE, "case.tags"]);
        assert!(policy.operations("t2").is_empty());
        write(json!(["all"]), json!([]));
        assert!(policy.reload().is_err());
        std::fs::write(&path, "{").unwrap();
        assert!(policy.reload().is_err());
        assert!(policy.opens("t1", COMMENT));
        write(json!([]), json!(["case.tags"]));
        assert_eq!(policy.reload().unwrap(), (0, 1));
        assert!(!policy.opens("t1", COMMENT) && !policy.opens("t1", "case.tags"));
    }
}
