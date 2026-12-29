//! The stored generation and its audit record are committed together.
use crate::platform::{apart, parsed, unavailable, Answer, Server};
use axum::http::StatusCode;
use reach_gateway::{
    mcp::BindingReply,
    member::{
        console::api::{Asker, Refused},
        journal::{self, Entry},
    },
};
use reach_scheduler::{Grant, LinuxUsageReader, Policy, Refusal, Scheduler};
use reach_state::StateStore;
use serde_json::{json, Value};
use std::{cell::Cell, io, time::Duration};
const KEY: &str = "capacity.json";
type Budget = Scheduler<LinuxUsageReader>;

/// What one person may hold when nobody decided it: three of four places. Somebody with many chats is not stopped at the first
/// few, and somebody who comes later finds a place. While people wait, the fair share decides and not this.
fn for_one_person(total: usize) -> usize {
    (total * 3 / 4).max(4).min(total)
}

#[test]
fn one_person_never_gets_all_of_a_server_that_has_room_for_two() {
    let given: Vec<_> = [1, 2, 4, 5, 6, 10, 16, 64].map(for_one_person).to_vec();
    assert_eq!(given, [1, 2, 4, 4, 4, 7, 12, 48]);
}

pub fn initialize(
    store: &StateStore,
    budget: &Budget,
    personal: Option<usize>,
    rdp: Option<(usize, usize)>,
) -> io::Result<()> {
    let mut tx = store.begin()?;
    let policy = match tx.get(journal::NAMESPACE, KEY)? {
        Some(bytes) => serde_json::from_slice(bytes)?,
        None => {
            let total = budget.policy().total;
            let (desktop, personal_desktops) = rdp.unwrap_or((0, 1));
            let policy = Policy {
                total,
                generation: 1,
                personal: personal.unwrap_or_else(|| for_one_person(total)),
                personal_desktops: personal_desktops.min(64),
                desktop_floor: desktop.min(total - 1),
                browser_floor: usize::from(total > 1),
                places: 2,
            };
            tx.put(journal::NAMESPACE, KEY, serde_json::to_vec(&policy)?)?;
            tx.commit()?;
            policy
        }
    };
    if !policy.valid() {
        return Err(io::Error::other("invalid capacity policy"));
    }
    budget.apply(policy);
    Ok(())
}

pub async fn change(server: &Server, asker: &Asker, action: &str, input: Value) -> Answer {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        expected: u64,
        policy: Policy,
    }
    let Input {
        expected,
        mut policy,
    } = parsed(input)?;
    if !matches!(action, "preview" | "save") || !policy.valid() || policy.generation != expected {
        return Err(Refused::invalid(
            "Check the limits and the sum of the floors.",
        ));
    }
    let store = server.store.clone();
    let actor = asker.id.clone();
    let save = action == "save";
    let budget = server.workers.settings.supervisor.scheduler().clone();
    policy.generation = expected
        .checked_add(1)
        .ok_or_else(|| Refused::invalid("Generation exhausted."))?;
    let result = apart(move || -> io::Result<Option<Value>> {
        let mut tx = store.begin()?;
        let current: Policy = serde_json::from_slice(
            tx.get(journal::NAMESPACE, KEY)?
                .ok_or_else(|| io::Error::other("missing policy"))?,
        )?;
        if current.generation != expected || current != budget.policy() {
            return Ok(None);
        }
        if save {
            tx.put(journal::NAMESPACE, KEY, serde_json::to_vec(&policy)?)?;
            journal::append(
                &mut tx,
                crate::now(),
                Entry {
                    actor: &actor,
                    action: "capacity_changed",
                    kind: "capacity",
                    target: "workers",
                    team: None,
                    success: true,
                    summary: format!("Generation {}, {} workers", policy.generation, policy.total),
                },
            )?;
            tx.commit()?;
            budget.apply(policy);
        }
        let mut report = budget.report();
        report["proposed"] = json!(policy);
        Ok(Some(report))
    })
    .await?
    .map_err(|_| unavailable("Capacity state is unavailable."))?;
    result.ok_or_else(|| Refused::new(StatusCode::CONFLICT, "STALE", "Reload the capacity policy."))
}

// Several tool adapters carry only a fixed status. Keep details local to this call.
struct Call {
    refusal: Cell<Option<Refusal>>,
    cancel: tokio_util::sync::CancellationToken,
    deadline: std::time::Instant,
}
tokio::task_local! {static CALL:Call;}

/// Before spawn there is no child to clean up. Once passed to the supervisor,
/// only confirmed cleanup can release the worker.
pub struct Reserved(Option<Grant>);
impl Reserved {
    pub fn start(mut self) -> Grant {
        self.0.take().unwrap()
    }
}
impl Drop for Reserved {
    fn drop(&mut self) {
        if let Some(grant) = &mut self.0 {
            grant.release()
        }
    }
}
pub async fn reserve(s: &Budget, key: &str, desktop: bool) -> Result<Reserved, Refusal> {
    let limit = Duration::from_secs(3);
    let (cancel, timeout) = CALL
        .try_with(|c| {
            (
                c.cancel.clone(),
                limit.min(
                    c.deadline
                        .saturating_duration_since(std::time::Instant::now()),
                ),
            )
        })
        .unwrap_or_else(|_| (Default::default(), limit));
    tokio::select! {
    biased;
    _=cancel.cancelled()=>Err(Refusal{reason:"class_full",place:0,retry_after_seconds:1}),
    result=s.wait(key,desktop,timeout)=>result.map(|g|Reserved(Some(g))).inspect_err(|r|{let _=CALL.try_with(|c|c.refusal.set(Some(*r)));})
    }
}
pub async fn answer(
    cancel: tokio_util::sync::CancellationToken,
    deadline: std::time::Instant,
    f: impl std::future::Future<Output = BindingReply>,
) -> BindingReply {
    CALL.scope(Call{refusal:Cell::new(None),cancel,deadline},async{
 let reply=f.await;
 let Some(r)=CALL.with(|c|c.refusal.get()) else{return reply};
 let wait=json!({"status":"CAPACITY_WAIT","reason":r.reason,"place":r.place,"retry_after_s":r.retry_after_seconds});
 match reply{
 BindingReply::Status(mut v) if v["status"]=="OK"=>{v["capacity"]=wait;BindingReply::Status(v)}
 _=>BindingReply::Status(wait)
 }
 }).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use reach_gateway::member::console::api::Platform;
    #[tokio::test]
    async fn the_configured_personal_limit_refuses_only_that_person() {
        let root = tempfile::tempdir().unwrap();
        let store = StateStore::open(root.path().join("state")).unwrap();
        let budget =
            Budget::new(crate::scheduler_limits(Some(8)).unwrap(), LinuxUsageReader).unwrap();
        initialize(&store, &budget, Some(2), None).unwrap();
        let _first = budget.admit("alice").unwrap();
        let _second = budget.admit("alice").unwrap();
        assert_eq!(budget.admit("alice").unwrap_err().reason, "personal_limit");
        assert!(budget.admit("bob").is_ok());
    }

    #[tokio::test]
    async fn capacity_preview_save_conflict_and_restart() {
        let root = tempfile::tempdir().unwrap();
        let actor = Asker {
            id: "admin".into(),
            edge: None,
        };
        {
            let app = crate::tests::central::portal_fixture(root.path());
            let server = &app.platform;
            let initial = server.read("capacity").await.unwrap();
            let mut draft = initial["policy"].clone();
            assert_eq!(draft["generation"], 1);
            draft["total"] = json!(10);
            draft["desktop_floor"] = json!(2);
            draft["browser_floor"] = json!(1);
            let input = json!({"expected":1,"policy":draft});
            let preview = server
                .write(&actor, "capacity", "preview", input.clone())
                .await
                .unwrap();
            assert_eq!(preview["policy"], initial["policy"]);
            let saved = server
                .write(&actor, "capacity", "save", input.clone())
                .await
                .unwrap();
            assert_eq!(saved["policy"]["generation"], 2);
            let stale = server
                .write(&actor, "capacity", "save", input)
                .await
                .err()
                .unwrap();
            assert_eq!(stale.status, StatusCode::CONFLICT);
            assert_eq!(
                journal::events(&server.store)
                    .unwrap()
                    .iter()
                    .filter(|e| e.action == "capacity_changed")
                    .count(),
                1
            );
        }
        let app = crate::tests::central::portal_fixture(root.path());
        let active = app.platform.read("capacity").await.unwrap();
        assert_eq!(active["policy"]["generation"], 2);
        assert_eq!(active["policy"]["desktop_floor"], 2);
    }
}
