//! Administrator decisions are sparse. Readers take one immutable snapshot.
use crate::{
    config::{self, Config},
    desktop::{self, policy::*},
    platform::{parsed, unavailable, Answer, Server},
};
use axum::http::StatusCode;
use reach_gateway::member::{
    console::api::{Asker, Refused},
    journal::{self, Entry},
};
use reach_state::{StateStore, Txn};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io,
    sync::{Arc, RwLock},
};

const KEY: &str = "operating.json";
type Values = BTreeMap<String, Value>;
#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(transparent)]
struct Work(Values);
#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
struct Desktop {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    targets: BTreeMap<String, Values>,
    #[serde(flatten)]
    settings: Values,
}
#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Record {
    generation: u64,
    #[serde(default)]
    work: Work,
    #[serde(default)]
    desktop: Desktop,
}

#[derive(Clone, Serialize)]
struct Field {
    value: Value,
    default: Value,
    source: &'static str,
    least: u64,
    most: u64,
}
type Section = BTreeMap<String, Field>;
fn field(default: u64, configured: Option<u64>, least: u64, most: u64) -> Field {
    Field {
        value: json!(configured.unwrap_or(default)),
        default: json!(default),
        source: if configured.is_some() {
            "core.json"
        } else {
            "default"
        },
        least,
        most,
    }
}
fn bad() -> io::Error {
    config::invalid("Check the operating settings and session times.")
}
fn apply(fields: &mut Section, values: &Values) -> io::Result<()> {
    for (name, v) in values {
        let f = fields.get_mut(name).ok_or_else(bad)?;
        if if name == "enabled" {
            !v.is_boolean()
        } else {
            !v.as_u64().is_some_and(|n| (f.least..=f.most).contains(&n))
        } {
            return Err(bad());
        }
        f.source = "administrator";
        f.value = v.clone();
    }
    Ok(())
}
fn number(fields: &Section, key: &str) -> u64 {
    fields[key].value.as_u64().unwrap()
}
struct Base {
    work: Section,
    desktop: Section,
    auth: config::AuthPolicyConfig,
}
impl Base {
    fn new(c: &Config) -> Self {
        let runtime = c.rdp.as_ref();
        let auth = runtime
            .and_then(|r| r.auth_policy.clone())
            .unwrap_or_default();
        let work = BTreeMap::from([
            (
                "idle_ms".into(),
                field(
                    config::idle_ms(),
                    (c.idle_ms != config::idle_ms()).then_some(c.idle_ms),
                    60000,
                    86400000,
                ),
            ),
            (
                "work_idle_ms".into(),
                field(
                    config::work_idle_ms(),
                    (c.work_idle_ms != config::work_idle_ms()).then_some(c.work_idle_ms),
                    600000,
                    2592000000,
                ),
            ),
            (
                "max_age_ms".into(),
                field(
                    config::session_max_age_ms(),
                    (c.session_state.max_age_ms != config::session_max_age_ms())
                        .then_some(c.session_state.max_age_ms),
                    900000,
                    2592000000,
                ),
            ),
            (
                "work_sessions".into(),
                field(12, c.work_sessions.map(|n| n as u64), 1, 64),
            ),
            (
                "member_sites".into(),
                field(3, c.member_sites.map(|n| n as u64), 1, 4),
            ),
            (
                "max_grants_per_member".into(),
                field(
                    config::DEFAULT_GRANTS_PER_MEMBER as u64,
                    c.max_grants_per_member.map(|n| n as u64),
                    1,
                    64,
                ),
            ),
            (
                "native_uncertain_per_person".into(),
                field(16, c.native_uncertain_per_person.map(|n| n as u64), 1, 128),
            ),
        ]);
        let desktop = BTreeMap::from([
            (
                "enabled".into(),
                Field {
                    value: json!(true),
                    default: json!(true),
                    ..field(1, None, 0, 1)
                },
            ),
            (
                "idle_ms".into(),
                field(
                    desktop::IDLE,
                    runtime.and_then(|r| r.idle_ms),
                    60000,
                    86400000,
                ),
            ),
            (
                "lifetime_ms".into(),
                field(
                    desktop::LIFETIME,
                    runtime.and_then(|r| r.lifetime_ms),
                    60000,
                    86400000,
                ),
            ),
            (
                "max_failures".into(),
                field(
                    DEFAULT_FAILURES.into(),
                    auth.account.max_failures.map(Into::into),
                    1,
                    20,
                ),
            ),
            (
                "window_s".into(),
                field(DEFAULT_WINDOW_S, auth.account.window_s, 60, 86400),
            ),
            (
                "locked_hold_s".into(),
                field(DEFAULT_HOLD_S, auth.account.locked_hold_s, 60, 86400),
            ),
            (
                "max_submissions".into(),
                field(
                    DEFAULT_MEMBER_SUBMISSIONS.into(),
                    auth.member.max_submissions.map(Into::into),
                    1,
                    200,
                ),
            ),
            (
                "member_window_s".into(),
                field(DEFAULT_MEMBER_WINDOW_S, auth.member.window_s, 60, 86400),
            ),
        ]);
        Self {
            work,
            desktop,
            auth,
        }
    }
    fn resolve(&self, record: Record) -> io::Result<Effective> {
        let mut work = self.work.clone();
        apply(&mut work, &record.work.0)?;
        let mut desktop = self.desktop.clone();
        apply(&mut desktop, &record.desktop.settings)?;
        let mut policies = Policies::from_config(Some(&self.auth), None)?;
        policies.member_submissions = number(&desktop, "max_submissions") as u32;
        policies.member_window_ms = number(&desktop, "member_window_s") * 1000;
        let mut result = Effective {
            record,
            work,
            desktop,
            policies,
            auth: self.auth.clone(),
            targets: BTreeMap::new(),
        };
        for (id, values) in &result.record.desktop.targets {
            if id.is_empty() || id.len() > 256 {
                return Err(bad());
            }
            let mut fields = result.target_fields("");
            apply(&mut fields, values)?;
            times(&fields)?;
            result.targets.insert(id.clone(), fields);
        }
        times(&result.desktop)?;
        result.policies.include(result.account("", ""));
        for fields in result.targets.values() {
            result.policies.include(account(fields));
        }
        Ok(result)
    }
}
fn times(s: &Section) -> io::Result<(u64, u64)> {
    let pair = (number(s, "idle_ms"), number(s, "lifetime_ms"));
    if pair.0 > pair.1 {
        return Err(bad());
    }
    Ok(pair)
}
fn account(s: &Section) -> AccountLimit {
    AccountLimit {
        failures: number(s, "max_failures") as u32,
        window_ms: number(s, "window_s") * 1000,
        hold_ms: number(s, "locked_hold_s") * 1000,
    }
}
pub(crate) struct Effective {
    record: Record,
    work: Section,
    desktop: Section,
    policies: Policies,
    auth: config::AuthPolicyConfig,
    targets: BTreeMap<String, Section>,
}
impl Effective {
    pub fn work(&self, key: &str) -> u64 {
        number(&self.work, key)
    }
    pub fn enabled(&self) -> bool {
        self.desktop["enabled"].value == true
    }
    pub fn times(&self, id: &str) -> (u64, u64) {
        times(self.targets.get(id).unwrap_or(&self.desktop)).unwrap()
    }
    fn target_fields(&self, alias: &str) -> Section {
        let mut fields = self.desktop.clone();
        fields.retain(|k, _| {
            !matches!(
                k.as_str(),
                "enabled" | "max_submissions" | "member_window_s"
            )
        });
        if let Some((_, a)) = self
            .auth
            .targets
            .iter()
            .find(|(name, _)| name.trim().to_lowercase() == alias.trim().to_lowercase())
        {
            for (key, value) in [
                ("max_failures", a.max_failures.map(u64::from)),
                ("window_s", a.window_s),
                ("locked_hold_s", a.locked_hold_s),
            ] {
                let f = fields.get_mut(key).unwrap();
                if let Some(n) = value.filter(|_| f.source != "administrator") {
                    f.source = "core.json";
                    f.value = json!(n);
                }
            }
        }
        fields
    }
    fn fields(&self, id: &str, alias: &str) -> Section {
        let mut fields = self.target_fields(alias);
        if let Some(values) = self.record.desktop.targets.get(id) {
            apply(&mut fields, values).unwrap();
        }
        fields
    }
    pub fn account(&self, id: &str, alias: &str) -> AccountLimit {
        account(&self.fields(id, alias))
    }
    pub fn policies(&self) -> &Policies {
        &self.policies
    }
}
fn stored(tx: &Txn) -> io::Result<Record> {
    tx.get(journal::NAMESPACE, KEY)?
        .map(serde_json::from_slice)
        .transpose()
        .map(|r| r.unwrap_or_default())
        .map_err(Into::into)
}
pub(crate) fn verify(c: &Config, tx: &Txn) -> io::Result<Policies> {
    Ok(Base::new(c).resolve(stored(tx)?)?.policies)
}
pub(crate) struct Live {
    base: Base,
    current: RwLock<Arc<Effective>>,
    pub unreadable: bool,
    writing: tokio::sync::Mutex<()>,
}
impl Live {
    pub fn open(c: &Config, store: &StateStore) -> io::Result<Arc<Self>> {
        let base = Base::new(c);
        let read = stored(&*store.begin_read()?).and_then(|r| base.resolve(r));
        let unreadable = read.is_err();
        let current = read.or_else(|_| base.resolve(Record::default()))?;
        Ok(Arc::new(Self {
            base,
            current: RwLock::new(Arc::new(current)),
            unreadable,
            writing: Default::default(),
        }))
    }
    pub fn get(&self) -> Arc<Effective> {
        self.current.read().unwrap().clone()
    }
    pub fn validate(&self, tx: &Txn) -> io::Result<()> {
        self.base.resolve(stored(tx)?)?;
        Ok(())
    }
}
pub fn read(server: &Server) -> Value {
    let s = server.workers.settings.operating.get();
    let rows = server.desktops.as_ref().map_or_else(Vec::new, |m| m.rows());
    let targets: Vec<_> = rows
        .iter()
        .map(|r| json!({"id":r.id,"alias":r.alias,"settings":s.fields(&r.id,&r.alias)}))
        .collect();
    let holds = server.desktops.as_ref().map_or_else(Vec::new, |m| {
        m.ledger.lock().unwrap().holds(&rows, &s, (m.wall)())
    });
    let mut record = s.record.clone();
    record
        .desktop
        .targets
        .retain(|id, _| rows.iter().any(|r| r.id == *id));
    json!({"generation":record.generation,"policy":record,"work":s.work,"desktop":s.desktop,"targets":targets,"holds":holds,
        "available":server.desktops.is_some(),"reason":if server.desktops.is_none(){"The Remote Desktop worker is not configured. Configure it and restart Reach."}else{""}})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    expected: u64,
    policy: Option<Record>,
    hold: Option<String>,
    #[serde(default)]
    accepted: Vec<String>,
}
fn stale() -> Refused {
    Refused::new(
        StatusCode::CONFLICT,
        "STALE",
        "The settings changed. Review your changes again.",
    )
}
fn check(risks: &[Value], accepted: &[String]) -> Result<(), Refused> {
    let mut wanted: Vec<_> = risks.iter().map(|r| r["id"].as_str().unwrap()).collect();
    let mut given = accepted.to_vec();
    given.sort();
    wanted.sort();
    if wanted != given {
        let mut e = Refused::new(
            StatusCode::CONFLICT,
            "RISK",
            "Review the current risks and accept each one.",
        );
        e.risks = risks.to_vec();
        return Err(e);
    }
    Ok(())
}
fn journal_change(tx: &mut Txn, actor: &str, summary: String) -> io::Result<()> {
    journal::append(
        tx,
        crate::now(),
        Entry {
            actor,
            action: "operating_changed",
            kind: "operating",
            target: "settings",
            team: None,
            success: true,
            summary,
        },
    )?;
    Ok(())
}
fn failed(_: io::Error) -> Refused {
    unavailable("Reach could not save the settings. Check the state store.")
}
fn release(server: &Server, actor: &str, input: Input, id: &str, preview: bool) -> Answer {
    let manager = server.desktops.as_ref().ok_or_else(stale)?;
    let settings = server.workers.settings.operating.get();
    let rows = manager.rows();
    let mut ledger = manager.ledger.lock().unwrap();
    let holds = ledger.holds(&rows, &settings, (manager.wall)());
    let hold = holds
        .iter()
        .find(|h| h["id"] == id && h["pending"] == false)
        .ok_or_else(stale)?;
    let risks = [
        json!({"id":format!("release-{id}"),"text":"Windows may lock the account if its password is still wrong.","scope":hold["alias"]}),
    ];
    if preview {
        return Ok(
            json!({"risks":risks,"changes":[{"name":hold["alias"],"before":hold["why"],"after":"released"}]}),
        );
    }
    check(&risks, &input.accepted)?;
    let mut next = ledger.clone();
    let mut tx = server.store.begin().map_err(failed)?;
    if stored(&tx).map_err(failed)? != settings.record {
        return Err(stale());
    }
    next.release(&mut tx, id).map_err(failed)?;
    journal_change(
        &mut tx,
        actor,
        format!(
            "Released {} hold on {}. Accepted {}",
            hold["why"], hold["alias"], risks[0]
        ),
    )
    .map_err(failed)?;
    tx.commit().map_err(failed)?;
    *ledger = next;
    Ok(json!({"released":true}))
}
#[derive(Default)]
struct Review {
    changes: Vec<Value>,
    risks: Vec<Value>,
}
impl Review {
    fn compare(&mut self, scope: &str, old: &Section, new: &Section) {
        for (key, f) in new {
            let before = &old[key];
            if before.value == f.value && before.source == f.source {
                continue;
            }
            self.changes.push(json!({"name":format!("{scope} · {key}"),"before":before.value,"after":f.value,"from":before.source,"to":f.source}));
            let up = f.value.as_u64() > before.value.as_u64();
            let down = f.value.as_u64() < before.value.as_u64();
            let text = match key.as_str() {
                "max_failures" if up => {
                    "Windows may lock the account, including for people outside Reach."
                }
                "window_s" | "locked_hold_s" if down => {
                    "Windows may lock the account, including for people outside Reach."
                }
                "max_submissions" if up => "Each person can try more sign-ins.",
                "member_window_s" if down => "Each person can try again sooner.",
                "max_age_ms" if up => "Saved sign-ins stay usable longer.",
                "idle_ms" | "lifetime_ms" | "work_idle_ms" if up => {
                    "Sessions can remain open longer."
                }
                _ => continue,
            };
            let scope = if matches!(key.as_str(), "max_failures" | "window_s" | "locked_hold_s") {
                format!("{scope}, all people who use the account")
            } else {
                scope.to_owned()
            };
            self.risks
                .push(json!({"id":format!("{scope}/{key}/{}",f.value),"text":text,"scope":scope}));
        }
    }
}

pub async fn change(server: &Server, asker: &Asker, action: &str, value: Value) -> Answer {
    let input: Input = parsed(value)?;
    let live = &server.workers.settings.operating;
    let _writing = live.writing.lock().await;
    let old = live.get();
    if old.record.generation != input.expected {
        return Err(stale());
    }
    if let Some(id) = input.hold.clone() {
        if input.policy.is_some() || !matches!(action, "preview" | "release") {
            return Err(Refused::invalid("Choose one hold."));
        }
        return release(server, &asker.id, input, &id, action == "preview");
    }
    let mut record = input
        .policy
        .ok_or_else(|| Refused::invalid("Choose settings."))?;
    if !matches!(action, "preview" | "save") || record.generation != input.expected {
        return Err(stale());
    }
    record.generation = input.expected.checked_add(1).ok_or_else(stale)?;
    let rows = server.desktops.as_ref().map_or_else(Vec::new, |m| m.rows());
    if record
        .desktop
        .targets
        .keys()
        .any(|id| !rows.iter().any(|r| r.id == *id))
    {
        return Err(stale());
    }
    let next = Arc::new(
        live.base
            .resolve(record)
            .map_err(|e| Refused::invalid(e.to_string()))?,
    );
    let mut review = Review::default();
    review.compare("Work", &old.work, &next.work);
    review.compare("All desktops", &old.desktop, &next.desktop);
    for r in &rows {
        let a = old.fields(&r.id, &r.alias);
        let b = next.fields(&r.id, &r.alias);
        if old.record.desktop.targets.get(&r.id) != next.record.desktop.targets.get(&r.id) {
            review.compare(&r.alias, &a, &b);
        }
    }
    let mut finish = |ends: usize| -> Answer {
        if ends > 0 {
            review.risks.push(json!({"id":format!("end-{ends}-{}",next.enabled()),"text":format!("{ends} desktop sessions will end now."),"scope":"Open desktops"}));
        }
        if action == "save" {
            check(&review.risks, &input.accepted)?;
            let mut tx = server.store.begin().map_err(failed)?;
            if stored(&tx).map_err(failed)? != old.record {
                return Err(stale());
            }
            tx.put(
                journal::NAMESPACE,
                KEY,
                serde_json::to_vec(&next.record).map_err(|_| stale())?,
            )
            .map_err(failed)?;
            for item in review.changes.iter().chain(&review.risks) {
                journal_change(
                    &mut tx,
                    &asker.id,
                    format!(
                        "Generation {} {} {}",
                        next.record.generation,
                        if item.get("id").is_some() {
                            "accepted"
                        } else {
                            "changed"
                        },
                        item
                    ),
                )
                .map_err(failed)?;
            }
            tx.commit().map_err(failed)?;
            *live.current.write().unwrap() = next.clone();
        }
        Ok(
            json!({"generation":next.record.generation,"changes":review.changes,"risks":review.risks}),
        )
    };
    let answer = match &server.desktops {
        Some(m) => m.review(&next, finish),
        None => finish(0),
    }?;
    if action == "save" {
        if let Some(m) = &server.desktops {
            m.tick().await;
        }
    }
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::central::portal_fixture;

    #[tokio::test]
    async fn only_the_reviewed_risks_apply_and_the_same_sparse_settings_return_after_restart() {
        let root = tempfile::tempdir().unwrap();
        let actor = Asker {
            id: "admin".into(),
            edge: None,
        };
        {
            let app = portal_fixture(root.path());
            let server = &app.platform;
            let before = read(server);
            let mut policy = before["policy"].clone();
            let id = before["targets"][0]["id"].as_str().unwrap();
            policy["work"]["work_sessions"] = json!(2);
            policy["desktop"]["targets"][id] = json!({"max_failures":4,"idle_ms":60000});
            let mut input = json!({"expected":0,"policy":policy});
            let preview = change(server, &actor, "preview", input.clone())
                .await
                .unwrap();
            assert_eq!(preview["risks"].as_array().unwrap().len(), 1);
            let refused = change(server, &actor, "save", input.clone())
                .await
                .unwrap_err();
            assert_eq!(refused.code, "RISK");
            assert_eq!(read(server), before);
            input["accepted"] = json!([preview["risks"][0]["id"]]);
            change(server, &actor, "save", input.clone()).await.unwrap();
            assert_eq!(server.workers.settings.works.limit(), 2);
            assert_eq!(
                change(server, &actor, "save", input)
                    .await
                    .unwrap_err()
                    .code,
                "STALE"
            );
            assert_eq!(
                read(server)["targets"][0]["settings"]["max_failures"]["source"],
                "administrator"
            );
        }
        let app = portal_fixture(root.path());
        let state = read(&app.platform);
        assert_eq!(state["generation"], 1);
        assert_eq!(state["policy"]["work"], json!({"work_sessions":2}));
        assert_eq!(app.platform.workers.settings.works.limit(), 2);
    }

    #[tokio::test]
    async fn damaged_settings_do_not_stop_startup_or_overwrite_the_unreadable_record() {
        let root = tempfile::tempdir().unwrap();
        {
            let app = portal_fixture(root.path());
            let mut tx = app.platform.store.begin().unwrap();
            tx.put(
                journal::NAMESPACE,
                KEY,
                br#"{"generation":2,"work":{"member_sites":0}}"#.to_vec(),
            )
            .unwrap();
            tx.commit().unwrap();
        }
        let app = portal_fixture(root.path());
        let live = &app.platform.workers.settings.operating;
        assert!(live.unreadable);
        assert_eq!(live.get().work("member_sites"), 3);
        assert!(live
            .validate(&app.platform.store.begin_read().unwrap())
            .is_err());
    }
}
