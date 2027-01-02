//! Owner operations resolve the member from the console, never a supplied principal.
use super::*;
use crate::{evidence::EvidenceVault, workers::Workers};
use reach_artifact::{ArtifactStore, Env, ReadOptions, ReadOutcome, FILE_CHUNK};
use reach_gateway::member::console::access::{
    AccessChange, AccessDone, AccessImpact, AccessRefusal, AccessState, ShownCertificate,
};
use reach_gateway::member::console::portal::{
    Action, Actor, Chunk, Desktop, DesktopCertificate, DesktopNetworks, DesktopRefusal,
    DesktopSetting, DesktopTarget, File, NetworkChange, NetworkDone, NetworkImpact, NetworkRefusal,
    Portal, ResultOf, Scope, Summary, Work,
};
use reach_lease::work::{Record, Scope as WorkScope};

pub(crate) struct MemberPortal {
    pub(crate) runtime: Arc<CoreRuntime>,
    pub(crate) workers: Arc<Workers>,
    pub(crate) enrollment: reach_gateway::oauth::Enrollment,
}

#[cfg(test)]
fn owns(a: &Actor, extra: &str) -> bool {
    parse(extra)
        .is_some_and(|(member, fingerprint)| member == a.member && fingerprint == a.fingerprint)
}

pub(crate) enum Operation {
    List,
    Read(u64),
    Retain,
    Delete,
}
pub(crate) enum Answer {
    Files(Vec<File>),
    Chunk(Chunk),
    Done,
}

// Memory captures carry their kind in the store-generated URI, unlike spooled files.
// Only recognize the exact capture URI for this record, never a name or caller-provided path.
fn artifact_kind(item: &Value) -> String {
    match item["kind"].as_str() {
        Some(kind) => kind.to_owned(),
        None if item["id"]
            .as_str()
            .is_some_and(|id| item["uri"] == format!("isoc-artifact://capture/{id}")) =>
        {
            "capture".into()
        }
        None => "unknown".into(),
    }
}

// A live store and member evidence never fall back to one another. In particular,
// knowing a kept ID does not make it an artifact of a different Work or target.
pub(crate) fn access<E: Env>(
    store: &mut ArtifactStore<E>,
    vault: &EvidenceVault,
    a: &Actor,
    s: &Scope,
    op: Operation,
) -> ResultOf<Answer> {
    let listed = store.list();
    if listed.status != "OK" || a.cancelled.is_cancelled() {
        return Err("DENIED");
    }
    let data = listed.data.ok_or("UNAVAILABLE")?;
    let items = data["artifacts"].as_array().ok_or("UNAVAILABLE")?;
    let kept = s.work == "member";
    if matches!(op, Operation::List) {
        let mut files = Vec::new();
        for item in items {
            let text = |k: &str| item[k].as_str().unwrap_or("unknown").to_owned();
            let mut scope = s.clone();
            scope.id = item["id"].as_str().ok_or("UNAVAILABLE")?.to_owned();
            if kept {
                scope.site = item["site_id"].as_str().ok_or("UNAVAILABLE")?.to_owned()
            }
            let origin = if kept {
                item["work_session"].as_str().map(str::to_owned)
            } else {
                Some(s.work.clone())
            };
            let fact = |k: &str| item[k].as_str().unwrap_or_default().to_owned();
            // Also what an earlier version stored: a title that can tell a code is not shown.
            let title = Some(fact("source_title")).filter(|title| crate::workers::may_name(title));
            let address = crate::workers::shown_address(&fact("source_url"));
            let page = [title.unwrap_or_default(), address]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" · ");
            files.push(File {
                client: fact("ai_client"),
                label: fact("work_label"),
                page,
                connection_ref: fact("connection_ref"),
                origin,
                address: item["application"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .or_else(|| item["scope"]["origin"].as_str().filter(|s| !s.is_empty()))
                    .map(str::to_owned),
                name: text("name"),
                at: text("captured_at"),
                scope,
                kind: artifact_kind(item),
                sha: text("sha256"),
                mime: text("mime_type"),
                bytes: item["bytes"].as_u64().ok_or("UNAVAILABLE")?,
                expires: text("expires_at"),
                quota: if kept {
                    let l = vault.limits.get();
                    Some((
                        items.len(),
                        l.kept_files,
                        vault.usage().owner_bytes(&a.member),
                        l.kept_bytes,
                    ))
                } else {
                    None
                },
            });
        }
        return Ok(Answer::Files(files));
    }
    let item = items
        .iter()
        .find(|item| item["id"] == s.id && (!kept || item["site_id"] == s.site))
        .ok_or("DENIED")?;
    match op {
        Operation::Read(offset) => {
            let total = item["bytes"].as_u64().ok_or("DENIED")?;
            if offset > total || offset > i64::MAX as u64 {
                return Err("DENIED");
            }
            match store.read(
                &s.id,
                &ReadOptions {
                    offset: Some(offset as i64),
                    limit: Some(FILE_CHUNK),
                    defer_delivery: true,
                },
            ) {
                ReadOutcome::Data {
                    bytes,
                    range_start,
                    metadata,
                    ..
                } if metadata["id"] == s.id
                    && metadata["bytes"] == total
                    && match range_start {
                        Some(start) => {
                            start == offset && bytes.len() as u64 == FILE_CHUNK.min(total - offset)
                        }
                        None => offset == 0 && bytes.len() as u64 == total,
                    } =>
                {
                    Ok(Answer::Chunk(Chunk {
                        bytes,
                        total,
                        name: item["name"].as_str().unwrap_or_default().to_owned(),
                        kind: artifact_kind(item),
                        sha: item["sha256"].as_str().unwrap_or_default().to_owned(),
                        mime: item["mime_type"].as_str().unwrap_or_default().to_owned(),
                    }))
                }
                _ => Err("DENIED"),
            }
        }
        Operation::Retain if !kept => {
            if vault
                .keep_for(store, &a.member, &s.site, &s.work, &s.id)
                .status
                != "OK"
            {
                return Err("UNAVAILABLE");
            }
            Ok(Answer::Done)
        }
        Operation::Delete => {
            if kept {
                vault.uncommit(&a.member, &s.id)?
            }
            store.discard(&s.id);
            Ok(Answer::Done)
        }
        _ => Err("DENIED"),
    }
}

/// Tells the Works of a person apart in a viewer, and does not say which ones they are.
fn work_key(id: &str) -> String {
    use sha2::Digest;
    format!("{:x}", sha2::Sha256::digest(id.as_bytes()))
}

fn owned_work(
    registry: &WorkRegistry,
    member: &str,
    id: &str,
    generation: u64,
) -> ResultOf<Record> {
    registry
        .open_of(member)
        .map_err(|_| "UNAVAILABLE")?
        .into_iter()
        .find(|r| {
            r.id == id
                && r.generation == generation
                && r.member == member
                && registry.current(&WorkScope::from(r))
        })
        .ok_or("DENIED")
}

impl MemberPortal {
    fn check_team(&self, a: &Actor, owner: &str) -> ResultOf<()> {
        let auth = &self.runtime.auth;
        if !auth.administers(&a.member, owner) {
            return Err("DENIED");
        }
        Ok(())
    }
    fn current(&self, a: &Actor) -> ResultOf<&WorkRegistry> {
        if a.cancelled.is_cancelled()
            || self.runtime.auth.scope_access(&a.member).as_ref() != Some(&a.fingerprint)
        {
            return Err("EXPIRED");
        }
        self.runtime.works.as_deref().ok_or("UNAVAILABLE")
    }
    fn owned(&self, a: &Actor, id: &str, generation: u64) -> ResultOf<Record> {
        let registry = self.current(a)?;
        owned_work(registry, &a.member, id, generation)
    }
    async fn file(&self, a: &Actor, s: &Scope, op: Operation) -> ResultOf<Answer> {
        self.current(a)?;
        let vault = self.workers.evidence();
        let result = match s.work.as_str() {
            "member" if s.generation == 0 && !s.desktop => {
                let store = vault.peek(&a.member).ok_or("DENIED")?;
                let _deleting =
                    matches!(op, Operation::Delete).then(|| vault.deleting(&a.member, &s.id));
                let (result, origin) = {
                    let mut store = crate::evidence::when_free(&store);
                    let origin = if matches!(op, Operation::Delete) {
                        store
                            .evidence_record(&s.id)
                            .and_then(|r| r["metadata"]["work_session"].as_str().map(str::to_owned))
                    } else {
                        None
                    };
                    (access(&mut store, &vault, a, s, op)?, origin)
                };
                if let Some(origin) = origin {
                    self.workers
                        .discard_browser_copy(&a.member, &origin, &s.site, &s.id)
                        .await;
                }
                result
            }
            _ if s.desktop => {
                let record = self.owned(a, &s.work, s.generation)?;
                let desktop = self.runtime.desktop.as_ref().ok_or("DENIED")?;
                let result = desktop.portal_file(&vault, a, s, op, &WorkScope::from(&record))?;
                self.owned(a, &s.work, s.generation)
                    .map_err(|_| "OUTCOME_UNKNOWN")?;
                result
            }
            _ => {
                self.owned(a, &s.work, s.generation)?;
                let result = self.workers.portal_file(a, s, op).await?;
                self.owned(a, &s.work, s.generation)
                    .map_err(|_| "OUTCOME_UNKNOWN")?;
                result
            }
        };
        self.current(a).map_err(|_| "OUTCOME_UNKNOWN")?;
        Ok(result)
    }
}

impl MemberPortal {
    /// The open Works of a person with the names they know them by.
    fn shown_works(&self, member: &str) -> Vec<(Record, reach_gateway::viewer::Shown)> {
        let Some(registry) = self.runtime.works.as_deref() else {
            return Vec::new();
        };
        let names = reach_gateway::oauth::client_names(
            &self
                .enrollment
                .portal_grants(|extra| self.runtime.member_of(extra).as_deref() == Some(member)),
        );
        registry
            .open_of(member)
            .unwrap_or_default()
            .into_iter()
            .map(|record| {
                let shown = reach_gateway::viewer::Shown {
                    client: names.get(&record.principal).cloned().unwrap_or_default(),
                    work: record.label.clone(),
                    key: work_key(&record.id),
                };
                (record, shown)
            })
            .collect()
    }

    /// What is open under one access key: the actor's own, or one of a person whose group the actor administers.
    async fn open_of(&self, a: &Actor, owner: &str) -> ResultOf<Summary> {
        let registry = self.current(a)?;
        let mut data = Summary {
            console_browsers: self
                .workers
                .portal_browsers(owner, crate::workers::CONSOLE_WORK, 0)
                .await,
            limit: registry.limit(),
            grants: self.enrollment.portal_grants(|extra| {
                self.runtime.member_of(extra).as_ref() == Some(&owner.to_owned())
            }),
            desktop_targets: self.desktop_targets(owner),
            browser_disabled: !self.runtime.auth.allows(owner, Engine::Browser),
            desktop_deployed: self.runtime.desktop.is_some()
                && self.runtime.auth.allows(owner, Engine::Rdp),
            native_deployed: self.workers.portal_native_deployed()
                && self.runtime.auth.allows(owner, Engine::Api),
            ..Default::default()
        };
        let mut open = Vec::new();
        for r in registry.open_of(owner).map_err(|_| "UNAVAILABLE")? {
            let browsers = self
                .workers
                .portal_browsers(owner, &r.id, r.generation)
                .await;
            if !registry.current(&WorkScope::from(&r)) {
                continue;
            }
            open.push(r.clone());
            data.works.push(Work {
                client: data.work_client(&r.principal),
                client_id: r.principal.clone(),
                id: r.id,
                label: r.label,
                generation: r.generation,
                created: r.created_ms,
                last_used: r.last_used_ms,
                browsers,
            });
        }
        if let Some(d) = self
            .runtime
            .desktop
            .as_ref()
            .filter(|_| data.desktop_deployed)
        {
            // A desktop session belongs to the Work that opened it, so each Work sees its own rows only.
            for r in &open {
                let scope = WorkScope::from(r);
                for row in d.targets.for_member(owner) {
                    let bound = row.bind(Some(&scope));
                    let (state, result) = d.manager.state(owner, &bound);
                    let login = d.login.progress(owner, &bound.key());
                    // One the person may use and has not asked for in this Work is not a part of it.
                    if state == "none" && login.is_none() {
                        continue;
                    }
                    let control = d
                        .manager
                        .controller(owner, &bound)
                        .map_or("none", |c| c.owner.name());
                    data.desktops.push(Desktop {
                        result,
                        id: row.id.clone(),
                        alias: row.alias.clone(),
                        work: r.id.clone(),
                        work_label: r.label.clone(),
                        generation: r.generation,
                        state: state.into(),
                        login,
                        control: control.into(),
                        viewer: if state == "active" {
                            format!(
                                "{}/watch/{}",
                                reach_gateway::desktop_viewer::PREFIX,
                                bound.key()
                            )
                        } else {
                            String::new()
                        },
                    });
                }
            }
        }
        self.current(a)?;
        Ok(data)
    }
}

impl reach_gateway::viewer::WorkGuide for MemberPortal {
    fn work(&self, member: &str, work: &str) -> Option<reach_gateway::viewer::Shown> {
        self.shown_works(member)
            .into_iter()
            .find(|(record, _)| record.id == work)
            .map(|(_, shown)| shown)
    }

    fn open<'a>(&'a self, member: &'a str) -> BoxFuture<'a, Vec<reach_gateway::viewer::OpenView>> {
        Box::pin(async move {
            use reach_gateway::viewer::{OpenView, Shown};
            let works = self.shown_works(member);
            let named = |work: &str| {
                works
                    .iter()
                    .find(|(record, _)| record.id == work)
                    .map(|(_, shown)| shown.clone())
            };
            let mut open: Vec<_> = self
                .workers
                .open_viewers(member)
                .await
                .into_iter()
                .filter_map(|(work, app_key, app, href)| {
                    let shown = if work == crate::workers::CONSOLE_WORK {
                        Shown {
                            client: String::new(),
                            work: "Opened in Reach".into(),
                            key: String::new(),
                        }
                    } else {
                        named(&work)?
                    };
                    Some(OpenView {
                        href,
                        shown,
                        app,
                        app_key,
                    })
                })
                .collect();
            if let Some(d) = self
                .runtime
                .desktop
                .as_ref()
                .filter(|_| self.runtime.auth.allows(member, Engine::Rdp))
            {
                for (record, shown) in &works {
                    let scope = WorkScope::from(record);
                    for row in d.targets.for_member(member) {
                        let bound = row.bind(Some(&scope));
                        if d.manager.state(member, &bound).0 == "active" {
                            open.push(OpenView {
                                href: format!(
                                    "{}/watch/{}",
                                    reach_gateway::desktop_viewer::PREFIX,
                                    bound.key()
                                ),
                                shown: shown.clone(),
                                app: row.alias.clone(),
                                app_key: format!("desktop-{}", row.id),
                            });
                        }
                    }
                }
            }
            open
        })
    }
}

impl Portal for MemberPortal {
    fn team_resources(
        &self,
        a: &Actor,
        owner: &str,
    ) -> ResultOf<reach_gateway::member::console::portal::TeamResources> {
        let registry = self.current(a)?;
        self.check_team(a, owner)?;
        let grants = self
            .enrollment
            .portal_grants(|extra| self.runtime.member_of(extra).as_deref() == Some(owner));
        let works = registry
            .open_of(owner)
            .map_err(|_| "UNAVAILABLE")?
            .into_iter()
            .map(|r| (r.id, r.generation))
            .collect();
        Ok(reach_gateway::member::console::portal::TeamResources { grants, works })
    }
    fn manage<'a>(
        &'a self,
        a: &'a Actor,
        owner: &'a str,
        action: Action,
    ) -> BoxFuture<'a, ResultOf<()>> {
        Box::pin(async move {
            let registry = self.current(a)?;
            self.check_team(a, owner)?;
            match action {
                Action::End(id, generation) => {
                    let r = owned_work(registry, owner, &id, generation)?;
                    registry
                        .close(owner, &r.principal, &id)
                        .map_err(|_| "DENIED")?;
                    let clean = self.workers.close_work(owner, &id).await;
                    if let Some(d) = &self.runtime.desktop {
                        d.manager.close_ended().await
                    }
                    if !clean {
                        return Err("OUTCOME_UNKNOWN");
                    }
                    Ok(())
                }
                Action::Revoke(id) => {
                    self.enrollment
                        .portal_revoke(&id, |extra| {
                            self.runtime.member_of(extra).as_deref() == Some(owner)
                        })
                        .await
                }
                _ => Err("DENIED"),
            }
        })
    }
    fn disable_engine<'a>(&'a self, owner: &'a str, engine: Engine) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            if self.runtime.auth.allows(owner, engine) {
                return true;
            }
            match engine {
                Engine::Browser => self.workers.close_scope_browsers(owner).await,
                Engine::Rdp => {
                    if let Some(d) = &self.runtime.desktop {
                        d.view.clear(owner, None);
                        d.login.revoke_member(owner).await
                    } else {
                        true
                    }
                }
                Engine::Api => {
                    let store = self.workers.settings.store.clone();
                    let member = owner.to_owned();
                    let ended = tokio::task::spawn_blocking(move || {
                        reach_lease::openings::end_member(&store, &member, crate::now())
                    });
                    let ended = matches!(ended.await, Ok(Ok(())));
                    // Browsers that were open for Native API alone have no use left. Their sign-ins are saved.
                    let closed = self.runtime.auth.allows(owner, Engine::Browser)
                        || self.workers.close_scope_browsers(owner).await;
                    ended && closed
                }
            }
        })
    }
    fn end_scope<'a>(&'a self, owner: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            if let Some(d) = &self.runtime.desktop {
                d.view.clear(owner, None)
            }
            let mut clean = true;
            for grant in self
                .enrollment
                .portal_grants(|extra| parse(extra).is_some_and(|(m, _)| m == owner))
            {
                clean &= self
                    .enrollment
                    .portal_revoke(&grant.id, |extra| {
                        parse(extra).is_some_and(|(m, _)| m == owner)
                    })
                    .await
                    .is_ok();
            }
            clean
        })
    }

    fn desktop_catalog(&self) -> Vec<DesktopTarget> {
        self.runtime.desktop.as_ref().map_or_else(Vec::new, |d| {
            d.targets
                .all()
                .iter()
                .map(|row| DesktopTarget {
                    id: row.id.clone(),
                    alias: row.alias.clone(),
                })
                .collect()
        })
    }
    fn access_state(&self) -> BoxFuture<'_, Option<AccessState>> {
        Box::pin(self.workers.access().state(&self.workers))
    }
    fn access_impact(
        &self,
        change: AccessChange,
    ) -> BoxFuture<'_, Result<AccessImpact, AccessRefusal>> {
        Box::pin(self.workers.access().impact(&self.workers, change))
    }
    fn change_access<'a>(
        &'a self,
        actor: &'a reach_gateway::member::Caller,
        now: u64,
        change: AccessChange,
        reviewed: Option<String>,
    ) -> BoxFuture<'a, Result<AccessDone, AccessRefusal>> {
        let access = self.workers.access();
        Box::pin(access.change(&self.workers, actor, now, change, reviewed))
    }
    fn look_at_certificate<'a>(
        &'a self,
        origin: &'a str,
    ) -> BoxFuture<'a, Result<ShownCertificate, AccessRefusal>> {
        Box::pin(self.workers.access().look(origin))
    }
    fn access_outside<'a>(&'a self, origin: &'a str) -> BoxFuture<'a, Option<AccessRefusal>> {
        let (access, origin) = (self.workers.access().clone(), origin.to_owned());
        Box::pin(async move {
            tokio::task::spawn_blocking(move || access.outside(&origin))
                .await
                .ok()?
        })
    }
    fn desktop_settings(&self) -> Option<Vec<DesktopSetting>> {
        Some(self.runtime.desktop.as_ref()?.targets.settings())
    }
    fn desktop_networks(&self) -> Vec<String> {
        self.runtime
            .desktop
            .as_ref()
            .map_or_else(Vec::new, |d| d.targets.networks())
    }
    fn desktop_inside(&self, host: &str) -> Option<bool> {
        self.runtime.desktop.as_ref()?.targets.inside(host)
    }
    fn desktop_outside<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Vec<String>> {
        Box::pin(async move {
            let Some(desktop) = &self.runtime.desktop else {
                return vec![];
            };
            let (targets, host) = (desktop.targets.clone(), host.to_owned());
            tokio::task::spawn_blocking(move || targets.outside(&host))
                .await
                .unwrap_or_default()
        })
    }
    fn desktop_network_state(&self) -> BoxFuture<'_, Option<DesktopNetworks>> {
        Box::pin(async {
            let desktop = self.runtime.desktop.as_ref()?;
            Some(desktop.targets.network_state().await)
        })
    }
    fn desktop_network_impact(
        &self,
        change: NetworkChange,
    ) -> BoxFuture<'_, Result<NetworkImpact, NetworkRefusal>> {
        Box::pin(async move {
            let desktop = self.runtime.desktop.as_ref();
            let desktop = desktop.ok_or(NetworkRefusal::Unavailable)?;
            desktop.manager.network_impact(&change).await
        })
    }
    fn change_desktop_networks<'a>(
        &'a self,
        actor: &'a reach_gateway::member::Caller,
        now: u64,
        change: NetworkChange,
        reviewed: Option<String>,
    ) -> BoxFuture<'a, Result<NetworkDone, NetworkRefusal>> {
        Box::pin(async move {
            let desktop = self.runtime.desktop.as_ref();
            let desktop = desktop.ok_or(NetworkRefusal::Unavailable)?;
            let manager = &desktop.manager;
            manager
                .change_networks_as(actor, now, change, reviewed)
                .await
        })
    }
    fn desktop_certificate<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<DesktopCertificate, DesktopRefusal>> {
        Box::pin(async move {
            let desktop = self.runtime.desktop.as_ref();
            let manager = desktop.ok_or(DesktopRefusal::Unavailable)?.manager.clone();
            let host = host.to_owned();
            tokio::task::spawn_blocking(move || manager.certificate(&host, port))
                .await
                .unwrap_or(Err(DesktopRefusal::Unavailable))
        })
    }
    fn keep_desktop<'a>(
        &'a self,
        actor: &'a reach_gateway::member::Caller,
        now: u64,
        wanted: DesktopSetting,
    ) -> BoxFuture<'a, Result<(String, bool), DesktopRefusal>> {
        Box::pin(async move {
            let desktop = self.runtime.desktop.as_ref();
            let desktop = desktop.ok_or(DesktopRefusal::Unavailable)?;
            let (targets, actor) = (desktop.targets.clone(), actor.to_owned());
            let fresh = wanted.id.is_empty();
            let id = tokio::task::spawn_blocking(move || targets.keep_as(&actor, now, &wanted))
                .await
                .unwrap_or(Err(DesktopRefusal::Storage))?;
            let clean = fresh || desktop.manager.end_desktop(&id).await;
            Ok((id, clean))
        })
    }
    fn forget_desktop<'a>(
        &'a self,
        actor: &'a reach_gateway::member::Caller,
        now: u64,
        id: &'a str,
    ) -> BoxFuture<'a, Result<bool, DesktopRefusal>> {
        Box::pin(async move {
            let desktop = self.runtime.desktop.as_ref();
            let desktop = desktop.ok_or(DesktopRefusal::Unavailable)?;
            let (targets, actor, gone) = (desktop.targets.clone(), actor.to_owned(), id.to_owned());
            tokio::task::spawn_blocking(move || {
                actor
                    .administrator(false, |name| targets.forget(name, now, &gone))
                    .unwrap_or(Err(DesktopRefusal::Unavailable))
            })
            .await
            .unwrap_or(Err(DesktopRefusal::Storage))?;
            Ok(desktop.manager.end_desktop(id).await)
        })
    }
    fn default_desktops(&self, person: &str) -> Vec<String> {
        self.runtime.desktop.as_ref().map_or_else(Vec::new, |d| {
            d.targets
                .listed(person)
                .iter()
                .map(|row| row.id.clone())
                .collect()
        })
    }
    fn desktop_targets(&self, member: &str) -> Vec<DesktopTarget> {
        if !self.runtime.auth.allows(member, Engine::Rdp) {
            return vec![];
        }
        self.runtime.desktop.as_ref().map_or_else(Vec::new, |d| {
            d.targets
                .for_member(member)
                .iter()
                .map(|row| DesktopTarget {
                    id: row.id.clone(),
                    alias: row.alias.clone(),
                })
                .collect()
        })
    }
    fn summary<'a>(&'a self, a: &'a Actor) -> BoxFuture<'a, ResultOf<Summary>> {
        Box::pin(self.open_of(a, &a.member))
    }
    fn person<'a>(&'a self, a: &'a Actor, owner: &'a str) -> BoxFuture<'a, ResultOf<Summary>> {
        Box::pin(async move {
            self.check_team(a, owner)?;
            let mut data = self.open_of(a, owner).await?;
            // Who administers a group sees what is open, never a way into it.
            data.console_browsers.clear();
            for browser in data.works.iter_mut().flat_map(|work| &mut work.browsers) {
                browser.viewer.clear();
            }
            for desktop in &mut data.desktops {
                desktop.viewer.clear();
            }
            self.check_team(a, owner)?;
            Ok(data)
        })
    }
    fn files<'a>(&'a self, a: &'a Actor) -> BoxFuture<'a, ResultOf<Vec<File>>> {
        Box::pin(async move {
            let mut scopes = Vec::new();
            let registry = self.current(a)?;
            for r in registry.open_of(&a.member).map_err(|_| "UNAVAILABLE")? {
                let browsers = self
                    .workers
                    .portal_browsers(&a.member, &r.id, r.generation)
                    .await;
                let public = self.workers.public_context(&a.member, &r.id).await;
                scopes.extend(browser_files(
                    &r.id,
                    r.generation,
                    browsers.into_iter().filter(|b| b.ready).map(|b| b.site),
                    public,
                ));
                if let Some(d) = &self.runtime.desktop {
                    let scope = WorkScope::from(&r);
                    for row in d.targets.for_member(&a.member) {
                        if d.manager.state(&a.member, &row.bind(Some(&scope))).0 == "active" {
                            scopes.push(Scope {
                                work: r.id.clone(),
                                generation: r.generation,
                                site: row.id.clone(),
                                id: String::new(),
                                desktop: true,
                            })
                        }
                    }
                }
            }
            if self.workers.evidence().peek(&a.member).is_some() {
                scopes.push(Scope {
                    work: "member".into(),
                    generation: 0,
                    site: String::new(),
                    id: String::new(),
                    desktop: false,
                })
            }
            // A Work that ends while the list is made takes its own files out of it and nothing else. One that is there and cannot be
            // read is not left out silently.
            let ended =
                |s: &Scope| s.generation != 0 && self.owned(a, &s.work, s.generation).is_err();
            let mut listed = Vec::new();
            for s in &scopes {
                match self.file(a, s, Operation::List).await {
                    Ok(Answer::Files(rows)) => listed.push((s, rows)),
                    Ok(_) => (),
                    Err(_) if ended(s) => (),
                    Err(why) => return Err(why),
                }
            }
            // The person may have lost their access meanwhile: then they see nothing at all.
            self.current(a)?;
            let mut rows: Vec<_> = listed
                .into_iter()
                .filter(|(s, _)| !ended(s))
                .flat_map(|(_, rows)| rows)
                .collect();
            // A downloaded file can also be available to the browser for upload.
            let kept: std::collections::HashSet<_> = rows
                .iter()
                .filter(|r| r.scope.work == "member")
                .map(|r| r.scope.id.clone())
                .collect();
            rows.retain(|r| r.scope.work == "member" || !kept.contains(&r.scope.id));
            let shown = self.shown_works(&a.member);
            let names =
                reach_gateway::oauth::client_names(&self.enrollment.portal_grants(|extra| {
                    self.runtime.member_of(extra).as_ref() == Some(&a.member)
                }));
            for row in &mut rows {
                if let Some((_, name)) = shown
                    .iter()
                    .find(|(r, _)| Some(&r.id) == row.origin.as_ref())
                {
                    row.client = name.client.clone();
                    row.label = name.work.clone();
                } else if let Some((_, name)) = names
                    .iter()
                    .find(|(id, _)| crate::evidence::digest(id) == row.connection_ref)
                {
                    row.client = name.clone();
                }
            }
            Ok(rows)
        })
    }
    fn desktop_login<'a>(&'a self, a: &'a Actor, s: &'a Scope) -> BoxFuture<'a, ResultOf<String>> {
        Box::pin(async move {
            if !s.desktop {
                return Err("DENIED");
            }
            // The sign-in link opens a session of this Work's desktop, never one of another Work or of the member.
            let record = self.owned(a, &s.work, s.generation)?;
            let d = self.runtime.desktop.as_ref().ok_or("DENIED")?;
            if !d
                .targets
                .for_member(&a.member)
                .iter()
                .any(|row| row.id == s.id)
            {
                return Err("DENIED");
            }
            let result = d
                .scoped(Some(WorkScope::from(&record)))
                .tool(&a.member, "desktop_login", &json!({"target":s.id}))
                .await;
            self.owned(a, &s.work, s.generation)
                .map_err(|_| "OUTCOME_UNKNOWN")?;
            result["login_url"]
                .as_str()
                .map(str::to_owned)
                .ok_or("UNAVAILABLE")
        })
    }
    fn work_for_desktop<'a>(
        &'a self,
        a: &'a Actor,
        desktop: &'a str,
        connection: &'a str,
    ) -> BoxFuture<'a, ResultOf<Scope>> {
        Box::pin(async move {
            let registry = self.current(a)?;
            let targets = self.desktop_targets(&a.member);
            let target = targets.iter().find(|t| t.id == desktop).ok_or("DENIED")?;
            // Only for an AI connection the person has now. The Work is that connection's, so its AI client finds it and goes on
            // in it, and it ends with the connection like every other.
            if !self
                .enrollment
                .portal_grants(|extra| self.runtime.member_of(extra).as_ref() == Some(&a.member))
                .iter()
                .any(|grant| grant.id == connection)
            {
                return Err("DENIED");
            }
            let label = format!("Remote Desktop {}", target.alias);
            let record =
                registry
                    .open(&a.member, connection, &label)
                    .map_err(|error| match error {
                        reach_lease::work::Error::Refused(reach_lease::work::Refusal::Capacity) => {
                            "FULL"
                        }
                        _ => "UNAVAILABLE",
                    })?;
            Ok(Scope {
                work: record.id,
                generation: record.generation,
                site: String::new(),
                id: desktop.to_owned(),
                desktop: true,
            })
        })
    }
    fn acquire<'a>(
        &'a self,
        a: &'a Actor,
        s: &'a Scope,
        offset: u64,
    ) -> BoxFuture<'a, ResultOf<Chunk>> {
        Box::pin(async move {
            match self.file(a, s, Operation::Read(offset)).await? {
                Answer::Chunk(chunk) => Ok(chunk),
                _ => Err("DENIED"),
            }
        })
    }
    fn act<'a>(&'a self, a: &'a Actor, action: Action) -> BoxFuture<'a, ResultOf<()>> {
        Box::pin(async move {
            let registry = self.current(a)?;
            match action {
                Action::Revoke(id) => {
                    self.enrollment
                        .portal_revoke(&id, |extra| {
                            self.runtime.member_of(extra).as_ref() == Some(&a.member)
                        })
                        .await?
                }
                Action::Name(id, name) => {
                    // Asked when the names can be written: the person may have signed out while this waited.
                    self.enrollment.portal_name(&id, &name, |extra| {
                        self.current(a).is_ok()
                            && self.runtime.member_of(extra).as_ref() == Some(&a.member)
                    })?;
                    let names = reach_gateway::oauth::client_names(&self.enrollment.portal_grants(
                        |extra| self.runtime.member_of(extra).as_ref() == Some(&a.member),
                    ));
                    if let Some(shown) = names.get(&id) {
                        self.workers
                            .evidence()
                            .remember_name(&a.member, &id, shown)?;
                    }
                }
                Action::End(id, generation) => {
                    let record = self.owned(a, &id, generation)?;
                    registry
                        .close(&a.member, &record.principal, &id)
                        .map_err(|_| "DENIED")?;
                    if !self.workers.close_work(&a.member, &id).await {
                        return Err("OUTCOME_UNKNOWN");
                    }
                }
                Action::LoginDesktop(_) => return Err("DENIED"),
                Action::EndDesktop(s) => {
                    let record = self.owned(a, &s.work, s.generation)?;
                    let d = self.runtime.desktop.as_ref().ok_or("DENIED")?;
                    if !d
                        .targets
                        .for_member(&a.member)
                        .iter()
                        .any(|row| row.id == s.id)
                    {
                        return Err("DENIED");
                    }
                    if d.scoped(Some(WorkScope::from(&record)))
                        .tool(&a.member, "desktop_close", &json!({"target":s.id}))
                        .await["status"]
                        != "OK"
                    {
                        return Err("OUTCOME_UNKNOWN");
                    }
                }
                Action::Delete(s) => {
                    self.file(a, &s, Operation::Delete).await?;
                }
                Action::Retain(s) => {
                    self.file(a, &s, Operation::Retain).await?;
                }
            }
            Ok(())
        })
    }
}

#[test]
fn portal_grant_owner_and_rotation() {
    let a = Actor {
        member: "alice".into(),
        fingerprint: "synthetic".into(),
        cancelled: CancellationToken::new(),
    };
    assert!(owns(&a, &record("alice", "synthetic")));
    let mut summary = Summary::default();
    for (id, member, fingerprint, host) in [
        ("owned", "alice", "synthetic", "claude.ai"),
        ("other", "bob", "synthetic", "chatgpt.com"),
        ("rotated", "alice", "old", "chatgpt.com"),
    ] {
        if owns(&a, &record(member, fingerprint)) {
            summary.grants.push(reach_gateway::oauth::PortalGrant {
                id: id.into(),
                expires: 1,
                host: host.into(),
                ..Default::default()
            });
        }
    }
    assert_eq!(
        serde_json::to_value(summary.work_client("owned")).unwrap(),
        "Claude"
    );
    for id in ["other", "rotated", "missing"] {
        assert!(summary.work_client(id).is_none());
    }
    for extra in [
        record("other", "synthetic"),
        record("alice", "old"),
        "{}".to_string(),
    ] {
        assert!(!owns(&a, &extra))
    }
}

#[test]
fn portal_work_owner_generation_and_close() {
    let root = tempfile::tempdir().unwrap();
    let store = reach_state::StateStore::open(root.path().join("state")).unwrap();
    let registry = WorkRegistry::new(store, 4, None).unwrap();
    let target = registry.open("alice", "connection-a", "one").unwrap();
    let other = registry.open("alice", "connection-b", "two").unwrap();
    assert!(owned_work(&registry, "bob", &target.id, target.generation).is_err());
    assert!(owned_work(&registry, "alice", &target.id, target.generation + 1).is_err());
    let owned = owned_work(&registry, "alice", &target.id, target.generation).unwrap();
    registry
        .close("alice", &owned.principal, &target.id)
        .unwrap();
    assert!(owned_work(&registry, "alice", &target.id, target.generation).is_err());
    assert!(owned_work(&registry, "alice", &other.id, other.generation).is_ok());
}

#[cfg(test)]
mod tests;

fn browser_files(
    work: &str,
    generation: u64,
    sites: impl Iterator<Item = String>,
    public: Option<String>,
) -> Vec<Scope> {
    sites
        .chain(public)
        .map(|site| Scope {
            work: work.into(),
            generation,
            site,
            id: String::new(),
            desktop: false,
        })
        .collect()
}
