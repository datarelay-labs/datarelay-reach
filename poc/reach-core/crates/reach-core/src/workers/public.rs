//! The member's public Web context: one browser, not tied to any registered site, for pages of the public Web.
//!
//! It is the Rust form of the Node workspace's `openPublic`: the browser is opened on demand by the first public
//! navigation, reaches the network only through a proxy that admits public authorities (the Core decides every
//! address), has no sign-in and no viewer, and ends with the member's disconnect, a revocation, its own
//! end or its idleness. It holds a session of the lease manager, so it counts against the same admission limits as a
//! registered site's browser. Its pages are routed by the context's identifier exactly as a registered site's are, so
//! `pages` and `page_call` serve both.
use super::*;

pub(super) struct PublicLive {
    context: String,
    session: String,
    pub(super) proxy: Arc<Proxy>,
    pub(super) worker: Arc<WorkerHandle>,
    control: Arc<Control>,
    artifacts: Artifacts,
    spool: PathBuf,
}

impl PublicLive {
    pub(super) fn open(&self) -> bool {
        !self.control.closed.load(Ordering::Acquire) && self.worker.ended().is_none()
    }

    pub(super) fn route(&self, context: &str) -> Option<(Arc<WorkerHandle>, Arc<Control>)> {
        (self.context == context && self.open())
            .then(|| (self.worker.clone(), self.control.clone()))
    }

    pub(super) fn idle(&self, limit: Duration) -> bool {
        !self.open() || idle(&self.control, limit)
    }
}

impl Workers {
    /// The identifier of the work session's public context while its browser is open.
    pub(crate) async fn public_context(&self, member: &str, work: &str) -> Option<String> {
        let public = self.public.lock().await;
        public
            .get(&(member.to_owned(), work.to_owned()))
            .filter(|entry| entry.open())
            .map(|entry| entry.context.clone())
    }

    /// Opens the member's public context if it is not open; its identifier. The answers are the Node workspace's:
    /// `AUTH_REQUIRED` for a connection that no longer has a member, `LIMIT_EXCEEDED` at the admission limit,
    /// `BROWSER_UNAVAILABLE` when the browser would not start and `OUTCOME_UNKNOWN` when it may be half open.
    pub(crate) async fn open_public(
        &self,
        member: &str,
        work: &str,
    ) -> Result<String, &'static str> {
        if !self.connection_current(member) || !self.work_open(member, work) {
            return Err("AUTH_REQUIRED");
        }
        let key = (member.to_owned(), work.to_owned());
        // One opening or closing at a time for this work session. A browser takes seconds to start, and every page call of
        // every member asks the map, so the map is never held meanwhile.
        let _opening = Gate::enter(&self.opening_public, key.clone()).await;
        if !self.connection_current(member) || !self.work_open(member, work) {
            return Err("AUTH_REQUIRED");
        }
        let ended = {
            let mut public = self.public.lock().await;
            match public.get(&key) {
                Some(entry) if entry.open() => {
                    entry.control.touch();
                    return Ok(entry.context.clone());
                }
                _ => public.remove(&key),
            }
        };
        if let Some(ended) = ended {
            if !self.close_public_entry(ended).await {
                return Err("OUTCOME_UNKNOWN");
            }
        }
        let grant = crate::admission::reserve(self.settings.supervisor.scheduler(), member, false)
            .await
            .map_err(|_| "CAPACITY_WAIT")?;
        if !self.connection_current(member) || !self.work_open(member, work) {
            return Err("AUTH_REQUIRED");
        }
        let leases = &self.settings.leases;
        let Ok(session) = leases.open_session(member, work) else {
            return Err("LIMIT_EXCEEDED");
        };
        match self
            .launch_public(member, work, session.clone(), grant)
            .await
        {
            Ok(entry) => {
                let context = entry.context.clone();
                {
                    // Asked again with the map in hand: whoever ends the member or stops the Core empties the map after it
                    // has said so, and finds what was put in before.
                    let mut public = self.public.lock().await;
                    if self.connection_current(member) && self.work_open(member, work) {
                        public.insert(key, entry);
                        return Ok(context);
                    }
                }
                self.close_public_entry(entry).await;
                Err("AUTH_REQUIRED")
            }
            Err(code) => {
                let _ = leases.close_session(&session);
                Err(code)
            }
        }
    }

    async fn launch_public(
        &self,
        member: &str,
        work: &str,
        session: String,
        grant: crate::admission::Reserved,
    ) -> Result<PublicLive, &'static str> {
        let settings = &self.settings;
        let supervisor = Arc::clone(&settings.supervisor);
        let headless = settings.headless;
        let zone = super::zone_of(&settings.auth, member);
        let owner = member.to_owned();
        let proxy = Arc::new(
            Proxy::open(ProxyConfig {
                context: Context::Public,
                destinations: Arc::new(reach_netproxy::proxy::MemberDestinations(
                    settings.destinations.clone(),
                    member.to_owned(),
                )),
                probe: settings.probe.clone(),
                diagnostics: None,
                now_ms: wall_clock_ms,
            })
            .map_err(|_| "BROWSER_UNAVAILABLE")?,
        );
        let (username, password) = proxy.credentials();
        let proxy_arguments =
            json!({ "port": proxy.address().port(), "username": username, "password": password });
        let opened = tokio::task::spawn_blocking(move || {
            let worker = supervisor
                .spawn_admitted(
                    WorkerKind::Browser,
                    &owner,
                    WorkerLimits {
                        hello_timeout: Duration::from_secs(10),
                        ..WorkerLimits::default()
                    },
                    grant.start(),
                )
                .map_err(|error| match error {
                    reach_supervisor::SpawnError::Refused(_) => "LIMIT_EXCEEDED",
                    _ => "BROWSER_UNAVAILABLE",
                })?;
            let reply = request(
                &worker,
                "open",
                json!({ "headless": headless, "timezoneId": zone, "proxy": proxy_arguments }),
                60_000,
            );
            let result = reply
                .is_ok()
                .then(|| worker.read_result(&reply).ok())
                .flatten()
                .filter(|result| result["status"] == "OK");
            if let Some(result) = result {
                Ok((worker, super::browser_settings(&result["browserSettings"])))
            } else {
                let _ = worker.close(CloseMode::Immediate);
                Err("BROWSER_UNAVAILABLE")
            }
        })
        .await;
        let worker = match opened {
            Ok(Ok((worker, browser))) => (Arc::new(worker), browser),
            Ok(Err(code)) => {
                proxy.close();
                return Err(code);
            }
            Err(_) => {
                proxy.close();
                return Err("OUTCOME_UNKNOWN");
            }
        };
        let (worker, browser) = worker;
        let control = Arc::new(Control::new(true));
        *control.settings.lock().unwrap() = browser;
        let context = Uuid::new_v4().to_string();
        let Ok((artifacts, spool)) = self.artifact_store(&context, "", member, &control) else {
            tokio::task::spawn_blocking(move || {
                worker.close(CloseMode::Immediate);
                proxy.close();
            });
            return Err("OUTCOME_UNKNOWN");
        };
        let place = Place {
            owner: self.me.clone(),
            evidence: self.evidence.clone(),
            member: member.to_owned(),
            work: work.to_owned(),
            site: context.clone(),
        };
        let events_artifacts = artifacts.clone();
        let events_worker = worker.clone();
        let events_control = control.clone();
        tokio::task::spawn_blocking(move || {
            while events_worker.ended().is_none() && !events_control.closed.load(Ordering::Acquire)
            {
                let Some(event) = events_worker.next_event(Duration::from_millis(200)) else {
                    continue;
                };
                match event.name.as_str() {
                    "binding_ended" => events_control.closed.store(true, Ordering::Release),
                    "download" => place.download_event(
                        &events_worker,
                        &events_artifacts,
                        &events_control,
                        &event.data,
                    ),
                    _ => (),
                }
            }
        });
        Ok(PublicLive {
            context,
            session,
            proxy,
            worker,
            control,
            artifacts,
            spool,
        })
    }

    /// Ends the work session's public context. `true` when nothing of it remains.
    pub(crate) async fn close_public(&self, member: &str, work: &str) -> bool {
        let key = (member.to_owned(), work.to_owned());
        let _closing = Gate::enter(&self.opening_public, key.clone()).await;
        let entry = self.public.lock().await.remove(&key);
        match entry {
            Some(entry) => self.close_public_entry(entry).await,
            None => true,
        }
    }

    /// Ends every public context of the member, whichever work session had it.
    pub(crate) async fn close_public_of(&self, member: &str) -> bool {
        self.settle_public_openings(|(owner, _)| owner == member)
            .await;
        let entries: Vec<_> = {
            let mut public = self.public.lock().await;
            let keys: Vec<_> = public
                .keys()
                .filter(|(owner, _)| owner == member)
                .cloned()
                .collect();
            keys.iter().filter_map(|key| public.remove(key)).collect()
        };
        self.close_public_entries(entries).await
    }

    /// Waits for the openings and closings that are under way now: what they leave is in the map, or gone.
    pub(super) async fn settle_public_openings(&self, wanted: impl Fn(&(String, String)) -> bool) {
        let gates: Vec<_> = self
            .opening_public
            .lock()
            .unwrap()
            .iter()
            .filter(|(key, _)| wanted(key))
            .map(|(_, gate)| gate.clone())
            .collect();
        for gate in gates {
            drop(gate.lock().await);
        }
    }

    async fn close_public_entries(&self, entries: Vec<PublicLive>) -> bool {
        futures_util::future::join_all(entries.into_iter().map(|e| self.close_public_entry(e)))
            .await
            .into_iter()
            .all(|clean| clean)
    }

    async fn close_public_entry(&self, entry: PublicLive) -> bool {
        entry.control.closed.store(true, Ordering::Release);
        let manager = self.settings.leases.clone();
        tokio::task::spawn_blocking(move || {
            let dispose = request(&entry.worker, "close", json!({"phase": "dispose"}), 10_000);
            let clean = entry.worker.close(CloseMode::Immediate);
            entry.proxy.close();
            entry.artifacts.lock().unwrap().close();
            let spool_clean = fs::remove_dir_all(&entry.spool).is_ok();
            let released = manager.close_session(&entry.session).is_ok()
                || manager
                    .snapshot()
                    .is_ok_and(|snapshot| snapshot.session_state(&entry.session).is_none());
            clean
                && spool_clean
                && released
                && (dispose.is_ok() || entry.worker.ended() == Some(true))
        })
        .await
        .unwrap_or(false)
    }

    /// Lets go of every public context whose browser ended or has been idle for `idle`.
    pub(super) async fn tick_public(&self) {
        let ended: Vec<_> = {
            let mut public = self.public.lock().await;
            let keys: Vec<_> = public
                .iter()
                .filter(|(_, entry)| {
                    entry.idle(Duration::from_millis(
                        self.settings.operating.get().work("idle_ms"),
                    ))
                })
                .map(|(key, _)| key.clone())
                .collect();
            keys.iter().filter_map(|key| public.remove(key)).collect()
        };
        let _ = self.close_public_entries(ended).await;
    }

    pub(super) async fn close_all_public(&self) -> bool {
        self.settle_public_openings(|_| true).await;
        let entries: Vec<_> = {
            let mut public = self.public.lock().await;
            public.drain().map(|(_, entry)| entry).collect()
        };
        self.close_public_entries(entries).await
    }

    /// The artifact store of the work session's public context `context`, while its browser is open.
    pub(super) async fn public_artifacts(
        &self,
        member: &str,
        work: &str,
        context: &str,
    ) -> Option<(Arc<WorkerHandle>, Artifacts, Arc<Control>, Operation)> {
        let public = self.public.lock().await;
        let entry = public.get(&(member.to_owned(), work.to_owned()))?;
        let (worker, control) = entry.route(context)?;
        control.touch();
        let running = Operation::begin(&control);
        Some((worker, entry.artifacts.clone(), control, running))
    }

    pub(super) async fn route_public(
        &self,
        member: &str,
        work: &str,
        context: &str,
    ) -> Option<(Arc<WorkerHandle>, Arc<Control>)> {
        let public = self.public.lock().await;
        public
            .get(&(member.to_owned(), work.to_owned()))?
            .route(context)
    }
}

fn idle(control: &Control, limit: Duration) -> bool {
    control.last_activity.lock().unwrap().elapsed() >= limit
        && !control.running()
        && !control.downloading()
}

#[test]
fn a_public_browser_with_a_call_is_not_idle() {
    let control = Arc::new(Control::new(true));
    let call = Operation::begin(&control);
    assert!(!idle(&control, Duration::ZERO));
    drop(call);
    assert!(idle(&control, Duration::ZERO));
}
