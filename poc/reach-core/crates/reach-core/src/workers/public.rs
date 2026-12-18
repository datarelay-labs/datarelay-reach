//! The member's public Web context: one browser, not tied to any registered site, for pages of the public Web.
//!
//! It is the Rust form of the Node workspace's `openPublic`: the browser is opened on demand by the first public
//! navigation, reaches the network only through a proxy that admits public authorities (the Core decides every
//! address), has no sign-in, no artifact store and no viewer, and ends with the member's disconnect, a revocation, its own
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
}

impl PublicLive {
    fn open(&self) -> bool {
        !self.control.closed.load(Ordering::Acquire) && self.worker.ended().is_none()
    }

    pub(super) fn route(&self, context: &str) -> Option<(Arc<WorkerHandle>, Arc<Control>)> {
        (self.context == context && self.open())
            .then(|| (self.worker.clone(), self.control.clone()))
    }

    pub(super) fn idle(&self, limit: Duration) -> bool {
        !self.open() || self.control.last_activity.lock().unwrap().elapsed() >= limit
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
        let mut public = self.public.lock().await;
        if !self.connection_current(member) || !self.work_open(member, work) {
            return Err("AUTH_REQUIRED");
        }
        let key = (member.to_owned(), work.to_owned());
        if let Some(entry) = public.get(&key) {
            if entry.open() {
                entry.control.touch();
                return Ok(entry.context.clone());
            }
            let ended = public.remove(&key).unwrap();
            if !self.close_public_entry(ended).await {
                return Err("OUTCOME_UNKNOWN");
            }
        }
        let leases = &self.settings.leases;
        let Ok(session) = leases.open_session(member, work) else {
            return Err("LIMIT_EXCEEDED");
        };
        match self.launch_public(member, session.clone()).await {
            Ok(entry) => {
                if !self.connection_current(member) || !self.work_open(member, work) {
                    self.close_public_entry(entry).await;
                    return Err("AUTH_REQUIRED");
                }
                let context = entry.context.clone();
                public.insert(key, entry);
                Ok(context)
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
        session: String,
    ) -> Result<PublicLive, &'static str> {
        let settings = &self.settings;
        let supervisor = Arc::clone(&settings.supervisor);
        let headless = settings.headless;
        let owner = member.to_owned();
        let proxy = Arc::new(
            Proxy::open(ProxyConfig {
                context: Context::Public,
                destinations: settings.destinations.clone(),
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
                .spawn(
                    WorkerKind::Browser,
                    &owner,
                    WorkerLimits {
                        hello_timeout: Duration::from_secs(10),
                        ..WorkerLimits::default()
                    },
                )
                .map_err(|error| match error {
                    reach_supervisor::SpawnError::Refused(_) => "LIMIT_EXCEEDED",
                    _ => "BROWSER_UNAVAILABLE",
                })?;
            let reply = request(
                &worker,
                "open",
                json!({ "headless": headless, "proxy": proxy_arguments }),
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
        let events_worker = worker.clone();
        let events_control = control.clone();
        tokio::task::spawn_blocking(move || {
            while events_worker.ended().is_none() && !events_control.closed.load(Ordering::Acquire)
            {
                let Some(event) = events_worker.next_event(Duration::from_millis(200)) else {
                    continue;
                };
                if event.name == "binding_ended" {
                    events_control.closed.store(true, Ordering::Release);
                }
            }
        });
        Ok(PublicLive {
            context: Uuid::new_v4().to_string(),
            session,
            proxy,
            worker,
            control,
        })
    }

    /// Ends the work session's public context. `true` when nothing of it remains.
    pub(crate) async fn close_public(&self, member: &str, work: &str) -> bool {
        let mut public = self.public.lock().await;
        match public.remove(&(member.to_owned(), work.to_owned())) {
            Some(entry) => self.close_public_entry(entry).await,
            None => true,
        }
    }

    /// Ends every public context of the member, whichever work session had it.
    pub(crate) async fn close_public_of(&self, member: &str) -> bool {
        let mut public = self.public.lock().await;
        let keys: Vec<_> = public
            .keys()
            .filter(|(owner, _)| owner == member)
            .cloned()
            .collect();
        let mut clean = true;
        for key in keys {
            if let Some(entry) = public.remove(&key) {
                clean = self.close_public_entry(entry).await && clean;
            }
        }
        clean
    }

    async fn close_public_entry(&self, entry: PublicLive) -> bool {
        entry.control.closed.store(true, Ordering::Release);
        let manager = self.settings.leases.clone();
        tokio::task::spawn_blocking(move || {
            let dispose = request(&entry.worker, "close", json!({"phase": "dispose"}), 10_000);
            let clean = entry.worker.close(CloseMode::Immediate);
            entry.proxy.close();
            let released = manager.close_session(&entry.session).is_ok()
                || manager
                    .snapshot()
                    .is_ok_and(|snapshot| snapshot.session_state(&entry.session).is_none());
            clean && released && (dispose.is_ok() || entry.worker.ended() == Some(true))
        })
        .await
        .unwrap_or(false)
    }

    /// Lets go of every public context whose browser ended or has been idle for `idle`.
    pub(super) async fn tick_public(&self) {
        let Ok(mut public) = self.public.try_lock() else {
            return;
        };
        let expired: Vec<_> = public
            .iter()
            .filter(|(_, entry)| entry.idle(self.settings.idle))
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired {
            if let Some(entry) = public.remove(&key) {
                let _ = self.close_public_entry(entry).await;
            }
        }
    }

    pub(super) async fn close_all_public(&self) -> bool {
        let mut public = self.public.lock().await;
        let entries: Vec<_> = public.drain().map(|(_, entry)| entry).collect();
        let results =
            futures_util::future::join_all(entries.into_iter().map(|e| self.close_public_entry(e)))
                .await;
        results.into_iter().all(|clean| clean)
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
