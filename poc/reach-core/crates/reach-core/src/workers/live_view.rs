//! The person's viewer of a browser session, for as long as the session lives: what it may show, who has control, and control
//! going from the AI to the person and back. The page only asks; everything is decided here.
use super::*;
use reach_gateway::{
    member::{team::Engine, MemberAuth},
    viewer::{Facts, Holder, LiveSource, Moved, Of},
};
use std::sync::Weak;

/// How long the AI's running request is waited for when the person takes control. It is neither cancelled nor sent again.
const PATIENCE: Duration = Duration::from_secs(60);

/// How long nothing of the AI has to have run before control moves.
const SETTLED: Duration = Duration::from_millis(150);

pub(super) struct Source {
    pub(super) workers: Weak<Workers>,
    pub(super) member: String,
    pub(super) work: String,
    pub(super) scope: Option<reach_lease::work::Scope>,
    pub(super) site: Site,
    pub(super) worker: Weak<WorkerHandle>,
    pub(super) control: Arc<Control>,
}

/// Control moved, or was to: the journal has it for whoever administers, and the log for whoever operates.
pub(crate) fn told(moved: &Moved<'_>, auth: &MemberAuth) {
    moved.note(auth);
    crate::observe::event(
        moved.action,
        &[
            ("member", &moved.member),
            ("work", &moved.work),
            ("target", &moved.target),
            ("from", &moved.from),
            ("to", &moved.to),
            ("result", &moved.result),
        ],
    );
}

impl Source {
    fn open(&self, workers: &Workers) -> bool {
        // The console has no registry entry. A registered Work must still be the one we opened.
        !reach_lease::work::valid_id(&self.work)
            || self.scope.as_ref().is_some_and(|scope| {
                scope.member == self.member
                    && scope.work == self.work
                    && workers.settings.works.current(scope)
            })
    }
}

impl LiveSource for Source {
    fn watchable(&self) -> bool {
        self.workers
            .upgrade()
            .is_some_and(|workers| self.open(&workers) && workers.browses(&self.member))
    }

    fn holdable(&self) -> bool {
        self.workers.upgrade().is_some_and(|workers| {
            if !self.open(&workers) {
                return false;
            }
            // Who has no browser signs in here and does nothing else.
            let auth = &workers.settings.auth;
            auth.allows(&self.member, Engine::Browser)
                || (auth.signs_in_to(&self.member, self.site.kind)
                    && (!self.control.handoff.load(Ordering::Acquire)
                        || self.control.wanted.load(Ordering::Acquire)
                        || self.control.anonymous.load(Ordering::Acquire)))
        })
    }

    fn work_ended(&self) -> bool {
        self.workers
            .upgrade()
            .is_some_and(|workers| !self.open(&workers))
    }

    fn of(&self) -> Option<Of> {
        Some(Of {
            work: self.work.clone(),
            app: self.site.site_id.to_string(),
            name: self.site.alias.clone(),
        })
    }

    fn signing_in(&self) -> bool {
        !self.control.handoff.load(Ordering::Acquire) || self.control.wanted.load(Ordering::Acquire)
    }

    fn saved(&self) -> Option<bool> {
        let workers = self.workers.upgrade()?;
        let site = self.site.site_id.to_string();
        Some(workers.saved_standing(&self.member, &site) == Saved::Usable)
    }

    fn facts(&self) -> Facts {
        let control = &self.control;
        let holder = if control.taking.load(Ordering::SeqCst) {
            Holder::Taking
        } else if control.ready.load(Ordering::Acquire) {
            Holder::Ai
        } else {
            Holder::Person
        };
        Facts {
            holder,
            working: holder != Holder::Person && control.running(),
            idle_s: control.last_activity.lock().unwrap().elapsed().as_secs(),
            keeps_s: (holder == Holder::Person).then(|| {
                let until = *control.person_until.lock().unwrap();
                until.saturating_duration_since(Instant::now()).as_secs()
            }),
            refused: *control.take_refused.lock().unwrap(),
        }
    }

    fn watch(&self) -> BoxFuture<'_, Option<Arc<dyn ViewerDriver>>> {
        Box::pin(async move {
            if !self.watchable() || !self.control.ready.load(Ordering::Acquire) {
                return None;
            }
            let worker = self.worker.upgrade()?;
            let reply =
                tokio::task::spawn_blocking(move || request(&worker, "watch", json!({}), 10_000))
                    .await
                    .ok()?;
            let name = reply
                .is_ok()
                .then_some(reply.result)
                .flatten()
                .and_then(|result| result["viewer"]["socket"].as_str().map(str::to_owned))
                .filter(|name| {
                    name.strip_prefix("watch-")
                        .and_then(|rest| rest.strip_suffix(".sock"))
                        .is_some_and(|number| {
                            (1..=12).contains(&number.len())
                                && number.bytes().all(|b| b.is_ascii_digit())
                        })
                })?;
            let path = self.worker.upgrade()?.verified_profile()?.join(name);
            let socket = SocketDriver::connect(path).await.ok()?;
            Some(Arc::new(socket) as Arc<dyn ViewerDriver>)
        })
    }

    fn take(&self) -> Result<(), &'static str> {
        if !self.watchable() {
            return Err("access");
        }
        let workers = self.workers.upgrade().ok_or("ended")?;
        let mut withdrawn = self.control.withdrawn.lock().unwrap();
        if self.control.taking.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        *withdrawn = false;
        self.control.takeover.send_replace(());
        *self.control.take_refused.lock().unwrap() = None;
        let (member, work) = (self.member.clone(), self.work.clone());
        let (site, control) = (self.site.clone(), self.control.clone());
        tokio::spawn(async move {
            let _taking = Taking(&control);
            let refused = workers.take_over(&member, &work, &site, &control).await;
            *control.take_refused.lock().unwrap() = refused;
        });
        Ok(())
    }

    fn withdraw(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            *self.control.withdrawn.lock().unwrap() = true;
            while self.control.taking.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    }

    fn left(&self) {
        if self.control.ready.load(Ordering::Acquire)
            || self.control.paused.swap(true, Ordering::AcqRel)
        {
            return;
        }
        if let Some(workers) = self.workers.upgrade() {
            told(
                &Moved {
                    action: "control_kept",
                    member: &self.member,
                    work: &self.work,
                    target: &self.site.alias,
                    from: "person",
                    to: "person",
                    result: "ok",
                },
                &workers.settings.auth,
            );
        }
    }
}

struct Taking<'a>(&'a Control);
impl Drop for Taking<'_> {
    fn drop(&mut self) {
        self.0.taking.store(false, Ordering::SeqCst);
    }
}

impl Workers {
    /// The person takes control in the middle of the AI's work. New requests of the AI are refused from now on; the one that runs
    /// ends as it would have, with its own answer, and only then does control move. Returns why it did not.
    async fn take_over(
        &self,
        member: &str,
        work: &str,
        site: &Site,
        control: &Control,
    ) -> Option<&'static str> {
        let until = Instant::now() + PATIENCE;
        // An answer is still being written for a moment after its browser is done with it.
        let mut quiet = Instant::now();
        while !control.closed.load(Ordering::Acquire) && quiet.elapsed() < SETTLED {
            if *control.withdrawn.lock().unwrap() {
                return None;
            }
            if control.running() {
                quiet = Instant::now();
                if quiet >= until {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let refused = match self
            .claim_control(member, work, &site.site_id.to_string(), Some(control))
            .await
        {
            Takeover::Taken => return None,
            Takeover::Busy => "busy",
            Takeover::Unavailable | Takeover::Required => "unavailable",
        };
        told(
            &Moved {
                action: "control_taken",
                member,
                work,
                target: &site.alias,
                from: "ai",
                to: "ai",
                result: refused,
            },
            &self.settings.auth,
        );
        Some(refused)
    }

    /// The word a viewer is told when its session is over.
    pub(super) fn end_word(&self, key: &LiveKey, entry: &Live) -> &'static str {
        let reason = self.ended.lock().unwrap().get(key).cloned();
        match reason.as_deref() {
            Some("idle") => "idle",
            Some("login_wait_expired" | "expired" | "session_limit") => "expired",
            Some("worker_exited" | "error") => "lost",
            Some("revoked") => "closed",
            _ if self.stopping.load(Ordering::Acquire) => "restart",
            _ if !self.settings.auth.signs_in(&entry.lease.member) => "access",
            _ if reach_lease::work::valid_id(&entry.work)
                && !self.work_open(&entry.lease.member, &entry.work) =>
            {
                "work_ended"
            }
            _ => "closed",
        }
    }
}
