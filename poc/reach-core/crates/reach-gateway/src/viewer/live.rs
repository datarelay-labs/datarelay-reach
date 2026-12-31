//! One viewer for as long as a browser session lives: the person watches while the AI works, takes control, returns it and goes
//! on watching, in the same page and at the same address.
//!
//! To watch and to act are two rights. Which of them a request has is decided here and by the Core behind it, never by the page:
//! while the AI has the browser there is no driver that could take a click, whoever sends one.
use super::*;
use crate::member::journal;
use std::collections::VecDeque;

/// One line of the journal about control of a browser or a desktop: who, in which Work, of what, from whom to whom, and how it
/// ended. Never what was on the screen or typed.
pub struct Moved<'a> {
    pub action: &'static str,
    pub member: &'a str,
    pub work: &'a str,
    pub target: &'a str,
    pub from: &'static str,
    pub to: &'static str,
    pub result: &'static str,
}

impl Moved<'_> {
    pub fn note(&self, auth: &crate::member::MemberAuth) {
        let actor = auth.display_member(self.member);
        let team = auth.team_of(self.member).map(|owner| owner.team);
        let _ = auth.note(journal::Entry {
            actor: &actor,
            action: self.action,
            kind: journal::CONTROL,
            target: self.target,
            team: team.as_deref(),
            success: self.result == "ok",
            summary: format!(
                "Work {}: {} -> {}, {}",
                self.work, self.from, self.to, self.result
            ),
        });
    }
}

/// What is known of a live session. The page shows this and nothing it guessed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facts {
    pub holder: Holder,
    /// A request of the AI is running in the browser at this moment.
    pub working: bool,
    /// Seconds since the browser was last used by anybody.
    pub idle_s: u64,
    /// How long the session still waits for the person who has control.
    pub keeps_s: Option<u64>,
    /// Why the last taking of control came to nothing, until control is asked for again.
    pub refused: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holder {
    Ai,
    /// The person asked for control and the AI's running request is waited for.
    Taking,
    Person,
}

/// What a session belongs to: the Work, and the application by its key in the portal and its name.
#[derive(Clone, Debug)]
pub struct Of {
    pub work: String,
    pub app: String,
    pub name: String,
}

/// The Core's side of a live session.
pub trait LiveSource: Send + Sync {
    /// Whether the person may watch the AI in this session now. Asked again before every picture.
    fn watchable(&self) -> bool;
    /// Whether the person may have control of it now.
    fn holdable(&self) -> bool;
    fn facts(&self) -> Facts;
    fn of(&self) -> Option<Of> {
        None
    }
    /// Whether the person has the session to sign in, and not in the middle of the AI's work.
    fn signing_in(&self) -> bool {
        true
    }
    /// Whether Reach has a sign-in saved for this application that it can offer again. `None` when there is no telling.
    fn saved(&self) -> Option<bool> {
        None
    }
    fn work_ended(&self) -> bool {
        false
    }
    /// The picture without any way to act on the page.
    fn watch(&self) -> BoxFuture<'_, Option<Arc<dyn ViewerDriver>>>;
    /// Begins to take control for the person. What became of it is in the facts.
    fn take(&self) -> Result<(), &'static str>;
    /// The person leaves without returning control: the AI stays paused.
    fn left(&self);
    /// Withdraw a pending takeover. If a transfer was committed, wait for its outcome.
    fn withdraw(&self) -> BoxFuture<'_, ()>;
}

/// Pages that were told that another window shows the session now.
const REMEMBERED: usize = 16;

#[derive(Default)]
struct Drivers {
    person: Option<Arc<dyn ViewerDriver>>,
    watch: Option<Watched>,
    /// The page that has the picture, and those it was taken from.
    page: Option<Uuid>,
    past: VecDeque<Uuid>,
    ended: Option<&'static str>,
}

/// A driver that only looks, and the pictures it gives.
#[derive(Clone)]
struct Watched {
    driver: Arc<dyn ViewerDriver>,
    frames: Option<watch::Receiver<Option<Frame>>>,
}

#[derive(Default)]
struct Attempts {
    pending: Option<Attempt>,
    withdrawn: VecDeque<Attempt>,
}

/// The driver of a live session: the person's while they have control, else one that only looks.
pub(super) struct LiveView {
    attempts: tokio::sync::Mutex<Attempts>,
    source: Arc<dyn LiveSource>,
    drivers: Mutex<Drivers>,
    lifetime: watch::Sender<bool>,
    /// Counts the times the picture was given to another page.
    turnover: watch::Sender<u64>,
}

fn alive(driver: &Arc<dyn ViewerDriver>) -> bool {
    *driver.lifetime().borrow()
}

impl LiveView {
    pub(super) fn new(source: Arc<dyn LiveSource>) -> Arc<Self> {
        Arc::new(Self {
            source,
            attempts: Default::default(),
            drivers: Mutex::default(),
            lifetime: watch::Sender::new(true),
            turnover: watch::Sender::new(0),
        })
    }

    pub(super) fn hold(&self, driver: Arc<dyn ViewerDriver>) {
        self.drivers.lock().unwrap().person = Some(driver);
    }

    pub(super) fn person(&self) -> Option<Arc<dyn ViewerDriver>> {
        let mut drivers = self.drivers.lock().unwrap();
        if drivers.person.as_ref().is_some_and(|driver| !alive(driver)) {
            drivers.person = None;
        }
        drivers.person.clone()
    }

    /// Whether the person who asks may do so now: to watch and to act are asked for apart.
    pub(super) fn admits(&self) -> bool {
        match self.source.facts().holder {
            Holder::Person => self.source.holdable(),
            _ => self.source.watchable(),
        }
    }

    pub(super) fn of(&self) -> Option<Of> {
        self.source.of()
    }

    pub(super) fn saved(&self) -> Option<bool> {
        self.source.saved()
    }

    pub(super) fn watching(&self) -> bool {
        self.source.facts().holder != Holder::Person
    }

    pub(super) fn ended(&self) -> Option<&'static str> {
        self.drivers.lock().unwrap().ended
    }

    pub(super) fn finish(&self, reason: &'static str) -> Vec<Arc<dyn ViewerDriver>> {
        let mut drivers = self.drivers.lock().unwrap();
        drivers.ended.get_or_insert(reason);
        self.lifetime.send_replace(false);
        [
            drivers.person.take(),
            drivers.watch.take().map(|watched| watched.driver),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    pub(super) async fn take(&self, attempt: Attempt) -> Result<(), &'static str> {
        let mut attempts = self.attempts.lock().await;
        if attempts.withdrawn.contains(&attempt) {
            return Err("unavailable");
        }
        if self.source.facts().holder == Holder::Taking {
            return Err("busy");
        }
        self.source.take()?;
        attempts.pending = Some(attempt);
        Ok(())
    }

    pub(super) async fn withdraw(&self, attempt: Attempt) -> Value {
        // Admission and cancellation stay ordered even when the take body is still in transit.
        let mut attempts = self.attempts.lock().await;
        remember(&mut attempts.withdrawn, attempt);
        if attempts.pending == Some(attempt) {
            attempts.pending = None;
            self.source.withdraw().await;
        }
        // Closing needs no picture or tab information from the worker.
        match self.source.facts().holder {
            Holder::Ai => json!({"control":"ai","mine":false}),
            Holder::Person => json!({"control":"person","mine":true}),
            Holder::Taking => json!({"control":"taking","mine":false}),
        }
    }

    pub(super) fn left(&self) {
        self.source.left();
    }

    /// The page that asks for the picture gets it, unless it was taken from that page before: two windows would otherwise take it
    /// from each other for ever.
    pub(super) fn admit_page(&self, page: Option<Uuid>) -> bool {
        let Some(page) = page else { return true };
        let mut drivers = self.drivers.lock().unwrap();
        if drivers.past.contains(&page) {
            return false;
        }
        if let Some(before) = drivers.page.replace(page).filter(|before| *before != page) {
            drivers.past.push_back(before);
            if drivers.past.len() > REMEMBERED {
                drivers.past.pop_front();
            }
            drop(drivers);
            self.turnover.send_modify(|count| *count += 1);
        }
        true
    }

    /// Whether this window is the one that shows the session now.
    pub(super) fn shows(&self, page: Option<Uuid>) -> bool {
        page.is_some() && self.drivers.lock().unwrap().page == page
    }

    /// The window that shows the session says how large it is. Nobody else's window changes the page.
    pub(super) async fn fit(&self, page: Option<Uuid>, size: Value) -> Value {
        let driver = {
            let drivers = self.drivers.lock().unwrap();
            if page.is_none() || drivers.page != page {
                return json!(409);
            }
            drivers.watch.as_ref().map(|watched| watched.driver.clone())
        };
        match driver {
            Some(driver) => driver.call(DriverCall::Viewport(size)).await,
            None => json!(409),
        }
    }

    pub(super) fn turnover(&self) -> watch::Receiver<u64> {
        let mut seen = self.turnover.subscribe();
        seen.mark_unchanged();
        seen
    }

    pub(super) async fn state(&self) -> Value {
        if let Some(reason) = self.ended() {
            return json!({"control":"none","ended":reason});
        }
        let facts = self.source.facts();
        if !self.admits() {
            return json!({"control":"none","ended":if self.source.work_ended() {"work_ended"} else if facts.holder == Holder::Person {"access"} else {"returned"}});
        }
        let control = match facts.holder {
            Holder::Ai => "ai",
            Holder::Taking => "taking",
            Holder::Person => "person",
        };
        let mut state = json!({"control":control,"mine":facts.holder == Holder::Person,"working":facts.working,"idle_s":facts.idle_s});
        if let Some(seconds) = facts.keeps_s {
            state["keeps_s"] = json!(seconds);
        }
        if facts.holder == Holder::Person {
            state["signing_in"] = json!(self.source.signing_in());
        }
        if let Some(reason) = facts.refused {
            state["refused"] = json!(reason);
        }
        // Where the picture is from can change while it is watched.
        let watch = self.drivers.lock().unwrap().watch.clone();
        if let Some(watched) =
            watch.filter(|watched| facts.holder == Holder::Ai && alive(&watched.driver))
        {
            let tabs = watched.driver.call(DriverCall::Tabs).await;
            let shown = tabs["tabs"]
                .as_array()
                .and_then(|list| list.iter().find(|tab| tab["id"] == tabs["selected"]));
            if let Some(origin) = shown.and_then(|tab| tab["origin"].as_str()) {
                state["origin"] = json!(origin);
            }
        }
        state
    }
}

impl ViewerDriver for LiveView {
    fn lifetime(&self) -> watch::Receiver<bool> {
        self.lifetime.subscribe()
    }

    fn load_issue(&self) -> Value {
        self.person()
            .map_or(Value::Null, |driver| driver.load_issue())
    }

    fn call(&self, call: DriverCall) -> BoxFuture<'_, Value> {
        Box::pin(async move {
            if let DriverCall::End = call {
                let mut clean = true;
                for driver in self.finish("closed") {
                    clean &= driver.call(DriverCall::End).await == true;
                }
                return json!(clean);
            }
            match self.person() {
                Some(driver) => driver.call(call).await,
                // Whoever only watches has nothing to act with.
                None => match call {
                    DriverCall::Readiness => json!(false),
                    DriverCall::Tabs => json!({"selected":null,"tabs":[]}),
                    DriverCall::Input(..) => json!({"status":409}),
                    _ => json!(409),
                },
            }
        })
    }

    fn open_stream(&self) -> BoxFuture<'_, Result<ViewerStream, u16>> {
        Box::pin(async move {
            if let Some(driver) = self.person() {
                return driver.open_stream().await;
            }
            // Control is moving: the picture comes from whoever has it in a moment.
            if self.source.facts().holder != Holder::Ai {
                return Err(409);
            }
            let driver = self.source.watch().await.ok_or(409_u16)?;
            let before = {
                let mut drivers = self.drivers.lock().unwrap();
                if drivers.ended.is_some() {
                    return Err(404);
                }
                drivers.watch.replace(Watched {
                    driver: driver.clone(),
                    frames: None,
                })
            };
            if let Some(before) = before {
                before.driver.call(DriverCall::End).await;
            }
            let stream = driver.open_stream().await?;
            let mut drivers = self.drivers.lock().unwrap();
            if let Some(watched) = drivers
                .watch
                .as_mut()
                .filter(|now| Arc::ptr_eq(&now.driver, &driver))
            {
                watched.frames = Some(stream.frames.clone());
            }
            Ok(stream)
        })
    }

    fn stop_stream<'a>(&'a self, frames: &'a watch::Receiver<Option<Frame>>) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let (person, watched) = {
                let mut drivers = self.drivers.lock().unwrap();
                let watched = drivers.watch.take_if(|watched| {
                    watched
                        .frames
                        .as_ref()
                        .is_some_and(|own| own.same_channel(frames))
                });
                (drivers.person.clone(), watched)
            };
            if let Some(person) = person {
                person.stop_stream(frames).await;
            }
            // Nobody looks any more: nothing is taken from the browser.
            if let Some(watched) = watched {
                watched.driver.call(DriverCall::End).await;
            }
        })
    }

    fn wrote<'a>(
        &'a self,
        frames: &'a watch::Receiver<Option<Frame>>,
        count: u32,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let (person, watched) = {
                let drivers = self.drivers.lock().unwrap();
                (drivers.person.clone(), drivers.watch.clone())
            };
            for driver in [person, watched.map(|watched| watched.driver)]
                .into_iter()
                .flatten()
            {
                driver.wrote(frames, count).await;
            }
        })
    }
}
