//! Keeps the address that is served and the one that is wanted, and moves from one to the other.
//!
//! save → apply → trial → confirm. On trial the new address is live and the old one leads to it. The confirmation counts
//! only when it came in through the new configuration, which the Core sees by the revision nginx states on every request.
//! Without it, and when anything of the change fails, everything goes back: the nginx file, the Core's address, the Core.
use crate::{
    certificate::{Certificate, Source, Store},
    now_ms,
    render::{self, Files, Former},
    replace,
    system::{self, Port},
    Http, Machine, Settings,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs, io,
    io::{BufRead, BufReader, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{DirBuilderExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

const REQUEST: u64 = 512 * 1024;
const COMMAND: Duration = Duration::from_secs(60);
const CERTBOT: Duration = Duration::from_secs(300);
/// How long the Core and nginx get to answer at the new address.
const REACHABLE: Duration = Duration::from_secs(90);

/// Why nothing was done, for the administrator.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused(pub String);
impl<T: Into<String>> From<T> for Refused {
    fn from(text: T) -> Self {
        Refused(text.into())
    }
}
fn failed(error: io::Error) -> Refused {
    if error.kind() == io::ErrorKind::InvalidInput {
        Refused(error.to_string())
    } else {
        log("failed", json!(error.to_string()));
        Refused("The server could not do this. The system journal of reach-edge says why.".into())
    }
}
type Answer = Result<Value, Refused>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    /// The configuration is being put in place.
    Applying,
    /// It is live and waits for somebody to confirm it.
    Waiting,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Trial {
    phase: Phase,
    /// What is served again when nobody confirms.
    from: Settings,
    deadline: u64,
    actor: String,
}

/// Where a change stands, in one word. `verified` and `restored` rest on what the machine answered just now.
fn standing(kept: &Kept, working: bool) -> &'static str {
    match (&kept.trial, &kept.returning) {
        (Some(trial), _) if trial.phase == Phase::Applying => "applying",
        (Some(_), _) => "trial",
        (None, Some(returning)) if returning.problem.is_some() => "restore_failed",
        (None, Some(_)) => "restoring",
        _ if !working => "not_answering",
        _ if kept.desired != kept.active => "pending",
        _ => "verified",
    }
}

/// The reason given when somebody asked to go back.
pub const WENT_BACK: &str = "An administrator went back.";

/// The way back to the former address, until the machine was seen to serve it again.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Returning {
    /// What was given up, how it was counted, and why.
    gone: String,
    revision: u64,
    reason: String,
    since: u64,
    tries: u32,
    /// When it is tried again.
    next: u64,
    /// Why the last try did not get there.
    problem: Option<String>,
}

/// How the last change came out.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Last {
    revision: u64,
    /// `kept`, `restored`, or `restore_failed` while the former address does not answer.
    outcome: String,
    reason: String,
    origin: String,
    time: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Kept {
    /// Counts everything that changes here.
    revision: u64,
    active: Settings,
    active_revision: u64,
    desired: Settings,
    trial: Option<Trial>,
    #[serde(default)]
    returning: Option<Returning>,
    last: Option<Last>,
    former: Vec<Former>,
}

#[derive(Clone, Debug, Serialize)]
struct Job {
    kind: &'static str,
    /// `running`, `done` or `failed`.
    state: &'static str,
    message: String,
}

struct Inner {
    kept: Kept,
    job: Option<Job>,
    challenged: Vec<String>,
    /// The certificate nginx has read, so that one renewed in place is noticed.
    loaded: String,
    /// Somebody is on the way back right now.
    bringing: bool,
}

pub struct Edge {
    machine: Machine,
    inner: Mutex<Inner>,
    /// The nginx file and the reload that follows it, one after the other: what is written last is what counts last.
    serving: Mutex<()>,
    reachable: Duration,
}

fn log(event: &str, detail: Value) {
    // A journal that is away for a moment must not end what is being done.
    let line = json!({"event": event, "detail": detail});
    let _ = writeln!(io::stdout().lock(), "{line}");
}

impl Edge {
    pub fn open(machine: Machine) -> io::Result<Self> {
        for path in [&machine.state_dir, &machine.acme_webroot] {
            if !path.is_dir() {
                let mode = if *path == machine.state_dir {
                    0o700
                } else {
                    0o755
                };
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(mode)
                    .create(path)?;
            }
        }
        let file = machine.state_dir.join("settings.json");
        let kept = match fs::read(&file) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|_| io::Error::other(format!("{}: unreadable", file.display())))?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Self::first(&machine)?,
            Err(error) => return Err(error),
        };
        let edge = Self {
            machine,
            inner: Mutex::new(Inner {
                kept,
                job: None,
                challenged: vec![],
                loaded: String::new(),
                bringing: false,
            }),
            serving: Mutex::new(()),
            reachable: REACHABLE,
        };
        edge.save(&edge.lock().kept)?;
        Ok(edge)
    }

    fn first(machine: &Machine) -> io::Result<Kept> {
        let initial = &machine.initial;
        let store = Store {
            openssl: &machine.openssl,
            directory: machine.state_dir.join("certificates"),
        };
        let certificate = match (&initial.certificate_file, &initial.key_file) {
            (Some(chain), Some(key)) => store.adopt(
                if initial.certbot_name.is_some() {
                    Source::LetsEncrypt
                } else {
                    Source::Existing
                },
                chain,
                key,
                initial.certbot_name.as_deref(),
            )?,
            _ => store.make(std::slice::from_ref(&initial.host), 365)?,
        };
        let settings = Settings {
            host: initial.host.clone(),
            https_port: initial.https_port,
            http_port: initial.http_port,
            http: initial.http,
            trusted_proxies: vec![],
            public_port: initial.public_port,
            certificate: certificate.id,
        };
        if let Some(problem) = settings.problems().into_iter().next() {
            return Err(io::Error::other(format!("initial address: {problem}")));
        }
        Ok(Kept {
            revision: 1,
            active: settings.clone(),
            active_revision: 1,
            desired: settings,
            trial: None,
            returning: None,
            last: None,
            former: vec![],
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn store(&self) -> Store<'_> {
        Store {
            openssl: &self.machine.openssl,
            directory: self.machine.state_dir.join("certificates"),
        }
    }

    fn save(&self, kept: &Kept) -> io::Result<()> {
        replace(
            &self.machine.state_dir.join("settings.json"),
            &serde_json::to_vec_pretty(kept)?,
            0o600,
        )
    }

    /// Changes what is kept: in the file first and only then for everybody who asks, one change after the other. So the file never
    /// ends up with an older state than the one in force, and a change that could not be written did not happen.
    fn change(
        &self,
        change: impl FnOnce(&Inner, &mut Kept) -> Result<(), Refused>,
    ) -> Result<Kept, Refused> {
        let mut inner = self.lock();
        let mut kept = inner.kept.clone();
        change(&inner, &mut kept)?;
        self.save(&kept).map_err(failed)?;
        inner.kept = kept.clone();
        Ok(kept)
    }

    /// A step of a move that is under way; `None` when it is not this one's turn any more. It counts also when it cannot be
    /// written: the machine has to come to an address that answers, and a service that starts from the older file goes back.
    fn step(&self, step: impl FnOnce(&mut Kept) -> Option<()>) -> Option<Kept> {
        let mut inner = self.lock();
        let mut kept = inner.kept.clone();
        step(&mut kept)?;
        if let Err(error) = self.save(&kept) {
            log("state_not_written", json!(error.to_string()));
        }
        inner.kept = kept.clone();
        Some(kept)
    }

    // ---- what is served

    /// The nginx file for what is active now.
    fn configuration(&self, inner: &Inner) -> io::Result<(String, String)> {
        let kept = &inner.kept;
        let current = self.store().get(&kept.active.certificate)?;
        let mut former = kept.former.clone();
        if let Some(trial) = &kept.trial {
            former.insert(0, address(&trial.from));
        }
        let mut seen = vec![];
        let mut others = vec![];
        for former in &former {
            let key = (former.host.clone(), former.https_port);
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            // An address whose certificate is gone cannot say anything any more.
            if let Ok(certificate) = self.store().get(&former.certificate) {
                others.push((former, certificate));
            }
        }
        let text = render::nginx(&render::Site {
            settings: &kept.active,
            revision: kept.active_revision,
            files: files(&current),
            core: &self.machine.core,
            webroot: &self.machine.acme_webroot,
            former: others
                .iter()
                .map(|(former, certificate)| (*former, files(certificate)))
                .collect(),
            challenged: &inner.challenged,
        });
        Ok((text, current.fingerprint))
    }

    /// Puts the configuration in place. When nginx refuses it, the file is what it was and nginx did not hear of it.
    fn serve(&self) -> io::Result<()> {
        let _turn = self.serving.lock().unwrap_or_else(|e| e.into_inner());
        let (text, fingerprint) = {
            let inner = self.lock();
            self.configuration(&inner)?
        };
        let file = &self.machine.nginx_file;
        let before = fs::read(file).ok();
        replace(file, text.as_bytes(), 0o600)?;
        let checked = system::run(&mut system::words(&self.machine.nginx_test), COMMAND)?;
        if !checked.ok {
            match before {
                Some(bytes) => replace(file, &bytes, 0o600)?,
                None => fs::remove_file(file)?,
            }
            return Err(io::Error::other(format!(
                "nginx refused the configuration: {}",
                checked.text.trim()
            )));
        }
        let reloaded = system::run(&mut system::words(&self.machine.nginx_reload), COMMAND)?;
        if !reloaded.ok {
            return Err(io::Error::other(format!(
                "nginx did not reload: {}",
                reloaded.text.trim()
            )));
        }
        self.lock().loaded = fingerprint;
        Ok(())
    }

    /// Tells the Core its address. It takes it at a start.
    fn tell_core(&self, origin: &str) -> io::Result<()> {
        replace(
            &self.machine.origin_file,
            json!({ "origin": origin }).to_string().as_bytes(),
            0o644,
        )?;
        let done = system::run(&mut system::words(&self.machine.core_restart), REACHABLE)?;
        if !done.ok {
            return Err(io::Error::other(format!(
                "the Core did not restart: {}",
                done.text.trim()
            )));
        }
        Ok(())
    }

    /// Whether the address answers on this machine with this configuration, and the Core behind it.
    fn answers(&self, settings: &Settings, revision: u64) -> bool {
        self.serves(settings, revision) && self.page(settings, "/native-login/member/").0 == 200
    }

    /// Whether the web server that runs has read this configuration. What stands in its file does not say so.
    fn serves(&self, settings: &Settings, revision: u64) -> bool {
        let (status, body) = self.page(settings, "/__reach/edge");
        status == 200
            && serde_json::from_str::<Value>(&body).is_ok_and(|v| v["revision"] == revision)
    }

    fn page(&self, settings: &Settings, path: &str) -> (u16, String) {
        system::page(
            &self.machine.curl,
            &settings.host,
            settings.https_port,
            path,
        )
        .unwrap_or((0, String::new()))
    }

    fn wait_for(&self, settings: &Settings, revision: u64) -> bool {
        let until = now_ms() + self.reachable.as_millis() as u64;
        while !self.answers(settings, revision) {
            if now_ms() > until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        true
    }

    /// Makes what is on the machine what this service keeps. Called at the start.
    pub fn settle(&self) {
        if let Some(revision) = self.trial(|trial| trial.phase == Phase::Applying) {
            self.go_back(revision, "The change was interrupted.");
            return;
        }
        // The way back was not finished when this service ended.
        if self.lock().kept.returning.is_some() {
            self.bring_back();
            return;
        }
        let (origin, wanted) = {
            let inner = self.lock();
            (
                inner.kept.active.origin(),
                self.configuration(&inner).map(|(text, _)| text),
            )
        };
        let told = fs::read(&self.machine.origin_file)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .is_some_and(|value| value["origin"] == origin.as_str());
        if !told {
            let file = json!({ "origin": origin }).to_string();
            if let Err(error) = replace(&self.machine.origin_file, file.as_bytes(), 0o644) {
                log("origin_not_written", json!(error.to_string()));
            }
        }
        let there = fs::read_to_string(&self.machine.nginx_file).ok();
        match wanted {
            Ok(wanted) if there.as_ref() == Some(&wanted) && self.serves_active() => (),
            _ => match self.serve() {
                Ok(()) => log("configuration_written", json!(origin)),
                Err(error) => log("configuration_not_written", json!(error.to_string())),
            },
        }
    }

    fn serves_active(&self) -> bool {
        let (active, revision) = {
            let inner = self.lock();
            (inner.kept.active.clone(), inner.kept.active_revision)
        };
        self.serves(&active, revision)
    }

    // ---- moving to another address
    //
    // A trial is named by the revision it serves, which is never given twice. What was started for one trial (its putting in place,
    // its end, somebody's wish to go back) does nothing to another.

    /// The trial there is, by its revision, when it is one of these.
    fn trial(&self, wanted: impl FnOnce(&Trial) -> bool) -> Option<u64> {
        let inner = self.lock();
        inner.kept.trial.as_ref().filter(|trial| wanted(trial))?;
        Some(inner.kept.active_revision)
    }

    fn carry_out(&self, revision: u64) {
        // The answer to the administrator goes out before the way it takes changes.
        std::thread::sleep(Duration::from_millis(800));
        let (settings, moved) =
            {
                let inner = self.lock();
                let kept = &inner.kept;
                let Some(trial) = kept.trial.as_ref().filter(|trial| {
                    trial.phase == Phase::Applying && kept.active_revision == revision
                }) else {
                    return;
                };
                (
                    kept.active.clone(),
                    trial.from.origin() != kept.active.origin(),
                )
            };
        let done = (|| {
            self.serve()?;
            if moved {
                self.tell_core(&settings.origin())?;
            }
            if self.wait_for(&settings, revision) {
                Ok(())
            } else {
                Err(io::Error::other("the new address does not answer"))
            }
        })();
        if let Err(error) = done {
            log("change_failed", json!(error.to_string()));
            let why = if error.to_string().starts_with("nginx refused") {
                "The web server did not accept the configuration."
            } else {
                "Reach did not answer at the new address."
            };
            self.go_back(revision, why);
            return;
        }
        let waiting = self.step(|kept| {
            let trial = kept
                .trial
                .as_mut()
                .filter(|_| kept.active_revision == revision)?;
            trial.phase = Phase::Waiting;
            trial.deadline = now_ms() + self.machine.trial_seconds * 1000;
            Some(())
        });
        if waiting.is_some() {
            log("trial_started", json!(settings.origin()));
        }
    }

    /// Gives the trial of this revision up. What was served before is what counts from here on; that it is served again is said
    /// only when the machine was asked (`bring_back`).
    fn go_back(&self, trial: u64, reason: &str) {
        // Written before anything is done, so that a service that ends on the way goes on from here.
        let Some(kept) = self.step(|kept| {
            if kept.active_revision != trial {
                return None;
            }
            let trial = kept.trial.take()?;
            let gone = std::mem::replace(&mut kept.active, trial.from);
            let revision = kept.active_revision;
            kept.returning = Some(Returning {
                gone: gone.origin(),
                revision,
                reason: reason.into(),
                since: now_ms(),
                tries: 0,
                next: 0,
                problem: None,
            });
            kept.revision += 1;
            kept.active_revision = kept.revision;
            kept.desired = kept.active.clone();
            Some(())
        }) else {
            return;
        };
        log(
            "restoring",
            json!({"origin": kept.active.origin(), "reason": reason}),
        );
        self.bring_back();
    }

    /// One try to serve the former address again. It is over when the web server and the Core answer there.
    fn bring_back(&self) {
        let kept = {
            let mut inner = self.lock();
            if inner.bringing || inner.kept.returning.is_none() {
                return;
            }
            inner.bringing = true;
            inner.kept.clone()
        };
        let problem = self.former_again(&kept).err();
        let kept = self.step(|kept| {
            let returning = kept.returning.as_mut()?;
            let last = Last {
                revision: returning.revision,
                outcome: if problem.is_none() {
                    "restored"
                } else {
                    "restore_failed"
                }
                .into(),
                reason: returning.reason.clone(),
                origin: returning.gone.clone(),
                time: now_ms(),
            };
            returning.tries += 1;
            // Soon at first, and every five minutes in the end.
            returning.next = now_ms() + (5_000 << returning.tries.min(6)).min(300_000);
            returning.problem = problem.as_ref().map(ToString::to_string);
            if problem.is_none() {
                kept.returning = None;
            }
            kept.last = Some(last);
            Some(())
        });
        self.lock().bringing = false;
        let Some(kept) = kept else {
            return;
        };
        match problem {
            None => log("restored", json!({"origin": kept.active.origin()})),
            Some(error) => log("restore_failed", json!(error.to_string())),
        }
    }

    fn former_again(&self, kept: &Kept) -> io::Result<()> {
        // Each step is tried whatever became of the one before: the more of the old address is back, the better.
        let served = self.serve();
        let origin = kept.active.origin();
        let told = fs::read(&self.machine.origin_file)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .is_some_and(|value| value["origin"] == origin.as_str());
        // The Core is started again only when it was told another address, or does not answer.
        let core = if told && self.answers(&kept.active, kept.active_revision) {
            Ok(())
        } else {
            self.tell_core(&origin)
        };
        served?;
        core?;
        if self.wait_for(&kept.active, kept.active_revision) {
            Ok(())
        } else {
            Err(io::Error::other("the former address does not answer"))
        }
    }

    /// Looks every second whether a trial is over, and now and then after the certificate.
    pub fn watch(self: Arc<Self>) {
        std::thread::spawn(move || {
            let mut looked = now_ms();
            loop {
                std::thread::sleep(Duration::from_secs(1));
                let over =
                    self.trial(|trial| trial.phase == Phase::Waiting && trial.deadline <= now_ms());
                if let Some(revision) = over {
                    self.go_back(revision, "Nobody confirmed the new address in time.");
                }
                let again = self
                    .lock()
                    .kept
                    .returning
                    .as_ref()
                    .is_some_and(|returning| returning.tries > 0 && returning.next <= now_ms());
                if again {
                    self.bring_back();
                }
                if now_ms().saturating_sub(looked) > 3_600_000 {
                    looked = now_ms();
                    self.look_after_certificate();
                }
            }
        });
    }

    fn look_after_certificate(&self) {
        let (id, loaded, busy) = {
            let inner = self.lock();
            (
                inner.kept.active.certificate.clone(),
                inner.loaded.clone(),
                inner.kept.trial.is_some()
                    || inner.job.as_ref().is_some_and(|job| job.state == "running"),
            )
        };
        if busy {
            return;
        }
        let Ok(mut certificate) = self.store().get(&id) else {
            return;
        };
        let soon = certificate.expires < now_ms() / 1000 + 25 * 86_400;
        if let (true, Some(name), Some(certbot)) =
            (soon, &certificate.certbot_name, &self.machine.certbot)
        {
            let renewed = self.certbot(
                &certificate.names,
                std::process::Command::new(certbot)
                    .args(["renew", "--non-interactive", "--cert-name", name])
                    .args(&self.machine.certbot_args),
            );
            log(
                "certificate_renewal",
                json!(renewed.is_ok_and(|outcome| outcome.ok)),
            );
            if let Ok(fresh) = self.store().get(&id) {
                certificate = fresh;
            }
        }
        if !loaded.is_empty() && loaded != certificate.fingerprint {
            match self.serve() {
                Ok(()) => log("certificate_reloaded", json!(certificate.not_after)),
                Err(error) => log("certificate_not_reloaded", json!(error.to_string())),
            }
        }
    }

    // ---- what the Core asks

    pub fn answer(self: &Arc<Self>, op: &str, input: Value) -> Answer {
        match op {
            "state" => Ok(self.state()),
            "preview" => {
                let wanted = self.wanted(&input)?;
                Ok(self.preview(&wanted))
            }
            "save" => self.save_wanted(&input),
            "apply" => self.apply(&input),
            "confirm" => self.confirm(&input),
            "restore" => self.restore(),
            "forget_former" => self.forget_former(),
            "import" => {
                let text = |key: &str| input[key].as_str().unwrap_or_default();
                let taken = self
                    .store()
                    .import(text("chain"), text("key"))
                    .map_err(failed)?;
                Ok(json!({ "certificate": shown(&taken) }))
            }
            "make" => {
                let names: Vec<String> = serde_json::from_value(input["names"].clone())
                    .map_err(|_| Refused::from("Name the addresses of the certificate."))?;
                let days = input["days"].as_u64().unwrap_or(0).min(10_000) as u32;
                let made = self.store().make(&names, days).map_err(failed)?;
                Ok(json!({ "certificate": shown(&made) }))
            }
            "issue" => self.issue(&input),
            "renew" => self.renew(&input),
            _ => Err("Unknown request.".into()),
        }
    }

    fn state(&self) -> Value {
        let (kept, job) = {
            let inner = self.lock();
            (inner.kept.clone(), inner.job.clone())
        };
        let certificate = self.store().get(&kept.active.certificate).ok();
        let working = self.answers(&kept.active, kept.active_revision);
        let now = now_ms();
        json!({
            "revision": kept.revision.to_string(),
            "active": kept.active,
            "activeRevision": kept.active_revision.to_string(),
            "desired": kept.desired,
            "origin": kept.active.origin(),
            "desiredOrigin": kept.desired.origin(),
            "pendingApply": kept.trial.is_none() && kept.desired != kept.active,
            "trial": kept.trial.as_ref().map(|trial| json!({
                "phase": trial.phase,
                "revision": kept.active_revision.to_string(),
                "origin": kept.active.origin(),
                "previousOrigin": trial.from.origin(),
                "secondsLeft": if trial.phase == Phase::Waiting { trial.deadline.saturating_sub(now) / 1000 } else { 0 },
                "actor": trial.actor,
            })),
            "trialSeconds": self.machine.trial_seconds,
            "standing": standing(&kept, working),
            "returning": kept.returning,
            "last": kept.last,
            "former": kept.former.iter().map(|f| origin_of(&f.host, f.https_port)).collect::<Vec<_>>(),
            "certificate": certificate.as_ref().map(shown),
            "certificates": self.store().list().iter().map(shown).collect::<Vec<_>>(),
            "canIssue": self.machine.certbot.is_some(),
            "job": job,
            "working": working,
            "listeners": {
                "http": kept.active.http != Http::Off && system::port(kept.active.http_port) == Port::WebServer,
                "https": system::port(kept.active.https_port) == Port::WebServer,
            },
        })
    }

    fn wanted(&self, input: &Value) -> Result<Settings, Refused> {
        serde_json::from_value(input["settings"].clone())
            .map_err(|_| "These settings are not complete.".into())
    }

    /// What would happen, and what stands against it.
    fn preview(&self, wanted: &Settings) -> Value {
        let active = self.lock().kept.active.clone();
        let mut blockers = wanted.problems();
        let mut warnings = Vec::new();
        let core_port = self
            .machine
            .core
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok());
        if blockers.is_empty() {
            let mut ports = vec![("HTTPS", wanted.https_port)];
            if wanted.http != Http::Off {
                ports.push(("HTTP", wanted.http_port));
            }
            for (name, number) in ports {
                if Some(number) == core_port {
                    blockers.push(format!("Port {number} is the one Reach itself uses."));
                } else if system::port(number) == Port::Taken {
                    blockers.push(format!(
                        "Another program of this server uses port {number} ({name})."
                    ));
                }
            }
            match self.store().get(&wanted.certificate) {
                Err(_) => blockers.push("Choose a certificate for this address.".into()),
                Ok(certificate) => {
                    if certificate.expired() {
                        blockers.push("The chosen certificate has expired.".into());
                    } else if !certificate.covers(&wanted.host) {
                        blockers.push(format!(
                            "The chosen certificate is for {} and not for {}.",
                            certificate.names.join(", "),
                            wanted.host
                        ));
                    }
                    if !certificate.trusted {
                        warnings.push("Browsers do not trust this certificate by themselves, and ChatGPT and Claude refuse to connect to it over the internet.".to_owned());
                    }
                }
            }
            if wanted.host.parse::<std::net::Ipv4Addr>().is_err() {
                match system::resolves(&wanted.host) {
                    (false, _) => warnings.push(format!(
                        "{} is not known in the DNS yet. Nobody can open the address before it is.",
                        wanted.host
                    )),
                    (true, false) => warnings.push(format!(
                        "{} leads to an address that is not this server's own. That is right only behind a router or proxy.",
                        wanted.host
                    )),
                    _ => (),
                }
            }
        }
        let moved = wanted.origin() != active.origin();
        if moved {
            warnings.push(format!(
                "AI clients keep the address they were given. Each has to be connected again with {}/mcp.",
                wanted.origin()
            ));
            warnings.push(
                "Reach restarts: calls under way end, and desktops and sign-ins that are not saved are lost."
                    .into(),
            );
            if wanted.host != active.host {
                warnings.push(
                    "Everybody signs in again, because a browser keeps a sign-in for one address."
                        .into(),
                );
            }
        }
        json!({"allowed": blockers.is_empty(), "blockers": blockers, "warnings": warnings,
            "origin": wanted.origin(), "currentOrigin": active.origin(), "moves": moved,
            "trialSeconds": self.machine.trial_seconds})
    }

    fn free(inner: &Inner) -> Result<(), Refused> {
        if inner.kept.trial.is_some() {
            return Err("A change is on trial. Confirm it or go back first.".into());
        }
        if inner.kept.returning.is_some() {
            return Err(
                "Reach is still going back to the former address. Wait until it answers there."
                    .into(),
            );
        }
        if inner.job.as_ref().is_some_and(|job| job.state == "running") {
            return Err("A certificate is being issued. Wait until that is done.".into());
        }
        Ok(())
    }

    fn save_wanted(&self, input: &Value) -> Answer {
        let wanted = self.wanted(input)?;
        let looked = self.preview(&wanted);
        if looked["allowed"] != true {
            return Err(looked["blockers"][0]
                .as_str()
                .unwrap_or("This cannot be saved.")
                .into());
        }
        self.change(|inner, kept| {
            Self::free(inner)?;
            if input["expectedRevision"].as_str() != Some(kept.revision.to_string().as_str()) {
                return Err(
                    "Somebody changed these settings meanwhile. Look at them again.".into(),
                );
            }
            kept.revision += 1;
            kept.desired = wanted;
            Ok(())
        })?;
        Ok(self.state())
    }

    fn apply(self: &Arc<Self>, input: &Value) -> Answer {
        let desired = self.lock().kept.desired.clone();
        // The machine may have changed since it was saved.
        let looked = self.preview(&desired);
        if looked["allowed"] != true {
            return Err(looked["blockers"][0]
                .as_str()
                .unwrap_or("This cannot be applied.")
                .into());
        }
        // Written before anything moves: a power cut in the middle leads back.
        let kept = self.change(|inner, kept| {
            Self::free(inner)?;
            if input["expectedRevision"].as_str() != Some(kept.revision.to_string().as_str()) {
                return Err(
                    "Somebody changed these settings meanwhile. Look at them again.".into(),
                );
            }
            if kept.desired == kept.active {
                return Err("This is what is served already.".into());
            }
            kept.revision += 1;
            kept.trial = Some(Trial {
                phase: Phase::Applying,
                from: kept.active.clone(),
                deadline: 0,
                actor: input["actor"].as_str().unwrap_or("unknown").to_owned(),
            });
            kept.active = kept.desired.clone();
            kept.active_revision = kept.revision;
            Ok(())
        })?;
        let (edge, revision) = (self.clone(), kept.active_revision);
        std::thread::spawn(move || edge.carry_out(revision));
        Ok(
            json!({"applying": true, "revision": kept.revision.to_string(), "origin": kept.active.origin(),
            "moves": looked["moves"], "trialSeconds": self.machine.trial_seconds}),
        )
    }

    /// `through` is the revision the request came in by, as the Core saw it.
    fn confirm(&self, input: &Value) -> Answer {
        let kept = self.change(|_, kept| {
            let Some(trial) = kept.trial.clone() else {
                return Err("Nothing waits for a confirmation.".into());
            };
            if trial.phase != Phase::Waiting {
                return Err("The change is still being put in place.".into());
            }
            if input["through"].as_str() != Some(kept.active_revision.to_string().as_str()) {
                return Err(format!(
                    "Open {} and confirm it there. That shows the address works for you.",
                    kept.active.origin()
                )
                .into());
            }
            kept.trial = None;
            let before = address(&trial.from);
            let here = address(&kept.active);
            if (&before.host, before.https_port) != (&here.host, here.https_port) {
                kept.former.insert(0, before);
            }
            kept.former
                .retain(|f| (&f.host, f.https_port) != (&here.host, here.https_port));
            let mut seen = vec![];
            kept.former.retain(|f| {
                let key = (f.host.clone(), f.https_port);
                let new = !seen.contains(&key);
                seen.push(key);
                new
            });
            kept.former.truncate(4);
            kept.last = Some(Last {
                revision: kept.active_revision,
                outcome: "kept".into(),
                reason: String::new(),
                origin: kept.active.origin(),
                time: now_ms(),
            });
            kept.revision += 1;
            Ok(())
        })?;
        let used: Vec<&str> = std::iter::once(kept.active.certificate.as_str())
            .chain(kept.former.iter().map(|f| f.certificate.as_str()))
            .collect();
        self.store().tidy(&used);
        log("confirmed", json!(kept.active.origin()));
        Ok(self.state())
    }

    fn restore(self: &Arc<Self>) -> Answer {
        if self.trial(|_| true).is_none() {
            return Err("No change is on trial.".into());
        }
        let Some(revision) = self.trial(|trial| trial.phase == Phase::Waiting) else {
            return Err("The change is still being put in place.".into());
        };
        let edge = self.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(800));
            edge.go_back(revision, WENT_BACK);
        });
        Ok(json!({ "restoring": true }))
    }

    fn forget_former(&self) -> Answer {
        self.change(|inner, kept| {
            Self::free(inner)?;
            kept.former.clear();
            kept.revision += 1;
            Ok(())
        })?;
        self.serve().map_err(failed)?;
        Ok(self.state())
    }

    // ---- Let's Encrypt

    /// Runs certbot while this server answers for the names on port 80, the only one Let's Encrypt asks on. Where the redirect
    /// stands there already nothing changes; elsewhere a listener is there for as long as it takes.
    fn certbot(
        &self,
        names: &[String],
        command: &mut std::process::Command,
    ) -> io::Result<system::Outcome> {
        let missing: Vec<String> = {
            let inner = self.lock();
            names
                .iter()
                .filter(|name| !render::answers_for(&inner.kept.active, name))
                .cloned()
                .collect()
        };
        if missing.is_empty() {
            return system::run(command, CERTBOT);
        }
        if system::port(80) == Port::Taken {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Let's Encrypt asks on port 80, which another program of this server uses.",
            ));
        }
        self.lock().challenged = missing;
        let outcome = self.serve().and_then(|()| system::run(command, CERTBOT));
        self.lock().challenged.clear();
        let closed = self.serve();
        let outcome = outcome?;
        closed?;
        Ok(outcome)
    }

    fn issue(self: &Arc<Self>, input: &Value) -> Answer {
        let Some(certbot) = self.machine.certbot.clone() else {
            return Err("This server has no certbot, so it cannot ask Let's Encrypt.".into());
        };
        let host = input["host"].as_str().unwrap_or_default().to_owned();
        let email = input["email"].as_str().unwrap_or_default().to_owned();
        if !valid_public(&host) {
            return Err("Let's Encrypt issues certificates for public DNS names only.".into());
        }
        if !valid_email(&email) {
            return Err("Enter an e-mail address for notices about the certificate.".into());
        }
        if input["agreed"] != true {
            return Err("Let's Encrypt asks you to accept its terms first.".into());
        }
        if system::port(80) == Port::Taken {
            return Err(
                "Let's Encrypt asks on port 80, which another program of this server uses.".into(),
            );
        }
        {
            let mut inner = self.lock();
            Self::free(&inner)?;
            inner.job = Some(Job {
                kind: "issue",
                state: "running",
                message: format!("Asking Let's Encrypt for {host}"),
            });
        }
        let edge = self.clone();
        std::thread::spawn(move || {
            let name = format!("reach-{host}");
            let done = (|| {
                let outcome = edge.certbot(
                    std::slice::from_ref(&host),
                    std::process::Command::new(certbot)
                        .args(["certonly", "--webroot", "--webroot-path"])
                        .arg(&edge.machine.acme_webroot)
                        .args(["--non-interactive", "--agree-tos", "--keep-until-expiring"])
                        .args(["--email", &email, "--cert-name", &name, "--domain", &host])
                        .args(&edge.machine.certbot_args),
                )?;
                if !outcome.ok {
                    log("issue_failed", json!(outcome.text));
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("Let's Encrypt did not issue the certificate. {host} has to lead to this server, and port 80 has to be reachable from the internet."),
                    ));
                }
                let live = std::path::Path::new("/etc/letsencrypt/live").join(&name);
                edge.store().adopt(
                    Source::LetsEncrypt,
                    &live.join("fullchain.pem"),
                    &live.join("privkey.pem"),
                    Some(&name),
                )
            })();
            let job = match done {
                Ok(certificate) => Job {
                    kind: "issue",
                    state: "done",
                    message: format!("Issued for {} until {}", host, certificate.not_after),
                },
                Err(error) => Job {
                    kind: "issue",
                    state: "failed",
                    message: failed(error).0,
                },
            };
            log("issue", json!(job));
            edge.lock().job = Some(job);
        });
        Ok(json!({ "started": true }))
    }

    /// Renews the certificate in use now, where it is.
    fn renew(self: &Arc<Self>, input: &Value) -> Answer {
        let id = input["certificate"].as_str().unwrap_or_default().to_owned();
        let certificate = self.store().get(&id).map_err(failed)?;
        let (Some(name), Some(certbot)) = (
            certificate.certbot_name.clone(),
            self.machine.certbot.clone(),
        ) else {
            return Err(
                "This certificate is not renewed here. Import a new one or make one instead."
                    .into(),
            );
        };
        {
            let mut inner = self.lock();
            Self::free(&inner)?;
            inner.job = Some(Job {
                kind: "renew",
                state: "running",
                message: "Asking Let's Encrypt to renew the certificate".into(),
            });
        }
        let edge = self.clone();
        std::thread::spawn(move || {
            let outcome = edge.certbot(
                &certificate.names,
                std::process::Command::new(certbot)
                    .args(["renew", "--non-interactive", "--cert-name", &name])
                    .args(&edge.machine.certbot_args),
            );
            let renewed = edge.store().get(&id).ok();
            let job = match (outcome, renewed) {
                (Ok(outcome), Some(now)) if outcome.ok => {
                    let changed = now.fingerprint != certificate.fingerprint;
                    let served = if changed { edge.serve().is_ok() } else { true };
                    Job {
                        kind: "renew",
                        state: if served { "done" } else { "failed" },
                        message: if changed {
                            format!("Renewed until {}", now.not_after)
                        } else {
                            format!("Not due yet. The certificate lasts until {}", now.not_after)
                        },
                    }
                }
                (outcome, _) => {
                    log(
                        "renew_failed",
                        json!(outcome.map(|o| o.text).unwrap_or_default()),
                    );
                    Job {
                        kind: "renew",
                        state: "failed",
                        message: "Let's Encrypt did not renew the certificate.".into(),
                    }
                }
            };
            edge.lock().job = Some(job);
        });
        Ok(json!({ "started": true }))
    }

    // ---- the socket

    pub fn listen(self: Arc<Self>) -> io::Result<()> {
        let path = &self.machine.socket;
        let _ = fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        // Who may ask is decided by who asks, below.
        fs::set_permissions(path, fs::Permissions::from_mode(0o666))?;
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                continue;
            };
            let edge = self.clone();
            std::thread::spawn(move || {
                if let Err(error) = edge.serve_one(stream) {
                    log("request_failed", json!(error.to_string()));
                }
            });
        }
        Ok(())
    }

    fn serve_one(self: &Arc<Self>, mut stream: UnixStream) -> io::Result<()> {
        let uid = peer(&stream)?;
        if uid != 0 && uid != self.machine.core_uid {
            log("stranger_refused", json!(uid));
            return Ok(());
        }
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        let mut line = String::new();
        BufReader::new((&stream).take(REQUEST)).read_line(&mut line)?;
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(mut request) if request["op"].is_string() => {
                let op = request["op"].as_str().unwrap_or_default().to_owned();
                match self.answer(&op, request["input"].take()) {
                    Ok(value) => json!({ "ok": value }),
                    Err(Refused(text)) => json!({ "refused": text }),
                }
            }
            _ => json!({"refused": "Unknown request."}),
        };
        stream.write_all(reply.to_string().as_bytes())?;
        stream.write_all(b"\n")
    }
}

fn address(settings: &Settings) -> Former {
    Former {
        host: settings.host.clone(),
        https_port: settings.https_port,
        certificate: settings.certificate.clone(),
    }
}

fn origin_of(host: &str, port: u16) -> String {
    if port == 443 {
        format!("https://{host}")
    } else {
        format!("https://{host}:{port}")
    }
}

fn files(certificate: &Certificate) -> Files<'_> {
    Files {
        chain: &certificate.chain,
        key: &certificate.key,
    }
}

/// A certificate for the page: nothing of where its files are.
fn shown(certificate: &Certificate) -> Value {
    let days = (certificate.expires as i64 - (now_ms() / 1000) as i64).div_euclid(86_400);
    json!({"id": certificate.id, "source": certificate.source, "names": certificate.names,
        "issuer": certificate.issuer, "notBefore": certificate.not_before, "notAfter": certificate.not_after,
        "daysLeft": days, "expired": certificate.expired(), "trusted": certificate.trusted,
        "fingerprint": certificate.fingerprint, "renewable": certificate.certbot_name.is_some()})
}

fn valid_public(host: &str) -> bool {
    crate::valid_host(host) && host.parse::<std::net::Ipv4Addr>().is_err() && host.contains('.')
}

fn valid_email(text: &str) -> bool {
    text.len() <= 254
        && text.split_once('@').is_some_and(|(user, host)| {
            !user.is_empty()
                && !user.starts_with('-')
                && user
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._%+-".contains(&b))
                && valid_public(&host.to_ascii_lowercase())
        })
}

fn peer(stream: &UnixStream) -> io::Result<u32> {
    let mut who = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the descriptor is open for as long as `stream` is, and the buffer is as large as `size` says.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut who as *mut libc::ucred).cast(),
            &mut size,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(who.uid)
}

/// One question to a running service.
pub fn ask(
    socket: &std::path::Path,
    op: &str,
    input: Value,
    limit: Duration,
) -> io::Result<Answer> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(limit))?;
    stream.set_write_timeout(Some(limit))?;
    stream.write_all(json!({"op": op, "input": input}).to_string().as_bytes())?;
    stream.write_all(b"\n")?;
    let mut line = String::new();
    BufReader::new(stream.take(REQUEST)).read_line(&mut line)?;
    let mut reply: Value = serde_json::from_str(&line)?;
    if let Some(text) = reply["refused"].as_str() {
        return Ok(Err(text.into()));
    }
    Ok(Ok(reply["ok"].take()))
}

#[cfg(test)]
mod tests;
