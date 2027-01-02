//! How the service works while it runs, as an administrator decided: sessions and sign-ins of Remote Desktop, the times and
//! numbers of Work and browsers, and the room of files. One record in the state holds only what was decided here. What it does not
//! name comes from core.json, and then from the defaults of the release, and the page says which of the three it is.
//!
//! Everybody who needs a value asks for it when they need it (`Live::get`), so that a change holds from the next moment on. A
//! smaller number closes nothing that is open; it refuses the next one. A change is written together with its audit entries
//! and only then taken over; when it cannot be written, nothing has changed.
use crate::{
    config::{self, Config},
    desktop::{self, policy::*},
    file_limits::{Disk, FileLimits, Held},
    platform::{apart, parsed, unavailable, Answer, Server},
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
struct Desktops {
    /// What single desktops have of their own, by their id: a renamed one keeps it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    targets: BTreeMap<String, Values>,
    #[serde(flatten)]
    settings: Values,
}

/// What was decided, and nothing else.
#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Record {
    generation: u64,
    #[serde(default)]
    work: Values,
    #[serde(default)]
    desktop: Desktops,
    #[serde(default)]
    files: Values,
}

// ---- what there is to decide

#[derive(Clone, Copy, PartialEq, Eq)]
enum Unit {
    Switch,
    Count,
    Milliseconds,
    Seconds,
    Hours,
    Bytes,
}

impl Unit {
    fn name(self) -> &'static str {
        match self {
            Self::Switch => "switch",
            Self::Count => "count",
            Self::Milliseconds => "ms",
            Self::Seconds => "s",
            Self::Hours => "h",
            Self::Bytes => "bytes",
        }
    }

    fn told(self, value: &Value) -> String {
        let number = value.as_u64().unwrap_or(0);
        let time = |seconds: u64| {
            let (amount, name) = match seconds {
                s if s % 86_400 == 0 => (s / 86_400, "day"),
                s if s % 3_600 == 0 => (s / 3_600, "hour"),
                s if s % 60 == 0 => (s / 60, "minute"),
                s => (s, "second"),
            };
            format!("{amount} {name}{}", if amount == 1 { "" } else { "s" })
        };
        match self {
            Self::Switch => if value == true { "on" } else { "off" }.into(),
            Self::Count => number.to_string(),
            Self::Milliseconds => time(number / 1000),
            Self::Seconds => time(number),
            Self::Hours => time(number * 3600),
            Self::Bytes if number.is_multiple_of(GIB) => format!("{} GiB", number / GIB),
            Self::Bytes => format!("{} MiB", number / MIB),
        }
    }
}

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;
const MINUTE: u64 = 60_000;
const DAY: u64 = 1440 * MINUTE;

/// One setting: its name in the record, how the page calls it, its unit and its range.
struct Known(&'static str, &'static str, Unit, u64, u64);

const WORK: [Known; 7] = {
    use Unit::*;
    [
        Known("work_sessions", "Open Works per person", Count, 1, 64),
        Known(
            "member_sites",
            "Application browsers in one Work",
            Count,
            1,
            4,
        ),
        Known(
            "max_grants_per_member",
            "AI connections per person",
            Count,
            1,
            64,
        ),
        Known(
            "idle_ms",
            "A browser ends when unused for",
            Milliseconds,
            MINUTE,
            DAY,
        ),
        Known(
            "work_idle_ms",
            "A Work ends when unused for",
            Milliseconds,
            10 * MINUTE,
            30 * DAY,
        ),
        Known(
            "max_age_ms",
            "A saved sign-in to an application is used for",
            Milliseconds,
            15 * MINUTE,
            30 * DAY,
        ),
        Known(
            "native_uncertain_per_person",
            "Changes of unknown outcome a person may have open",
            Count,
            1,
            128,
        ),
    ]
};

const DESKTOP: [Known; 8] = {
    use Unit::*;
    [
        Known("enabled", "Remote Desktop", Switch, 0, 1),
        Known(
            "idle_ms",
            "A desktop ends when unused for",
            Milliseconds,
            MINUTE,
            DAY,
        ),
        Known(
            "lifetime_ms",
            "A desktop ends at the latest after",
            Milliseconds,
            MINUTE,
            DAY,
        ),
        Known(
            "max_submissions",
            "Windows sign-ins of one person",
            Count,
            1,
            200,
        ),
        Known("member_window_s", "Counted over", Seconds, 60, 86_400),
        Known(
            "max_failures",
            "Failed sign-ins of one Windows account",
            Count,
            1,
            20,
        ),
        Known(
            "window_s",
            "Failed sign-ins are counted over",
            Seconds,
            60,
            86_400,
        ),
        Known(
            "locked_hold_s",
            "Wait after Windows says that an account is locked",
            Seconds,
            60,
            86_400,
        ),
    ]
};
/// Of these a single desktop may have its own.
const OF_ONE: [&str; 5] = [
    "idle_ms",
    "lifetime_ms",
    "max_failures",
    "window_s",
    "locked_hold_s",
];

const FILES: [Known; 10] = {
    use Unit::*;
    [
        Known("file_bytes", "Largest file", Bytes, 16 * MIB, 2 * GIB),
        Known(
            "browser_bytes",
            "Files of one browser",
            Bytes,
            16 * MIB,
            16 * GIB,
        ),
        Known(
            "browser_files",
            "Number of files of one browser",
            Count,
            8,
            1000,
        ),
        Known(
            "member_bytes",
            "Working files of one person",
            Bytes,
            64 * MIB,
            64 * GIB,
        ),
        Known(
            "working_bytes",
            "Working files of everybody",
            Bytes,
            128 * MIB,
            512 * GIB,
        ),
        Known(
            "kept_files",
            "Number of kept files of one person",
            Count,
            1,
            1000,
        ),
        Known(
            "kept_bytes",
            "Kept files of one person",
            Bytes,
            64 * MIB,
            64 * GIB,
        ),
        Known(
            "vault_bytes",
            "Kept files of everybody",
            Bytes,
            128 * MIB,
            1024 * GIB,
        ),
        Known("kept_hours", "Files are kept for", Hours, 1, 720),
        Known("backups", "Number of backups on this server", Count, 1, 500),
    ]
};

fn known(section: &'static [Known], key: &str) -> &'static Known {
    section
        .iter()
        .find(|known| known.0 == key)
        .expect("a known setting")
}

/// A setting as it stands.
#[derive(Clone, PartialEq)]
struct Field {
    value: Value,
    /// `administrator`, `core.json` or `default`.
    source: &'static str,
}
type Section = BTreeMap<&'static str, Field>;

fn field(default: impl Into<Value>, configured: Option<u64>) -> Field {
    Field {
        value: configured.map_or_else(|| default.into(), Value::from),
        source: if configured.is_some() {
            "core.json"
        } else {
            "default"
        },
    }
}

/// What the page shows. `without` is what would hold if nobody had decided anything, for one desktop or for all.
fn shown(section: &'static [Known], fields: &Section, without: &Section) -> Value {
    section
        .iter()
        .filter_map(|Known(key, label, unit, least, most)| {
            let field = fields.get(key)?;
            Some(json!({"key": key, "label": label, "unit": unit.name(), "least": least, "most": most,
                "value": field.value, "without": without[key].value, "source": field.source}))
        })
        .collect()
}

fn refused(text: impl Into<String>) -> io::Error {
    config::invalid(text.into())
}

fn decide(section: &'static [Known], fields: &mut Section, values: &Values) -> io::Result<()> {
    for (key, value) in values {
        let Some(Known(key, label, unit, least, most)) = section
            .iter()
            .find(|known| known.0 == key && fields.contains_key(known.0))
        else {
            return Err(refused("There is a setting this version does not know."));
        };
        let fits = match unit {
            Unit::Switch => value.is_boolean(),
            _ => value
                .as_u64()
                .is_some_and(|n| (*least..=*most).contains(&n)),
        };
        if !fits {
            return Err(refused(format!(
                "{label}: choose {} to {}.",
                unit.told(&json!(least)),
                unit.told(&json!(most))
            )));
        }
        let field = fields.get_mut(key).unwrap();
        field.source = "administrator";
        field.value = value.clone();
    }
    Ok(())
}

fn number(fields: &Section, key: &str) -> u64 {
    fields[key].value.as_u64().unwrap_or_default()
}

// ---- what holds

/// What core.json and the release say, which does not change while the Core runs.
struct Base {
    work: Section,
    desktop: Section,
    files: Section,
    auth: config::AuthPolicyConfig,
}

impl Base {
    fn new(c: &Config) -> Self {
        let runtime = c.rdp.as_ref();
        let auth = runtime
            .and_then(|r| r.auth_policy.clone())
            .unwrap_or_default();
        let unless = |value: u64, default: u64| (value != default).then_some(value);
        let count = |n: Option<usize>| n.map(|n| n as u64);
        let (browser, work_idle, age) = (
            config::idle_ms(),
            config::work_idle_ms(),
            config::session_max_age_ms(),
        );
        let work = BTreeMap::from([
            ("idle_ms", field(browser, unless(c.idle_ms, browser))),
            (
                "work_idle_ms",
                field(work_idle, unless(c.work_idle_ms, work_idle)),
            ),
            (
                "max_age_ms",
                field(age, unless(c.session_state.max_age_ms, age)),
            ),
            ("work_sessions", field(12, count(c.work_sessions))),
            ("member_sites", field(3, count(c.member_sites))),
            (
                "max_grants_per_member",
                field(
                    config::DEFAULT_GRANTS_PER_MEMBER,
                    count(c.max_grants_per_member),
                ),
            ),
            (
                "native_uncertain_per_person",
                field(16, count(c.native_uncertain_per_person)),
            ),
        ]);
        let desktop = BTreeMap::from([
            ("enabled", field(true, None)),
            (
                "idle_ms",
                field(desktop::IDLE, runtime.and_then(|r| r.idle_ms)),
            ),
            (
                "lifetime_ms",
                field(desktop::LIFETIME, runtime.and_then(|r| r.lifetime_ms)),
            ),
            (
                "max_failures",
                field(DEFAULT_FAILURES, auth.account.max_failures.map(Into::into)),
            ),
            ("window_s", field(DEFAULT_WINDOW_S, auth.account.window_s)),
            (
                "locked_hold_s",
                field(DEFAULT_HOLD_S, auth.account.locked_hold_s),
            ),
            (
                "max_submissions",
                field(
                    DEFAULT_MEMBER_SUBMISSIONS,
                    auth.member.max_submissions.map(Into::into),
                ),
            ),
            (
                "member_window_s",
                field(DEFAULT_MEMBER_WINDOW_S, auth.member.window_s),
            ),
        ]);
        let standard = json!(FileLimits::default());
        let files = FILES
            .iter()
            .map(|known| (known.0, field(standard[known.0].clone(), None)))
            .collect();
        Self {
            work,
            desktop,
            files,
            auth,
        }
    }

    fn resolve(&self, record: Record) -> io::Result<Effective> {
        let (mut work, mut desktop, mut files) =
            (self.work.clone(), self.desktop.clone(), self.files.clone());
        decide(&WORK, &mut work, &record.work)?;
        decide(&DESKTOP, &mut desktop, &record.desktop.settings)?;
        decide(&FILES, &mut files, &record.files)?;
        let mut policies = Policies::from_config(Some(&self.auth), None)?;
        policies.member_submissions = number(&desktop, "max_submissions") as u32;
        policies.member_window_ms = number(&desktop, "member_window_s") * 1000;
        let mut result = Effective {
            record,
            work,
            desktop,
            files,
            policies,
            auth: self.auth.clone(),
            targets: BTreeMap::new(),
        };
        times(&result.desktop)?;
        result.files().agree().map_err(refused)?;
        for (id, values) in &result.record.desktop.targets {
            if id.is_empty() || id.len() > 256 {
                return Err(refused("There is a desktop this server does not know."));
            }
            let mut fields = result.of_one("");
            decide(&DESKTOP, &mut fields, values)?;
            times(&fields)?;
            result.targets.insert(id.clone(), fields);
        }
        result.policies.include(account(&result.desktop));
        for fields in result.targets.values() {
            result.policies.include(account(fields));
        }
        Ok(result)
    }
}

fn times(fields: &Section) -> io::Result<(u64, u64)> {
    let (idle, lifetime) = (number(fields, "idle_ms"), number(fields, "lifetime_ms"));
    if idle > lifetime {
        return Err(refused(
            "The time a desktop may be unused cannot be longer than the time it lasts.",
        ));
    }
    Ok((idle, lifetime))
}

fn account(fields: &Section) -> AccountLimit {
    AccountLimit {
        failures: number(fields, "max_failures") as u32,
        window_ms: number(fields, "window_s") * 1000,
        hold_ms: number(fields, "locked_hold_s") * 1000,
    }
}

/// Everything that holds at one moment.
pub(crate) struct Effective {
    record: Record,
    work: Section,
    desktop: Section,
    files: Section,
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

    /// How long a desktop may go unused and how long it may last.
    pub fn times(&self, id: &str) -> (u64, u64) {
        let fields = self.targets.get(id).unwrap_or(&self.desktop);
        (number(fields, "idle_ms"), number(fields, "lifetime_ms"))
    }

    pub fn files(&self) -> FileLimits {
        let values: serde_json::Map<_, _> = self
            .files
            .iter()
            .map(|(key, field)| ((*key).to_owned(), field.value.clone()))
            .collect();
        serde_json::from_value(values.into()).expect("the settings are the limits of files")
    }

    /// What one desktop would have without decisions of its own. core.json names desktops by their alias.
    fn of_one(&self, alias: &str) -> Section {
        let mut fields = self.desktop.clone();
        fields.retain(|key, _| OF_ONE.contains(key));
        let alias = alias.trim().to_lowercase();
        if let Some((_, own)) = self
            .auth
            .targets
            .iter()
            .find(|(name, _)| name.trim().to_lowercase() == alias)
        {
            for (key, value) in [
                ("max_failures", own.max_failures.map(u64::from)),
                ("window_s", own.window_s),
                ("locked_hold_s", own.locked_hold_s),
            ] {
                let field = fields.get_mut(key).unwrap();
                if let Some(value) = value.filter(|_| field.source != "administrator") {
                    (field.value, field.source) = (json!(value), "core.json");
                }
            }
        }
        fields
    }

    fn fields(&self, id: &str, alias: &str) -> Section {
        let mut fields = self.of_one(alias);
        if let Some(values) = self.record.desktop.targets.get(id) {
            decide(&DESKTOP, &mut fields, values).expect("it was checked when it was read");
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

fn stored(txn: &Txn) -> io::Result<Record> {
    Ok(txn
        .get(journal::NAMESPACE, KEY)?
        .map(serde_json::from_slice)
        .transpose()?
        .unwrap_or_default())
}

/// Whether the settings in a state can be used, and what they say about sign-ins to desktops.
pub(crate) fn verify(c: &Config, txn: &Txn) -> io::Result<Policies> {
    Ok(Base::new(c).resolve(stored(txn)?)?.policies)
}

pub(crate) struct Live {
    base: Base,
    current: RwLock<Now>,
    writing: tokio::sync::Mutex<()>,
}

#[derive(Clone)]
struct Now {
    settings: Arc<Effective>,
    /// What was decided is there and cannot be read.
    unreadable: bool,
}

impl Live {
    /// A record that cannot be read may have turned Remote Desktop off or made its rules stricter. Until an administrator decides
    /// again, Remote Desktop is off; everything else goes on with the defaults.
    pub fn open(c: &Config, store: &StateStore) -> io::Result<Arc<Self>> {
        let base = Base::new(c);
        let read = stored(&*store.begin_read()?).and_then(|record| base.resolve(record));
        let unreadable = read.is_err();
        let settings = read.or_else(|_| {
            let mut careful = Record::default();
            careful
                .desktop
                .settings
                .insert("enabled".into(), json!(false));
            base.resolve(careful)
        })?;
        Ok(Arc::new(Self {
            base,
            current: RwLock::new(Now {
                settings: Arc::new(settings),
                unreadable,
            }),
            writing: Default::default(),
        }))
    }

    pub fn get(&self) -> Arc<Effective> {
        self.current.read().unwrap().settings.clone()
    }

    pub fn unreadable(&self) -> bool {
        self.current.read().unwrap().unreadable
    }

    /// Settings of a test that needs no server.
    #[cfg(test)]
    pub fn installed(rdp: Value) -> Arc<Self> {
        let config = json!({"rdp": rdp, "listen": "127.0.0.1:0", "origin": "https://reach.test", "state_dir": "/s", "state_key_file": "/k",
            "members_file": "/m", "node": "/n", "worker_script": "/w", "openssl": "/o"});
        let base = Base::new(&serde_json::from_value(config).unwrap());
        let settings = Arc::new(base.resolve(Record::default()).unwrap());
        Arc::new(Self {
            base,
            current: RwLock::new(Now {
                settings,
                unreadable: false,
            }),
            writing: Default::default(),
        })
    }

    #[cfg(test)]
    pub fn decide(&self, policy: Value) {
        let settings = self
            .base
            .resolve(serde_json::from_value(policy).unwrap())
            .unwrap();
        self.current.write().unwrap().settings = Arc::new(settings);
    }

    pub fn validate(&self, txn: &Txn) -> io::Result<()> {
        self.base.resolve(stored(txn)?).map(drop)
    }
}

// ---- the page

pub(crate) fn read(server: &Server) -> Value {
    let live = &server.workers.settings.operating;
    let now = live.get();
    let rows = server
        .desktops
        .as_ref()
        .map_or_else(Vec::new, |manager| manager.rows());
    let installed = live
        .base
        .resolve(Record::default())
        .expect("checked at the start");
    let targets: Vec<_> = rows
        .iter()
        .map(|row| json!({"id": row.id, "alias": row.alias, "settings": shown(&DESKTOP, &now.fields(&row.id, &row.alias), &installed.of_one(&row.alias))}))
        .collect();
    let holds = server.desktops.as_ref().map_or_else(Vec::new, |manager| {
        manager
            .ledger
            .lock()
            .unwrap()
            .holds(&rows, &now, (manager.wall)())
    });
    // Until when nobody is signed in to a desktop, because the record of failed sign-ins was lost.
    let unknown_until = server.desktops.as_ref().and_then(|manager| {
        let until = manager.ledger.lock().unwrap().unknown_until();
        (until > (manager.wall)()).then_some(until)
    });
    let mut record = now.record.clone();
    record
        .desktop
        .targets
        .retain(|id, _| rows.iter().any(|row| row.id == *id));
    json!({"generation": record.generation, "policy": record, "unreadable": live.unreadable(),
        "work": shown(&WORK, &now.work, &live.base.work),
        "desktop": shown(&DESKTOP, &now.desktop, &live.base.desktop), "files": shown(&FILES, &now.files, &live.base.files),
        "targets": targets, "holds": holds, "available": server.desktops.is_some(), "unknown_until": unknown_until,
        "open_desktops": server.desktops.as_ref().map_or(0, |manager| manager.live_count())})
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
        "Somebody changed the settings meanwhile. Look at your changes again.",
    )
}

fn unwritten(_: io::Error) -> Refused {
    unavailable("The settings could not be written. Nothing was changed.")
}

/// Every risk there is at this moment has to have been accepted, and none that is not there any more.
fn accepted(risks: &[Value], given: &[String]) -> Result<(), Refused> {
    let mut wanted: Vec<_> = risks
        .iter()
        .filter_map(|risk| risk["id"].as_str())
        .collect();
    let mut given: Vec<_> = given.iter().map(String::as_str).collect();
    wanted.sort_unstable();
    given.sort_unstable();
    if wanted == given {
        return Ok(());
    }
    let mut refused = Refused::new(
        StatusCode::CONFLICT,
        "RISK",
        "Read what this change means and confirm each point.",
    );
    refused.risks = risks.to_vec();
    Err(refused)
}

fn note(txn: &mut Txn, actor: &str, action: &str, target: &str, summary: String) -> io::Result<()> {
    journal::append(
        txn,
        crate::now(),
        Entry {
            actor,
            action,
            kind: "operating",
            target,
            team: None,
            success: true,
            summary,
        },
    )
    .map(drop)
}

#[derive(Default)]
struct Review {
    changes: Vec<Value>,
    risks: Vec<Value>,
}

impl Review {
    fn risk(&mut self, id: String, text: &str, scope: &str) {
        self.risks
            .push(json!({"id": id, "text": text, "scope": scope}));
    }

    /// `id` tells two desktops of the same name apart, which `place` does not.
    fn compare(
        &mut self,
        section: &'static [Known],
        (id, place): (&str, &str),
        old: &Section,
        new: &Section,
    ) {
        for (key, after) in new {
            let before = &old[key];
            if before.value == after.value && before.source == after.source {
                continue;
            }
            let Known(_, label, unit, ..) = known(section, key);
            self.changes.push(
                json!({"place": place, "name": label, "before": unit.told(&before.value),
                "after": unit.told(&after.value), "default": after.source != "administrator"}),
            );
            let (up, down) = (
                after.value.as_u64() > before.value.as_u64(),
                after.value.as_u64() < before.value.as_u64(),
            );
            let locks = "Windows or Active Directory may lock the account, also for people who use it outside Reach.";
            let text = match *key {
                "max_failures" if up => locks,
                "window_s" | "locked_hold_s" if down => locks,
                "max_submissions" if up => "A person can try more passwords.",
                "member_window_s" if down => "A person can try more passwords in the same time.",
                "max_age_ms" if up => "A saved sign-in can be used for longer, also after the person changed the password in the application.",
                "lifetime_ms" if up => "A signed-in Windows desktop stays open for longer.",
                "idle_ms" if up && place != "Work and browsers" => "A signed-in Windows desktop that nobody uses stays open for longer.",
                _ => continue,
            };
            let scope = match *key {
                "max_failures" | "window_s" | "locked_hold_s" => {
                    format!("{place}, everybody who uses the same Windows account")
                }
                "max_submissions" | "member_window_s" => "Every person, all desktops".to_owned(),
                _ => place.to_owned(),
            };
            self.risk(format!("{id}/{key}/{}", after.value), text, &scope);
        }
    }

    fn single_desktops(&mut self, rows: &[Arc<desktop::Row>], old: &Effective, next: &Effective) {
        for row in rows {
            let own = |settings: &Effective, key: &str| {
                let targets = &settings.record.desktop.targets;
                targets
                    .get(&row.id)
                    .is_some_and(|own| own.contains_key(key))
            };
            let before = old.fields(&row.id, &row.alias);
            let mut after = next.fields(&row.id, &row.alias);
            // A desktop can have a number of its own from core.json, which a decision for all of them takes the place of. What changes for
            // it as for all is said once, and everything else here.
            after.retain(|key, field| {
                let as_all = before[key].value == old.desktop[key].value
                    && field.value == next.desktop[key].value;
                own(old, key) != own(next, key) || field.value != before[key].value && !as_all
            });
            self.compare(&DESKTOP, (&row.id, &row.alias), &before, &after);
        }
    }

    fn journal(&self, txn: &mut Txn, actor: &str) -> io::Result<()> {
        for change in &self.changes {
            let word = |key: &str| change[key].as_str().unwrap_or_default();
            let place = word("place");
            let back = if change["default"] == true {
                " (as installed)"
            } else {
                ""
            };
            note(
                txn,
                actor,
                "operating_changed",
                place,
                format!(
                    "{}: {} instead of {}{back}",
                    word("name"),
                    word("after"),
                    word("before")
                ),
            )?;
        }
        for risk in &self.risks {
            let word = |key: &str| risk[key].as_str().unwrap_or_default();
            note(
                txn,
                actor,
                "operating_risk_accepted",
                word("scope"),
                word("text").to_owned(),
            )?;
        }
        Ok(())
    }
}

pub(crate) async fn change(server: &Server, asker: &Asker, action: &str, value: Value) -> Answer {
    let input: Input = parsed(value)?;
    let live = &server.workers.settings.operating;
    let _one_at_a_time = live.writing.lock().await;
    let old = live.get();
    let generation = if live.unreadable() {
        0
    } else {
        old.record.generation
    };
    if generation != input.expected {
        return Err(stale());
    }
    match action {
        "preview" | "release" if input.hold.is_some() && input.policy.is_none() => {
            return release(server, &asker.id, &old, input, action == "preview");
        }
        "preview" | "save" if input.hold.is_none() => (),
        _ => return Err(Refused::invalid("Invalid request.")),
    }
    let mut record = input
        .policy
        .ok_or_else(|| Refused::invalid("Invalid request."))?;
    if record.generation != input.expected {
        return Err(stale());
    }
    record.generation = input.expected.checked_add(1).ok_or_else(stale)?;
    let rows = server
        .desktops
        .as_ref()
        .map_or_else(Vec::new, |manager| manager.rows());
    if record
        .desktop
        .targets
        .keys()
        .any(|id| !rows.iter().any(|row| row.id == *id))
    {
        return Err(Refused::invalid(
            "A desktop of these settings is not registered any more.",
        ));
    }
    record.desktop.targets.retain(|_, own| !own.is_empty());
    let next = Arc::new(
        live.base
            .resolve(record)
            .map_err(|why| Refused::invalid(why.to_string()))?,
    );
    let mut review = Review::default();
    review.compare(&WORK, ("work", "Work and browsers"), &old.work, &next.work);
    review.compare(
        &DESKTOP,
        ("desktop", "All desktops"),
        &old.desktop,
        &next.desktop,
    );
    review.compare(
        &FILES,
        ("files", "Files and backups"),
        &old.files,
        &next.files,
    );
    review.single_desktops(&rows, &old, &next);
    let files = next.files();
    if files != old.files() {
        room(server, old.files(), files, &mut review).await?;
    }
    let save = action == "save";
    let store = server.store.clone();
    // How many desktops the change ends is counted and the change taken over in one step, so that none opens in between.
    let mut finish = |ends: usize| -> Answer {
        if ends > 0 {
            let text = if ends == 1 {
                "1 open desktop ends now.".into()
            } else {
                format!("{ends} open desktops end now.")
            };
            review.risk(format!("ends/{ends}"), &text, "The people who work there");
        }
        if save {
            accepted(&review.risks, &input.accepted)?;
            if review.changes.is_empty() && !live.unreadable() {
                return Err(Refused::invalid("Nothing was changed."));
            }
            let mut txn = store.begin().map_err(unwritten)?;
            match stored(&txn) {
                Ok(held) if held != old.record && !live.unreadable() => return Err(stale()),
                Err(why) if !live.unreadable() => return Err(unwritten(why)),
                _ => (),
            }
            let bytes = serde_json::to_vec(&next.record).map_err(|why| unwritten(why.into()))?;
            txn.put(journal::NAMESPACE, KEY, bytes).map_err(unwritten)?;
            review.journal(&mut txn, &asker.id).map_err(unwritten)?;
            txn.commit().map_err(unwritten)?;
            *live.current.write().unwrap() = Now {
                settings: next.clone(),
                unreadable: false,
            };
        }
        Ok(
            json!({"generation": next.record.generation, "changes": review.changes, "risks": review.risks}),
        )
    };
    let answer = match &server.desktops {
        Some(manager) => manager.review(&next, finish),
        None => finish(0),
    }?;
    if save {
        server.workers.evidence().limits.apply(files);
        if let Some(manager) = &server.desktops {
            manager.tick().await;
        }
    }
    Ok(answer)
}

/// Whether the disk has room for what the files may take, and what an administrator should know about that.
async fn room(
    server: &Server,
    old: FileLimits,
    files: FileLimits,
    review: &mut Review,
) -> Result<(), Refused> {
    // Only who asks for more room is asked whether there is any: a disk that is short of it must not stand against a smaller limit.
    if files.working_bytes > old.working_bytes || files.vault_bytes > old.vault_bytes {
        let place = server.state_dir.clone();
        let (free, total) = apart(move || crate::platform::free(&place))
            .await?
            .ok_or_else(|| unavailable("The free space of the server cannot be read."))?;
        let held = Held {
            working: server.workers.artifact_usage().held_bytes(),
            kept: server.workers.evidence().usage().sealed_bytes(),
        };
        let tight = files
            .check(Disk { free, total }, held)
            .map_err(Refused::invalid)?;
        if !tight.is_empty() {
            review.risk(
                format!("disk/{}/{}", files.working_bytes, files.vault_bytes),
                "Files could take more than 70 % of the free space of this server.",
                "The whole server",
            );
        }
    }
    let backups = server.backup_count();
    if backups > files.backups {
        review.risk(
            format!("backups/{}", files.backups),
            &format!("{backups} backups are there. None is deleted, and no new one can be made until some are."),
            "The whole server",
        );
    }
    Ok(())
}

/// Lets one Windows account try again before its time. Nothing else of the record changes, and no account is named: Reach does not
/// know the name.
fn release(server: &Server, actor: &str, now: &Effective, input: Input, preview: bool) -> Answer {
    let manager = server.desktops.as_ref().ok_or_else(stale)?;
    let id = input.hold.as_deref().unwrap_or_default();
    let mut ledger = manager.ledger.lock().unwrap();
    let holds = ledger.holds(&manager.rows(), now, (manager.wall)());
    let hold = holds
        .iter()
        .find(|hold| hold["id"] == id && hold["pending"] == false)
        .ok_or_else(|| Refused::conflict("This account may try again already."))?;
    let alias = hold["alias"].as_str().unwrap_or_default().to_owned();
    let mut review = Review::default();
    review.risk(
        format!("release/{id}"),
        "If the password is still wrong, Windows or Active Directory may lock the account.",
        &format!("{alias}, everybody who uses the same Windows account"),
    );
    if !preview {
        accepted(&review.risks, &input.accepted)?;
        let mut next = ledger.clone();
        let mut txn = server.store.begin().map_err(unwritten)?;
        next.release(&mut txn, id).map_err(unwritten)?;
        let why = hold["why"].as_str().unwrap_or_default();
        note(
            &mut txn,
            actor,
            "desktop_hold_released",
            &alias,
            format!("The account may try again. It waited because of: {why}"),
        )
        .map_err(unwritten)?;
        txn.commit().map_err(unwritten)?;
        *ledger = next;
    }
    Ok(json!({"changes": [], "risks": review.risks}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::central::portal_fixture;

    fn admin() -> Asker {
        Asker {
            id: "admin".into(),
            edge: None,
        }
    }

    fn setting<'a>(section: &'a Value, key: &str) -> &'a Value {
        section
            .as_array()
            .unwrap()
            .iter()
            .find(|field| field["key"] == key)
            .unwrap()
    }

    #[tokio::test]
    async fn only_the_reviewed_risks_apply_and_the_same_sparse_settings_return_after_restart() {
        let root = tempfile::tempdir().unwrap();
        {
            let app = portal_fixture(root.path());
            let server = &app.platform;
            let before = read(server);
            let mut policy = before["policy"].clone();
            let id = before["targets"][0]["id"].as_str().unwrap();
            policy["work"]["work_sessions"] = json!(2);
            policy["files"]["kept_hours"] = json!(48);
            policy["desktop"]["targets"][id] = json!({"max_failures": 4, "idle_ms": 60000});
            let mut input = json!({"expected": 0, "policy": policy});
            let preview = change(server, &admin(), "preview", input.clone())
                .await
                .unwrap();
            assert_eq!(preview["risks"].as_array().unwrap().len(), 1, "{preview}");
            assert_eq!(preview["changes"].as_array().unwrap().len(), 4, "{preview}");
            let refused = change(server, &admin(), "save", input.clone())
                .await
                .unwrap_err();
            assert_eq!((refused.code, refused.risks.len()), ("RISK", 1));
            assert_eq!(read(server), before, "a refused change changes nothing");
            input["accepted"] = json!([preview["risks"][0]["id"]]);
            change(server, &admin(), "save", input.clone())
                .await
                .unwrap();
            assert_eq!(server.workers.settings.works.limit(), 2);
            assert_eq!(server.workers.evidence().limits.get().kept_hours, 48);
            assert_eq!(
                change(server, &admin(), "save", input)
                    .await
                    .unwrap_err()
                    .code,
                "STALE"
            );
            let after = read(server);
            assert_eq!(
                setting(&after["targets"][0]["settings"], "max_failures")["source"],
                "administrator"
            );
            let told: Vec<_> = journal::events(&server.store)
                .unwrap()
                .into_iter()
                .map(|e| (e.action, e.summary))
                .collect();
            assert!(
                told.contains(&(
                    "operating_changed".into(),
                    "Open Works per person: 2 instead of 12".into()
                )),
                "{told:?}"
            );
            assert_eq!(
                told.iter()
                    .filter(|(action, _)| action == "operating_risk_accepted")
                    .count(),
                1
            );
        }
        let app = portal_fixture(root.path());
        let state = read(&app.platform);
        assert_eq!(state["generation"], 1);
        assert_eq!(state["policy"]["work"], json!({"work_sessions": 2}));
        assert_eq!(app.platform.workers.settings.works.limit(), 2);
        assert_eq!(app.platform.workers.evidence().limits.get().kept_hours, 48);
    }

    #[tokio::test]
    async fn what_does_not_fit_is_refused_with_the_range_and_changes_nothing() {
        let root = tempfile::tempdir().unwrap();
        let app = portal_fixture(root.path());
        let before = read(&app.platform);
        for (section, key, value, says) in [
            ("work", "member_sites", json!(5), "1 to 4"),
            ("work", "work_idle_ms", json!(1000), "10 minutes to 30 days"),
            ("desktop", "idle_ms", json!(7_200_000), "cannot be longer"),
            ("desktop", "enabled", json!("yes"), "Remote Desktop"),
            ("files", "kept_bytes", json!(3 * GIB), "half"),
            ("files", "vault_bytes", json!(1024 * GIB), "disk space"),
            ("work", "nothing", json!(1), "does not know"),
        ] {
            let mut policy = before["policy"].clone();
            policy[section][key] = value;
            let refused = change(
                &app.platform,
                &admin(),
                "save",
                json!({"expected": 0, "policy": policy}),
            )
            .await
            .unwrap_err();
            assert!(refused.message.contains(says), "{key}: {}", refused.message);
        }
        assert_eq!(read(&app.platform), before);
    }

    #[test]
    fn a_decision_for_all_desktops_tells_what_it_weakens_on_one_of_them() {
        let root = tempfile::tempdir().unwrap();
        let rows = portal_fixture(root.path())
            .platform
            .desktops
            .as_ref()
            .unwrap()
            .rows();
        let strict = json!({"max_failures": 1});
        let live = Live::installed(
            json!({"worker": "/w", "worker_sha256": "b", "directory": "/d", "capacity": 2,
            "member_capacity": 1, "auth_policy": {"targets": {rows[0].alias.clone(): strict}}}),
        );
        let old = live.get();
        assert_eq!(old.account(&rows[0].id, &rows[0].alias).failures, 1);
        // For all of them this is the number there was. For this one it is one more.
        live.decide(json!({"generation": 1, "desktop": {"max_failures": 2, "idle_ms": 60000}}));
        let next = live.get();
        assert_eq!(next.account(&rows[0].id, &rows[0].alias).failures, 2);
        let mut review = Review::default();
        review.single_desktops(&rows, &old, &next);
        assert_eq!(review.changes.len(), 1, "{:?}", review.changes);
        assert_eq!(
            (&review.changes[0]["before"], &review.changes[0]["after"]),
            (&json!("1"), &json!("2"))
        );
        assert_eq!(review.risks.len(), 1);
        let scope = review.risks[0]["scope"].as_str().unwrap();
        assert!(scope.contains(&rows[0].alias), "{scope}");
        // Two of the same name, each for other people, are two decisions to agree to.
        let mut namesake = (*rows[0]).clone();
        namesake.id = "another".into();
        let namesakes = [rows[0].clone(), Arc::new(namesake)];
        let mut review = Review::default();
        review.single_desktops(&namesakes, &old, &next);
        assert_eq!(review.risks.len(), 2);
        assert_ne!(review.risks[0]["id"], review.risks[1]["id"]);
    }

    #[tokio::test]
    async fn one_account_may_try_again_and_the_others_go_on_waiting() {
        use crate::desktop::policy::{account_key, Policies, Verdict};
        let root = tempfile::tempdir().unwrap();
        let app = portal_fixture(root.path());
        let server = &app.platform;
        let manager = server.desktops.as_ref().unwrap();
        let row = manager.rows()[0].clone();
        let (policies, now) = (Policies::builtin(), (manager.wall)());
        for (member, user) in [("one", "alice"), ("two", "bob")] {
            let mut ledger = manager.ledger.lock().unwrap();
            let key = account_key(&[7; 32], &row.id, b"corp", user.as_bytes()).unwrap();
            let limit = policies.account("any");
            for _ in 0..2 {
                let at = ledger
                    .reserve(member, &row.id, &key, limit, &policies, now)
                    .unwrap();
                ledger.settle(&key, at, Verdict::Failed, limit, now);
            }
        }
        let page = read(server);
        let waits = page["holds"].as_array().unwrap();
        assert_eq!(waits.len(), 2, "{page}");
        let one = waits
            .iter()
            .find(|hold| hold["members"] == json!(["one"]))
            .unwrap();
        // Who used it and until when, and never which account it is.
        assert_eq!(
            (&one["alias"], &one["why"]),
            (&json!(row.alias), &json!("failures"))
        );
        assert!(!page.to_string().contains("alice"));
        let mut input = json!({"expected": 0, "hold": one["id"]});
        let refused = change(server, &admin(), "release", input.clone())
            .await
            .unwrap_err();
        assert_eq!(refused.code, "RISK");
        assert_eq!(read(server)["holds"].as_array().unwrap().len(), 2);
        input["accepted"] = json!([refused.risks[0]["id"]]);
        change(server, &admin(), "release", input.clone())
            .await
            .unwrap();
        let left = read(server)["holds"].clone();
        assert_eq!(left.as_array().unwrap().len(), 1, "{left}");
        assert_eq!(left[0]["members"], json!(["two"]));
        // The same request once more is about nothing.
        assert!(change(server, &admin(), "release", input).await.is_err());
        assert!(journal::events(&server.store)
            .unwrap()
            .iter()
            .any(|event| event.action == "desktop_hold_released"));
    }

    #[tokio::test]
    async fn settings_that_cannot_be_read_turn_remote_desktop_off_until_somebody_decides_again() {
        let root = tempfile::tempdir().unwrap();
        {
            let app = portal_fixture(root.path());
            // Two numbers that are right one by one and wrong together are as unusable as one that is wrong.
            for (record, usable) in [
                (r#"{"generation":2,"files":{"backups":7}}"#, true),
                (
                    r#"{"generation":2,"files":{"member_bytes":1610612736}}"#,
                    false,
                ),
                (r#"{"generation":2,"work":{"member_sites":0}}"#, false),
            ] {
                let mut txn = app.platform.store.begin().unwrap();
                txn.put(journal::NAMESPACE, KEY, record.into()).unwrap();
                txn.commit().unwrap();
                let live = &app.platform.workers.settings.operating;
                let read = live.validate(&app.platform.store.begin_read().unwrap());
                assert_eq!(read.is_ok(), usable, "{record}");
            }
        }
        let app = portal_fixture(root.path());
        let live = &app.platform.workers.settings.operating;
        assert!(live.unreadable() && !live.get().enabled());
        assert_eq!(live.get().work("member_sites"), 3);
        assert!(live
            .validate(&app.platform.store.begin_read().unwrap())
            .is_err());
        change(
            &app.platform,
            &admin(),
            "save",
            json!({"expected": 0, "policy": {"generation": 0}}),
        )
        .await
        .unwrap();
        assert!(!live.unreadable() && live.get().enabled());
        assert!(live
            .validate(&app.platform.store.begin_read().unwrap())
            .is_ok());
    }
}
