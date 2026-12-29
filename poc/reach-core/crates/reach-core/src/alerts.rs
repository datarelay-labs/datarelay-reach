//! Telling somebody outside Reach that this server needs a look: a message to one webhook, with the rules, the pause between
//! two messages of the same kind, the tries and the record of DataRelay Control.
//!
//! What is looked at is what System Health shows. The address of the webhook usually is a secret; it is never shown again,
//! neither to an administrator nor in the record or a log.
use crate::platform::{apart, iso, parsed, unavailable, Answer, Server};
use axum::http::StatusCode;
use reach_gateway::member::{
    console::api::{Asker, Refused},
    journal::{self, Entry},
};
use reach_state::{StateStore, Txn};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

const KEY: &str = "alerts.json";
const HISTORY: usize = 200;
/// Tries of one message, with the pause before each.
const TRIES: [Duration; 3] = [
    Duration::ZERO,
    Duration::from_secs(1),
    Duration::from_secs(3),
];
const TIMEOUT_SECONDS: &str = "8";
/// What is asked over a connection has to be wrong twice in a row, a minute apart.
const PATIENT: &str = "address_down";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum Severity {
    Warning,
    Critical,
}

/// A rule: its name, its severity unless somebody changed it, the line of System Health it looks at and from which state on.
struct Kind {
    id: &'static str,
    severity: Severity,
    metric: &'static str,
    states: &'static [&'static str],
}

const KINDS: [Kind; 7] = [
    Kind {
        id: "backup_failed",
        severity: Severity::Critical,
        metric: "backup_failure",
        states: &["bad"],
    },
    Kind {
        id: "backup_not_exported",
        severity: Severity::Warning,
        metric: "backup_export",
        states: &["medium"],
    },
    Kind {
        id: "disk_low",
        severity: Severity::Critical,
        metric: "disk",
        states: &["bad"],
    },
    Kind {
        id: "address_down",
        severity: Severity::Critical,
        metric: "address",
        states: &["bad", "unknown"],
    },
    Kind {
        id: "certificate_expiring",
        severity: Severity::Warning,
        metric: "certificate",
        states: &["medium", "bad"],
    },
    Kind {
        id: "product_record_filling",
        severity: Severity::Warning,
        metric: "native",
        states: &["medium", "bad"],
    },
    Kind {
        id: "backup_overdue",
        severity: Severity::Warning,
        metric: "backup",
        states: &["medium", "bad"],
    },
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    id: String,
    enabled: bool,
    severity: Severity,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Sent {
    id: String,
    rule: String,
    time: u64,
    delivered: bool,
    detail: String,
    /// Somebody tried the way there. It says nothing about the state of the server.
    #[serde(default)]
    test: bool,
    /// Which webhook it went to (`Book::webhook_revision`).
    #[serde(default)]
    webhook: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct Book {
    monitor: bool,
    cooldown: u32,
    rules: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    webhook: Option<String>,
    /// Counts the changes of the webhook and of everything else that was set.
    webhook_revision: u64,
    revision: u64,
    history: Vec<Sent>,
    /// When each rule told somebody last, by a message that arrived.
    last: BTreeMap<String, u64>,
    /// What a later version wrote and this one does not know; kept as it is.
    #[serde(flatten)]
    later: BTreeMap<String, Value>,
}

impl Default for Book {
    fn default() -> Self {
        Self {
            monitor: true,
            cooldown: 3600,
            rules: vec![],
            webhook: None,
            webhook_revision: 1,
            revision: 1,
            history: vec![],
            last: BTreeMap::new(),
            later: BTreeMap::new(),
        }
    }
}

impl Book {
    fn load(txn: &Txn) -> io::Result<Self> {
        match txn.get(journal::NAMESPACE, KEY)? {
            None => Ok(Self::default()),
            Some(bytes) => {
                serde_json::from_slice(bytes).map_err(|_| io::Error::other("invalid alerts"))
            }
        }
    }

    fn save(&self, txn: &mut Txn) -> io::Result<()> {
        txn.put(journal::NAMESPACE, KEY, serde_json::to_vec(self)?)
    }

    /// Every rule there is, as it was set or as it comes.
    fn all(&self) -> Vec<Rule> {
        KINDS
            .iter()
            .map(|kind| {
                self.rules
                    .iter()
                    .find(|rule| rule.id == kind.id)
                    .cloned()
                    .unwrap_or(Rule {
                        id: kind.id.into(),
                        enabled: true,
                        severity: kind.severity,
                    })
            })
            .collect()
    }

    /// Whether this rule may tell somebody again. Only what was really told, or tried, at the present webhook makes it wait: a test
    /// tells nobody of a failure, and whoever is at a new address has heard nothing yet.
    fn rested(&self, rule: &str, now: u64) -> bool {
        let tried = self
            .history
            .iter()
            .rev()
            .find(|s| s.rule == rule && !s.test && s.webhook == self.webhook_revision);
        now.saturating_sub(tried.map_or(0, |s| s.time)) >= u64::from(self.cooldown) * 1000
    }

    /// Where a message of this rule goes now, when it is to go anywhere.
    fn target(&self, rule: &str) -> Option<(Rule, String)> {
        let rule = self.all().into_iter().find(|r| r.id == rule && r.enabled)?;
        Some((rule, self.webhook.clone().filter(|_| self.monitor)?))
    }

    /// As the shared page reads it. Where the messages go to is told by the host only.
    fn shown(&self) -> Value {
        let history: Vec<_> = self.history.iter().rev().map(receipt).collect();
        let rules: Vec<_> = self
            .all()
            .into_iter()
            .map(|rule| {
                let last = self.last.get(&rule.id).map(|time| iso(*time));
                json!({"id": rule.id, "enabled": rule.enabled, "severity": rule.severity, "lastTriggeredAt": last})
            })
            .collect();
        let label = self
            .webhook
            .as_deref()
            .map_or("Webhook".into(), |url| format!("Webhook to {}", host(url)));
        json!({"revision": format!("alerts-{}", self.revision), "effective": {
            "monitorEnabled": self.monitor, "cooldownSeconds": self.cooldown, "rules": rules, "history": history,
            "channels": [{"kind": "webhook", "configured": self.webhook.is_some(), "supported": true,
                "revision": format!("webhook-{}", self.webhook_revision), "label": label}]}})
    }

    fn record(&mut self, sent: Sent) {
        if sent.delivered && !sent.test {
            self.last.insert(sent.rule.clone(), sent.time);
        }
        self.history.push(sent);
        let extra = self.history.len().saturating_sub(HISTORY);
        self.history.drain(..extra);
    }
}

fn receipt(sent: &Sent) -> Value {
    json!({"id": sent.id, "ruleId": sent.rule, "channel": "webhook", "timestamp": iso(sent.time),
        "status": if sent.delivered { "delivered" } else { "failed" }, "detail": sent.detail})
}

fn host(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_else(|| "another address".into())
}

/// The address as it is used, or why it cannot be.
fn webhook(text: &str) -> Result<String, &'static str> {
    const WHY: &str = "Enter the full http or https address of the webhook, without a username or password in it.";
    let url = url::Url::parse(text.trim()).map_err(|_| WHY)?;
    let good = matches!(url.scheme(), "http" | "https")
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && url.as_str().len() <= 2048;
    good.then(|| url.to_string()).ok_or(WHY)
}

/// The names of the rules that hold now, with what to say.
fn holding(rules: &[Rule], health: &Value) -> Vec<(Rule, String)> {
    let metrics = health["summary"]["metrics"].as_array();
    let metric = |id: &str| metrics?.iter().find(|metric| metric["id"] == id);
    KINDS
        .iter()
        .filter_map(|kind| {
            let rule = rules.iter().find(|r| r.id == kind.id && r.enabled)?;
            let found = metric(kind.metric)?;
            let state = found["status"].as_str()?;
            kind.states.contains(&state).then(|| {
                let text = |key: &str| found[key].as_str().unwrap_or("not known").to_owned();
                (
                    rule.clone(),
                    format!("{}: {}", text("label"), text("value")),
                )
            })
        })
        .collect()
}

fn message(rule: &Rule, text: &str, source: &str, origin: &Value) -> Value {
    json!({"schema": "reach.platform.alert/v1", "alert_type": rule.id, "severity": rule.severity, "message": text,
        // Chat services show this field of a message.
        "text": format!("DataRelay Reach · {text}"),
        "timestamp": iso(crate::now()), "trigger_source": source, "server": origin})
}

/// Sends the message with curl, which gets the address by its input: an argument could be read by everybody on the server.
fn post(curl: &Path, url: &str, body: &Value) -> Result<u16, &'static str> {
    let quoted = |text: &str| format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""));
    let input = format!(
        "url = {}\ndata-raw = {}\n",
        quoted(url),
        quoted(&body.to_string())
    );
    let mut child = Command::new(curl)
        .env_clear()
        .args([
            "--disable",
            "--silent",
            "--globoff",
            "--noproxy",
            "*",
            "--proto",
            "=http,https",
            "--connect-timeout",
            "4",
            "--max-time",
            TIMEOUT_SECONDS,
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            "--header",
            "Content-Type: application/json",
            "--user-agent",
            "DataRelay-Reach",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "This server cannot send messages.")?;
    let written = child
        .stdin
        .take()
        .is_some_and(|mut stdin| stdin.write_all(input.as_bytes()).is_ok());
    let output = child
        .wait_with_output()
        .map_err(|_| "This server cannot send messages.")?;
    let status = std::str::from_utf8(&output.stdout)
        .ok()
        .and_then(|text| text.trim().parse::<u16>().ok())
        .filter(|status| *status > 0);
    match status {
        Some(status) if written && output.status.success() => Ok(status),
        _ => Err("The webhook did not answer."),
    }
}

/// One message with its tries. What went wrong is told without the address. `wanted` is asked before every try, because
/// somebody may have changed where messages go: then nothing more goes there. `None` when nothing was sent at all.
fn deliver(
    curl: &Path,
    url: &str,
    body: &Value,
    wanted: impl Fn() -> bool,
) -> Option<(bool, String)> {
    let mut why = String::new();
    for pause in TRIES {
        std::thread::sleep(pause);
        if !wanted() {
            why.push_str(" The settings were changed, so it was not tried again.");
            return (pause > Duration::ZERO).then_some((false, why));
        }
        match post(curl, url, body) {
            Ok(status) if (200..300).contains(&status) => {
                return Some((true, format!("The webhook answered with status {status}.")))
            }
            Ok(status) => why = format!("The webhook answered with status {status}."),
            Err(text) => why = text.into(),
        }
    }
    Some((false, why))
}

/// Sends what a rule found, by the settings as they are at this moment, and writes down what came of it.
fn tell(
    store: &StateStore,
    curl: &Path,
    rule: &str,
    text: &str,
    origin: &Value,
) -> io::Result<Option<bool>> {
    let book = load(store)?;
    let Some((rule, url)) = book.target(rule) else {
        return Ok(None);
    };
    let webhook = book.webhook_revision;
    let revision = book.revision;
    let wanted = || {
        load(store).is_ok_and(|now| {
            now.revision == revision
                && now.webhook_revision == webhook
                && now.target(&rule.id).is_some()
        })
    };
    let body = message(&rule, text, "monitor", origin);
    let Some((delivered, detail)) = deliver(curl, &url, &body, wanted) else {
        return Ok(None);
    };
    keep(
        store,
        Sent {
            id: uuid::Uuid::new_v4().to_string(),
            rule: rule.id,
            time: crate::now(),
            delivered,
            detail,
            test: false,
            webhook,
        },
    )?;
    Ok(Some(delivered))
}

/// What came of the rounds before, for rules that are patient.
#[derive(Default)]
pub(crate) struct Watch {
    seen: HashMap<String, u32>,
}

impl Watch {
    /// Those that are to be told now: long enough true, and not told within the pause.
    fn due(&mut self, book: &Book, health: &Value, now: u64) -> Vec<(Rule, String)> {
        let holding = holding(&book.all(), health);
        self.seen
            .retain(|id, _| holding.iter().any(|(rule, _)| rule.id == *id));
        holding
            .into_iter()
            .filter(|(rule, _)| {
                let times = self.seen.entry(rule.id.clone()).or_default();
                *times += 1;
                *times > u32::from(rule.id == PATIENT)
            })
            // A message that did not arrive waits as long, so that a webhook that is gone is not asked every minute.
            .filter(|(rule, _)| book.rested(&rule.id, now))
            .collect()
    }
}

fn load(store: &StateStore) -> io::Result<Book> {
    Book::load(&*store.begin_read()?)
}

fn keep(store: &StateStore, sent: Sent) -> io::Result<()> {
    let mut txn = store.begin()?;
    let mut book = Book::load(&txn)?;
    book.record(sent);
    book.save(&mut txn)?;
    txn.commit()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Save {
    expected_revision: String,
    monitor_enabled: bool,
    cooldown_seconds: u32,
    rules: Vec<Rule>,
    /// Absent: as it is. Null: none any more.
    #[serde(default, deserialize_with = "given")]
    webhook: Option<Option<String>>,
}

fn given<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(input).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Test {
    rule_id: String,
    expected_revision: String,
}

fn stale() -> Refused {
    Refused::new(
        StatusCode::CONFLICT,
        "STALE",
        "Somebody changed the alerts meanwhile. Look at them again.",
    )
}

impl Server {
    pub(crate) async fn alerts(&self) -> Answer {
        let store = self.store.clone();
        apart(move || load(&store))
            .await?
            .map(|book| book.shown())
            .map_err(|_| unavailable("The alerts cannot be read right now."))
    }

    pub(crate) async fn change_alerts(&self, asker: &Asker, action: &str, input: Value) -> Answer {
        match action {
            "save" => self.save_alerts(asker, parsed(input)?).await,
            "test" => self.test_alert(asker, parsed(input)?).await,
            _ => Err(Refused::invalid("Invalid request.")),
        }
    }

    async fn save_alerts(&self, asker: &Asker, input: Save) -> Answer {
        if !(10..=86_400).contains(&input.cooldown_seconds) {
            return Err(Refused::invalid(
                "The pause between two messages is 10 to 86400 seconds.",
            ));
        }
        // Each rule once: with one of them twice another would silently come as it was set at first.
        let once = |kind: &Kind| input.rules.iter().filter(|rule| rule.id == kind.id).count() == 1;
        if input.rules.len() != KINDS.len() || !KINDS.iter().all(once) {
            return Err(Refused::invalid("Invalid request."));
        }
        let address = match &input.webhook {
            None => None,
            Some(None) => Some(None),
            Some(Some(text)) => Some(Some(webhook(text).map_err(Refused::invalid)?)),
        };
        let (store, actor) = (self.store.clone(), asker.id.clone());
        let saved = apart(move || {
            let mut txn = store.begin()?;
            let mut book = Book::load(&txn)?;
            if format!("alerts-{}", book.revision) != input.expected_revision {
                return Ok(None);
            }
            let mut told = vec![format!(
                "Watching is {}, {} of {} rules on, one message in {} seconds",
                if input.monitor_enabled { "on" } else { "off" },
                input.rules.iter().filter(|rule| rule.enabled).count(),
                KINDS.len(),
                input.cooldown_seconds
            )];
            if let Some(address) = address {
                told.push(match &address {
                    Some(url) => format!("messages go to {}", host(url)),
                    None => "the webhook was removed".into(),
                });
                book.webhook = address;
                book.webhook_revision += 1;
            }
            book.monitor = input.monitor_enabled;
            book.cooldown = input.cooldown_seconds;
            book.rules = input.rules;
            book.revision += 1;
            book.save(&mut txn)?;
            let entry = Entry {
                actor: &actor,
                action: "alerts_changed",
                kind: "alerts",
                target: "alerts",
                team: None,
                success: true,
                summary: told.join(", "),
            };
            journal::append(&mut txn, crate::now(), entry)?;
            txn.commit()?;
            io::Result::Ok(Some(book.shown()))
        })
        .await?
        .map_err(|_| unavailable("The alerts could not be written."))?;
        saved.ok_or_else(stale)
    }

    async fn test_alert(&self, asker: &Asker, input: Test) -> Answer {
        let (store, curl) = (self.store.clone(), self.sender()?);
        let origin = json!(self.auth.origin());
        let found = apart({
            let store = store.clone();
            move || load(&store)
        })
        .await?
        .map_err(|_| unavailable("The alerts cannot be read right now."))?;
        if format!("alerts-{}", found.revision) != input.expected_revision {
            return Err(stale());
        }
        let rule = found
            .all()
            .into_iter()
            .find(|rule| rule.id == input.rule_id)
            .ok_or_else(|| Refused::invalid("Invalid request."))?;
        let url = found
            .webhook
            .ok_or_else(|| Refused::conflict("There is no webhook yet. Save one first."))?;
        let webhook = found.webhook_revision;
        let sent = apart(move || {
            let body = message(&rule, "This is a test. Nothing is wrong.", "test", &origin);
            let wanted = || load(&store).is_ok_and(|now| now.webhook_revision == webhook);
            let Some((delivered, detail)) = deliver(&curl, &url, &body, wanted) else {
                return Ok(None);
            };
            let sent = Sent {
                id: uuid::Uuid::new_v4().to_string(),
                rule: rule.id,
                time: crate::now(),
                delivered,
                detail: format!("Test. {detail}"),
                test: true,
                webhook,
            };
            keep(&store, sent.clone())?;
            io::Result::Ok(Some(sent))
        })
        .await?
        .map_err(|_| unavailable("The test could not be written down."))?
        .ok_or_else(stale)?;
        self.note(
            &asker.id,
            "alert_tested",
            "alerts",
            &sent.rule,
            sent.delivered,
            sent.detail.clone(),
        );
        Ok(receipt(&sent))
    }

    fn sender(&self) -> Result<PathBuf, Refused> {
        self.curl.clone().ok_or_else(|| {
            unavailable(
                "This server has no curl set (client_metadata.curl), so it cannot send messages.",
            )
        })
    }

    /// The round of every minute. It costs nothing until there is somewhere to send to.
    pub(crate) async fn watch(&self, watch: &mut Watch) {
        let store = self.store.clone();
        let Ok(Ok(book)) = apart(move || load(&store)).await else {
            return;
        };
        let (true, true, Some(curl)) = (book.monitor, book.webhook.is_some(), &self.curl) else {
            return;
        };
        let Ok(health) = self.health().await else {
            return;
        };
        let origin = json!(self.auth.origin());
        for (rule, text) in watch.due(&book, &health, crate::now()) {
            let (store, curl, origin) = (self.store.clone(), curl.clone(), origin.clone());
            let id = rule.id.clone();
            let done = apart(move || tell(&store, &curl, &id, &text, &origin)).await;
            match done {
                Ok(Ok(Some(delivered))) => crate::observe::event(
                    "alert_sent",
                    &[("rule", &rule.id), ("delivered", &delivered)],
                ),
                Ok(Ok(None)) => {
                    crate::observe::event("alert_withdrawn", &[("rule", &rule.id)]);
                }
                _ => crate::observe::event("alert_not_written", &[]),
            }
        }
    }

    /// For the support bundle: what is set, without where it goes.
    pub(crate) fn alerts_told(store: &StateStore) -> Value {
        load(store).map_or(Value::Null, |book| book.shown())
    }
}

/// A name for a set of bytes.
pub(crate) fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read};

    fn health(rows: &[(&str, &str)]) -> Value {
        let metrics: Vec<_> = rows
            .iter()
            .map(|(id, status)| json!({"id": id, "label": id, "value": "shown", "status": status}))
            .collect();
        json!({"summary": {"metrics": metrics}})
    }

    #[test]
    fn backup_failures_and_missing_exports_are_distinct() {
        let found = holding(
            &Book::default().all(),
            &health(&[
                ("backup_failure", "bad"),
                ("backup_export", "medium"),
                ("backup", "medium"),
            ]),
        );
        assert_eq!(found.len(), 3);
    }

    #[test]
    fn a_rule_tells_once_in_its_pause_and_a_connection_has_to_fail_twice() {
        let mut book = Book {
            cooldown: 60,
            ..Book::default()
        };
        let mut watch = Watch::default();
        let bad = health(&[("disk", "bad"), ("address", "bad"), ("certificate", "good")]);
        let names = |due: Vec<(Rule, String)>| due.into_iter().map(|d| d.0.id).collect::<Vec<_>>();
        assert_eq!(names(watch.due(&book, &bad, 100_000)), ["disk_low"]);
        book.record(Sent {
            id: "1".into(),
            rule: "disk_low".into(),
            time: 100_000,
            delivered: false,
            detail: String::new(),
            test: false,
            webhook: 1,
        });
        assert_eq!(names(watch.due(&book, &bad, 130_000)), ["address_down"]);
        // It worked in between: the count starts again.
        watch.due(&book, &health(&[("address", "good")]), 140_000);
        assert_eq!(names(watch.due(&book, &bad, 160_000)), ["disk_low"]);
        book.rules = vec![Rule {
            id: "disk_low".into(),
            enabled: false,
            severity: Severity::Critical,
        }];
        assert_eq!(names(watch.due(&book, &bad, 900_000)), ["address_down"]);
    }

    #[test]
    fn a_message_arrives_whole_and_the_address_is_in_no_argument_and_no_record() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut got = vec![];
            for status in ["500 No", "204 Yes"] {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream);
                let (mut head, mut length) = (String::new(), 0);
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if let Some(value) = line.to_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                    if line == "\r\n" {
                        break;
                    }
                    head.push_str(&line);
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let answer =
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                reader.get_mut().write_all(answer.as_bytes()).unwrap();
                got.push((head, body));
            }
            got
        });
        let url = webhook(&format!("http://127.0.0.1:{port}/hook/s3cret?token=\"x\"")).unwrap();
        let rule = Book::default().all().remove(0);
        let text = "quotes \" and \\ and\nlines 한글";
        let body = message(&rule, text, "test", &json!("https://reach.example"));
        let (delivered, detail) =
            deliver(Path::new("/usr/bin/curl"), &url, &body, || true).unwrap();
        assert!(delivered, "{detail}");
        assert!(!detail.contains("s3cret"));
        let got = server.join().unwrap();
        assert!(got[1].0.starts_with("POST /hook/s3cret?token=%22x%22 HTTP"));
        assert_eq!(serde_json::from_slice::<Value>(&got[1].1).unwrap(), body);
        let book = Book {
            webhook: Some(url),
            ..Book::default()
        };
        let shown = book.shown().to_string();
        assert!(shown.contains("Webhook to 127.0.0.1") && !shown.contains("s3cret"));
    }

    #[test]
    fn a_test_and_a_former_webhook_do_not_keep_a_real_message_back() {
        let sent = |test, webhook| Sent {
            id: "1".into(),
            rule: "disk_low".into(),
            time: 10_000_000,
            delivered: true,
            detail: String::new(),
            test,
            webhook,
        };
        let bad = health(&[("disk", "bad")]);
        let due = |sent: Sent| {
            let mut book = Book {
                webhook_revision: 2,
                ..Book::default()
            };
            book.record(sent);
            let told = book.last.contains_key("disk_low");
            (Watch::default().due(&book, &bad, 10_001_000).len(), told)
        };
        assert_eq!(due(sent(true, 2)), (1, false), "a test, a second ago");
        assert_eq!(due(sent(false, 1)).0, 1, "told at the address before");
        assert_eq!(due(sent(false, 2)), (0, true), "told here");
    }

    #[test]
    fn a_change_of_the_settings_ends_what_was_on_its_way() {
        let root = tempfile::tempdir().unwrap();
        let store = StateStore::open(root.path().join("metadata")).unwrap();
        // It says that it was asked, and refuses.
        let asked = root.path().join("asked");
        let curl = root.path().join("curl");
        std::fs::write(
            &curl,
            format!(
                "#!/bin/sh\n/bin/cat > /dev/null\necho x >> {}\nprintf 500\n",
                asked.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&curl, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        let times = || std::fs::read_to_string(&asked).map_or(0, |text| text.lines().count());
        let change = |change: &dyn Fn(&mut Book)| {
            let mut txn = store.begin().unwrap();
            let mut book = Book::load(&txn).unwrap();
            change(&mut book);
            book.save(&mut txn).unwrap();
            txn.commit().unwrap();
        };
        let tell = || tell(&store, &curl, "disk_low", "text", &Value::Null).unwrap();
        change(&|book| book.webhook = Some("https://one.example/".into()));
        // The address is taken away while the first try is answered: no second one, and the record says why.
        std::thread::scope(|scope| {
            let sending = scope.spawn(tell);
            while times() == 0 {
                std::thread::sleep(Duration::from_millis(5));
            }
            change(&|book| {
                book.webhook = Some("https://two.example/".into());
                book.webhook_revision += 1;
            });
            assert_eq!(sending.join().unwrap(), Some(false));
        });
        assert_eq!(times(), 1);
        let book = load(&store).unwrap();
        assert!(book.history[0].detail.contains("not tried again"));
        assert!(
            book.rested("disk_low", crate::now()),
            "the new one has heard nothing"
        );
        // A changed policy can still have the same target and rule.
        std::thread::scope(|scope| {
            let sending = scope.spawn(tell);
            while times() == 1 {
                std::thread::sleep(Duration::from_millis(5));
            }
            change(&|book| book.revision += 1);
            assert_eq!(sending.join().unwrap(), Some(false));
        });
        assert_eq!(times(), 2);
        // Switched off since the round looked: nothing goes out, and nothing is written.
        change(&|book| book.monitor = false);
        assert_eq!(tell(), None);
        assert_eq!((times(), load(&store).unwrap().history.len()), (2, 2));
    }

    #[test]
    fn only_a_web_address_without_a_sign_in_is_taken() {
        for bad in [
            "",
            "example.com/hook",
            "file:///etc/passwd",
            "https://user:pass@example.com/",
            "https://example.com/#part",
        ] {
            assert!(webhook(bad).is_err(), "{bad}");
        }
        assert!(webhook(" https://hooks.example.com/a?b=c ").is_ok());
    }
}
