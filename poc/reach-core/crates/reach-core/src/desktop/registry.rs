//! Desktops a Platform Administrator registered in the portal, beside those the roster file names.
//!
//! They are the same thing: one `Row` with an address, a port and a pinned certificate, given to people by the same choice in
//! their accounts, and opened by the same sign-in and sessions. Only where they are written differs. The file is the
//! operator's and is read once at start; these are kept in the state, are part of its backups, and hold at once.
//! The networks Remote Desktop is allowed in bound both (`networks`), and are kept beside them once somebody changed them.
use super::*;
use reach_gateway::member::{
    console::portal::{DesktopCertificate, DesktopRefusal, DesktopSetting, NetworkRefusal},
    journal::{self, Entry},
};
use reach_netproxy::Resolver;
use reach_state::{StateStore, Txn};
use serde::{Deserialize, Serialize};

const NAMESPACE: &str = "desktops";
const KEY: &str = "registered.json";
pub(super) const LIMIT: usize = 1024;
/// How long the worker may take to show the certificate of a desktop: three steps of five seconds, and its start.
const PROBE: Duration = Duration::from_secs(20);

#[derive(Clone, Serialize, Deserialize)]
struct Kept {
    id: String,
    alias: String,
    host: String,
    port: u16,
    #[serde(rename = "certificateSha256")]
    certificate_sha256: String,
}

#[derive(Default, Serialize, Deserialize)]
pub(super) struct Book {
    desktops: Vec<Kept>,
    /// The networks, once somebody changed them in the portal. Until then they are those of the file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) networks: Option<networks::Followed>,
    /// What a later version wrote and this one does not know; kept as it is.
    #[serde(flatten)]
    later: BTreeMap<String, Value>,
}

// Never expose the flattened fields from a newer Book in a review response.
pub(crate) fn recovery_desktops(store: &StateStore) -> io::Result<Value> {
    let txn = store.begin_read()?;
    let book = Book::read(&txn)?;
    Ok(
        serde_json::json!({"desktops":book.desktops,"networks":book.networks.map(|policy|policy.networks().texts())}),
    )
}

pub(crate) fn carry_access(
    now: &Txn,
    restored: &mut Txn,
    roster: Option<&DesktopRoster>,
) -> io::Result<()> {
    let mut current = Book::read(now)?;
    let previous = Book::read(restored)?;
    restored.copy_namespace(now, NAMESPACE)?;
    if current.networks.is_some() || previous.networks.is_some() {
        let file = networks::Followed::from_roster(roster)?;
        let mut live = current.networks.take().unwrap_or_else(|| file.clone());
        live.follow(&file.networks());
        live.intersect(&previous.networks.unwrap_or(file))?;
        current.networks = Some(live);
        restored.put(NAMESPACE, KEY, serde_json::to_vec(&current)?)?;
    }
    Ok(())
}

impl Book {
    fn read(txn: &Txn) -> io::Result<Self> {
        match txn.get(NAMESPACE, KEY)? {
            None => Ok(Self::default()),
            Some(bytes) => serde_json::from_slice(bytes)
                .map_err(|_| io::Error::other("invalid registered desktops")),
        }
    }
}

/// The state could not be read or written, so nothing was changed.
pub(super) struct NotKept;
impl From<NotKept> for DesktopRefusal {
    fn from(_: NotKept) -> Self {
        Self::Storage
    }
}
impl From<NotKept> for NetworkRefusal {
    fn from(_: NotKept) -> Self {
        Self::Unavailable
    }
}

/// What the registry needs beside the roster. Set once, when the state is open.
pub(super) struct Shelf {
    store: StateStore,
    resolver: Arc<dyn Resolver + Send + Sync>,
}

/// A name or an address as it is kept: lower case, without the brackets of an IPv6 address.
fn host_of(typed: &str) -> Option<String> {
    let typed = typed.trim();
    let host = typed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(typed)
        .to_ascii_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host).to_owned();
    let name = (1..=253).contains(&host.len())
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    (Ip::parse(&host).is_some() || name).then_some(host)
}

fn alias_of(typed: &str) -> Option<String> {
    let alias = typed.trim();
    (!alias.is_empty()
        && alias.encode_utf16().count() <= 64
        && !alias.chars().any(char::is_control))
    .then(|| alias.to_owned())
}

fn random_id() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| io::Error::other("no randomness"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn row_of(kept: &Kept) -> Option<Arc<Row>> {
    let well = is_sha256(&kept.id)
        && is_sha256(&kept.certificate_sha256)
        && kept.port != 0
        && host_of(&kept.host).as_ref() == Some(&kept.host)
        && alias_of(&kept.alias).as_ref() == Some(&kept.alias);
    well.then(|| {
        Arc::new(Row {
            binding: None,
            id: kept.id.clone(),
            alias: kept.alias.clone(),
            host: kept.host.clone(),
            port: kept.port,
            certificate_sha256: kept.certificate_sha256.clone(),
        })
    })
}

impl Targets {
    /// Adds what administrators registered to what the file names. An entry that cannot be used is left out and said so;
    /// it does not keep the server from starting.
    pub(crate) fn attach(
        &self,
        store: StateStore,
        resolver: Arc<dyn Resolver + Send + Sync>,
    ) -> io::Result<()> {
        let book = Book::read(&*store.begin_read()?)?;
        let rows: Vec<_> = book.desktops.iter().filter_map(row_of).collect();
        if rows.len() != book.desktops.len() {
            observe::event(
                "desktops_unreadable",
                &[("count", &(book.desktops.len() - rows.len()))],
            );
        }
        *self.kept.write().unwrap() = rows;
        let mine = book.networks.is_some();
        if let Some(networks) = &book.networks {
            *self.allowed.write().unwrap() = Arc::new(networks.networks());
        }
        let _ = self.shelf.set(Shelf { store, resolver });
        if mine {
            self.follow_file();
        }
        Ok(())
    }

    /// Takes over what the operator changed in the file, where the networks are kept in the state.
    fn follow_file(&self) {
        let file = self.file();
        let done = self.write(|book, _| -> Result<(), DesktopRefusal> {
            let networks = book.networks.as_mut();
            if networks.is_some_and(|networks| networks.follow(&file.networks)) {
                Ok(())
            } else {
                Err(DesktopRefusal::Same)
            }
        });
        match done {
            Ok(()) => observe::event("desktop_networks_followed_file", &[]),
            Err(DesktopRefusal::Same) => (),
            Err(_) => observe::event("desktop_networks_not_written", &[]),
        }
    }

    /// Reads the desktop section of a roster file again. Nothing is changed by it.
    pub(crate) fn read_file(
        &self,
        roster: &DesktopRoster,
        members: &[MemberRecord],
    ) -> io::Result<OfFile> {
        // Which networks are in force is known only with the state. A file is not taken over while that cannot be read: it
        // would put its own networks in the place of the ones an administrator chose.
        self.networks_in_state().map_err(|_| {
            io::Error::other(
                "the networks of Remote Desktop cannot be read from the state; nothing was changed",
            )
        })?;
        OfFile::read(roster, members, Some(&self.file()))
    }

    /// Whether the state holds the networks, or the file still does. An error is neither.
    fn networks_in_state(&self) -> io::Result<bool> {
        Ok(self.book()?.is_some_and(|book| book.networks.is_some()))
    }

    pub(super) fn book(&self) -> io::Result<Option<Book>> {
        self.shelf
            .get()
            .map(|shelf| Book::read(&*shelf.store.begin_read()?))
            .transpose()
    }

    /// Puts a file that was read again in force. Returns the desktops that are other ones than before, or none.
    pub(crate) fn adopt(&self, file: OfFile) -> Vec<String> {
        let file = Arc::new(file);
        let before = std::mem::replace(&mut *self.file.write().unwrap(), file.clone());
        match self.networks_in_state() {
            Ok(true) => self.follow_file(),
            Ok(false) => *self.allowed.write().unwrap() = Arc::new(file.networks.clone()),
            // It could be read a moment ago (`read_file`). What was in force stays in force.
            Err(_) => observe::event("desktop_networks_unreadable", &[]),
        }
        before
            .rows
            .iter()
            .filter(|old| !file.rows.iter().any(|row| Arc::ptr_eq(old, row)))
            .map(|old| old.id.clone())
            .collect()
    }

    /// One more line in the journal, of what came of a change.
    pub(super) fn tell(&self, actor: &str, now: u64, target: &str, summary: String) {
        let entry = Entry {
            actor,
            action: "desktop_sessions_ended",
            kind: "desktop",
            target,
            team: None,
            success: true,
            summary,
        };
        let written = self
            .shelf
            .get()
            .is_some_and(|shelf| journal::record(&shelf.store, now, entry).is_ok());
        if !written {
            observe::event("desktop_journal_not_written", &[]);
        }
    }

    /// Every desktop as whoever administers the server sees it.
    pub(crate) fn settings(&self) -> Vec<DesktopSetting> {
        let kept = self.kept.read().unwrap();
        let setting = |row: &Arc<Row>, managed| DesktopSetting {
            id: row.id.clone(),
            alias: row.alias.clone(),
            host: row.host.clone(),
            port: row.port,
            certificate: row.certificate_sha256.clone(),
            managed,
        };
        self.file()
            .rows
            .iter()
            .map(|row| setting(row, false))
            .chain(kept.iter().map(|row| setting(row, true)))
            .collect()
    }

    /// The address to connect to: the one that is written, or what the name means now. Every address a name has must be one
    /// this server may reach, so that a name cannot lead somewhere else than what was allowed. Blocks on the name service.
    pub(crate) fn dial(&self, host: &str) -> Result<String, DesktopRefusal> {
        let found = self.addresses(host)?;
        let first = found.first().ok_or(DesktopRefusal::Unresolved)?.clone();
        let allowed = self.allowed();
        if found.iter().any(|address| networks::never(address)) {
            Err(DesktopRefusal::Never)
        } else if found.iter().all(|address| allowed.allows(address)) {
            Ok(first)
        } else {
            Err(DesktopRefusal::Outside)
        }
    }

    /// The addresses of a desktop: the one that is written, or those its name has now. Blocks on the name service.
    pub(super) fn addresses(&self, host: &str) -> Result<Vec<String>, DesktopRefusal> {
        if Ip::parse(host).is_some() {
            return Ok(vec![host.to_owned()]);
        }
        let shelf = self.shelf.get().ok_or(DesktopRefusal::Unresolved)?;
        shelf
            .resolver
            .resolve(host)
            .map_err(|_| DesktopRefusal::Unresolved)
    }

    pub(super) fn write<T, E: From<NotKept>>(
        &self,
        change: impl FnOnce(&mut Book, &mut Txn) -> Result<T, E>,
    ) -> Result<T, E> {
        let shelf = self.shelf.get().ok_or(NotKept)?;
        let storage = |_| NotKept;
        let _one_at_a_time = self.changing.lock().unwrap();
        let mut txn = shelf.store.begin().map_err(storage)?;
        let mut book = Book::read(&txn).map_err(storage)?;
        let done = change(&mut book, &mut txn)?;
        let bytes = serde_json::to_vec(&book).map_err(|_| NotKept)?;
        txn.put(NAMESPACE, KEY, bytes).map_err(storage)?;
        txn.commit().map_err(storage)?;
        if let Some(networks) = &book.networks {
            *self.allowed.write().unwrap() = Arc::new(networks.networks());
        }
        // A session and a sign-in link hold on to the very row they were made for: one that did not change stays that row.
        let mut kept = self.kept.write().unwrap();
        *kept = book
            .desktops
            .iter()
            .filter_map(row_of)
            .map(|row| {
                kept.iter()
                    .find(|old| old.same(&row))
                    .cloned()
                    .unwrap_or(row)
            })
            .collect();
        Ok(done)
    }

    /// Registers a desktop, or changes the one `wanted.id` names. Returns its id.
    #[cfg(test)]
    pub(crate) fn keep(
        &self,
        actor: &str,
        now: u64,
        wanted: &DesktopSetting,
    ) -> Result<String, DesktopRefusal> {
        self.keep_checked(actor, None, now, wanted)
    }
    pub(crate) fn keep_as(
        &self,
        actor: &reach_gateway::member::Caller,
        now: u64,
        wanted: &DesktopSetting,
    ) -> Result<String, DesktopRefusal> {
        self.keep_checked("", Some(actor), now, wanted)
    }
    fn keep_checked(
        &self,
        actor: &str,
        caller: Option<&reach_gateway::member::Caller>,
        now: u64,
        wanted: &DesktopSetting,
    ) -> Result<String, DesktopRefusal> {
        let alias = alias_of(&wanted.alias).ok_or(DesktopRefusal::Name)?;
        let host = host_of(&wanted.host).ok_or(DesktopRefusal::Address)?;
        if wanted.port == 0 {
            return Err(DesktopRefusal::Address);
        }
        if !is_sha256(&wanted.certificate) {
            return Err(DesktopRefusal::Certificate);
        }
        let file = self.file();
        if file.rows.iter().any(|row| row.id == wanted.id) {
            return Err(DesktopRefusal::Fixed);
        }
        self.dial(&host)?;
        let lowered = alias.to_lowercase();
        // An AI client may name a desktop by its alias, so no two have the same.
        if file
            .rows
            .iter()
            .any(|row| row.alias.to_lowercase() == lowered)
        {
            return Err(DesktopRefusal::Taken);
        }
        let write = |actor: &str| {
            self.write(|book, txn| {
                if book
                    .desktops
                    .iter()
                    .any(|d| d.id != wanted.id && d.alias.to_lowercase() == lowered)
                {
                    return Err(DesktopRefusal::Taken);
                }
                let fresh = wanted.id.is_empty();
                let id = if fresh {
                    if book.desktops.len() >= LIMIT {
                        return Err(DesktopRefusal::Full);
                    }
                    random_id().map_err(|_| DesktopRefusal::Storage)?
                } else {
                    wanted.id.clone()
                };
                let next = Kept {
                    id: id.clone(),
                    alias: alias.clone(),
                    host: host.clone(),
                    port: wanted.port,
                    certificate_sha256: wanted.certificate.clone(),
                };
                let place = format!("{host} port {}", wanted.port);
                let summary = if fresh {
                    book.desktops.push(next);
                    format!("Registered {place}")
                } else {
                    let old = book
                        .desktops
                        .iter_mut()
                        .find(|d| d.id == id)
                        .ok_or(DesktopRefusal::Gone)?;
                    let mut told = Vec::new();
                    if old.alias != next.alias {
                        told.push(format!("renamed from {}", old.alias));
                    }
                    if (&old.host, old.port) != (&next.host, next.port) {
                        told.push(format!("moved to {place}"));
                    }
                    if old.certificate_sha256 != next.certificate_sha256 {
                        told.push("another certificate accepted".into());
                    }
                    if told.is_empty() {
                        return Err(DesktopRefusal::Same);
                    }
                    *old = next;
                    let mut text = told.join(", ");
                    text[..1].make_ascii_uppercase();
                    text
                };
                let action = if fresh {
                    "desktop_registered"
                } else {
                    "desktop_changed"
                };
                Self::told(txn, now, actor, action, &alias, summary)?;
                Ok(id)
            })
        };
        match caller {
            Some(caller) => caller
                .administrator(wanted.id.is_empty(), write)
                .unwrap_or(Err(DesktopRefusal::Unavailable)),
            None => write(actor),
        }
    }

    pub(crate) fn forget(&self, actor: &str, now: u64, id: &str) -> Result<(), DesktopRefusal> {
        if self.file().rows.iter().any(|row| row.id == id) {
            return Err(DesktopRefusal::Fixed);
        }
        self.write(|book, txn| {
            let at = book
                .desktops
                .iter()
                .position(|d| d.id == id)
                .ok_or(DesktopRefusal::Gone)?;
            let gone = book.desktops.remove(at);
            let summary = format!("Deleted {} port {}", gone.host, gone.port);
            Self::told(txn, now, actor, "desktop_deleted", &gone.alias, summary)
        })
    }

    fn told(
        txn: &mut Txn,
        now: u64,
        actor: &str,
        action: &str,
        target: &str,
        summary: String,
    ) -> Result<(), DesktopRefusal> {
        let entry = Entry {
            actor,
            action,
            kind: "desktop",
            target,
            team: None,
            success: true,
            summary,
        };
        journal::append(txn, now, entry)
            .map(|_| ())
            .map_err(|_| DesktopRefusal::Storage)
    }
}

/// What the worker says about the desktop at an address, as one line of JSON.
#[derive(Deserialize)]
struct Shown {
    status: String,
    #[serde(default)]
    sha256: String,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    not_after_ms: u64,
}

impl WorkerSpawner {
    /// Asks the pinned worker which certificate an address shows, by the very connection a sign-in begins with. Nothing is
    /// signed in to and nothing secret is sent. Blocks.
    pub(super) fn show_certificate(
        &self,
        address: &str,
        port: u16,
    ) -> Result<DesktopCertificate, DesktopRefusal> {
        use std::{io::Read, process};
        let failed = |_| DesktopRefusal::Unavailable;
        match sha256_file(&self.runtime.worker) {
            Ok(digest) if digest == self.runtime.worker_sha256 => (),
            _ => return Err(DesktopRefusal::Unavailable),
        }
        let mut child = process::Command::new(&self.runtime.worker)
            .args(["--certificate", address, &port.to_string()])
            .env_clear()
            .stdin(process::Stdio::null())
            .stdout(process::Stdio::piped())
            .stderr(process::Stdio::null())
            .spawn()
            .map_err(failed)?;
        let deadline = Instant::now() + PROBE;
        let ended = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                _ => break None,
            }
        };
        if ended.is_none() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(DesktopRefusal::Unreachable);
        }
        let mut text = String::new();
        child
            .stdout
            .take()
            .ok_or(DesktopRefusal::Unavailable)?
            .take(8192)
            .read_to_string(&mut text)
            .map_err(failed)?;
        let shown: Shown = serde_json::from_str(&text).map_err(|_| DesktopRefusal::Unavailable)?;
        match shown.status.as_str() {
            "OK" if is_sha256(&shown.sha256) => Ok(DesktopCertificate {
                sha256: shown.sha256,
                subject: shown
                    .subject
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(200)
                    .collect(),
                not_after: shown.not_after_ms,
            }),
            "CONNECT_FAILED" | "CONNECT_TIMEOUT" => Err(DesktopRefusal::Unreachable),
            "PROTOCOL_REJECTED" => Err(DesktopRefusal::NoDesktop),
            _ => Err(DesktopRefusal::Unavailable),
        }
    }
}

impl Manager {
    /// The certificate the desktop at `host` shows now. Blocks.
    pub(crate) fn certificate(
        &self,
        host: &str,
        port: u16,
    ) -> Result<DesktopCertificate, DesktopRefusal> {
        let host = host_of(host).ok_or(DesktopRefusal::Address)?;
        if port == 0 {
            return Err(DesktopRefusal::Address);
        }
        let address = self.targets.dial(&host)?;
        self.spawner.certificate(&address, port)
    }

    /// Ends every session of one desktop, whoever has it open: it is another one now, or none.
    pub(crate) async fn end_desktop(self: &Arc<Self>, id: &str) -> bool {
        let entries: Vec<_> = self
            .lock()
            .sessions
            .iter()
            .filter(|((_, key), _)| key.rsplit(':').next() == Some(id))
            .map(|(key, entry)| (key.clone(), entry.clone()))
            .collect();
        self.end_entries(entries).await
    }

    pub(super) async fn end_entries(
        self: &Arc<Self>,
        entries: Vec<((String, String), Arc<super::Entry>)>,
    ) -> bool {
        let mut clean = true;
        for (key, entry) in entries {
            let done = self.end_entry(&entry).await;
            if done {
                // Somebody may have signed in again meanwhile: that session is another one.
                let mut inner = self.lock();
                if inner
                    .sessions
                    .get(&key)
                    .is_some_and(|current| Arc::ptr_eq(current, &entry))
                {
                    inner.sessions.remove(&key);
                }
            }
            clean &= done;
        }
        clean
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::tests::*;
    use super::*;

    pub(crate) struct Names(pub Vec<(&'static str, Vec<&'static str>)>);
    impl Resolver for Names {
        fn resolve(&self, host: &str) -> Result<Vec<String>, reach_netproxy::Unavailable> {
            self.0
                .iter()
                .find(|(name, _)| *name == host)
                .map(|(_, found)| found.iter().map(|a| (*a).to_owned()).collect())
                .ok_or(reach_netproxy::Unavailable)
        }
    }

    pub(crate) fn shelf() -> (tempfile::TempDir, StateStore) {
        let root = tempfile::tempdir().unwrap();
        let store = StateStore::open(root.path().join("state")).unwrap();
        (root, store)
    }

    pub(crate) fn opened(store: &StateStore) -> Targets {
        let targets = Targets::new(
            &roster(
                &["10.0.0.0/8"],
                vec![target("File desk", "10.0.0.5", &["rick"])],
            ),
            &records(&["rick", "alice"]),
        )
        .unwrap();
        targets
            .attach(
                store.clone(),
                Arc::new(Names(vec![
                    ("desk.lab", vec!["10.1.2.3"]),
                    ("split.lab", vec!["10.1.2.3", "192.0.2.9"]),
                    ("home.lab", vec!["127.0.0.1"]),
                ])),
            )
            .unwrap();
        targets
    }

    pub(crate) fn wanted(alias: &str, host: &str) -> DesktopSetting {
        DesktopSetting {
            id: String::new(),
            alias: alias.into(),
            host: host.into(),
            port: 3389,
            certificate: PIN.into(),
            managed: true,
        }
    }

    #[test]
    fn restore_keeps_a_withdrawal_and_the_new_certificate() {
        let (_a, live) = shelf();
        let (_b, backup) = shelf();
        let desk = |id: &str, pin: &str| Kept {
            id: id.repeat(64),
            alias: id.into(),
            host: "10.0.0.9".into(),
            port: 3389,
            certificate_sha256: pin.repeat(64),
        };
        for (store, desktops) in [
            (&live, vec![desk("a", "c")]),
            (&backup, vec![desk("a", "b"), desk("d", "e")]),
        ] {
            let mut tx = store.begin().unwrap();
            tx.put(
                NAMESPACE,
                KEY,
                serde_json::to_vec(&Book {
                    desktops,
                    ..Default::default()
                })
                .unwrap(),
            )
            .unwrap();
            tx.commit().unwrap();
        }
        let mut restored = backup.begin().unwrap();
        carry_access(&live.begin_read().unwrap(), &mut restored, None).unwrap();
        restored.commit().unwrap();
        assert_eq!(
            recovery_desktops(&backup).unwrap(),
            recovery_desktops(&live).unwrap()
        );
    }

    #[test]
    fn a_registered_desktop_is_there_at_once_and_after_a_restart_beside_those_of_the_file() {
        let (_root, store) = shelf();
        let targets = opened(&store);
        let id = targets
            .keep("boss", 7, &wanted(" Lab desk ", "Desk.LAB."))
            .unwrap();
        assert!(is_sha256(&id));
        let known = |targets: &Targets| {
            targets
                .settings()
                .into_iter()
                .map(|d| (d.alias, d.host, d.port, d.managed))
                .collect::<Vec<_>>()
        };
        let expected = vec![
            ("File desk".to_owned(), "10.0.0.5".to_owned(), 3389, false),
            ("Lab desk".to_owned(), "desk.lab".to_owned(), 3389, true),
        ];
        assert_eq!(known(&targets), expected);
        assert_eq!(known(&opened(&store)), expected);
        assert_eq!(targets.dial("desk.lab").unwrap(), "10.1.2.3");
        // Being registered gives it to nobody. Who may use it is chosen in the accounts.
        assert_eq!(targets.for_member("rick").len(), 1);
        assert!(targets.for_member("alice").is_empty());
        let told = journal::events(&store).unwrap();
        assert_eq!(
            (
                told[0].actor.as_str(),
                told[0].action.as_str(),
                told[0].target.as_str()
            ),
            ("boss", "desktop_registered", "Lab desk")
        );
    }

    #[test]
    fn a_desktop_is_registered_only_inside_what_the_server_may_reach_and_under_a_name_of_its_own() {
        let (_root, store) = shelf();
        let targets = opened(&store);
        let refused = |d: DesktopSetting| targets.keep("boss", 7, &d).unwrap_err();
        for (host, why) in [
            ("192.0.2.4", DesktopRefusal::Outside),
            ("split.lab", DesktopRefusal::Outside),
            ("127.0.0.1", DesktopRefusal::Never),
            ("home.lab", DesktopRefusal::Never),
            ("169.254.169.254", DesktopRefusal::Never),
        ] {
            assert_eq!(refused(wanted("a", host)), why, "{host}");
        }
        // Only what could be allowed is offered to be.
        assert_eq!(targets.outside("split.lab"), ["192.0.2.9"]);
        assert!(targets.outside("home.lab").is_empty());
        assert_eq!(refused(wanted("a", "gone.lab")), DesktopRefusal::Unresolved);
        for host in [
            "",
            "a b",
            "https://desk.lab",
            "desk.lab:3389",
            "-desk",
            "a..b",
            "desk/1",
        ] {
            assert_eq!(
                refused(wanted("a", host)),
                DesktopRefusal::Address,
                "{host}"
            );
        }
        assert_eq!(refused(wanted("  ", "10.0.0.9")), DesktopRefusal::Name);
        assert_eq!(
            refused(wanted("file DESK", "10.0.0.9")),
            DesktopRefusal::Taken
        );
        assert_eq!(
            refused(DesktopSetting {
                port: 0,
                ..wanted("a", "10.0.0.9")
            }),
            DesktopRefusal::Address
        );
        assert_eq!(
            refused(DesktopSetting {
                certificate: "AB".into(),
                ..wanted("a", "10.0.0.9")
            }),
            DesktopRefusal::Certificate
        );
        assert_eq!(targets.settings().len(), 1);
        assert!(journal::events(&store).unwrap().is_empty());
    }

    #[test]
    fn a_registration_is_changed_and_deleted_and_one_of_the_file_is_neither() {
        let (_root, store) = shelf();
        let targets = opened(&store);
        let id = targets
            .keep("boss", 7, &wanted("Desk", "10.0.0.9"))
            .unwrap();
        targets
            .keep("boss", 7, &wanted("Other", "10.0.0.10"))
            .unwrap();
        let change = |alias: &str, host: &str| DesktopSetting {
            id: id.clone(),
            ..wanted(alias, host)
        };
        assert_eq!(
            targets.keep("boss", 8, &change("Desk", "10.0.0.9")),
            Err(DesktopRefusal::Same)
        );
        assert_eq!(
            targets.keep("boss", 8, &change("other", "10.0.0.9")),
            Err(DesktopRefusal::Taken)
        );
        assert_eq!(
            targets.keep("boss", 8, &change("Desk 2", "10.0.0.11")),
            Ok(id.clone())
        );
        let row = targets.kept.read().unwrap()[1].clone();
        targets
            .keep("boss", 8, &wanted("Third", "10.0.0.12"))
            .unwrap();
        assert!(
            Arc::ptr_eq(&row, &targets.kept.read().unwrap()[1]),
            "another desktop keeps its sessions"
        );
        let of_file = targets.settings()[0].id.clone();
        assert_eq!(
            targets.keep(
                "boss",
                9,
                &DesktopSetting {
                    id: of_file.clone(),
                    ..wanted("x", "10.0.0.9")
                }
            ),
            Err(DesktopRefusal::Fixed)
        );
        assert_eq!(
            targets.forget("boss", 9, &of_file),
            Err(DesktopRefusal::Fixed)
        );
        targets.forget("boss", 9, &id).unwrap();
        assert_eq!(targets.forget("boss", 9, &id), Err(DesktopRefusal::Gone));
        assert_eq!(targets.settings().len(), 3);
        let told: Vec<_> = journal::events(&store)
            .unwrap()
            .into_iter()
            .map(|e| (e.action, e.summary))
            .collect();
        assert_eq!(
            told[2],
            (
                "desktop_changed".to_owned(),
                "Renamed from Desk, moved to 10.0.0.11 port 3389".to_owned()
            )
        );
        assert_eq!(told[4].0, "desktop_deleted");
    }
}

#[test]
fn capacity_registered_desktops_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state")).unwrap();
    let mut tx = store.begin().unwrap();
    let allowed: Vec<_> = (0..64).map(|i| format!("10.{i}.0.0/16")).collect();
    let networks =
        serde_json::from_value(serde_json::json!({"allowed":allowed,"file":allowed})).unwrap();
    let book = Book {
        networks: Some(networks),
        desktops: (0..LIMIT)
            .map(|i| Kept {
                id: format!("{i:064x}"),
                alias: format!("Desk {i}"),
                host: format!("desk{i}.invalid"),
                port: 3389,
                certificate_sha256: "a".repeat(64),
            })
            .collect(),
        ..Default::default()
    };
    tx.put(NAMESPACE, KEY, serde_json::to_vec(&book).unwrap())
        .unwrap();
    tx.commit().unwrap();
    let read = Book::read(&store.begin().unwrap()).unwrap();
    assert_eq!(read.networks.unwrap().networks().texts().len(), 64);
    let roster = DesktopRoster {
        allow_cidrs: allowed,
        targets: (0..LIMIT)
            .map(|i| crate::config::DesktopTarget {
                alias: format!("Desk {i}"),
                host: format!("10.0.{}.{}", i / 256, i % 256),
                port: 3389,
                certificate_sha256: "a".repeat(64),
                members: vec![],
            })
            .collect(),
    };
    assert_eq!(OfFile::read(&roster, &[], None).unwrap().rows.len(), LIMIT);
    assert_eq!(read.desktops.len(), LIMIT);
    assert!(read.desktops.iter().all(|k| row_of(k).is_some()));
}
