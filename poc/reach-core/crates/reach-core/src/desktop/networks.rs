//! The networks Remote Desktop is allowed in, which a Platform Administrator changes while everything goes on.
//!
//! Until somebody changes them in the portal they are the `allowCidrs` of the roster file. The first change takes these
//! over into the state, beside the registered desktops, and from then on the state is what holds. The file is not ignored
//! after that: what the operator adds to it or takes out of it is added or taken out here too (`Followed::follow`), when it
//! is read at the start or again with SIGHUP.
//!
//! A change replaces the policy as a whole (`Targets::allowed`). It is asked at every connection, so it holds at once, and
//! no worker, browser or connection of anybody has to end for it. Only what is open to an address that is not allowed any
//! more is ended, by the address the session was really connected to (`Manager::end_out_of_reach`).
use super::*;
use reach_gateway::member::{
    console::portal::{
        DesktopNetwork, DesktopNetworks, NetworkChange, NetworkDone, NetworkImpact, NetworkRefusal,
    },
    journal::{self, Entry as Told},
};
use serde::{Deserialize, Serialize};

const LIMIT: usize = 64;
/// How long a name may take to be looked up for a page.
const LOOKUP: Duration = Duration::from_secs(3);

/// This server itself, and what is no address of a desktop. No setting allows these.
const FORBIDDEN: [&str; 8] = [
    "0.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "::/128",
    "::1/128",
    "fe80::/10",
    "ff00::/8",
];

pub(crate) fn forbidden() -> &'static [Cidr] {
    static BLOCKS: std::sync::LazyLock<Vec<Cidr>> = std::sync::LazyLock::new(|| {
        FORBIDDEN
            .iter()
            .map(|entry| Cidr::parse(entry).expect("static block"))
            .collect()
    });
    &BLOCKS
}

/// Whether an address is one that is never opened, whatever is allowed.
pub(super) fn never(host: &str) -> bool {
    Ip::parse(host).is_some_and(|ip| any_contains(forbidden(), &ip.normalized()))
}

#[derive(Clone, Default)]
pub(crate) struct Allowed(Vec<Cidr>);

impl Allowed {
    /// The networks as somebody wrote them, or `None` when one of them is none.
    pub(crate) fn as_written<'a>(texts: impl Iterator<Item = &'a String>) -> Option<Self> {
        let mut networks = Self::default();
        for text in texts {
            networks.insert(parse_cidr(text)?);
        }
        Some(networks)
    }

    fn insert(&mut self, network: Cidr) -> bool {
        let network = network.masked();
        let fresh = !self.has(&network);
        if fresh {
            self.0.push(network);
        }
        fresh
    }

    fn has(&self, network: &Cidr) -> bool {
        self.0
            .iter()
            .any(|known| known.canonical() == network.canonical())
    }

    pub(super) fn allows(&self, host: &str) -> bool {
        Ip::parse(host).is_some_and(|ip| any_contains(&self.0, &ip.normalized())) && !never(host)
    }

    pub(crate) fn texts(&self) -> Vec<String> {
        self.0.iter().map(Cidr::canonical).collect()
    }

    /// What lies in these and in the others.
    pub(crate) fn within(&self, others: &Self) -> Self {
        let mut both = Self::default();
        for a in &self.0 {
            for b in &others.0 {
                if a.covers(b) {
                    both.insert(*b);
                } else if b.covers(a) {
                    both.insert(*a);
                }
            }
        }
        both
    }

    /// These after a change, and the network that was meant.
    pub(crate) fn changed(&self, change: &NetworkChange) -> Result<(Self, String), NetworkRefusal> {
        let at = |text: &str| {
            self.0
                .iter()
                .position(|known| known.canonical() == text.trim())
                .ok_or(NetworkRefusal::Gone)
        };
        let mut next = self.clone();
        match change {
            NetworkChange::Add(text) => {
                let network = meant(text)?;
                if self.0.len() >= LIMIT {
                    return Err(NetworkRefusal::Full);
                }
                if !next.insert(network) {
                    return Err(NetworkRefusal::Taken);
                }
                Ok((next, network.canonical()))
            }
            NetworkChange::Change { from, to } => {
                let at = at(from)?;
                let network = meant(to)?;
                if self.0[at].canonical() == network.canonical() {
                    return Err(NetworkRefusal::Same);
                }
                if self.has(&network) {
                    return Err(NetworkRefusal::Taken);
                }
                next.0[at] = network;
                Ok((next, network.canonical()))
            }
            NetworkChange::Remove(text) => {
                let gone = next.0.remove(at(text)?);
                Ok((next, gone.canonical()))
            }
        }
    }
}

/// The network somebody typed: an address alone is a network of that one address.
fn meant(typed: &str) -> Result<Cidr, NetworkRefusal> {
    let typed = typed.trim();
    let bare = typed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(typed);
    let network = match Ip::parse(bare).map(|ip| ip.normalized()) {
        Some(ip) => Cidr::new(ip, if ip.is_v6() { 128 } else { 32 }),
        None => parse_cidr(typed),
    }
    .ok_or(NetworkRefusal::Text)?;
    let whole = network.masked();
    if network.prefix() == 0 {
        return Err(NetworkRefusal::Everything);
    }
    // Written loosely it would allow more, or other, computers than the ones that were read there.
    if whole.canonical() != network.canonical() {
        return Err(NetworkRefusal::Loose(whole.canonical()));
    }
    if forbidden().iter().any(|block| block.covers(&network)) {
        return Err(NetworkRefusal::Never);
    }
    Ok(network)
}

/// The networks as they are kept once somebody changed them in the portal.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Followed {
    allowed: Vec<String>,
    /// What the file said when it was last looked at.
    file: Vec<String>,
    /// Counts every change, so that what a page shows and what is in force can be held against each other.
    #[serde(default)]
    generation: u64,
}

impl Followed {
    pub(super) fn from_roster(roster: Option<&DesktopRoster>) -> io::Result<Self> {
        let allowed = roster.map(|r| r.allow_cidrs.clone()).unwrap_or_default();
        let file = Self {
            file: allowed.clone(),
            allowed,
            generation: 0,
        };
        file.checked()?;
        Ok(file)
    }

    fn checked(&self) -> io::Result<Allowed> {
        Allowed::as_written(self.allowed.iter())
            .ok_or_else(|| io::Error::other("invalid desktop network"))
    }

    pub(super) fn intersect(&mut self, old: &Self) -> io::Result<()> {
        self.allowed = self.checked()?.within(&old.checked()?).texts();
        // A page that was read before the restore shows other networks, whatever number it has.
        self.generation = self.generation.max(old.generation) + 1;
        Ok(())
    }

    /// Those that can be read. One that cannot allows nothing.
    pub(super) fn networks(&self) -> Allowed {
        let mut networks = Allowed::default();
        for text in &self.allowed {
            match parse_cidr(text) {
                Some(network) => {
                    networks.insert(network);
                }
                None => observe::event("desktop_network_unreadable", &[]),
            }
        }
        networks
    }

    /// Takes over what the operator changed in the file since it was last looked at. Returns whether there was anything.
    pub(super) fn follow(&mut self, file: &Allowed) -> bool {
        let before = Self {
            allowed: self.file.clone(),
            file: vec![],
            generation: 0,
        }
        .networks();
        let mut networks = self.networks();
        let gone = |network: &Cidr| before.has(network) && !file.has(network);
        let fresh: Vec<_> = file.0.iter().filter(|n| !before.has(n)).copied().collect();
        if fresh.is_empty() && !before.0.iter().any(gone) {
            return false;
        }
        networks.0.retain(|network| !gone(network));
        for network in fresh {
            networks.insert(network);
        }
        self.allowed = networks.texts();
        self.file = file.texts();
        self.generation += 1;
        true
    }
}

/// What somebody saw before they agreed to a change: the networks, what goes out of reach and which sessions end.
fn review(before: &Allowed, lost: &[String], sessions: &[String]) -> String {
    let seen = json!([before.texts(), lost, sessions]).to_string();
    format!("{:x}", Sha256::digest(seen))
}

/// What was agreed to, and what is open now on what the change takes away.
struct Agreed<'a> {
    review: &'a str,
    sessions: &'a [String],
}

/// Where each desktop lies: its address, or what its name means now.
type Places = Vec<(String, Vec<String>)>;

fn lost(places: &Places, before: &Allowed, after: &Allowed) -> Vec<String> {
    let open = |policy: &Allowed, found: &[String]| {
        !found.is_empty() && found.iter().all(|address| policy.allows(address))
    };
    places
        .iter()
        .filter(|(_, found)| open(before, found) && !open(after, found))
        .map(|(alias, _)| alias.clone())
        .collect()
}

impl Targets {
    pub(crate) fn networks(&self) -> Vec<String> {
        self.allowed().texts()
    }

    /// Whether an address lies in an allowed network, and `None` for a name.
    pub(crate) fn inside(&self, host: &str) -> Option<bool> {
        Ip::parse(host).map(|_| self.address_allowed(host))
    }

    /// The addresses of `host` that are not allowed and could be. Blocks on the name service.
    pub(crate) fn outside(&self, host: &str) -> Vec<String> {
        let allowed = self.allowed();
        self.addresses(host)
            .unwrap_or_default()
            .into_iter()
            .filter(|address| !allowed.allows(address) && !never(address))
            .collect()
    }

    /// Looks up every desktop. One whose name is not found in time lies nowhere.
    async fn places(self: &Arc<Self>) -> Places {
        let looked = self.all().into_iter().map(|row| {
            let targets = self.clone();
            async move {
                let host = row.host.clone();
                let found = tokio::task::spawn_blocking(move || targets.addresses(&host));
                let found = tokio::time::timeout(LOOKUP, found).await;
                let found = found.ok().and_then(Result::ok).and_then(Result::ok);
                (row.alias.clone(), found.unwrap_or_default())
            }
        });
        futures_util::future::join_all(looked).await
    }

    pub(crate) async fn network_state(self: &Arc<Self>) -> DesktopNetworks {
        let places = self.places().await;
        let allowed = self.allowed();
        let networks = allowed.0.iter().map(|network| DesktopNetwork {
            network: network.canonical(),
            desktops: places
                .iter()
                .filter(|(_, found)| {
                    found.iter().any(|address| {
                        Ip::parse(address).is_some_and(|ip| network.contains(&ip.normalized()))
                    })
                })
                .map(|(alias, _)| alias.clone())
                .collect(),
        });
        let targets = self.clone();
        let kept = tokio::task::spawn_blocking(move || targets.kept_networks()).await;
        let (readable, generation) = match kept {
            Ok(Ok(kept)) => (true, kept.as_ref().map(|kept| kept.generation)),
            _ => (false, None),
        };
        DesktopNetworks {
            readable,
            generation,
            networks: networks.collect(),
            outside: places
                .iter()
                .filter(|(_, found)| found.iter().any(|address| !allowed.allows(address)))
                .map(|(alias, _)| alias.clone())
                .collect(),
        }
    }

    fn kept_networks(&self) -> std::io::Result<Option<Followed>> {
        self.book().map(|book| book.and_then(|book| book.networks))
    }

    fn change_networks(
        &self,
        actor: &str,
        now: u64,
        change: &NetworkChange,
        places: &Places,
        agreed: Option<Agreed<'_>>,
    ) -> Result<(String, Vec<String>), NetworkRefusal> {
        self.write(|book, txn| {
            // What the state says, and not what this process remembers of it.
            let before = book
                .networks
                .as_ref()
                .map_or_else(|| self.file().networks.clone(), Followed::networks);
            let (after, network) = before.changed(change)?;
            let lost = lost(places, &before, &after);
            if agreed.is_some_and(|agreed| agreed.review != review(&before, &lost, agreed.sessions))
            {
                return Err(NetworkRefusal::Changed);
            }
            let (action, mut summary) = match change {
                NetworkChange::Add(_) => (
                    "desktop_network_added",
                    String::from("Remote Desktop is allowed there"),
                ),
                NetworkChange::Change { from, .. } => {
                    ("desktop_network_changed", format!("Was {}", from.trim()))
                }
                NetworkChange::Remove(_) => (
                    "desktop_network_removed",
                    String::from("Remote Desktop is not allowed there any more"),
                ),
            };
            if !lost.is_empty() {
                summary.push_str(&format!("; out of reach now: {}", lost.join(", ")));
            }
            let generation = book.networks.as_ref().map_or(0, |kept| kept.generation) + 1;
            book.networks = Some(Followed {
                allowed: after.texts(),
                file: self.file().networks.texts(),
                generation,
            });
            let entry = Told {
                actor,
                action,
                kind: "desktop",
                target: &network,
                team: None,
                success: true,
                summary,
            };
            journal::append(txn, now, entry).map_err(|_| registry::NotKept)?;
            Ok((network, lost))
        })
    }
}

impl Manager {
    fn out_of_reach(&self, allowed: &Allowed) -> Vec<((String, String), Arc<Entry>)> {
        self.lock()
            .sessions
            .iter()
            .filter(|(_, entry)| {
                let session = entry.session();
                session.state != "disconnected"
                    && session
                        .address
                        .as_ref()
                        .is_some_and(|address| !allowed.allows(address))
            })
            .map(|(key, entry)| (key.clone(), entry.clone()))
            .collect()
    }

    /// Ends what is open to an address that is not allowed any more, and nothing else. Returns how many there were and
    /// whether all of them are closed.
    pub(crate) async fn end_out_of_reach(self: &Arc<Self>) -> (usize, bool) {
        let entries = self.out_of_reach(&self.targets.allowed());
        let count = entries.len();
        (count, self.end_entries(entries).await)
    }

    pub(crate) async fn network_impact(
        self: &Arc<Self>,
        change: &NetworkChange,
    ) -> Result<NetworkImpact, NetworkRefusal> {
        let before = self.targets.allowed();
        let (after, _) = before.changed(change)?;
        let desktops = lost(&self.targets.places().await, &before, &after);
        let sessions = self.sessions_lost(&after);
        Ok(NetworkImpact {
            review: review(&before, &desktops, &sessions),
            desktops,
            sessions: sessions.len(),
        })
    }

    fn sessions_lost(&self, allowed: &Allowed) -> Vec<String> {
        let mut keys: Vec<_> = self
            .out_of_reach(allowed)
            .into_iter()
            .map(|((member, key), _)| format!("{member}:{key}"))
            .collect();
        keys.sort();
        keys
    }

    #[cfg(test)]
    pub(crate) async fn change_networks(
        self: &Arc<Self>,
        actor: &str,
        now: u64,
        change: NetworkChange,
        reviewed: Option<String>,
    ) -> Result<NetworkDone, NetworkRefusal> {
        self.change_checked(actor, None, now, change, reviewed)
            .await
    }
    pub(crate) async fn change_networks_as(
        self: &Arc<Self>,
        actor: &reach_gateway::member::Caller,
        now: u64,
        change: NetworkChange,
        reviewed: Option<String>,
    ) -> Result<NetworkDone, NetworkRefusal> {
        self.change_checked("", Some(actor.clone()), now, change, reviewed)
            .await
    }
    async fn change_checked(
        self: &Arc<Self>,
        actor: &str,
        caller: Option<reach_gateway::member::Caller>,
        now: u64,
        change: NetworkChange,
        reviewed: Option<String>,
    ) -> Result<NetworkDone, NetworkRefusal> {
        let places = self.targets.places().await;
        let (targets, who) = (self.targets.clone(), actor.to_owned());
        let (after, _) = targets.allowed().changed(&change)?;
        let manager = self.clone();
        let ((network, desktops), actor) = tokio::task::spawn_blocking(move || {
            let write = |name: &str| {
                // What is open is asked at the moment it is written, and not when somebody pressed the button.
                let sessions = manager.sessions_lost(&after);
                let agreed = reviewed.as_deref().map(|review| Agreed {
                    review,
                    sessions: &sessions,
                });
                targets
                    .change_networks(name, now, &change, &places, agreed)
                    .map(|done| (done, name.to_owned()))
            };
            match caller {
                Some(caller) => caller
                    .administrator(false, write)
                    .unwrap_or(Err(NetworkRefusal::Unavailable)),
                None => write(&who),
            }
        })
        .await
        .unwrap_or(Err(NetworkRefusal::Unavailable))?;
        let (sessions, clean) = self.end_out_of_reach().await;
        if sessions > 0 {
            let ended =
                format!(
                "{sessions} open desktop {} ended, because the address is not allowed any more{}",
                if sessions == 1 { "session" } else { "sessions" },
                if clean { "" } else { "; not all are closed yet" }
            );
            self.targets.tell(&actor, now, &network, ended);
        }
        observe::event("desktop_networks_changed", &[("ended", &sessions)]);
        Ok(NetworkDone {
            network,
            impact: NetworkImpact {
                desktops,
                sessions,
                review: String::new(),
            },
            clean,
        })
    }

    /// Whether every desktop with limits of its own is still one of the file.
    pub(crate) fn limits_fit(&self, aliases: &std::collections::HashSet<String>) -> bool {
        self.policies.fit(aliases)
    }

    /// Ends what is open on desktops that are other ones now, that their person does not have any more, or that are out of
    /// reach. Everything else goes on.
    /// Returns how many there were and whether all of them are gone. What is not is tried again (`tick`).
    pub(crate) async fn end_what_changed(self: &Arc<Self>, others: &[String]) -> (usize, bool) {
        let entries: Vec<_> = self
            .lock()
            .sessions
            .iter()
            .filter(|((member, key), _)| {
                let id = key.rsplit(':').next().unwrap_or(key);
                others.iter().any(|other| other == id)
                    || !self
                        .targets
                        .for_member(member)
                        .iter()
                        .any(|row| row.id == id)
            })
            .map(|(key, entry)| (key.clone(), entry.clone()))
            .collect();
        let count = entries.len();
        let clean = self.end_entries(entries).await;
        let (more, all) = self.end_out_of_reach().await;
        (count + more, clean && all)
    }
}

#[cfg(test)]
mod tests {
    use super::super::registry::tests::{opened, shelf, wanted};
    use super::super::tests::*;
    use super::*;

    fn add(text: &str) -> NetworkChange {
        NetworkChange::Add(text.into())
    }
    fn change(from: &str, to: &str) -> NetworkChange {
        NetworkChange::Change {
            from: from.into(),
            to: to.into(),
        }
    }
    fn remove(text: &str) -> NetworkChange {
        NetworkChange::Remove(text.into())
    }
    fn places(list: &[(&str, &[&str])]) -> Places {
        list.iter()
            .map(|(alias, found)| {
                (
                    (*alias).to_owned(),
                    found.iter().map(|a| (*a).to_owned()).collect(),
                )
            })
            .collect()
    }
    fn file(networks: &[&str]) -> OfFile {
        OfFile::read(
            &roster(networks, vec![target("File desk", "10.0.0.5", &["rick"])]),
            &records(&["rick", "alice"]),
            None,
        )
        .unwrap()
    }

    #[test]
    fn restore_intersects_nested_and_disjoint_networks() {
        let mut live = Followed {
            allowed: vec!["10.0.0.0/8".into(), "192.168.2.0/24".into()],
            file: vec![],
            generation: 3,
        };
        let old = Followed {
            allowed: vec!["10.1.0.0/16".into(), "172.16.0.0/16".into()],
            file: vec![],
            generation: 5,
        };
        live.intersect(&old).unwrap();
        assert_eq!(live.allowed, ["10.1.0.0/16"]);
        assert_eq!(live.generation, 6);
    }

    #[test]
    fn what_is_typed_is_one_address_or_a_whole_network_and_never_this_server() {
        for (typed, network) in [
            (" 192.0.2.7 ", "192.0.2.7/32"),
            ("192.0.2.0/24", "192.0.2.0/24"),
            ("[FD00:1::7]", "fd00:1::7/128"),
            ("fd00:1::/64", "fd00:1::/64"),
            ("::ffff:192.0.2.7", "192.0.2.7/32"),
            ("::ffff:192.0.2.0/120", "192.0.2.0/24"),
        ] {
            assert_eq!(meant(typed).unwrap().canonical(), network, "{typed}");
        }
        for typed in [
            "",
            "desk.lab",
            "192.0.2.0/33",
            "192.0.2.0/",
            "192.0.2/24",
            "192.0.2.256",
            "192.0.2.1-192.0.2.9",
            "10.0.0.0/8, 192.0.2.0/24",
            "https://192.0.2.1",
            "192.0.2.1:3389",
        ] {
            assert_eq!(meant(typed).unwrap_err(), NetworkRefusal::Text, "{typed}");
        }
        assert_eq!(
            meant("192.0.2.7/24").unwrap_err(),
            NetworkRefusal::Loose("192.0.2.0/24".into())
        );
        for typed in ["0.0.0.0/0", "::/0", "10.0.0.0/0"] {
            assert_eq!(
                meant(typed).unwrap_err(),
                NetworkRefusal::Everything,
                "{typed}"
            );
        }
        for typed in [
            "127.0.0.1",
            "127.1.0.0/16",
            "169.254.169.254",
            "224.0.0.0/8",
            "::1",
            "fe80::/64",
            "::ffff:127.0.0.1",
        ] {
            assert_eq!(meant(typed).unwrap_err(), NetworkRefusal::Never, "{typed}");
        }
        // A network around them does not allow them either.
        let wide = Allowed(vec![meant("0.0.0.0/1").unwrap()]);
        assert!(wide.allows("10.0.0.1"));
        assert!(!wide.allows("127.0.0.1") && !wide.allows("::ffff:127.0.0.1"));
    }

    #[test]
    fn a_network_holds_at_once_and_after_a_restart_and_the_file_is_what_it_begins_with() {
        let (_root, store) = shelf();
        let targets = opened(&store);
        assert_eq!(targets.networks(), ["10.0.0.0/8"]);
        assert_eq!(targets.dial("192.0.2.4"), Err(DesktopRefusal::Outside));
        let none = Places::new();
        targets
            .change_networks("boss", 7, &add("192.0.2.4"), &none, None)
            .unwrap();
        assert_eq!(targets.dial("192.0.2.4").unwrap(), "192.0.2.4");
        assert_eq!(targets.dial("192.0.2.5"), Err(DesktopRefusal::Outside));
        targets
            .change_networks(
                "boss",
                8,
                &change("192.0.2.4/32", "192.0.2.0/29"),
                &none,
                None,
            )
            .unwrap();
        assert_eq!(targets.networks(), ["10.0.0.0/8", "192.0.2.0/29"]);
        // A registration beside it does not lose them, and they do not lose it.
        targets
            .keep("boss", 9, &wanted("Lab desk", "192.0.2.5"))
            .unwrap();
        let again = opened(&store);
        assert_eq!(again.networks(), ["10.0.0.0/8", "192.0.2.0/29"]);
        assert_eq!(again.settings().len(), 2);
        // What is taken away stays away, although the file still has it, and the desktop of the file stays registered.
        let known = places(&[("File desk", &["10.0.0.5"]), ("Lab desk", &["192.0.2.5"])]);
        let (_, lost) = again
            .change_networks("boss", 10, &remove("10.0.0.0/8"), &known, None)
            .unwrap();
        assert_eq!(lost, ["File desk"]);
        let last = opened(&store);
        assert_eq!(last.networks(), ["192.0.2.0/29"]);
        assert_eq!(last.dial("10.0.0.5"), Err(DesktopRefusal::Outside));
        assert_eq!(last.settings().len(), 2);
        assert_eq!(last.for_member("rick").len(), 1);
        let told: Vec<_> = journal::events(&store)
            .unwrap()
            .into_iter()
            .map(|e| (e.action, e.target, e.summary))
            .collect();
        assert_eq!(told[1].2, "Was 192.0.2.4/32");
        assert_eq!(
            told[3],
            (
                "desktop_network_removed".to_owned(),
                "10.0.0.0/8".to_owned(),
                "Remote Desktop is not allowed there any more; out of reach now: File desk"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_change_that_is_refused_changes_nothing() {
        let (_root, store) = shelf();
        let targets = opened(&store);
        let none = Places::new();
        for (wrong, why) in [
            (add("nonsense"), NetworkRefusal::Text),
            (add("10.0.0.0/8"), NetworkRefusal::Taken),
            (add("127.0.0.1"), NetworkRefusal::Never),
            (
                change("10.0.0.0/8", "10.0.0.1/8"),
                NetworkRefusal::Loose("10.0.0.0/8".into()),
            ),
            (change("10.0.0.0/8", "10.0.0.0/8"), NetworkRefusal::Same),
            (change("192.0.2.0/24", "10.0.0.0/9"), NetworkRefusal::Gone),
            (remove("192.0.2.0/24"), NetworkRefusal::Gone),
        ] {
            assert_eq!(
                targets.change_networks("boss", 7, &wrong, &none, None),
                Err(why),
                "{wrong:?}"
            );
        }
        assert_eq!(targets.networks(), ["10.0.0.0/8"]);
        assert!(journal::events(&store).unwrap().is_empty());
        for n in 1..LIMIT {
            targets
                .change_networks("boss", 7, &add(&format!("192.0.2.{n}")), &none, None)
                .unwrap();
        }
        assert_eq!(
            targets.change_networks("boss", 7, &add("192.0.2.200"), &none, None),
            Err(NetworkRefusal::Full)
        );
    }

    #[test]
    fn the_file_read_again_adds_and_removes_what_the_operator_changed_and_keeps_the_portal_ones() {
        let (_root, store) = shelf();
        let targets = opened(&store);
        // Nobody changed them in the portal: the file is what holds.
        targets.adopt(file(&["10.0.0.0/8", "198.51.100.0/24"]));
        assert_eq!(targets.networks(), ["10.0.0.0/8", "198.51.100.0/24"]);
        let none = Places::new();
        targets
            .change_networks("boss", 7, &add("192.0.2.0/24"), &none, None)
            .unwrap();
        targets
            .change_networks("boss", 7, &remove("198.51.100.0/24"), &none, None)
            .unwrap();
        // The same file again brings nothing back.
        targets.adopt(file(&["10.0.0.0/8", "198.51.100.0/24"]));
        assert_eq!(targets.networks(), ["10.0.0.0/8", "192.0.2.0/24"]);
        targets.adopt(file(&["10.0.0.0/16", "198.51.100.0/24"]));
        assert_eq!(targets.networks(), ["192.0.2.0/24", "10.0.0.0/16"]);
        // The start of a server compares with the file it has then: here the one before.
        assert_eq!(opened(&store).networks(), ["192.0.2.0/24", "10.0.0.0/8"]);
    }

    /// A reload that could not read the state took the networks of the file, which may be more, or others, than an
    /// administrator had chosen.
    #[test]
    fn a_state_that_cannot_be_read_never_lets_the_file_decide() {
        let (_root, store) = shelf();
        let targets = opened(&store);
        let none = Places::new();
        targets
            .change_networks("boss", 7, &add("192.0.2.0/24"), &none, None)
            .unwrap();
        targets
            .change_networks("boss", 7, &remove("10.0.0.0/8"), &none, None)
            .unwrap();
        assert_eq!(targets.networks(), ["192.0.2.0/24"]);
        assert_eq!(targets.kept_networks().unwrap().unwrap().generation, 2);

        let good = store
            .begin()
            .unwrap()
            .get("desktops", "registered.json")
            .unwrap()
            .unwrap()
            .to_vec();
        let write = |bytes: Vec<u8>| {
            let mut txn = store.begin().unwrap();
            txn.put("desktops", "registered.json", bytes).unwrap();
            txn.commit().unwrap();
        };
        write(b"[\"not the book\"]".to_vec());
        // The file is refused as a whole before anything of it holds, and one that is under way changes no network.
        let wide = roster(
            &["10.0.0.0/8", "198.51.100.0/24"],
            vec![target("File desk", "10.0.0.5", &["rick"])],
        );
        assert!(targets.read_file(&wide, &records(&["rick"])).is_err());
        targets.adopt(file(&["10.0.0.0/8", "198.51.100.0/24"]));
        assert_eq!(targets.networks(), ["192.0.2.0/24"]);
        assert_eq!(
            targets.change_networks("boss", 7, &add("203.0.113.0/24"), &none, None),
            Err(NetworkRefusal::Unavailable)
        );
        assert_eq!(targets.networks(), ["192.0.2.0/24"]);

        // Readable again, it goes on from what was chosen, and takes from the file only what is new in it.
        write(good);
        targets.adopt(file(&["10.0.0.0/8", "198.51.100.0/24"]));
        assert_eq!(targets.networks(), ["192.0.2.0/24", "198.51.100.0/24"]);
        assert_eq!(targets.kept_networks().unwrap().unwrap().generation, 3);
    }
}
