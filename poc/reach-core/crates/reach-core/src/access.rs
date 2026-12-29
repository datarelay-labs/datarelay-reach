//! Which web applications and DPs may be opened, which a Platform Administrator changes while everything goes on.
//!
//! The policy itself stays that of `reach-netproxy`, with everything it never allows. What is administered here is what it is
//! told: the networks applications may lie in, the names they may have, and the certificates that were approved by a person.
//! Until somebody changes them in the portal they are what the configuration file says. The first change takes them over into
//! the state, and from then on the state holds. The file is not ignored after that: what the operator adds to it or takes out
//! of it is added or taken out here too, when it is read at the start or again with SIGHUP.
//!
//! A change replaces the policy as a whole (`LivePolicy`). Registration, a browser's question for an address and the proxy
//! that dials it all ask it at the moment they decide, so it holds at once. Only what rests on something that is not allowed
//! any more is ended (`Workers::end_out_of_policy`); a saved sign-in stays and is of use again when its application is.
use crate::{config::invalid, desktop::networks, observe, workers::Workers};
use futures_util::StreamExt;
use reach_gateway::{
    member::{
        console::{
            access::{
                AccessChange, AccessDone, AccessImpact, AccessRefusal, AccessState, Allowed,
                ApprovedCertificate, ShownCertificate,
            },
            portal::NetworkRefusal,
        },
        journal::{self, Entry},
        Caller, MemberAuth,
    },
    sites::{Kind, Registry},
    tls_probe::OpenSslProber,
};
use reach_netproxy::{
    address::parse_address,
    ip::{Cidr, Ip},
    policy::{host_rule, pin_key},
    DpPolicy, LivePolicy, PolicyConfig, Refusal, Resolver,
};
use reach_state::{StateStore, Txn};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

const NAMESPACE: &str = "access";
const KEY: &str = "applications.json";
const LIMIT: usize = 256;
/// How long the names of all registered applications together may take to be looked up for a page.
const LOOKUPS: Duration = Duration::from_secs(8);
/// How many at once.
const LOOKUPS_AT_ONCE: usize = 8;
const PROBE: Duration = Duration::from_secs(10);

/// What is allowed, as it is written.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Lists {
    networks: Vec<String>,
    /// `None` allows every name.
    names: Option<Vec<String>>,
    /// `host:port` to the key its server must have.
    pins: BTreeMap<String, String>,
}

impl Lists {
    fn of(file: &PolicyConfig) -> io::Result<Self> {
        let networks = networks::Allowed::as_written(file.allow_cidrs.iter())
            .ok_or_else(|| invalid("invalid network policy"))?;
        Ok(Self {
            networks: networks.texts(),
            names: file.allow_hosts.clone(),
            pins: file.approved_pins.iter().cloned().collect(),
        })
    }

    /// The policy these make with what only the file has.
    fn policy(&self, file: &PolicyConfig) -> io::Result<DpPolicy> {
        DpPolicy::new(&PolicyConfig {
            allow_cidrs: self.networks.clone(),
            allow_hosts: self.names.clone(),
            approved_pins: self.pins.clone().into_iter().collect(),
            ..file.clone()
        })
        .map_err(|_| invalid("invalid network policy"))
    }

    /// Takes over what is different between two readings of the file, and leaves everything else.
    fn follow(&mut self, before: &Lists, file: &Lists) {
        follow_list(&mut self.networks, &before.networks, &file.networks);
        match (&mut self.names, &before.names, &file.names) {
            (Some(own), Some(before), Some(file)) => follow_list(own, before, file),
            // The operator began or ended a list of names.
            (own, before, file) if before.is_some() != file.is_some() => own.clone_from(file),
            _ => (),
        }
        for (address, pin) in &before.pins {
            if !file.pins.contains_key(address) && self.pins.get(address) == Some(pin) {
                self.pins.remove(address);
            }
        }
        for (address, pin) in &file.pins {
            if before.pins.get(address) != Some(pin) {
                self.pins.insert(address.clone(), pin.clone());
            }
        }
    }

    /// What both allow.
    fn intersect(&self, other: &Lists) -> io::Result<Lists> {
        let networks = |lists: &Lists| {
            networks::Allowed::as_written(lists.networks.iter())
                .ok_or_else(|| io::Error::other("invalid application network"))
        };
        let names = match (&self.names, &other.names) {
            (None, names) | (names, None) => names.clone(),
            (Some(own), Some(other)) => {
                let within = |rules: &[String], rule: &String| {
                    rules.iter().any(|wide| {
                        wide == rule
                            || wide
                                .strip_prefix('*')
                                .is_some_and(|end| rule.ends_with(end) && rule.len() > end.len())
                    })
                };
                let mut both: Vec<_> = own.iter().filter(|r| within(other, r)).cloned().collect();
                for rule in other.iter().filter(|r| within(own, r)) {
                    if !both.contains(rule) {
                        both.push(rule.clone());
                    }
                }
                Some(both)
            }
        };
        Ok(Lists {
            networks: networks(self)?.within(&networks(other)?).texts(),
            names,
            pins: self
                .pins
                .iter()
                .filter(|(address, pin)| other.pins.get(*address) == Some(*pin))
                .map(|(address, pin)| (address.clone(), pin.clone()))
                .collect(),
        })
    }
}

fn follow_list(own: &mut Vec<String>, before: &[String], file: &[String]) {
    own.retain(|entry| file.contains(entry) || !before.contains(entry));
    for entry in file {
        if !before.contains(entry) && !own.contains(entry) {
            own.push(entry.clone());
        }
    }
}

/// As it is kept once somebody changed it in the portal.
#[derive(Clone, Serialize, Deserialize)]
struct Kept {
    generation: u64,
    allowed: Lists,
    /// What the file said when it was last looked at.
    file: Lists,
    /// What a later version wrote and this one does not know; kept as it is.
    #[serde(flatten)]
    later: BTreeMap<String, Value>,
}

impl Kept {
    fn read(txn: &Txn) -> io::Result<Option<Self>> {
        let unreadable = || io::Error::other("what applications may be opened cannot be read");
        let Some(bytes) = txn.get(NAMESPACE, KEY)? else {
            return Ok(None);
        };
        let kept: Self = serde_json::from_slice(bytes).map_err(|_| unreadable())?;
        kept.allowed
            .policy(&PolicyConfig {
                timeout_ms: 1,
                ..PolicyConfig::default()
            })
            .map_err(|_| unreadable())?;
        Ok(Some(kept))
    }

    fn write(&self, txn: &mut Txn) -> io::Result<()> {
        txn.put(NAMESPACE, KEY, serde_json::to_vec(self)?)
    }
}

/// A state that is put back allows nothing that is not allowed now: what was taken away since stays away, and so does what
/// only the state before knew of.
pub(crate) fn carry(now: &Txn, restored: &mut Txn, file: &PolicyConfig) -> io::Result<()> {
    let (current, previous) = (Kept::read(now)?, Kept::read(restored)?);
    if current.is_none() && previous.is_none() {
        return Ok(());
    }
    let file = Lists::of(file)?;
    let followed = |kept: Option<&Kept>| {
        kept.map_or_else(
            || file.clone(),
            |kept| {
                let mut lists = kept.allowed.clone();
                lists.follow(&kept.file, &file);
                lists
            },
        )
    };
    let generation = |kept: Option<&Kept>| kept.map_or(0, |kept| kept.generation);
    let both = followed(current.as_ref()).intersect(&followed(previous.as_ref()))?;
    Kept {
        generation: generation(current.as_ref()).max(generation(previous.as_ref())) + 1,
        allowed: both,
        file,
        later: current.map(|kept| kept.later).unwrap_or_default(),
    }
    .write(restored)
}

/// A change with everything found out that it needs from outside.
#[derive(Clone)]
enum Settled {
    As(AccessChange),
    Approved { address: String, pin: String },
}

/// The name somebody typed: a host name, or `*.` and a domain.
fn name_meant(typed: &str) -> Result<String, AccessRefusal> {
    let typed = typed.trim();
    // What people copy out of a browser has a scheme, a port and a path around the name.
    let host = if let Some((scheme, rest)) = typed.split_once("://") {
        let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
        parse_address(&format!("{scheme}://{host}"), true)
            .ok_or(AccessRefusal::NameText)?
            .hostname
    } else {
        typed.to_ascii_lowercase()
    };
    let rule = host.strip_suffix('.').unwrap_or(&host);
    // A domain of one label is a whole top level: `*.com` would be nearly every name there is.
    let wide = rule
        .strip_prefix("*.")
        .is_some_and(|domain| !domain.contains('.'));
    let labels = rule.strip_prefix("*.").unwrap_or(rule).split('.');
    if wide || !host_rule(rule) || labels.into_iter().any(|label| label.is_empty()) {
        return Err(AccessRefusal::NameText);
    }
    Ok(rule.to_owned())
}

/// Whether a network has addresses in it that no application may have: this server's own, or those of the machine it runs on.
fn never(network: &Cidr) -> bool {
    let own = ["100.100.100.200/32", "fd00:ec2::254/128"];
    let own = own.iter().filter_map(|text| Cidr::parse(text));
    networks::forbidden()
        .iter()
        .any(|block| network.covers(block) || block.covers(network))
        || own.into_iter().any(|block| block.covers(network))
}

/// What is allowed after a change, and what the change is about, as it is written.
fn changed(before: &Lists, change: &Settled) -> Result<(Lists, String), AccessRefusal> {
    let mut next = before.clone();
    let what = match change {
        Settled::Approved { address, pin } => {
            if !pin_key(address) {
                return Err(AccessRefusal::Address);
            }
            if next.pins.len() >= LIMIT && !next.pins.contains_key(address) {
                return Err(AccessRefusal::Full);
            }
            if next.pins.insert(address.clone(), pin.clone()).as_ref() == Some(pin) {
                return Err(AccessRefusal::Trusted);
            }
            address.clone()
        }
        Settled::As(AccessChange::Network(change)) => {
            let own = networks::Allowed::as_written(before.networks.iter())
                .ok_or(AccessRefusal::Unavailable)?;
            let (after, network) = own.changed(change)?;
            let taken_away = matches!(
                change,
                reach_gateway::member::console::portal::NetworkChange::Remove(_)
            );
            if !taken_away && Cidr::parse(&network).is_some_and(|network| never(&network)) {
                return Err(NetworkRefusal::Never.into());
            }
            next.networks = after.texts();
            network
        }
        Settled::As(AccessChange::AddName(typed)) => {
            let name = name_meant(typed)?;
            let names = next.names.get_or_insert_with(Vec::new);
            if names.contains(&name) {
                return Err(AccessRefusal::NameTaken);
            }
            if names.len() >= LIMIT {
                return Err(AccessRefusal::Full);
            }
            names.push(name.clone());
            name
        }
        Settled::As(AccessChange::RemoveName(name)) => {
            let names = next.names.as_mut().ok_or(AccessRefusal::NameGone)?;
            let at = names
                .iter()
                .position(|known| known == name.trim())
                .ok_or(AccessRefusal::NameGone)?;
            names.remove(at)
        }
        Settled::As(AccessChange::EveryName) => {
            if next.names.take().is_none() {
                return Err(NetworkRefusal::Same.into());
            }
            "Every name".into()
        }
        Settled::As(AccessChange::Withdraw(address)) => {
            let address = address.trim();
            next.pins
                .remove(address)
                .ok_or(AccessRefusal::CertificateGone)?;
            address.to_owned()
        }
        Settled::As(AccessChange::Approve { .. }) => return Err(AccessRefusal::Unavailable),
    };
    Ok((next, what))
}

/// A registered application: where it lies now and who has it.
struct Place {
    origin: String,
    host: String,
    /// `host:port`, as an approval names it.
    key: String,
    /// Nothing while its name is not found.
    addresses: Vec<String>,
    people: BTreeSet<String>,
}

impl Place {
    fn open(&self, policy: &DpPolicy) -> bool {
        policy.host_allowed(&self.host)
            && !self.addresses.is_empty()
            && self.addresses.iter().all(|a| policy.reaches(a, false))
    }

    /// Whether it is certain that it cannot be opened.
    fn outside(&self, policy: &DpPolicy) -> bool {
        !policy.host_allowed(&self.host) || self.addresses.iter().any(|a| !policy.reaches(a, false))
    }

    /// The host, with the port when it is not the usual one.
    fn shown(&self) -> &str {
        self.origin.trim_start_matches("https://")
    }
}

struct Lost {
    applications: Vec<String>,
    people: usize,
}

struct View {
    lists: Lists,
    policy: DpPolicy,
}

fn lost(places: &[Place], before: &View, after: &View) -> Lost {
    let gone = |place: &&Place| {
        place.open(&before.policy) && !place.open(&after.policy)
            || before.lists.pins.contains_key(&place.key)
                && !after.lists.pins.contains_key(&place.key)
    };
    let rows: Vec<_> = places.iter().filter(gone).collect();
    let applications: BTreeSet<_> = rows.iter().map(|place| place.shown().to_owned()).collect();
    let people: BTreeSet<_> = rows.iter().flat_map(|place| &place.people).collect();
    Lost {
        applications: applications.into_iter().collect(),
        people: people.len(),
    }
}

/// What somebody saw before they agreed to a change: what was allowed, what cannot be opened any more and what ends.
fn review(before: &Lists, lost: &Lost, browsers: &[String]) -> String {
    let seen = json!([before, lost.applications, lost.people, browsers]).to_string();
    format!("{:x}", Sha256::digest(seen))
}

/// What the journal says of a change.
fn summary(change: &Settled, lost: &Lost) -> (&'static str, String) {
    use reach_gateway::member::console::portal::NetworkChange;
    let (action, mut text) = match change {
        Settled::Approved { pin, .. } => (
            "application_certificate_approved",
            format!("Applications there are opened while the server has the key {pin}"),
        ),
        Settled::As(AccessChange::Network(NetworkChange::Add(_))) => (
            "application_network_added",
            "Applications may lie there".into(),
        ),
        Settled::As(AccessChange::Network(NetworkChange::Change { from, .. })) => (
            "application_network_changed",
            format!("Was {}", from.trim()),
        ),
        Settled::As(AccessChange::Network(NetworkChange::Remove(_))) => (
            "application_network_removed",
            "Applications may not lie there any more".into(),
        ),
        Settled::As(AccessChange::AddName(_)) => (
            "application_name_added",
            "Applications may have this name".into(),
        ),
        Settled::As(AccessChange::RemoveName(_)) => (
            "application_name_removed",
            "Applications may not have this name any more".into(),
        ),
        Settled::As(AccessChange::EveryName) => (
            "application_names_opened",
            "Applications may have any name".into(),
        ),
        Settled::As(AccessChange::Withdraw(_) | AccessChange::Approve { .. }) => (
            "application_certificate_withdrawn",
            "The approval of its certificate was withdrawn".into(),
        ),
    };
    if !lost.applications.is_empty() {
        text.push_str(&format!(
            "; cannot be opened now: {}",
            lost.applications.join(", ")
        ));
    }
    (action, text)
}

/// What the configuration says of the policy beside the roster file.
pub(crate) struct OfConfiguration {
    pub policy: PolicyConfig,
    /// Whether it says anything at all. Then the roster file must not say anything too.
    pub stated: bool,
}

pub(crate) struct Access {
    store: StateStore,
    resolver: Arc<dyn Resolver + Send + Sync>,
    prober: Arc<OpenSslProber>,
    live: LivePolicy,
    own: OfConfiguration,
    file: reach_sync::Mutex<PolicyConfig>,
    /// What is in force, as it was written.
    last: reach_sync::Mutex<Lists>,
    changing: reach_sync::Mutex<()>,
    unreadable: AtomicBool,
}

impl Access {
    /// Puts in force what the state says, or the file while the state says nothing. A state that cannot be read stops the
    /// start: the file could allow what somebody took away.
    pub(crate) fn open(
        store: StateStore,
        resolver: Arc<dyn Resolver + Send + Sync>,
        prober: Arc<OpenSslProber>,
        own: OfConfiguration,
        file: PolicyConfig,
    ) -> io::Result<Self> {
        let this = Self {
            live: LivePolicy::new(0, Lists::of(&file)?.policy(&file)?),
            store,
            resolver,
            prober,
            own,
            file: reach_sync::Mutex::new(file.clone()),
            last: Default::default(),
            changing: Default::default(),
            unreadable: AtomicBool::new(false),
        };
        this.adopt(file)?;
        Ok(this)
    }

    pub(crate) fn policy(&self) -> LivePolicy {
        self.live.clone()
    }

    /// Whether the state could not be read when it was last asked for. What was in force stays in force.
    pub(crate) fn unreadable(&self) -> bool {
        let _ = self.kept();
        self.unreadable.load(Ordering::Acquire)
    }

    fn kept(&self) -> io::Result<Option<Kept>> {
        let kept = self.store.begin_read().and_then(|txn| Kept::read(&txn));
        self.unreadable.store(kept.is_err(), Ordering::Release);
        kept
    }

    /// Reads what a roster file says of this. Nothing is changed by it.
    pub(crate) fn read_file(&self, roster: Option<PolicyConfig>) -> io::Result<PolicyConfig> {
        let file = match roster {
            Some(_) if self.own.stated => {
                return Err(invalid("network policy is defined by the central roster"))
            }
            Some(policy) => policy,
            None => self.own.policy.clone(),
        };
        let own = Lists::of(&file)?;
        own.policy(&file)?;
        // What an administrator chose is not replaced by a file while it cannot be read.
        if let Some(mut kept) = self.kept()? {
            kept.allowed.follow(&kept.file, &own);
            kept.allowed.policy(&file)?;
        }
        Ok(file)
    }

    /// Puts a file in force that was read again.
    pub(crate) fn adopt(&self, file: PolicyConfig) -> io::Result<()> {
        let _one_at_a_time = self.changing.lock().unwrap();
        let said = Lists::of(&file)?;
        let mut txn = self.store.begin()?;
        let kept = Kept::read(&txn);
        self.unreadable.store(kept.is_err(), Ordering::Release);
        let before = self.live.now();
        let (lists, generation) = match kept? {
            None => (said, before.generation + 1),
            Some(mut kept) => {
                if kept.file != said {
                    kept.allowed.follow(&kept.file, &said);
                    kept.file = said;
                    kept.generation += 1;
                    kept.write(&mut txn)?;
                    txn.commit()?;
                    observe::event("application_access_followed_file", &[]);
                }
                (kept.allowed, kept.generation)
            }
        };
        let policy = lists.policy(&file)?;
        *self.file.lock().unwrap() = file;
        *self.last.lock().unwrap() = lists;
        self.live.replace(generation, policy);
        Ok(())
    }

    fn view(&self, lists: Lists) -> io::Result<View> {
        let policy = lists.policy(&self.file.lock().unwrap())?;
        Ok(View { lists, policy })
    }

    /// What the state says now, or the file while the state says nothing.
    fn standing(&self) -> io::Result<(View, Option<u64>)> {
        let kept = self.kept()?;
        let generation = kept.as_ref().map(|kept| kept.generation);
        let lists = match kept {
            Some(kept) => kept.allowed,
            None => Lists::of(&self.file.lock().unwrap())?,
        };
        Ok((self.view(lists)?, generation))
    }

    /// Every registered application, with the addresses it has now.
    async fn places(&self, registry: &Registry, auth: &MemberAuth) -> io::Result<Vec<Place>> {
        let mut places: BTreeMap<(String, bool), Place> = BTreeMap::new();
        for owner in auth.active_owners() {
            for site in registry.list(&owner).map_err(io::Error::other)? {
                let Some(address) = parse_address(&site.origin, false) else {
                    continue;
                };
                let entry = places.entry((site.origin.clone(), site.kind == Kind::Dp));
                let place = entry.or_insert_with(|| Place {
                    key: format!("{}:{}", address.hostname, address.port),
                    host: address.hostname,
                    origin: site.origin,
                    addresses: vec![],
                    people: BTreeSet::new(),
                });
                place.people.insert(auth.display_member(&owner));
            }
        }
        let hosts: BTreeSet<_> = places.values().map(|place| place.host.clone()).collect();
        let until = tokio::time::Instant::now() + LOOKUPS;
        let found: BTreeMap<_, _> = futures_util::stream::iter(hosts.into_iter().enumerate())
            .map(|(number, host)| {
                let resolver = self.resolver.clone();
                async move {
                    let asked = host.clone();
                    let looked = tokio::task::spawn_blocking(move || {
                        if Ip::parse(&asked).is_some() {
                            return vec![asked];
                        }
                        // The seats of the name service are given out per asker. These are of one page.
                        let asker = format!("page-{}", number % LOOKUPS_AT_ONCE);
                        resolver.resolve_for(&asker, &asked).unwrap_or_default()
                    });
                    let found = tokio::time::timeout_at(until, looked).await;
                    (host, found.ok().and_then(Result::ok).unwrap_or_default())
                }
            })
            .buffer_unordered(LOOKUPS_AT_ONCE)
            .collect()
            .await;
        let mut places: Vec<_> = places.into_values().collect();
        for place in &mut places {
            place.addresses = found.get(&place.host).cloned().unwrap_or_default();
        }
        Ok(places)
    }

    pub(crate) async fn state(&self, workers: &Workers) -> Option<AccessState> {
        let (registry, auth) = workers.registered();
        let places = self.places(registry, auth).await.ok()?;
        // What cannot be read stays as it is in force. It is shown, and nothing of it can be changed.
        let (View { lists, policy }, generation, readable) = match self.standing() {
            Ok((view, generation)) => (view, generation, true),
            Err(_) => {
                let last = self.last.lock().unwrap().clone();
                (self.view(last).ok()?, None, false)
            }
        };
        let named = |fits: &dyn Fn(&Place) -> bool| -> Vec<String> {
            let shown: BTreeSet<_> = places
                .iter()
                .filter(|p| fits(p))
                .map(Place::shown)
                .collect();
            shown.into_iter().map(str::to_owned).collect()
        };
        let networks = lists.networks.iter().map(|text| {
            let network = Cidr::parse(text);
            Allowed {
                what: text.clone(),
                applications: named(&|place| {
                    place.addresses.iter().any(|address| {
                        Ip::parse(address)
                            .is_some_and(|ip| network.is_some_and(|n| n.contains(&ip.normalized())))
                    })
                }),
            }
        });
        let names = lists.names.as_ref().map(|names| {
            let row = |name: &String| Allowed {
                what: name.clone(),
                applications: named(&|place| match name.strip_prefix('*') {
                    Some(end) => place.host.ends_with(end) && place.host.len() > end.len(),
                    None => place.host == *name,
                }),
            };
            names.iter().map(row).collect()
        });
        let certificates = lists.pins.iter().map(|(address, pin)| ApprovedCertificate {
            address: address.clone(),
            pin: pin.clone(),
            applications: named(&|place| place.key == *address),
        });
        Some(AccessState {
            readable,
            generation,
            networks: networks.collect(),
            names,
            certificates: certificates.collect(),
            outside: named(&|place| place.outside(&policy)),
        })
    }

    /// Which part of an address is not allowed: its name or where it leads. Blocks on the name service.
    pub(crate) fn outside(&self, origin: &str) -> Option<AccessRefusal> {
        self.reached(origin).err()
    }

    /// Where an address leads, when that is allowed.
    fn reached(&self, origin: &str) -> Result<(String, u16, String), AccessRefusal> {
        let policy = self.live.now().policy.clone();
        let address = parse_address(origin, false).ok_or(AccessRefusal::Address)?;
        let (host, port) = (address.hostname, address.port);
        if !policy.host_allowed(&host) {
            return Err(AccessRefusal::NameOutside(host));
        }
        match policy.resolve_destination(self.resolver.as_ref(), &host, false, false) {
            Ok(found) => {
                let first = found.into_iter().next().ok_or(AccessRefusal::Unresolved)?;
                Ok((host, port, first))
            }
            Err(Refusal::AddressForbidden) => {
                let found = if Ip::parse(&host).is_some() {
                    vec![host]
                } else {
                    self.resolver.resolve(&host).unwrap_or_default()
                };
                let outside = found
                    .into_iter()
                    .filter(|address| !policy.reaches(address, false))
                    .collect();
                Err(AccessRefusal::NetworkOutside(outside))
            }
            Err(_) => Err(AccessRefusal::Unresolved),
        }
    }

    /// Looks at the certificate of a server that may be connected to, and says what it is and nothing else of the server.
    /// Blocks on the name service and the server.
    fn seen(&self, origin: &str) -> Result<(ShownCertificate, String), AccessRefusal> {
        let (host, port, reached) = self.reached(origin)?;
        let ip = reached.parse().map_err(|_| AccessRefusal::Unresolved)?;
        let found = self
            .prober
            .describe(ip, &host, port, PROBE)
            .map_err(|_| AccessRefusal::Unreachable)?;
        let (standing, _) = self.standing().map_err(|_| AccessRefusal::Unavailable)?;
        let (address, pin) = (format!("{host}:{port}"), found.facts.pin());
        let facts = &found.facts.certificate;
        let at = |ms: i64| u64::try_from(ms).unwrap_or_default();
        let shown = ShownCertificate {
            approved: standing.lists.pins.get(&address).map(|own| *own == pin),
            address,
            reached,
            subject: found.subject,
            issuer: found.issuer,
            names: found.names,
            not_before: at(facts.not_before_ms),
            not_after: at(facts.not_after_ms),
            sha256: found.sha256,
            trusted: found.facts.verification_error == 0,
            names_it: found.facts.verification_error != -200,
        };
        Ok((shown, pin))
    }

    pub(crate) async fn look(
        self: &Arc<Self>,
        origin: &str,
    ) -> Result<ShownCertificate, AccessRefusal> {
        let (this, origin) = (self.clone(), origin.to_owned());
        tokio::task::spawn_blocking(move || this.seen(&origin).map(|(shown, _)| shown))
            .await
            .unwrap_or(Err(AccessRefusal::Unavailable))
    }

    /// Looks again at a certificate that is to be approved: it is the one the person looked at, or nothing is approved.
    fn approvable(&self, origin: &str, sha256: &str) -> Result<Settled, AccessRefusal> {
        let (shown, pin) = self.seen(origin)?;
        if shown.sha256 != sha256 {
            return Err(AccessRefusal::OtherCertificate);
        }
        if shown.trusted && shown.approved.is_none() {
            return Err(AccessRefusal::Trusted);
        }
        let now = crate::now();
        if now < shown.not_before || now > shown.not_after {
            return Err(AccessRefusal::NotValidNow);
        }
        Ok(Settled::Approved {
            address: shown.address,
            pin,
        })
    }

    async fn settle(self: &Arc<Self>, change: AccessChange) -> Result<Settled, AccessRefusal> {
        let AccessChange::Approve {
            address,
            certificate,
        } = change
        else {
            return Ok(Settled::As(change));
        };
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.approvable(&address, &certificate))
            .await
            .unwrap_or(Err(AccessRefusal::Unavailable))
    }

    /// What a change takes away now.
    async fn found(
        &self,
        workers: &Workers,
        change: &Settled,
        places: &[Place],
    ) -> Result<(AccessImpact, Vec<String>), AccessRefusal> {
        let unavailable = |_| AccessRefusal::Unavailable;
        let (before, _) = self.standing().map_err(unavailable)?;
        let (after, _) = changed(&before.lists, change)?;
        let after = self.view(after).map_err(unavailable)?;
        let lost = lost(places, &before, &after);
        let browsers = workers.resting_on_less(&after.policy).await;
        Ok((
            AccessImpact {
                review: review(&before.lists, &lost, &browsers),
                applications: lost.applications,
                people: lost.people,
                browsers: browsers.len(),
            },
            browsers,
        ))
    }

    pub(crate) async fn impact(
        self: &Arc<Self>,
        workers: &Workers,
        change: AccessChange,
    ) -> Result<AccessImpact, AccessRefusal> {
        let change = self.settle(change).await?;
        let (registry, auth) = workers.registered();
        let places = self.places(registry, auth).await;
        let places = places.map_err(|_| AccessRefusal::Unavailable)?;
        let (impact, _) = self.found(workers, &change, &places).await?;
        Ok(impact)
    }

    /// Writes a change with its entry in the journal, and puts it in force. It is made from what the state says, and not from
    /// what this process remembers of it.
    fn write(
        &self,
        actor: &str,
        now: u64,
        change: &Settled,
        places: &[Place],
        agreed: Option<(&str, &[String])>,
    ) -> Result<(String, Lost), AccessRefusal> {
        let unavailable = |_| AccessRefusal::Unavailable;
        let _one_at_a_time = self.changing.lock().unwrap();
        let mut txn = self.store.begin().map_err(unavailable)?;
        let kept = Kept::read(&txn);
        self.unreadable.store(kept.is_err(), Ordering::Release);
        let kept = kept.map_err(unavailable)?;
        let file = Lists::of(&self.file.lock().unwrap()).map_err(unavailable)?;
        let standing = kept.as_ref().map_or(&file, |kept| &kept.allowed).clone();
        let before = self.view(standing).map_err(unavailable)?;
        let (after, what) = changed(&before.lists, change)?;
        let after = self.view(after).map_err(unavailable)?;
        let lost = lost(places, &before, &after);
        if agreed.is_some_and(|(seen, browsers)| seen != review(&before.lists, &lost, browsers)) {
            return Err(AccessRefusal::Changed);
        }
        let last = kept.as_ref().map_or(0, |kept| kept.generation);
        let in_force = after.lists.clone();
        let next = Kept {
            generation: last.max(self.live.now().generation) + 1,
            allowed: after.lists,
            file: kept.as_ref().map_or(file, |kept| kept.file.clone()),
            later: kept.map(|kept| kept.later).unwrap_or_default(),
        };
        next.write(&mut txn).map_err(unavailable)?;
        let (action, summary) = summary(change, &lost);
        let entry = Entry {
            actor,
            action,
            kind: "application_access",
            target: &what,
            team: None,
            success: true,
            summary,
        };
        journal::append(&mut txn, now, entry).map_err(|_| AccessRefusal::Unavailable)?;
        txn.commit().map_err(unavailable)?;
        *self.last.lock().unwrap() = in_force;
        self.live.replace(next.generation, after.policy);
        Ok((what, lost))
    }

    pub(crate) async fn change(
        self: &Arc<Self>,
        workers: &Workers,
        caller: &Caller,
        now: u64,
        change: AccessChange,
        reviewed: Option<String>,
    ) -> Result<AccessDone, AccessRefusal> {
        let change = self.settle(change).await?;
        let (registry, auth) = workers.registered();
        let places = self.places(registry, auth).await;
        let places = places.map_err(|_| AccessRefusal::Unavailable)?;
        let (_, browsers) = self.found(workers, &change, &places).await?;
        let (this, caller) = (self.clone(), caller.clone());
        let ((what, lost), actor) = tokio::task::spawn_blocking(move || {
            let agreed = reviewed.as_deref().map(|seen| (seen, browsers.as_slice()));
            caller
                .administrator(false, |name| {
                    this.write(name, now, &change, &places, agreed)
                        .map(|done| (done, name.to_owned()))
                })
                .unwrap_or(Err(AccessRefusal::Unavailable))
        })
        .await
        .unwrap_or(Err(AccessRefusal::Unavailable))?;
        let (ended, clean) = workers.end_out_of_policy().await;
        if ended > 0 {
            self.tell(&actor, now, &what, ended, clean);
        }
        observe::event("application_access_changed", &[("ended", &ended)]);
        Ok(AccessDone {
            what,
            impact: AccessImpact {
                applications: lost.applications,
                people: lost.people,
                browsers: ended,
                review: String::new(),
            },
            clean,
        })
    }

    /// One more line in the journal, of what a change ended.
    fn tell(&self, actor: &str, now: u64, what: &str, ended: usize, clean: bool) {
        let summary = format!(
            "{ended} open {} ended, because what {} open is not allowed any more{}",
            if ended == 1 { "browser" } else { "browsers" },
            if ended == 1 { "it had" } else { "they had" },
            if clean {
                ""
            } else {
                "; not all are closed yet"
            }
        );
        let entry = Entry {
            actor,
            action: "application_browsers_ended",
            kind: "application_access",
            target: what,
            team: None,
            success: true,
            summary,
        };
        if journal::record(&self.store, now, entry).is_err() {
            observe::event("application_access_journal_not_written", &[]);
        }
    }
}

#[cfg(test)]
mod tests;
