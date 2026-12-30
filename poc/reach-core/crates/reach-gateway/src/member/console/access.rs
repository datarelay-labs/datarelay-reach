//! Which web applications and DPs may be opened: the networks they may lie in, the names they may have, and the certificates
//! that hold although no authority vouches for them. A Platform Administrator reads and changes this, and a change holds at
//! once.
//!
//! It bounds what this server connects to, so changing it asks for the password like everything else that administers the
//! server. An attempt of somebody else is written to the journal.
use super::api::{ask_password, iso, parsed, Answer, Refused};
use super::portal::{Actor, NetworkChange, NetworkRefusal, Portal};
use super::{Console, HeaderMap, StatusCode};
use crate::member::journal::Entry;
use serde::Deserialize;
use serde_json::{json, Value};

/// One entry of what is allowed, with the registered applications it is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Allowed {
    pub what: String,
    pub applications: Vec<String>,
}

/// An address whose certificate was approved, and the key it must have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovedCertificate {
    pub address: String,
    pub pin: String,
    pub applications: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessState {
    /// Whether the state this is kept in can be read. If not, this is what stays in force, and nothing can be changed.
    pub readable: bool,
    /// Counts the changes; `None` while everything is as the configuration file says.
    pub generation: Option<u64>,
    pub networks: Vec<Allowed>,
    /// `None` while every name is allowed.
    pub names: Option<Vec<Allowed>>,
    pub certificates: Vec<ApprovedCertificate>,
    /// Registered applications that cannot be opened, because their name or their network is not allowed.
    pub outside: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccessChange {
    Network(NetworkChange),
    /// Allows a name, or `*.` and a domain. While every name is allowed, it is the first one of a list: no other is allowed then.
    AddName(String),
    RemoveName(String),
    /// Allows every name again.
    EveryName,
    /// Approves the certificate the address shows, which must be the one with this SHA-256.
    Approve {
        address: String,
        certificate: String,
    },
    Withdraw(String),
}

/// What a change takes away: the applications nobody can open after it, how many people have one of them, and how many
/// browsers are open on what does not hold any more.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccessImpact {
    pub applications: Vec<String>,
    pub people: usize,
    pub browsers: usize,
    /// Stands for all of this and for what was allowed when it was found. A change that is made on it holds only while it is so.
    pub review: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessDone {
    /// What was changed, as it is written now.
    pub what: String,
    pub impact: AccessImpact,
    /// Whether everything that had to end is closed.
    pub clean: bool,
}

/// The certificate a server shows, for whoever decides about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShownCertificate {
    /// `host:port`, as it is kept.
    pub address: String,
    /// The numeric address that was asked.
    pub reached: String,
    pub subject: String,
    pub issuer: String,
    pub names: Vec<String>,
    pub not_before: u64,
    pub not_after: u64,
    pub sha256: String,
    /// Whether it is accepted without any approval.
    pub trusted: bool,
    /// Whether it was issued for this name. An approval holds for the key, also where this is not so.
    pub names_it: bool,
    /// Whether an approval is there for this address, and whether it is this certificate's.
    pub approved: Option<bool>,
}

/// Why everything stays as it was.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccessRefusal {
    Network(NetworkRefusal),
    /// Not a name, nor `*.` and a domain.
    NameText,
    NameTaken,
    NameGone,
    /// No address of a server.
    Address,
    /// The name is not among the allowed ones.
    NameOutside(String),
    /// The addresses it has that lie in no allowed network.
    NetworkOutside(Vec<String>),
    Unresolved,
    Unreachable,
    /// An authority vouches for it, so there is nothing to approve.
    Trusted,
    /// Its time has not begun or is over. No approval helps there.
    NotValidNow,
    /// The server shows another certificate than the one that was looked at.
    OtherCertificate,
    CertificateGone,
    Full,
    /// What it takes away is not what was agreed to any more.
    Changed,
    Unavailable,
}

impl From<NetworkRefusal> for AccessRefusal {
    fn from(why: NetworkRefusal) -> Self {
        match why {
            NetworkRefusal::Changed => Self::Changed,
            NetworkRefusal::Unavailable => Self::Unavailable,
            why => Self::Network(why),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct One {
    value: String,
    /// What `preview` answered with. What takes something away is done only as it was seen.
    #[serde(default)]
    review: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Move {
    from: String,
    value: String,
    #[serde(default)]
    review: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Every {
    #[serde(default)]
    review: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Look {
    address: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approve {
    address: String,
    certificate: String,
    #[serde(default)]
    review: Option<String>,
}

fn stale(text: impl Into<String>) -> Refused {
    Refused::new(StatusCode::CONFLICT, "STALE", text)
}

fn network_refused(why: NetworkRefusal, typed: &str) -> Refused {
    match why {
        NetworkRefusal::Text => Refused::invalid(format!("“{typed}” is neither an IP address nor a network. Enter one address, such as 10.20.30.5, or a network, such as 10.20.30.0/24.")),
        NetworkRefusal::Loose(network) => Refused::invalid(format!("{typed} is an address inside the network {network}. Enter {network} for the whole network, or the address without the slash for that one server.")),
        NetworkRefusal::Everything => Refused::invalid("This would allow every address there is. Enter the networks your applications are in."),
        NetworkRefusal::Never => Refused::invalid(format!("{typed} is or contains this server itself, or addresses no application has. It cannot be allowed.")),
        NetworkRefusal::Taken => Refused::conflict(format!("{typed} is allowed already.")),
        NetworkRefusal::Same => Refused::conflict("Nothing is different from what is allowed now."),
        NetworkRefusal::Full => Refused::conflict("There is no room for more networks. Put several into one, or remove one."),
        NetworkRefusal::Gone => stale("This network is not in the list any more. Look at the page again."),
        NetworkRefusal::Changed => refused(AccessRefusal::Changed, typed),
        NetworkRefusal::Unavailable => refused(AccessRefusal::Unavailable, typed),
    }
}

/// The words for whoever administers the server. `typed` is what they entered.
pub(super) fn refused(why: AccessRefusal, typed: &str) -> Refused {
    match why {
        AccessRefusal::Network(why) => network_refused(why, typed),
        AccessRefusal::NameText => Refused::invalid(format!("“{typed}” is not a host name. Enter one, such as app.example.com, or *.example.com for every name below a domain.")),
        AccessRefusal::NameTaken => Refused::conflict(format!("{typed} is allowed already.")),
        AccessRefusal::NameGone => stale("This name is not in the list any more. Look at the page again."),
        AccessRefusal::Address => Refused::invalid(format!("“{typed}” is not an address Reach can open. Enter it as https://app.example.com, with a port when it needs one.")),
        AccessRefusal::NameOutside(name) => Refused::new(StatusCode::CONFLICT, "NAME_OUTSIDE", format!("{name} is not among the names applications may have. Allow it under Administration, Application access. That holds at once, and nothing is restarted.")).hint(name),
        AccessRefusal::NetworkOutside(addresses) => {
            let address = addresses.into_iter().next().unwrap_or_default();
            let place = if address.is_empty() || typed.contains(&address) { typed.to_owned() } else { format!("{typed} leads to {address}, which") };
            Refused::new(StatusCode::CONFLICT, "NETWORK_OUTSIDE", format!("{place} is outside the networks applications may lie in, so Reach does not connect to it. Allow it under Administration, Application access. That holds at once, and nothing is restarted.")).hint(address)
        }
        AccessRefusal::Unresolved => Refused::conflict(format!("No server was found under {typed}. Check the spelling, and whether the name is known where Reach runs.")),
        AccessRefusal::Unreachable => Refused::conflict(format!("{typed} does not answer over HTTPS. Check the address and the port, and whether it can be reached from where Reach runs.")),
        AccessRefusal::Trusted => Refused::conflict(format!("The certificate of {typed} is trusted already. There is nothing to approve.")),
        AccessRefusal::NotValidNow => Refused::conflict(format!("The certificate of {typed} is not valid at this time. Reach does not connect with it, and an approval does not change that. The server needs a new one.")),
        AccessRefusal::OtherCertificate => stale(format!("{typed} shows another certificate now than the one you looked at. Nothing was approved. Look at it again.")),
        AccessRefusal::CertificateGone => stale("There is no approval for this address any more. Look at the page again."),
        AccessRefusal::Full => Refused::conflict("There is no room for more. Remove what is not needed any more."),
        AccessRefusal::Changed => stale("What this takes away is different now. Nothing was changed. Look at it again."),
        AccessRefusal::Unavailable => Refused::unavailable("This cannot be done right now. Nothing was changed. Try again in a moment."),
    }
}

fn not_offered() -> Refused {
    Refused::new(
        StatusCode::NOT_FOUND,
        "NOT_OFFERED",
        "This server does not offer this.",
    )
}

fn service(c: &Console) -> Result<&dyn Portal, Refused> {
    c.portal.as_deref().ok_or_else(not_offered)
}

fn administers(c: &Console, actor: &Actor) -> Result<(), Refused> {
    if c.auth.server_admin(&actor.member) {
        return Ok(());
    }
    Err(Refused::new(
        StatusCode::FORBIDDEN,
        "FORBIDDEN",
        "Only a Platform Administrator changes which applications may be opened.",
    ))
}

fn row(allowed: &Allowed) -> Value {
    json!({"value": allowed.what, "applications": allowed.applications})
}

pub(super) async fn read(c: &Console, actor: &Actor) -> Answer {
    administers(c, actor)?;
    let state = service(c)?.access_state().await.ok_or_else(not_offered)?;
    let rows = |list: &[Allowed]| list.iter().map(row).collect::<Vec<_>>();
    let certificates: Vec<_> = state
        .certificates
        .iter()
        .map(|kept| json!({"address": kept.address, "key": kept.pin, "applications": kept.applications}))
        .collect();
    let source = if state.generation.is_some() {
        "portal"
    } else {
        "file"
    };
    Ok(
        json!({"networks": rows(&state.networks), "names": state.names.as_deref().map(rows),
        "certificates": certificates, "outside": state.outside, "readable": state.readable,
        "generation": state.generation, "source": source}),
    )
}

fn told(impact: &AccessImpact) -> Value {
    json!({"applications": impact.applications, "people": impact.people, "browsers": impact.browsers, "review": impact.review})
}

fn looked(found: &ShownCertificate) -> Value {
    json!({"address": found.address, "reached": found.reached, "subject": found.subject, "issuer": found.issuer,
        "names": found.names, "notBefore": iso(found.not_before), "notAfter": iso(found.not_after),
        "certificate": found.sha256, "trusted": found.trusted, "namesIt": found.names_it, "approved": found.approved})
}

/// What was asked for: what the person typed, the change, and what they saw of it before.
fn asked(action: &str, input: Value) -> Result<(String, AccessChange, Option<String>), Refused> {
    let one = |input| parsed::<One>(input);
    Ok(match action {
        "add-network" => {
            let one = one(input)?;
            let typed = one.value.trim().to_owned();
            let change = AccessChange::Network(NetworkChange::Add(one.value));
            (typed, change, one.review)
        }
        "remove-network" => {
            let one = one(input)?;
            let typed = one.value.trim().to_owned();
            let change = AccessChange::Network(NetworkChange::Remove(one.value));
            (typed, change, one.review)
        }
        "change-network" => {
            let to: Move = parsed(input)?;
            let typed = to.value.trim().to_owned();
            let change = NetworkChange::Change {
                from: to.from,
                to: to.value,
            };
            (typed, AccessChange::Network(change), to.review)
        }
        "add-name" => {
            let one = one(input)?;
            let typed = one.value.trim().to_owned();
            (typed, AccessChange::AddName(one.value), one.review)
        }
        "remove-name" => {
            let one = one(input)?;
            let typed = one.value.trim().to_owned();
            (typed, AccessChange::RemoveName(one.value), one.review)
        }
        "every-name" => {
            let every: Every = parsed(input)?;
            (String::new(), AccessChange::EveryName, every.review)
        }
        "approve" => {
            let asked: Approve = parsed(input)?;
            let address = super::applications::origin(&asked.address)?;
            let change = AccessChange::Approve {
                address: address.clone(),
                certificate: asked.certificate,
            };
            (address, change, asked.review)
        }
        "withdraw" => {
            let one = one(input)?;
            let typed = one.value.trim().to_owned();
            (typed, AccessChange::Withdraw(one.value), one.review)
        }
        _ => return Err(not_offered()),
    })
}

/// Whether a change can only add, so that nobody has to look at what it takes away first.
fn only_adds(change: &AccessChange) -> bool {
    matches!(
        change,
        AccessChange::Network(NetworkChange::Add(_)) | AccessChange::EveryName
    )
}

pub(super) async fn write(
    c: &Console,
    headers: &HeaderMap,
    actor: &Actor,
    action: &str,
    input: Value,
) -> Answer {
    let own = c.auth.display_member(&actor.member);
    // `preview` says what a change takes away. It is asked like the change itself and changes nothing.
    let (preview, action) = match action.strip_prefix("preview-") {
        Some(action) => (true, action),
        None => (false, action),
    };
    if let Err(why) = administers(c, actor) {
        let target = ["value", "address"]
            .iter()
            .find_map(|key| input[*key].as_str());
        if !preview && action != "look" {
            let _ = c.auth.note(Entry {
                actor: &own,
                action: "application_access_changed",
                kind: "application_access",
                target: target.unwrap_or_default(),
                team: None,
                success: false,
                summary: why.message.clone(),
            });
        }
        return Err(why);
    }
    let api = service(c)?;
    if action == "look" && !preview {
        let asked: Look = parsed(input)?;
        let address = super::applications::origin(&asked.address)?;
        let found = api.look_at_certificate(&address).await;
        return found
            .map(|found| looked(&found))
            .map_err(|why| refused(why, &address));
    }
    let (typed, change, review) = asked(action, input)?;
    if preview {
        let impact = api.access_impact(change).await;
        return impact
            .map(|impact| told(&impact))
            .map_err(|why| refused(why, &typed));
    }
    if review.is_none() && !only_adds(&change) {
        return Err(refused(AccessRefusal::Changed, &typed));
    }
    if !c.auth.password_confirmed(headers) {
        return Err(ask_password());
    }
    let done = api
        .change_access(
            c.caller.as_ref().ok_or_else(Refused::forbidden)?,
            c.auth.clock_ms(),
            change,
            review,
        )
        .await
        .map_err(|why| refused(why, &typed))?;
    let mut answer = told(&done.impact);
    answer.as_object_mut().map(|answer| answer.remove("review"));
    answer["value"] = json!(done.what);
    answer["warning"] = json!((!done.clean).then_some("Access is refused already. A browser that was open could not be closed yet; look at the open Work."));
    Ok(answer)
}
