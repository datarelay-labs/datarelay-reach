//! Accounts: who may sign in to this Reach, with which password, and what each person may do here.
//!
//! An administrator makes an account with an ID, an initial password, a team and a role; the person signs in with it at once
//! and chooses a password of their own first. Members of the roster file come along as they are: their connections, Work,
//! registrations and sign-ins hang on `seed`, which starts as what their earlier code gave them and does not change with a
//! password. The code itself signs in only until a password is set, and never again after it.
//!
//! Two kinds of administrator exist. A platform administrator manages every team and this server. A Team Administrator manages the
//! people of one team and nothing else. Every change is decided here, whatever a page offered.
use super::{
    journal::{self, Entry},
    sign_in::End,
    team::{Directory, Engine, Refusal, Role},
    *,
};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use reach_state::{StateStore, Txn};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io, sync::LazyLock};

pub const NAMESPACE: &str = "accounts";
const KEY: &str = "accounts.json";
pub const MAX_ACCOUNTS: usize = 1024;
pub const MIN_PASSWORD: usize = 10;
pub const MAX_PASSWORD: usize = 128;
/// How long a password that was just entered vouches for a change of the server.
pub const CONFIRMED_MS: u64 = 15 * 60_000;

/// What signs a person in.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Secret {
    /// The digest of the code the person was given before there were passwords.
    Code(String),
    /// A salted Argon2id hash (PHC format).
    Password(String),
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Account {
    /// What the person's access is derived from. Everything that was connected with the access of before is over when it is
    /// replaced, so stopping an account holds even if some of what it had open could not be closed at that moment.
    pub(super) seed: String,
    pub(super) secret: Secret,
    /// The password was given by somebody else. Nothing but choosing a new one is open until it is changed.
    pub(super) must_change: bool,
    pub(super) server_admin: bool,
    pub(super) disabled: Option<u64>,
    pub(super) engines_off: Vec<Engine>,
    /// The desktops the person may use. Without it, those the roster file names for them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) desktops: Option<Vec<String>>,
    created: u64,
    /// Sign-ins from before this moment are over.
    pub(super) password_at: u64,
    /// Counts the passwords.
    pub(super) credential: u64,
    #[serde(default)]
    pub(super) policy: u64,
    #[serde(default)]
    pub(super) authority_epoch: u64,
    /// The second factor, when the person turned one on.
    // Explicit null distinguishes an account without a factor from incomplete recovery data.
    #[serde(default)]
    pub(super) mfa: Option<mfa::Factor>,
    #[serde(default)]
    pub(super) recovery_review: bool,
    /// When the person signed in last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) signed_in: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timezone: Option<String>,
    /// What a later version wrote and this one does not know; kept as it is.
    #[serde(flatten)]
    later: BTreeMap<String, serde_json::Value>,
}

impl Account {
    /// The account of somebody the roster file or an earlier enrollment knows by the digest of a code.
    fn adopted(code_hash: &str) -> Self {
        Self {
            seed: code_hash.to_owned(),
            secret: Secret::Code(code_hash.to_owned()),
            must_change: true,
            server_admin: false,
            disabled: None,
            engines_off: vec![],
            desktops: None,
            created: 0,
            password_at: 0,
            credential: 0,
            policy: 0,
            authority_epoch: 0,
            mfa: None,
            recovery_review: false,
            signed_in: None,
            timezone: None,
            later: BTreeMap::new(),
        }
    }

    fn set_password(&mut self, hash: String, must_change: bool, now: u64) {
        self.secret = Secret::Password(hash);
        self.must_change = must_change;
        self.password_at = now;
        self.credential += 1;
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct Book {
    pub(super) accounts: BTreeMap<String, Account>,
    /// Deleted accounts. The roster file may still name them; it does not bring them back.
    pub(super) deleted: BTreeMap<String, u64>,
    /// The time zone times are shown in to whoever chose none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timezone: Option<String>,
    /// What a later version wrote and this one does not know; kept as it is.
    #[serde(flatten)]
    later: BTreeMap<String, serde_json::Value>,
}

impl Book {
    pub(super) fn load(txn: &Txn) -> io::Result<Self> {
        let Some(bytes) = txn.get(NAMESPACE, KEY)? else {
            return Ok(Self::default());
        };
        let invalid = || io::Error::other("invalid accounts");
        let book: Self = serde_json::from_slice(bytes).map_err(|_| invalid())?;
        let sound = book.accounts.iter().all(|(id, account)| {
            team::valid(id)
                && is_digest(&account.seed)
                && match &account.secret {
                    Secret::Code(hash) => is_digest(hash),
                    Secret::Password(hash) => PasswordHash::new(hash).is_ok(),
                }
        });
        sound.then_some(book).ok_or_else(invalid)
    }

    pub(super) fn save(&self, txn: &mut Txn) -> io::Result<()> {
        txn.put(NAMESPACE, KEY, serde_json::to_vec(self)?)
    }

    /// Refuses a state whose accounts cannot be read.
    pub fn verify(txn: &Txn) -> io::Result<()> {
        Self::load(txn).map(|_| ())
    }
}

pub fn verify(txn: &Txn) -> io::Result<()> {
    Book::verify(txn)
}

/// Everybody the state knows an account of.
pub fn people(txn: &Txn) -> io::Result<Vec<String>> {
    Ok(Book::load(txn)?.accounts.into_keys().collect())
}

fn is_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// What `password_problem` asks for, for the person who is about to choose one.
pub const RULES: &str = "It has 10 to 128 characters, does not contain the username, does not begin or end with a space, does not begin with a common word such as password or 12345678, and is not the one you have now.";

/// Why a password cannot be taken, for the person who chose it.
pub fn password_problem(id: &str, password: &str) -> Option<&'static str> {
    let length = password.chars().count();
    if length < MIN_PASSWORD || password.encode_utf16().count() > MAX_PASSWORD {
        return Some("Use 10 to 128 characters.");
    }
    if password.chars().any(char::is_control) || password.trim() != password {
        return Some(
            "A password has no control characters and does not begin or end with a space.",
        );
    }
    let (plain, id) = (password.to_lowercase(), id.to_lowercase());
    if id.len() >= 3 && plain.contains(&id) {
        return Some("A password does not contain the username.");
    }
    let first = plain.chars().next();
    if plain.chars().all(|c| Some(c) == first)
        || ["password", "12345678", "qwertyui", "datarelay"]
            .iter()
            .any(|common| plain.starts_with(common))
    {
        return Some("This password is easy to guess. Choose another one.");
    }
    None
}

/// Password hashes take memory and time on purpose. Only a few are worked on at once, so that a flood of tries does not
/// take the machine away from Work.
pub(super) mod slots;

/// Takes a while. Not for a thread that answers others, and only with a turn (`MemberAuth::hash_password`).
fn hash_password(password: &str) -> Result<String, Refusal> {
    let mut salt = [0; 16];
    getrandom::fill(&mut salt).map_err(|_| Refusal::Unavailable)?;
    let salt = SaltString::encode_b64(&salt).map_err(|_| Refusal::Unavailable)?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| Refusal::Unavailable)
}

impl Secret {
    /// Takes a while when it is a password. Not under a lock others wait for.
    pub(super) fn fits(
        &self,
        given: &str,
        turns: &slots::Turns,
        source: &str,
        session: bool,
    ) -> Option<bool> {
        let _slot = if matches!(self, Secret::Password(_)) {
            Some(turns.take(source, session)?)
        } else {
            None
        };
        Some(match self {
            Secret::Code(hash) => bool::from(
                hash.as_bytes()
                    .ct_eq(format!("{:x}", Sha256::digest(given.as_bytes())).as_bytes()),
            ),
            Secret::Password(hash) => PasswordHash::new(hash).is_ok_and(|hash| {
                Argon2::default()
                    .verify_password(given.as_bytes(), &hash)
                    .is_ok()
            }),
        })
    }

    /// What a name nobody has is compared with, so that the answer takes as long as for one somebody has.
    pub(super) fn decoy() -> &'static Secret {
        static DECOY: LazyLock<Secret> = LazyLock::new(|| {
            Secret::Password(hash_password("nobody has this name").unwrap_or_default())
        });
        &DECOY
    }
}

fn random_digest() -> Result<String, Refusal> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| Refusal::Unavailable)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Grade {
    Member,
    TeamAdmin,
    ServerAdmin,
}

impl Grade {
    pub fn label(self) -> &'static str {
        match self {
            Grade::Member => "User",
            Grade::TeamAdmin => "Group Administrator",
            Grade::ServerAdmin => "Platform Administrator",
        }
    }
    fn role(self) -> Role {
        match self {
            Grade::Member => Role::Member,
            Grade::TeamAdmin | Grade::ServerAdmin => Role::TeamAdmin,
        }
    }
}

/// What the person who asks may administer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Authority {
    Server,
    Team(String),
}

/// The state an account is to have.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    pub id: String,
    pub team: Option<String>,
    pub grade: Grade,
    pub disabled: bool,
    pub engines_off: Vec<Engine>,
    #[serde(default)]
    pub desktops: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Create(Draft),
    Update(Draft),
    Delete(String),
    CreateTeam(String),
    DeleteTeam(String),
}

/// How the person's sign-in stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Credential {
    /// Still the code from before there were passwords.
    Code,
    /// A password an administrator gave. The person has to change it at the next sign-in.
    Initial,
    Own,
}

/// An account as administrators see it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View {
    pub id: String,
    pub teams: Vec<(String, Role)>,
    pub grade: Grade,
    pub disabled: bool,
    pub engines_off: Vec<Engine>,
    pub desktops: Option<Vec<String>>,
    pub credential: Credential,
    pub revision: u64,
    pub created: u64,
    pub signed_in: Option<u64>,
    /// Whether signing in asks for a second factor.
    pub mfa: bool,
    /// The keys this person's Work, connections and registrations are kept under.
    pub owners: Vec<String>,
}

/// What a change leaves to be done outside the state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Effects {
    /// Access under these keys is over for good.
    pub ended: Vec<String>,
    /// Everything open under these keys ends. What is registered stays.
    pub cut: Vec<String>,
    /// These engines are off now for these keys.
    pub engines: Vec<(String, Engine)>,
    /// What these keys may use has changed.
    pub changed: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Applied {
    pub account: String,
    pub audit: String,
    pub revision: String,
    pub credential: u64,
    pub effects: Effects,
    pub summary: String,
}

struct Asker<'a> {
    id: &'a str,
    authority: Authority,
}

/// The people the roster file and earlier enrollments name, with the digest of their code.
type Known = BTreeMap<String, String>;

fn known(files: &[MemberRecord], directory: &Directory, book: &Book) -> Known {
    let mut known: Known = directory
        .dynamic
        .iter()
        .map(|(id, hash)| (id.clone(), hash.clone()))
        .collect();
    known.extend(files.iter().map(|r| (r.id.clone(), r.code_hash.clone())));
    known.retain(|id, _| !book.deleted.contains_key(id));
    known
}

fn find(book: &Book, known: &Known, id: &str) -> Option<Account> {
    book.accounts
        .get(id)
        .cloned()
        .or_else(|| known.get(id).map(|hash| Account::adopted(hash)))
}

fn ids<'a>(book: &'a Book, known: &'a Known) -> impl Iterator<Item = &'a String> {
    book.accounts
        .keys()
        .chain(known.keys().filter(|id| !book.accounts.contains_key(*id)))
}

fn owners(directory: &Directory, id: &str) -> Vec<String> {
    let rows = || directory.memberships.iter().filter(|x| x.member == id);
    if rows().next().is_none() {
        return vec![id.to_owned()];
    }
    rows()
        .filter(|x| x.removed.is_none())
        .map(|x| x.owner.clone())
        .collect()
}

fn view(directory: &Directory, id: &str, account: &Account) -> View {
    let teams: Vec<_> = directory
        .memberships
        .iter()
        .filter(|x| x.member == id && x.removed.is_none())
        .map(|x| (x.team.clone(), x.role))
        .collect();
    View {
        id: id.to_owned(),
        grade: if account.server_admin {
            Grade::ServerAdmin
        } else if teams.iter().any(|(_, role)| *role == Role::TeamAdmin) {
            Grade::TeamAdmin
        } else {
            Grade::Member
        },
        teams,
        disabled: account.disabled.is_some(),
        engines_off: account.engines_off.clone(),
        desktops: account.desktops.clone(),
        credential: match (&account.secret, account.must_change) {
            (Secret::Code(_), _) => Credential::Code,
            (_, true) => Credential::Initial,
            _ => Credential::Own,
        },
        revision: account.credential,
        created: account.created,
        signed_in: account.signed_in,
        mfa: account.mfa.is_some(),
        owners: owners(directory, id),
    }
}

fn server_admins(book: &Book) -> usize {
    book.accounts
        .values()
        .filter(|a| a.server_admin && a.disabled.is_none())
        .count()
}

fn team_admins(directory: &Directory, book: &Book, known: &Known, team: &str) -> usize {
    directory
        .memberships
        .iter()
        .filter(|x| x.team == team && x.removed.is_none() && x.role == Role::TeamAdmin)
        .filter(|x| find(book, known, &x.member).is_some_and(|a| a.disabled.is_none()))
        .count()
}

/// Whether the asker may touch this account at all.
fn reach(asker: &Asker<'_>, target: &View) -> Result<(), Refusal> {
    match &asker.authority {
        Authority::Server => Ok(()),
        Authority::Team(team)
            if target.grade != Grade::ServerAdmin
                && !target.teams.is_empty()
                && target.teams.iter().all(|(name, _)| name == team) =>
        {
            Ok(())
        }
        Authority::Team(_) => Err(Refusal::Forbidden),
    }
}

/// Decides a change and makes it in the two documents. Nothing is written here.
fn plan(
    directory: &mut Directory,
    book: &mut Book,
    files: &[MemberRecord],
    asker: &Asker<'_>,
    change: &Change,
    password: Option<&str>,
    now: u64,
) -> Result<(Effects, String), Refusal> {
    let known = known(files, directory, book);
    let mut effects = Effects::default();
    let own_team = |team: &str| match &asker.authority {
        Authority::Server => Ok(()),
        Authority::Team(mine) if mine == team => Ok(()),
        Authority::Team(_) => Err(Refusal::Forbidden),
    };
    let servers = server_admins(book);
    let summary = match change {
        Change::CreateTeam(team) => {
            if asker.authority != Authority::Server {
                return Err(Refusal::Forbidden);
            }
            if !team::valid(team) {
                return Err(Refusal::Invalid);
            }
            // The name of a deleted group is free again. The new group begins empty.
            if directory
                .teams
                .iter()
                .any(|(name, known)| known.closed.is_none() && name.eq_ignore_ascii_case(team))
            {
                return Err(Refusal::Taken);
            }
            directory.create_team(team, now);
            format!("Group {team} created")
        }
        Change::DeleteTeam(team) => {
            if asker.authority != Authority::Server {
                return Err(Refusal::Forbidden);
            }
            if !directory.teams.contains_key(team) {
                return Err(Refusal::Gone);
            }
            if directory
                .memberships
                .iter()
                .any(|x| x.team == *team && x.removed.is_none())
            {
                return Err(Refusal::NotEmpty);
            }
            directory.close_team(team, now)?;
            format!("Group {team} deleted")
        }
        Change::Create(draft) => {
            if !team::valid(&draft.id) || matches!(draft.id.as_str(), "operator" | "unknown") {
                return Err(Refusal::Invalid);
            }
            let team = draft.team.as_deref().ok_or(Refusal::NoTeam)?;
            own_team(team)?;
            if draft.grade == Grade::ServerAdmin && asker.authority != Authority::Server {
                return Err(Refusal::Forbidden);
            }
            if !directory.is_open(team) {
                return Err(Refusal::NoTeam);
            }
            if ids(book, &known).any(|id| id.eq_ignore_ascii_case(&draft.id)) {
                return Err(Refusal::Taken);
            }
            if ids(book, &known).count() >= MAX_ACCOUNTS {
                return Err(Refusal::Full);
            }
            let hash = password.ok_or(Refusal::Password)?;
            let mut account = Account::adopted(&random_digest()?);
            account.set_password(hash.to_owned(), true, now);
            account.created = now;
            account.server_admin = draft.grade == Grade::ServerAdmin;
            account.disabled = draft.disabled.then_some(now);
            account.engines_off = engines(&draft.engines_off);
            account.desktops = draft.desktops.clone();
            directory.add_new(&draft.id, team, draft.grade.role(), now);
            account.authority_epoch = account
                .authority_epoch
                .checked_add(1)
                .ok_or(Refusal::Unavailable)?;
            book.accounts.insert(draft.id.clone(), account);
            format!("Created as {} of {team}", draft.grade.label())
        }
        Change::Update(draft) => {
            let mut account = find(book, &known, &draft.id).ok_or(Refusal::Gone)?;
            let before = view(directory, &draft.id, &account);
            reach(asker, &before)?;
            if draft.grade == Grade::ServerAdmin && asker.authority != Authority::Server {
                return Err(Refusal::Forbidden);
            }
            let here = before.teams.first().map(|(team, _)| team.as_str());
            let moved = draft.team.as_deref() != here;
            if draft.id == asker.id
                && (moved
                    || draft.grade != before.grade
                    || draft.disabled != before.disabled
                    || password.is_some())
            {
                return Err(Refusal::Own);
            }
            let mut told = Vec::new();
            if moved {
                let team = draft.team.as_deref().ok_or(Refusal::NoTeam)?;
                own_team(team)?;
                if !directory.is_open(team) {
                    return Err(Refusal::NoTeam);
                }
                match here {
                    Some(from) => {
                        effects
                            .ended
                            .extend(directory.leave(&draft.id, from, asker.id, now));
                        told.push(format!("moved from {from} to {team}"));
                    }
                    None => told.push(format!("joined {team}")),
                }
                // Somebody who had no team keeps what is theirs; it is bound to the first one. Whoever is in the other team
                // already only leaves this one.
                if directory.active(&draft.id, team).is_none() {
                    directory.join(&draft.id, team, draft.grade.role(), now);
                }
            }
            if draft.grade != before.grade {
                told.push(format!(
                    "{} is now {}",
                    before.grade.label(),
                    draft.grade.label()
                ));
            }
            account.server_admin = draft.grade == Grade::ServerAdmin;
            if let Some(team) = draft.team.as_deref() {
                directory.set_role(&draft.id, team, draft.grade.role());
            } else if draft.grade == Grade::TeamAdmin {
                return Err(Refusal::NoTeam);
            }
            let off = engines(&draft.engines_off);
            for engine in off.iter().filter(|e| !account.engines_off.contains(e)) {
                effects.engines.extend(
                    owners(directory, &draft.id)
                        .into_iter()
                        .map(|key| (key, *engine)),
                );
            }
            if off != engines(&account.engines_off) || draft.desktops != account.desktops {
                told.push("permissions changed".into());
                effects.changed = owners(directory, &draft.id);
            }
            account.engines_off = off;
            account.desktops = draft.desktops.clone();
            if draft.disabled != before.disabled {
                account.disabled = draft.disabled.then_some(now);
                told.push(
                    if draft.disabled {
                        "disabled"
                    } else {
                        "enabled"
                    }
                    .into(),
                );
                if draft.disabled {
                    account.seed = random_digest()?;
                    effects.cut = owners(directory, &draft.id);
                }
            }
            if let Some(hash) = password {
                account.set_password(hash.to_owned(), true, now);
                told.push("password reset".into());
            }
            account.authority_epoch = account
                .authority_epoch
                .checked_add(1)
                .ok_or(Refusal::Unavailable)?;
            book.accounts.insert(draft.id.clone(), account);
            if told.is_empty() {
                return Err(Refusal::Same);
            }
            let mut text = told.join(", ");
            if let Some(first) = text.get_mut(..1) {
                first.make_ascii_uppercase();
            }
            text
        }
        Change::Delete(id) => {
            let account = find(book, &known, id).ok_or(Refusal::Gone)?;
            let before = view(directory, id, &account);
            reach(asker, &before)?;
            if id == asker.id {
                return Err(Refusal::Own);
            }
            if before.teams.is_empty() {
                effects.ended.extend(before.owners);
            }
            for (team, _) in &before.teams {
                effects
                    .ended
                    .extend(directory.leave(id, team, asker.id, now));
            }
            directory.forget(id);
            book.accounts.remove(id);
            book.deleted.insert(id.clone(), now);
            format!("Deleted {}", before.grade.label())
        }
    };
    if servers > 0 && server_admins(book) == 0 {
        return Err(Refusal::LastServerAdmin);
    }
    if servers == 0 {
        if let Authority::Team(team) = &asker.authority {
            // Nobody else could put a Team Administrator back.
            if team_admins(directory, book, &known, team) == 0 {
                return Err(Refusal::LastAdmin);
            }
        }
    }
    Ok((effects, summary))
}

fn engines(list: &[Engine]) -> Vec<Engine> {
    [Engine::Browser, Engine::Rdp, Engine::Api]
        .into_iter()
        .filter(|engine| list.contains(engine))
        .collect()
}

/// Names the accounts, teams and permissions as they are, so that a change is made to what the person looked at. That
/// somebody signed in or chose a time zone meanwhile is no change.
fn revision(directory: &Directory, book: &Book, files: &[MemberRecord]) -> String {
    let mut book = book.clone();
    book.timezone = None;
    for account in book.accounts.values_mut() {
        account.signed_in = None;
        account.timezone = None;
        if let Some(factor) = &mut account.mfa {
            factor.last = 0;
            factor.recovery.clear();
        }
    }
    let mut hash = Sha256::new();
    hash.update(serde_json::to_vec(&book).unwrap_or_default());
    hash.update(directory.fingerprint());
    for file in files {
        hash.update(&file.id);
        hash.update(&file.code_hash);
    }
    format!("{:x}", hash.finalize())[..32].to_owned()
}

fn label(change: &Change) -> (&'static str, &'static str, &str) {
    match change {
        Change::Create(d) => ("account_created", "account", &d.id),
        Change::Update(d) => ("account_changed", "account", &d.id),
        Change::Delete(id) => ("account_deleted", "account", id),
        Change::CreateTeam(t) => ("team_created", "team", t),
        Change::DeleteTeam(t) => ("team_deleted", "team", t),
    }
}

impl State {
    pub(super) fn account(&self, id: &str) -> Option<&Account> {
        self.accounts.accounts.get(id)
    }

    pub(super) fn person_of<'a>(&'a self, key: &'a str) -> &'a str {
        self.directory.owner(key).map_or(key, |x| &x.member)
    }

    pub(super) fn authority(&self, key: &str) -> Option<Authority> {
        self.scoped(key)?;
        let id = self.person_of(key);
        if self.account(id).is_some_and(|a| a.server_admin) {
            return Some(Authority::Server);
        }
        self.directory
            .owner(key)
            .filter(|x| x.role == Role::TeamAdmin)
            .map(|x| Authority::Team(x.team.clone()))
    }

    /// Whether the asker may touch the account of that name.
    pub(super) fn may_reach(
        &self,
        id: &str,
        authority: Authority,
        target: &str,
    ) -> Result<(), Refusal> {
        let account = self.account(target).ok_or(Refusal::Gone)?;
        reach(
            &Asker { id, authority },
            &view(&self.directory, target, account),
        )
    }

    /// The sign-ins of the person that are older than the password are over, but for the one named.
    fn end_older(&mut self, id: &str, now: u64, but: Option<Hash>) {
        let keys = self.keys(id);
        self.end_consoles(now, Some(End::PasswordChanged), |key, console| {
            keys.contains(&console.member) && Some(*key) != but
        });
    }
}

/// What came of asking for the password again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proof {
    Busy,
    Right,
    Wrong,
    Locked { retry_after_ms: u64 },
    SignedOut,
}

/// A restored roster must not bypass review through legacy code sign-in.
pub fn quarantine(
    txn: &mut Txn,
    files: &[MemberRecord],
    admin: &str,
    (from, to): (&[u8; 32], &[u8; 32]),
) -> io::Result<()> {
    let encoded = txn
        .get(NAMESPACE, KEY)?
        .ok_or_else(|| io::Error::other("recovery requires accounts"))?;
    let data: serde_json::Value = serde_json::from_slice(encoded)
        .map_err(|_| io::Error::other("incomplete recovery accounts"))?;
    if data["accounts"]
        .as_object()
        .is_none_or(|accounts| accounts.values().any(|a| a.get("mfa").is_none()))
    {
        return Err(io::Error::other(
            "recovery requires explicit second-factor state for every account",
        ));
    }
    let mut book = Book::load(txn)?;
    let directory = Directory::read(txn)?;
    if !book
        .accounts
        .get(admin)
        .is_some_and(|a| a.server_admin && a.disabled.is_none() && !a.recovery_review)
    {
        return Err(io::Error::other(
            "exporting administrator unavailable in backup",
        ));
    }
    for (id, hash) in known(files, &directory, &book) {
        book.accounts
            .entry(id)
            .or_insert_with(|| Account::adopted(&hash));
    }
    for (id, a) in &mut book.accounts {
        if let Some(factor) = &a.mfa {
            a.mfa = Some(
                mfa::reseal(factor, id, from, to)
                    .ok_or_else(|| io::Error::other("account second factor unavailable"))?,
            );
        }
        a.recovery_review = id != admin;
    }
    reach_state::guard::mark(txn, "recovery-review")?;
    book.save(txn)
}

impl MemberAuth {
    pub fn recovery_review(&self) -> Vec<serde_json::Value> {
        let state = self.state.lock().unwrap();
        state.accounts.accounts.iter().filter(|(_,a)|a.recovery_review).map(|(id,a)|
            serde_json::json!({"id":id,"disabled":a.disabled.is_some(),"administrator":a.server_admin,
            "engines_off":a.engines_off,"desktops":a.desktops,"mfa":a.mfa.is_some()})).collect()
    }

    pub fn release_recovered(&self, actor: &str, id: &str) -> io::Result<()> {
        let _guard = self.changing.lock().unwrap();
        let store = self
            .state
            .lock()
            .unwrap()
            .store
            .clone()
            .ok_or_else(|| io::Error::other("state unavailable"))?;
        let mut txn = store.begin()?;
        let mut book = Book::load(&txn)?;
        if !book
            .accounts
            .get(actor)
            .is_some_and(|a| a.server_admin && !a.recovery_review && a.disabled.is_none())
        {
            return Err(io::Error::other("administrator required"));
        }
        let account = book
            .accounts
            .get_mut(id)
            .filter(|a| a.recovery_review)
            .ok_or_else(|| io::Error::other("account is not awaiting review"))?;
        account.recovery_review = false;
        book.save(&mut txn)?;
        let now = self.clock_ms();
        journal::append(
            &mut txn,
            now,
            Entry {
                actor,
                action: "recovery_review",
                kind: "account",
                target: id,
                team: None,
                success: true,
                summary: "Recovery review completed".into(),
            },
        )?;
        let directory = Directory::read(&txn)?;
        txn.commit()?;
        let mut state = self.state.lock().unwrap();
        state.accounts = book;
        state.install(directory, now).map_err(io::Error::other)
    }
}

impl MemberAuth {
    pub fn authority(&self, key: &str) -> Option<Authority> {
        self.state.lock().unwrap().authority(key)
    }

    /// Whether the person administers this server, not only a team.
    pub fn server_admin(&self, key: &str) -> bool {
        self.authority(key) == Some(Authority::Server)
    }

    /// Whether the person has to choose a password of their own before anything else.
    pub fn must_change(&self, key: &str) -> bool {
        self.config.passwords && {
            let state = self.state.lock().unwrap();
            let id = state.person_of(key).to_owned();
            state.account(&id).is_some_and(|a| a.must_change)
        }
    }

    /// As `must_change`, by the name somebody just signed in with.
    pub(crate) fn person_must_change(&self, id: &str) -> bool {
        self.config.passwords
            && self
                .state
                .lock()
                .unwrap()
                .account(id)
                .is_some_and(|a| a.must_change)
    }

    /// The desktops an administrator chose for the person; none chosen, those of the roster file count.
    pub fn chosen_desktops(&self, key: &str) -> Option<Vec<String>> {
        let state = self.state.lock().unwrap();
        state.account(state.person_of(key))?.desktops.clone()
    }

    pub fn account_revision(&self) -> String {
        let state = self.state.lock().unwrap();
        revision(&state.directory, &state.accounts, &state.files)
    }

    /// The accounts and teams the asker administers.
    pub fn accounts(&self, asker: &str) -> Option<(Authority, Vec<View>, Vec<String>)> {
        let state = self.state.lock().unwrap();
        let authority = state.authority(asker)?;
        let known = known(&state.files, &state.directory, &state.accounts);
        let who = Asker {
            id: state.person_of(asker),
            authority: authority.clone(),
        };
        let mut views: Vec<_> = ids(&state.accounts, &known)
            .filter_map(|id| {
                Some(view(
                    &state.directory,
                    id,
                    &find(&state.accounts, &known, id)?,
                ))
            })
            .filter(|view| reach(&who, view).is_ok())
            .collect();
        views.sort_by_key(|view| view.id.to_lowercase());
        let teams = match &authority {
            Authority::Server => state.directory.open_teams(),
            Authority::Team(team) => vec![team.clone()],
        };
        Some((authority, views, teams))
    }

    /// What the change would do, or why it is refused. Nothing changes.
    pub fn preview_account(
        &self,
        asker: &str,
        change: &Change,
        password: bool,
    ) -> Result<(Effects, String), Refusal> {
        let state = self.state.lock().unwrap();
        let authority = state.authority(asker).ok_or(Refusal::Forbidden)?;
        let who = Asker {
            id: state.person_of(asker),
            authority,
        };
        plan(
            &mut state.directory.clone(),
            &mut state.accounts.clone(),
            &state.files,
            &who,
            change,
            password.then_some(""),
            self.clock_ms(),
        )
    }

    /// Makes the change if the accounts still are what the asker looked at, and writes who made it. Takes a while: a
    /// password is hashed. What is left to end outside the state is in the answer.
    pub fn change_account(
        &self,
        asker: &str,
        expected: &str,
        change: &Change,
        password: Option<&str>,
    ) -> Result<Applied, Refusal> {
        self.change_as(None, asker, expected, change, password)
    }

    pub(crate) fn change_as(
        &self,
        caller: Option<&Caller>,
        asker: &str,
        expected: &str,
        change: &Change,
        password: Option<&str>,
    ) -> Result<Applied, Refusal> {
        if let (Change::Create(d) | Change::Update(d), Some(password)) = (change, password) {
            if password_problem(&d.id, password).is_some() {
                return Err(Refusal::Password);
            }
        }
        // The work of a hash is not done for somebody who may not ask for the change.
        if let Err(why) = self.preview_account(asker, change, password.is_some()) {
            if why == Refusal::Forbidden {
                self.note_refused(asker, change);
            }
            return Err(why);
        }
        let hash = password.map(|p| self.hash_password(asker, p)).transpose()?;
        self.write_account(caller, Some(asker), Some(expected), change, hash)
    }

    /// That somebody asked for what is not theirs to ask is written, like what was done.
    fn note_refused(&self, asker: &str, change: &Change) {
        let (action, kind, target) = label(change);
        let actor = self.display_member(asker);
        let _ = self.note(Entry {
            actor: if team::valid(&actor) {
                &actor
            } else {
                "unknown"
            },
            action,
            kind,
            target,
            team: None,
            success: false,
            summary: Refusal::Forbidden.text().into(),
        });
    }

    /// The operator on the server itself, who may do everything (the `account` command).
    pub fn operate_account(
        &self,
        change: &Change,
        password: Option<&str>,
    ) -> Result<Applied, Refusal> {
        if let (Change::Create(d) | Change::Update(d), Some(password)) = (change, password) {
            if password_problem(&d.id, password).is_some() {
                return Err(Refusal::Password);
            }
        }
        let hash = password
            .map(|p| self.hash_password("operator", p))
            .transpose()?;
        self.write_account(None, None, None, change, hash)
    }

    /// The hash of a password that is going to be kept, in the turn of a signed-in person or of the operator.
    fn hash_password(&self, source: &str, password: &str) -> Result<String, Refusal> {
        let _turn = self.turns.take(source, true).ok_or(Refusal::Unavailable)?;
        hash_password(password)
    }

    pub fn account_count(&self) -> usize {
        self.state.lock().unwrap().roster.len()
    }
    /// Everything the operator sees.
    /// The storage the person had in groups they left, with the names of these groups.
    pub fn former_owners(&self, key: &str) -> Vec<(String, String)> {
        let member = self.display_member(key);
        let Some(store) = self.store() else {
            return vec![];
        };
        let Some(own) = self.all_accounts().into_iter().find(|a| a.id == member) else {
            return vec![];
        };
        Directory::load(&store).map_or_else(|_| vec![], |d| d.former(&member, own.created))
    }
    pub fn all_accounts(&self) -> Vec<View> {
        let state = self.state.lock().unwrap();
        let known = known(&state.files, &state.directory, &state.accounts);
        ids(&state.accounts, &known)
            .filter_map(|id| {
                Some(view(
                    &state.directory,
                    id,
                    &find(&state.accounts, &known, id)?,
                ))
            })
            .collect()
    }

    fn write_account(
        &self,
        caller: Option<&Caller>,
        asker: Option<&str>,
        expected: Option<&str>,
        change: &Change,
        hash: Option<String>,
    ) -> Result<Applied, Refusal> {
        let _one_at_a_time = self.changing.lock().unwrap();
        let (store, files, who, authority) = {
            let state = self.state.lock().unwrap();
            if state.closed {
                return Err(Refusal::Unavailable);
            }
            if caller.is_some_and(|c| !state.accepts(c) || Some(c.actor.member.as_str()) != asker) {
                return Err(Refusal::Forbidden);
            }
            let (who, authority) = match asker {
                None => ("operator".to_owned(), Authority::Server),
                Some(key) => (
                    state.person_of(key).to_owned(),
                    state.authority(key).ok_or(Refusal::Forbidden)?,
                ),
            };
            (
                state.store.clone().ok_or(Refusal::Unavailable)?,
                state.files.clone(),
                who,
                authority,
            )
        };
        let now = self.clock_ms();
        let unavailable = |_| Refusal::Unavailable;
        let mut txn = store.begin().map_err(unavailable)?;
        let mut directory = Directory::read(&txn).map_err(unavailable)?;
        let mut book = Book::load(&txn).map_err(unavailable)?;
        if expected.is_some_and(|seen| seen != revision(&directory, &book, &files)) {
            return Err(Refusal::Stale);
        }
        let (action, kind, target) = label(change);
        let team = match change {
            Change::Create(d) | Change::Update(d) => d.team.clone(),
            Change::Delete(id) => directory
                .memberships
                .iter()
                .find(|x| x.member == *id && x.removed.is_none())
                .map(|x| x.team.clone()),
            Change::CreateTeam(t) | Change::DeleteTeam(t) => Some(t.clone()),
        };
        let asker = Asker {
            id: &who,
            authority,
        };
        let outcome = plan(
            &mut directory,
            &mut book,
            &files,
            &asker,
            change,
            hash.as_deref(),
            now,
        );
        let (effects, summary) = match outcome {
            Ok(done) => done,
            Err(why) => {
                let entry = Entry {
                    actor: &who,
                    action,
                    kind,
                    target,
                    team: team.as_deref(),
                    success: false,
                    summary: why.text().to_owned(),
                };
                // The documents were changed only in memory. What is written is that somebody was refused.
                let _ = journal::append(&mut txn, now, entry).and_then(|_| txn.commit());
                return Err(why);
            }
        };
        let write = (|| {
            directory.save(&mut txn)?;
            book.save(&mut txn)?;
            for owner in &effects.ended {
                if let Some(team) = directory.team_of_owner(owner) {
                    reach_lease::work::WorkRegistry::update_scope_in(
                        &mut txn,
                        owner,
                        &team,
                        Some(now),
                    )?;
                }
            }
            if let Change::Update(d) = change {
                // Work that was opened before the first team belongs to that team from now on.
                if let Some(row) = d.team.as_deref().and_then(|t| directory.active(&d.id, t)) {
                    if row.inherited {
                        reach_lease::work::WorkRegistry::update_scope_in(
                            &mut txn, &row.owner, &row.team, None,
                        )?;
                    }
                }
            }
            let entry = Entry {
                actor: &who,
                action,
                kind,
                target,
                team: team.as_deref(),
                success: true,
                summary: summary.clone(),
            };
            let audit = journal::append(&mut txn, now, entry)?;
            txn.commit()?;
            io::Result::Ok(audit)
        })();
        let audit = write.map_err(unavailable)?;
        let credential = book.accounts.get(target).map_or(0, |a| a.credential);
        let revision = revision(&directory, &book, &files);
        {
            let mut state = self.state.lock().unwrap();
            state.accounts = book;
            if state.install(directory, now).is_err() {
                state.closed = true;
                state.consoles.clear();
                return Err(Refusal::Unavailable);
            }
            if hash.is_some() || !effects.cut.is_empty() {
                state.end_older(target, now, None);
            }
        }
        // The change itself is written. A sign-in it ended is not taken over by the next start either way.
        let _ = self.save_sign_ins();
        Ok(Applied {
            account: target.to_owned(),
            audit,
            revision,
            credential,
            effects,
            summary,
        })
    }

    /// Keeps the person's sign-in as an account of its own, so that the next step is a password.
    pub(super) fn adopt(&self, id: &str) -> io::Result<()> {
        let _one_at_a_time = self.changing.lock().unwrap();
        let (store, files) = {
            let state = self.state.lock().unwrap();
            if state.account(id).is_some() {
                return Ok(());
            }
            let Some(store) = state.store.clone() else {
                return Ok(());
            };
            (store, state.files.clone())
        };
        let mut txn = store.begin()?;
        let directory = Directory::read(&txn)?;
        let mut book = Book::load(&txn)?;
        let Some(account) = find(&book, &known(&files, &directory, &book), id) else {
            return Ok(());
        };
        book.accounts.insert(id.to_owned(), account);
        book.save(&mut txn)?;
        txn.commit()?;
        self.state.lock().unwrap().accounts = book;
        Ok(())
    }

    /// Keeps when the person signed in last. It says something to an administrator and decides nothing.
    pub(super) fn mark_signed_in(&self, id: &str) -> io::Result<()> {
        let _one_at_a_time = self.changing.lock().unwrap();
        let Some(store) = self.store() else {
            return Ok(());
        };
        let mut txn = store.begin()?;
        let mut book = Book::load(&txn)?;
        let Some(account) = book.accounts.get_mut(id) else {
            return Ok(());
        };
        account.signed_in = Some(self.clock_ms());
        book.save(&mut txn)?;
        txn.commit()?;
        self.state.lock().unwrap().accounts = book;
        Ok(())
    }

    /// Whether what was typed is the password of the person this browser is signed in as. Counts like a sign-in.
    pub(super) fn prove(
        &self,
        headers: &HeaderMap,
        password: &str,
    ) -> Result<(String, Hash, u64), Proof> {
        let (key, _, _) = self.session_any(headers, true).ok_or(Proof::SignedOut)?;
        let cookie = digest(console_token(headers).ok_or(Proof::SignedOut)?.as_bytes());
        let now = self.clock_ms();
        let (id, secret) = {
            let state = self.state.lock().unwrap();
            let id = state.person_of(&key).to_owned();
            let member = state.roster.get(&id).ok_or(Proof::SignedOut)?;
            if now < member.failures.locked_until {
                return Err(Proof::Locked {
                    retry_after_ms: member.failures.locked_until - now,
                });
            }
            (id, member.secret.clone())
        };
        let right = password.encode_utf16().count() <= 256
            && secret
                .fits(password, &self.turns, &id, true)
                .ok_or(Proof::Busy)?;
        let mut state = self.state.lock().unwrap();
        let (max, lockout) = (self.config.max_failures, self.config.lockout_ms);
        let member = state
            .roster
            .get_mut(&id)
            .filter(|member| member.secret == secret)
            .ok_or(Proof::SignedOut)?;
        if !right {
            member.failures.missed(max, lockout, now);
            return Err(Proof::Wrong);
        }
        member.failures.count = 0;
        if !state.live_browser(&cookie, &id, self.clock_ms(), &self.config) {
            return Err(Proof::SignedOut);
        }
        let credential = state.sign_in_policy(&key).0;
        Ok((id, cookie, credential))
    }

    /// Takes the password again before a change of the server, for `CONFIRMED_MS`.
    pub fn confirm_password(&self, headers: &HeaderMap, password: &str) -> Proof {
        match self.prove(headers, password) {
            Err(why) => why,
            Ok((id, cookie, credential)) => {
                let now = self.clock_ms();
                let mut state = self.state.lock().unwrap();
                if !state.live_browser(&cookie, &id, now, &self.config)
                    || state.sign_in_policy(&id).0 != credential
                {
                    return Proof::SignedOut;
                }
                match state.consoles.get_mut(&cookie) {
                    Some(console) => {
                        console.confirmed = now;
                        Proof::Right
                    }
                    None => Proof::SignedOut,
                }
            }
        }
    }

    /// Whether this browser gave the password a short while ago.
    pub fn password_confirmed(&self, headers: &HeaderMap) -> bool {
        let now = self.clock_ms();
        console_token(headers).is_some_and(|token| {
            self.state
                .lock()
                .unwrap()
                .consoles
                .get(&digest(token.as_bytes()))
                .is_some_and(|c| c.confirmed.max(c.since).saturating_add(CONFIRMED_MS) > now)
        })
    }

    /// The person's own password. Their other browsers are signed out; AI connections and Work go on.
    pub fn change_password(
        &self,
        headers: &HeaderMap,
        current: &str,
        new: &str,
    ) -> Result<Applied, PasswordRefused> {
        let proof = self
            .prove(headers, current)
            .map_err(PasswordRefused::Proof)?;
        self.change_proven_password(proof, current, new)
    }

    fn change_proven_password(
        &self,
        (id, cookie, expected): (String, Hash, u64),
        current: &str,
        new: &str,
    ) -> Result<Applied, PasswordRefused> {
        if let Some(why) = password_problem(&id, new) {
            return Err(PasswordRefused::Unfit(why));
        }
        if current == new {
            return Err(PasswordRefused::Unfit(
                "The new password is the one you have. Choose another one.",
            ));
        }
        let unavailable = |_| PasswordRefused::Unavailable;
        let hash = self
            .hash_password(&id, new)
            .map_err(|_| PasswordRefused::Unavailable)?;
        let _one_at_a_time = self.changing.lock().unwrap();
        let (store, files) = {
            let state = self.state.lock().unwrap();
            (
                state.store.clone().ok_or(PasswordRefused::Unavailable)?,
                state.files.clone(),
            )
        };
        let now = self.clock_ms();
        let mut txn = store.begin().map_err(unavailable)?;
        let directory = Directory::read(&txn).map_err(unavailable)?;
        let mut book = Book::load(&txn).map_err(unavailable)?;
        let mut account = find(&book, &known(&files, &directory, &book), &id)
            .filter(|a| {
                a.disabled.is_none()
                    && a.credential == expected
                    && self.state.lock().unwrap().live_browser(
                        &cookie,
                        &id,
                        self.clock_ms(),
                        &self.config,
                    )
            })
            .ok_or(PasswordRefused::Proof(Proof::SignedOut))?;
        let first = account.must_change;
        account.set_password(hash, false, now);
        let credential = account.credential;
        book.accounts.insert(id.clone(), account);
        let team = directory
            .memberships
            .iter()
            .find(|x| x.member == id && x.removed.is_none())
            .map(|x| x.team.clone());
        let summary = if first {
            "Chose their own password"
        } else {
            "Changed their password"
        };
        let audit = (|| {
            book.save(&mut txn)?;
            let audit = journal::append(
                &mut txn,
                now,
                Entry {
                    actor: &id,
                    action: "password_changed",
                    kind: "account",
                    target: &id,
                    team: team.as_deref(),
                    success: true,
                    summary: summary.into(),
                },
            )?;
            txn.commit()?;
            io::Result::Ok(audit)
        })()
        .map_err(unavailable)?;
        let revision = revision(&directory, &book, &files);
        {
            let mut state = self.state.lock().unwrap();
            state.accounts = book;
            if state.install(directory, now).is_err() {
                return Err(PasswordRefused::Unavailable);
            }
            state.end_older(&id, now, Some(cookie));
            if let Some(console) = state.consoles.get_mut(&cookie) {
                console.policy.0 = credential;
                (console.since, console.used, console.confirmed) = (now, now, now);
            }
            state.book.unsave();
        }
        let _ = self.save_sign_ins();
        Ok(Applied {
            account: id,
            audit,
            revision,
            credential,
            effects: Effects::default(),
            summary: summary.into(),
        })
    }

    /// The person a key belongs to, and how many times their password was changed.
    pub fn credential_of(&self, key: &str) -> (String, u64) {
        let state = self.state.lock().unwrap();
        let id = state.person_of(key).to_owned();
        let count = state.account(&id).map_or(0, |a| a.credential);
        (id, count)
    }

    /// The person's own time zone and the one of this server.
    pub fn timezones(&self, key: &str) -> (Option<String>, Option<String>) {
        let state = self.state.lock().unwrap();
        let own = state
            .account(state.person_of(key))
            .and_then(|a| a.timezone.clone());
        (own, state.accounts.timezone.clone())
    }

    /// Sets the person's own time zone, or the server's when `server` (platform administrators only).
    pub fn set_timezone(
        &self,
        key: &str,
        zone: Option<&str>,
        server: bool,
    ) -> Result<String, Refusal> {
        self.set_zone_as(key, zone, server, None)
    }

    pub(crate) fn set_zone_as(
        &self,
        key: &str,
        zone: Option<&str>,
        server: bool,
        review: Option<(&Caller, &str)>,
    ) -> Result<String, Refusal> {
        if zone.is_some_and(|zone| !valid_zone(zone)) {
            return Err(Refusal::Invalid);
        }
        let _one_at_a_time = self.changing.lock().unwrap();
        let (store, files, id) = {
            let state = self.state.lock().unwrap();
            if review.is_some_and(|(c, _)| c.actor.member != key || !state.accepts(c)) {
                return Err(Refusal::Forbidden);
            }
            if server && state.authority(key) != Some(Authority::Server) {
                return Err(Refusal::Forbidden);
            }
            state.scoped(key).ok_or(Refusal::Forbidden)?;
            (
                state.store.clone().ok_or(Refusal::Unavailable)?,
                state.files.clone(),
                state.person_of(key).to_owned(),
            )
        };
        let unavailable = |_| Refusal::Unavailable;
        let now = self.clock_ms();
        let mut txn = store.begin().map_err(unavailable)?;
        let directory = Directory::read(&txn).map_err(unavailable)?;
        let mut book = Book::load(&txn).map_err(unavailable)?;
        if let Some((_, expected)) = review {
            let own = book.accounts.get(&id).and_then(|a| a.timezone.clone());
            if zone_view(own, book.timezone.clone())["revision"] != expected {
                return Err(Refusal::Stale);
            }
        }
        let zone = zone.map(str::to_owned);
        if server {
            book.timezone = zone.clone();
        } else {
            let mut account =
                find(&book, &known(&files, &directory, &book), &id).ok_or(Refusal::Gone)?;
            account.timezone = zone.clone();
            book.accounts.insert(id.clone(), account);
        }
        let audit = (|| {
            book.save(&mut txn)?;
            let shown = zone.as_deref().unwrap_or("the default");
            let entry = Entry {
                actor: &id,
                action: "timezone_changed",
                kind: if server { "server" } else { "account" },
                target: if server { "server" } else { &id },
                team: None,
                success: true,
                summary: format!("Times are shown in {shown}"),
            };
            let audit = journal::append(&mut txn, now, entry)?;
            txn.commit()?;
            io::Result::Ok(audit)
        })()
        .map_err(unavailable)?;
        self.state.lock().unwrap().accounts = book;
        Ok(audit)
    }

    /// The journal store, once the state is there.
    pub fn store(&self) -> Option<StateStore> {
        self.state.lock().unwrap().store.clone()
    }

    /// Writes one event of what somebody administered outside the accounts.
    pub fn note(&self, entry: Entry<'_>) -> io::Result<String> {
        let store = self
            .store()
            .ok_or_else(|| io::Error::other("state unavailable"))?;
        journal::record(&store, self.clock_ms(), entry)
    }
}

/// The shape of a name from the time zone database. Whether it is one, the browser that offered it knows.
pub(crate) fn zone_view(own: Option<String>, server: Option<String>) -> serde_json::Value {
    use serde_json::json;
    use sha2::{Digest as _, Sha256};
    let server = server.unwrap_or_else(|| "UTC".into());
    let state = json!({"resolvedTimezone": own.clone().unwrap_or_else(|| server.clone()),
        "userTimezone": own, "platformDefaultTimezone": server});
    let revision = format!("{:x}", Sha256::digest(state.to_string()))[..32].to_owned();
    json!({"revision": revision, "value": state})
}

fn valid_zone(zone: &str) -> bool {
    use std::io::Read;
    if zone == "UTC" {
        return true;
    }
    zone.len() <= 64
        && !zone.is_empty()
        && zone
            .split('/')
            .all(|part| !part.is_empty() && !part.starts_with(['-', '.']))
        && zone
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_+-".contains(&b))
        && !zone.starts_with("posix/")
        && !zone.starts_with("right/")
        && !matches!(zone, "localtime" | "posixrules")
        && std::fs::File::open(std::path::Path::new("/usr/share/zoneinfo").join(zone)).is_ok_and(
            |mut file| {
                let mut magic = [0; 4];
                file.read_exact(&mut magic).is_ok() && &magic == b"TZif"
            },
        )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordRefused {
    Proof(Proof),
    Unfit(&'static str),
    Unavailable,
}

/// The people who may sign in, from the state once it is there and from the roster file for the others.
pub(super) fn merged(
    files: &[MemberRecord],
    directory: &Directory,
    book: &Book,
    past: &mut HashMap<String, Member>,
) -> Result<HashMap<String, Member>, &'static str> {
    let known = known(files, directory, book);
    let records: Vec<_> = known
        .iter()
        .filter(|(id, _)| !book.accounts.contains_key(*id))
        .map(|(id, hash)| MemberRecord {
            id: id.clone(),
            code_hash: hash.clone(),
        })
        .collect();
    let mut all = roster(&records)?;
    for (id, account) in &book.accounts {
        all.insert(
            id.clone(),
            Member {
                seed: parse_digest(&account.seed)?,
                secret: account.secret.clone(),
                disabled: account.disabled.is_some() || account.recovery_review,
                failures: Failures::default(),
            },
        );
    }
    if all.len() > MAX_ACCOUNTS {
        return Err("Trusted member channel configuration required");
    }
    for (id, member) in &mut all {
        if let Some(old) = past.get_mut(id) {
            member.failures = std::mem::take(&mut old.failures);
        }
    }
    Ok(all)
}

#[test]
fn capacity_account_book_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state")).unwrap();
    let mut book = Book::default();
    for i in 0..MAX_ACCOUNTS {
        book.accounts
            .insert(format!("person{i}"), Account::adopted(&format!("{i:064x}")));
    }
    let mut tx = store.begin().unwrap();
    book.save(&mut tx).unwrap();
    tx.commit().unwrap();
    let loaded = Book::load(&store.begin().unwrap()).unwrap();
    assert_eq!(loaded.accounts.len(), MAX_ACCOUNTS);
}

#[test]
fn timezones_are_real_zone_files() {
    assert!(valid_zone("UTC") && valid_zone("Asia/Seoul"));
    assert!(!valid_zone("Imaginary/City"));
    assert!(!valid_zone("zone.tab"));
    assert!(!valid_zone("../localtime"));
}

#[test]
fn delayed_changes_require_the_same_browser_authority_and_zone_revision() {
    use axum::http::header;
    let root = tempfile::tempdir().unwrap();
    let store = StateStore::open(root.path().join("state")).unwrap();
    let mut config = Config::new("https://fixture.invalid".into());
    config.passwords = true;
    let auth = MemberAuth::new(config, &[]).unwrap();
    auth.attach(store).unwrap();
    auth.operate_account(&Change::CreateTeam("lab".into()), None)
        .unwrap();
    let mut draft = Draft {
        id: "admin1".into(),
        team: Some("lab".into()),
        grade: Grade::ServerAdmin,
        disabled: false,
        engines_off: vec![],
        desktops: None,
    };
    let initial = uuid::Uuid::new_v4().to_string();
    let chosen = uuid::Uuid::new_v4().to_string();
    auth.operate_account(&Change::Create(draft.clone()), Some(&initial))
        .unwrap();
    let login = |password: &str| {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://fixture.invalid"),
        );
        let SignIn::Accepted(cookie) = auth.sign_in(&headers, "admin1", password) else {
            panic!("sign-in refused")
        };
        headers.insert(
            header::COOKIE,
            cookie
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .parse()
                .unwrap(),
        );
        headers
    };
    let browser = login(&initial);
    let old = auth.prove(&browser, &initial).unwrap();
    auth.change_password(&browser, &initial, &chosen).unwrap();
    let next = uuid::Uuid::new_v4().to_string();
    assert!(matches!(
        auth.change_proven_password(old, &initial, &next),
        Err(PasswordRefused::Proof(Proof::SignedOut))
    ));
    let ended = login(&chosen);
    let proof = auth.prove(&ended, &chosen).unwrap();
    auth.logout(&ended).unwrap();
    assert!(matches!(
        auth.change_proven_password(proof, &chosen, &next),
        Err(PasswordRefused::Proof(Proof::SignedOut))
    ));
    let other = login(&chosen);
    let (member, fingerprint, _) = auth.session(&browser, false).unwrap();
    let actor = console::portal::Actor {
        member: member.clone(),
        fingerprint,
        cancelled: auth.cancellation(&browser).unwrap(),
    };
    let caller = auth.caller(&actor, &browser).unwrap();
    let before = zone_view(None, None);
    let review = Some((&caller, before["revision"].as_str().unwrap()));
    auth.set_zone_as(&member, Some("Asia/Seoul"), true, review)
        .unwrap();
    assert_eq!(
        auth.set_zone_as(&member, Some("UTC"), true, review).err(),
        Some(Refusal::Stale)
    );
    let id = auth
        .sign_ins(&other)
        .unwrap()
        .into_iter()
        .find(|r| r.current)
        .unwrap()
        .id;
    let keys = auth.global_keys(&member);
    let revoke = |c: &Caller| auth.end_sign_in_of(c, "admin1", &keys, id);
    draft.engines_off.push(Engine::Api);
    auth.operate_account(&Change::Update(draft.clone()), None)
        .unwrap();
    draft.engines_off.clear();
    auth.operate_account(&Change::Update(draft), None).unwrap();
    assert!(revoke(&caller).is_err());
    assert!(auth.identify(&other).is_some());
    let fresh = auth.caller(&actor, &browser).unwrap();
    auth.logout(&browser).unwrap();
    assert!(revoke(&fresh).is_err());
    assert!(auth.identify(&other).is_some());
}

#[test]
fn a_new_group_under_the_name_of_a_deleted_one_has_nothing_of_it() {
    let root = tempfile::tempdir().unwrap();
    let store = StateStore::open(root.path().join("state")).unwrap();
    let mut config = Config::new("https://fixture.invalid".into());
    config.passwords = true;
    let auth = MemberAuth::new(config, &[]).unwrap();
    auth.attach(store.clone()).unwrap();
    let change = |change: Change| auth.operate_account(&change, Some("given-by-somebody"));
    let person = |id: &str, team: &str| Draft {
        id: id.into(),
        team: Some(team.into()),
        grade: Grade::Member,
        disabled: false,
        engines_off: vec![],
        desktops: None,
    };
    for team in ["Lab", "Other"] {
        change(Change::CreateTeam(team.into())).unwrap();
    }
    change(Change::Create(person("ann", "Lab"))).unwrap();
    let key = |team: &str| {
        let directory = Directory::load(&store).unwrap();
        directory.active("ann", team).unwrap().owner.clone()
    };
    let first = key("Lab");
    assert!(matches!(
        change(Change::CreateTeam("lab".into())),
        Err(Refusal::Taken)
    ));
    change(Change::Update(person("ann", "Other"))).unwrap();
    let second = key("Other");
    // Moving names the storage of the group that was left to the person, and to nobody else.
    assert_eq!(auth.former_owners(&second), [(first.clone(), "Lab".into())]);
    change(Change::DeleteTeam("Lab".into())).unwrap();
    change(Change::CreateTeam("lab".into())).unwrap();
    let directory = Directory::load(&store).unwrap();
    assert_eq!(directory.open_teams(), ["Other", "lab"]);
    let old = &directory.teams["Lab.old-1"];
    assert!(old.closed.is_some() && old.name == "Lab");
    assert!(directory.memberships.iter().all(|x| x.team != "lab"));
    // Back under the same name, the person is in a group of its own with storage of its own.
    change(Change::Update(person("ann", "lab"))).unwrap();
    let third = key("lab");
    assert!(third != first && third != second);
    let mut before = auth.former_owners(&third);
    before.sort();
    let mut meant = vec![(first, "Lab".to_owned()), (second, "Other".to_owned())];
    meant.sort();
    assert_eq!(before, meant);
    // Somebody else who gets the name of a deleted account has nothing from before.
    change(Change::Delete("ann".into())).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(3));
    change(Change::Create(person("ann", "lab"))).unwrap();
    assert_eq!(auth.former_owners(&key("lab")), []);
}

/// An AI connection is derived from `scope_access`, and a consent that was not used yet from `consent_binding`. Neither may be
/// what it was before the account was switched off, whatever it is allowed again afterwards.
#[test]
fn an_account_that_was_off_for_a_moment_has_nothing_of_before() {
    let root = tempfile::tempdir().unwrap();
    let store = StateStore::open(root.path().join("state")).unwrap();
    let mut config = Config::new("https://fixture.invalid".into());
    config.passwords = true;
    let auth = MemberAuth::new(config, &[]).unwrap();
    auth.attach(store).unwrap();
    auth.operate_account(&Change::CreateTeam("lab".into()), None)
        .unwrap();
    let mut draft = Draft {
        id: "ann".into(),
        team: Some("lab".into()),
        grade: Grade::Member,
        disabled: false,
        engines_off: vec![],
        desktops: None,
    };
    let first = uuid::Uuid::new_v4().to_string();
    auth.operate_account(&Change::Create(draft.clone()), Some(&first))
        .unwrap();
    // A person has what they have under the key of their group.
    let key = &auth.global_keys("ann")[0];
    let before = (auth.scope_access(key), auth.consent_binding(key));
    assert!(before.0.is_some() && before.1.is_some());
    draft.disabled = true;
    auth.operate_account(&Change::Update(draft.clone()), None)
        .unwrap();
    assert!(auth.consent_binding(key) != before.1);
    draft.disabled = false;
    auth.operate_account(&Change::Update(draft), None).unwrap();
    let after = (auth.scope_access(key), auth.consent_binding(key));
    assert!(after.0.is_some() && after.1.is_some());
    assert!(after.0 != before.0, "a connection of before is over");
    assert!(after.1 != before.1, "a consent of before is over");
}
