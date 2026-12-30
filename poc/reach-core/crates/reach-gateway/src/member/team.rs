//! The first epoch owns the pre-team storage key forever. Later epochs use
//! keys outside the roster alphabet. Never infer a new owner for an old key.
use super::*;
use reach_state::StateStore;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io};

#[derive(Clone, Copy, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Member,
    TeamAdmin,
}
#[derive(Clone, Copy, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Engine {
    Browser,
    Rdp,
    Api,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Membership {
    pub member: String,
    pub team: String,
    pub epoch: u64,
    pub since: u64,
    pub role: Role,
    pub removed: Option<(String, u64)>,
    pub owner: String,
    pub inherited: bool,
    /// What a later version wrote and this one does not know; kept as it is.
    #[serde(flatten)]
    later: BTreeMap<String, serde_json::Value>,
}
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Team {
    pub name: String,
    pub created: u64,
    pub revision: u64,
    pub disabled: Vec<Engine>,
    /// When it was deleted. Its history stays readable. A new group may have its name: then this one is kept under another key
    /// (`retire`), and nothing of it belongs to the new one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed: Option<u64>,
    /// What a later version wrote and this one does not know; kept as it is.
    #[serde(flatten)]
    later: BTreeMap<String, serde_json::Value>,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Audit {
    pub actor: String,
    pub team: String,
    pub target: String,
    pub action: String,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal_id: Option<String>,
    pub before: u64,
    pub after: u64,
    pub time: u64,
}
impl Audit {
    fn record(mut self, tx: &mut reach_state::Txn, history: &mut Vec<Audit>) -> io::Result<()> {
        self.journal_id = Some(journal::append(
            tx,
            self.time,
            journal::Entry {
                actor: &self.actor,
                action: &self.action,
                kind: "team",
                target: &self.target,
                team: Some(&self.team),
                success: matches!(self.outcome.as_str(), "applied" | "authorized"),
                summary: format!(
                    "{} · {} · {} · revision {} to {}",
                    self.team, self.action, self.outcome, self.before, self.after
                ),
            },
        )?);
        history.push(self);
        retain_history(history);
        Ok(())
    }
}

// Each new row also goes into the administration journal, which has its own limits.
// Refusals have their own bound so that repeating them cannot push applied
// actions out of the history.
const APPLIED_HISTORY: usize = 5000;
const REFUSED_HISTORY: usize = 500;
fn retain_history(audit: &mut Vec<Audit>) {
    let refused = |e: &Audit| e.outcome.starts_with("refused:");
    let total = audit.iter().filter(|e| refused(e)).count();
    let mut old_refused = total.saturating_sub(REFUSED_HISTORY);
    let mut old_applied = (audit.len() - total).saturating_sub(APPLIED_HISTORY);
    audit.retain(|e| {
        let old = if refused(e) {
            &mut old_refused
        } else {
            &mut old_applied
        };
        let keep = *old == 0;
        *old = old.saturating_sub(1);
        keep
    });
}
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Directory {
    pub teams: BTreeMap<String, Team>,
    pub memberships: Vec<Membership>,
    /// Enrollment codes of the versions before accounts. None is taken any more; an earlier version needs the field.
    #[serde(default)]
    invites: BTreeMap<String, serde_json::Value>,
    pub(super) dynamic: BTreeMap<String, String>,
    pub audit: Vec<Audit>,
    /// What a later version wrote and this one does not know; kept as it is.
    #[serde(flatten)]
    later: BTreeMap<String, serde_json::Value>,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    Forbidden,
    Invalid,
    LastAdmin,
    LastServerAdmin,
    AlreadyAdmin,
    /// The name is in use, or was.
    Taken,
    Gone,
    NoTeam,
    NotEmpty,
    /// One's own access is changed by somebody else.
    Own,
    Password,
    Full,
    /// It is like that already.
    Same,
    /// Somebody changed the accounts since the asker looked.
    Stale,
    Unavailable,
}
impl Refusal {
    /// For the person who asked.
    pub fn text(&self) -> &'static str {
        match self {
            Self::Forbidden => "You may not do this.",
            Self::Invalid => "A username or group name has up to 64 letters, digits, dots, hyphens and underscores, and no spaces.",
            Self::LastAdmin => "The last active Group Administrator must remain. Make another user a Group Administrator first.",
            Self::LastServerAdmin => "The last active Platform Administrator must remain. Make somebody else one first.",
            Self::AlreadyAdmin => "This group already has an administrator.",
            Self::Taken => "This name is taken.",
            Self::Gone => "This is not there any more. Look at the current list.",
            Self::NoTeam => "Choose a group that exists.",
            Self::NotEmpty => "This group still has users. Move or delete them first.",
            Self::Own => "Another administrator has to change your own access.",
            Self::Password => "This password does not fit the rules.",
            Self::Full => "No more accounts fit on this server.",
            Self::Same => "Nothing would change.",
            Self::Stale => "The accounts or groups changed since this page was read. Nothing was changed by you.",
            Self::Unavailable => "The change could not be written. Try again in a moment.",
        }
    }
}
#[derive(Clone, Copy)]
pub enum Action {
    Bootstrap(bool),
    Engine(Engine, bool),
    Read,
    EndWork,
    Disconnect,
}
impl Action {
    fn label(&self) -> &'static str {
        match self {
            Self::Bootstrap(_) => "bootstrap",
            Self::Engine(e, on) => match (e, on) {
                (Engine::Browser, true) => "browser_on",
                (Engine::Browser, false) => "browser_off",
                (Engine::Rdp, true) => "rdp_on",
                (Engine::Rdp, false) => "rdp_off",
                (Engine::Api, true) => "api_on",
                (Engine::Api, false) => "api_off",
            },
            Self::Read => "read",
            Self::EndWork => "end_work",
            Self::Disconnect => "disconnect",
        }
    }
}
pub struct Change {
    pub directory: Directory,
}
pub(crate) fn valid(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
impl Directory {
    pub fn load(store: &StateStore) -> io::Result<Self> {
        Self::decode(store.begin_read()?.get("team", "directory.json")?)
    }
    pub fn verify(tx: &reach_state::Txn) -> io::Result<()> {
        Self::decode(tx.get("team", "directory.json")?).map(|_| ())
    }
    fn decode(data: Option<&[u8]>) -> io::Result<Self> {
        match data {
            None => Ok(Self::default()),
            Some(b) => {
                let invalid = || io::Error::other("invalid team directory");
                let d: Self = serde_json::from_slice(b).map_err(|_| invalid())?;
                let mut seen = HashSet::new();
                let mut active = HashSet::new();
                for (i, x) in d.memberships.iter().enumerate() {
                    let epoch = i as u64 + 1;
                    let first = seen.insert(&x.member);
                    if x.inherited && (!first || d.dynamic.contains_key(&x.member)) {
                        return Err(invalid());
                    }
                    let owner = if x.inherited {
                        x.member.clone()
                    } else {
                        format!("@{epoch}-{}", x.member)
                    };
                    if !valid(&x.member)
                        || !valid(&x.team)
                        || !d.teams.contains_key(&x.team)
                        || x.epoch != epoch
                        || x.owner != owner
                        || (x.removed.is_none() && !active.insert((&x.member, &x.team)))
                    {
                        return Err(invalid());
                    }
                }
                if d.dynamic.keys().any(|id| {
                    !d.memberships
                        .iter()
                        .any(|x| x.member == *id && x.removed.is_none())
                }) {
                    return Err(invalid());
                }
                Ok(d)
            }
        }
    }
    pub fn active(&self, m: &str, t: &str) -> Option<&Membership> {
        self.memberships
            .iter()
            .find(|x| x.member == m && x.team == t && x.removed.is_none())
    }
    pub fn owner(&self, key: &str) -> Option<&Membership> {
        self.memberships
            .iter()
            .find(|x| x.owner == key && x.removed.is_none())
    }
    pub(super) fn read(txn: &reach_state::Txn) -> io::Result<Self> {
        Self::decode(txn.get("team", "directory.json")?)
    }
    pub(super) fn save(&self, txn: &mut reach_state::Txn) -> io::Result<()> {
        txn.put("team", "directory.json", serde_json::to_vec(self)?)
    }
    /// The teams, who is in them and what they may use, without the history.
    pub(super) fn fingerprint(&self) -> Vec<u8> {
        serde_json::to_vec(&(&self.teams, &self.memberships, &self.dynamic)).unwrap_or_default()
    }
    pub fn is_open(&self, t: &str) -> bool {
        self.teams.get(t).is_some_and(|team| team.closed.is_none())
    }
    pub fn open_teams(&self) -> Vec<String> {
        self.teams
            .keys()
            .filter(|t| self.is_open(t))
            .cloned()
            .collect()
    }
    pub(super) fn team_of_owner(&self, owner: &str) -> Option<String> {
        self.memberships
            .iter()
            .find(|x| x.owner == owner)
            .map(|x| x.team.clone())
    }
    /// Moves a deleted group out of the way of a new one with its name. What it was called stays in `Team::name`.
    fn retire(&mut self, t: &str) {
        let Some(gone) = self
            .teams
            .iter()
            .find(|(key, team)| key.eq_ignore_ascii_case(t) && team.closed.is_some())
            .map(|(key, _)| key.clone())
        else {
            return;
        };
        let short: String = gone.chars().take(52).collect();
        let free = (1u64..)
            .map(|n| format!("{short}.old-{n}"))
            .find(|key| !self.teams.keys().any(|k| k.eq_ignore_ascii_case(key)))
            .unwrap_or_else(|| gone.clone());
        if let Some(team) = self.teams.remove(&gone) {
            self.teams.insert(free.clone(), team);
        }
        for row in self.memberships.iter_mut().filter(|x| x.team == gone) {
            row.team.clone_from(&free);
        }
    }
    /// The storage a person had in groups they left since `since`, with the names of these groups. What was before belongs to
    /// an account that was deleted, whoever has its name now.
    pub fn former(&self, m: &str, since: u64) -> Vec<(String, String)> {
        self.memberships
            .iter()
            .filter(|x| x.member == m && x.removed.is_some() && x.since >= since)
            .map(|x| {
                let name = self.teams.get(&x.team).map_or(&x.team, |team| &team.name);
                (x.owner.clone(), name.clone())
            })
            .collect()
    }
    pub(super) fn create_team(&mut self, t: &str, now: u64) {
        self.retire(t);
        self.teams.insert(
            t.into(),
            Team {
                name: t.into(),
                created: now,
                revision: 1,
                ..Team::default()
            },
        );
    }
    pub(super) fn close_team(&mut self, t: &str, now: u64) -> Result<(), Refusal> {
        let team = self.teams.get_mut(t).ok_or(Refusal::Gone)?;
        team.closed = Some(now);
        team.revision += 1;
        Ok(())
    }
    /// Somebody who is new here, whoever had the name before: never the storage of another person.
    pub(super) fn add_new(&mut self, m: &str, t: &str, role: Role, now: u64) {
        self.enter(m, t, role, now, false);
    }
    /// Somebody who has an account already. Without a team before, what is theirs is bound to this one.
    pub(super) fn join(&mut self, m: &str, t: &str, role: Role, now: u64) {
        self.add(m, t, role, now);
    }
    pub(super) fn set_role(&mut self, m: &str, t: &str, role: Role) {
        if let Some(x) = self
            .memberships
            .iter_mut()
            .find(|x| x.member == m && x.team == t && x.removed.is_none())
        {
            x.role = role;
        }
    }
    /// Ends the membership and names the storage it ends for.
    pub(super) fn leave(&mut self, m: &str, t: &str, actor: &str, now: u64) -> Option<String> {
        let x = self
            .memberships
            .iter_mut()
            .find(|x| x.member == m && x.team == t && x.removed.is_none())?;
        x.removed = Some((actor.to_owned(), now));
        let owner = x.owner.clone();
        if let Some(team) = self.teams.get_mut(t) {
            team.revision += 1;
        }
        if !self
            .memberships
            .iter()
            .any(|x| x.member == m && x.removed.is_none())
        {
            self.dynamic.remove(m);
        }
        Some(owner)
    }
    pub(super) fn forget(&mut self, m: &str) {
        self.dynamic.remove(m);
    }
    pub fn authorize(&self, actor: &str, t: &str) -> Result<(), Refusal> {
        self.owner(actor)
            .filter(|x| x.team == t && x.role == Role::TeamAdmin)
            .map(|_| ())
            .ok_or(Refusal::Forbidden)
    }
    fn add(&mut self, m: &str, t: &str, role: Role, now: u64) {
        // An invited identifier may have belonged to a departed file member.
        // Its first login must never claim the departed user's unscoped state.
        let inherited =
            !self.dynamic.contains_key(m) && !self.memberships.iter().any(|x| x.member == m);
        self.enter(m, t, role, now, inherited);
    }
    fn enter(&mut self, m: &str, t: &str, role: Role, now: u64, inherited: bool) {
        let epoch = self.memberships.len() as u64 + 1;
        let owner = if !inherited {
            format!("@{epoch}-{m}")
        } else {
            m.into()
        };
        self.memberships.push(Membership {
            member: m.into(),
            team: t.into(),
            epoch,
            inherited,
            since: now,
            role,
            removed: None,
            owner,
            later: BTreeMap::new(),
        });
    }
    pub fn bootstrap(
        store: &StateStore,
        roster: &[MemberRecord],
        t: &str,
        m: &str,
        add: bool,
    ) -> io::Result<Result<Change, Refusal>> {
        Self::apply(
            store,
            &roster.iter().map(|r| r.id.clone()).collect(),
            "@operator",
            t,
            m,
            Action::Bootstrap(add),
            false,
            now_ms(),
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn apply(
        store: &StateStore,
        files: &HashSet<String>,
        actor: &str,
        t: &str,
        m: &str,
        a: Action,
        server: bool,
        now: u64,
    ) -> io::Result<Result<Change, Refusal>> {
        let mut tx = store.begin()?;
        let mut d = Self::decode(tx.get("team", "directory.json")?)?;
        let before = d.teams.get(t).map_or(0, |x| x.revision);
        let actor_name = d.owner(actor).map_or(actor, |x| &x.member).to_owned();
        let result = (|| {
            if !valid(t) || !valid(m) {
                return Err(Refusal::Invalid);
            }
            if server {
                if !d.teams.contains_key(t) {
                    return Err(Refusal::Forbidden);
                }
            } else if !matches!(a, Action::Bootstrap(_)) {
                d.authorize(actor, t)?;
            }
            let known = |id: &str| files.contains(id) || d.dynamic.contains_key(id);
            let admins = d
                .memberships
                .iter()
                .filter(|x| {
                    x.team == t
                        && x.removed.is_none()
                        && x.role == Role::TeamAdmin
                        && known(&x.member)
                })
                .count();
            match a {
                Action::Bootstrap(add) => {
                    if !files.contains(m) {
                        return Err(Refusal::Invalid);
                    }
                    if admins > 0 && !add {
                        return Err(Refusal::AlreadyAdmin);
                    }
                    d.teams.entry(t.into()).or_insert_with(|| Team {
                        name: t.into(),
                        created: now,
                        ..Team::default()
                    });
                    if let Some(x) = d
                        .memberships
                        .iter_mut()
                        .find(|x| x.team == t && x.member == m && x.removed.is_none())
                    {
                        x.role = Role::TeamAdmin
                    } else {
                        d.add(m, t, Role::TeamAdmin, now)
                    }
                }
                Action::Engine(e, on) => {
                    let v = &mut d.teams.get_mut(t).ok_or(Refusal::Invalid)?.disabled;
                    v.retain(|x| *x != e);
                    if !on {
                        v.push(e)
                    }
                }
                Action::Read => {}
                Action::EndWork | Action::Disconnect => {
                    d.active(m, t).ok_or(Refusal::Invalid)?;
                }
            }
            Ok(())
        })();
        // A successful view is not an action.
        if matches!((&a, &result), (Action::Read, Ok(()))) {
            return Ok(result.map(|_| Change { directory: d }));
        }
        let after = before + u64::from(result.is_ok());
        if let Some(team) = d.teams.get_mut(t) {
            team.revision = after
        }
        let safe = |s: &str| {
            if valid(s) {
                s.to_owned()
            } else {
                "unknown".into()
            }
        };
        Audit {
            journal_id: None,
            actor: if matches!(a, Action::Bootstrap(_)) {
                "operator".into()
            } else {
                safe(&actor_name)
            },
            team: safe(t),
            target: safe(m),
            action: a.label().into(),
            outcome: match &result {
                Err(e) => format!("refused:{e:?}"),
                Ok(()) if matches!(a, Action::EndWork | Action::Disconnect) => "authorized".into(),
                Ok(()) => "applied".into(),
            },
            before,
            after,
            time: now,
        }
        .record(&mut tx, &mut d.audit)?;
        if result.is_ok() && matches!(a, Action::Bootstrap(_)) {
            reach_lease::work::WorkRegistry::update_scope_in(
                &mut tx,
                &d.active(m, t).unwrap().owner,
                t,
                None,
            )?;
        }
        tx.put("team", "directory.json", serde_json::to_vec(&d)?)?;
        tx.commit()?;
        Ok(result.map(|_| Change { directory: d }))
    }
}

impl State {
    pub(super) fn primary(&self, id: &str) -> Option<String> {
        let mut rows = self
            .directory
            .memberships
            .iter()
            .filter(|x| x.member == id)
            .peekable();
        if rows.peek().is_none() {
            return Some(id.into());
        }
        rows.find(|x| x.removed.is_none()).map(|x| x.owner.clone())
    }
    pub(super) fn keys(&self, id: &str) -> Vec<String> {
        let mut keys = Vec::new();
        keys.extend(
            self.directory
                .memberships
                .iter()
                .filter(|x| x.member == id && x.removed.is_none())
                .map(|x| x.owner.clone()),
        );
        if keys.is_empty() && !self.directory.memberships.iter().any(|x| x.member == id) {
            keys.push(id.to_owned())
        }
        keys
    }
    pub(super) fn scoped(&self, key: &str) -> Option<String> {
        if self.closed {
            return None;
        }
        if let Some(x) = self.directory.owner(key) {
            let hash = fingerprint(&self.current(&x.member)?.seed);
            Some(format!(
                "{:x}",
                Sha256::digest(format!("{hash}\0{}\0{}", x.team, x.epoch))
            ))
        } else if self
            .directory
            .memberships
            .iter()
            .any(|x| x.owner == key || x.member == key)
        {
            None
        } else {
            Some(fingerprint(&self.current(key)?.seed))
        }
    }
    /// The person, unless an administrator disabled the account.
    fn current(&self, id: &str) -> Option<&Member> {
        self.roster.get(id).filter(|member| !member.disabled)
    }
    pub(super) fn install(&mut self, d: Directory, now: u64) -> Result<(), &'static str> {
        let merged = accounts::merged(&self.files, &d, &self.accounts, &mut self.roster)?;
        self.roster = merged;
        self.directory = d;
        let removed = self
            .directory
            .memberships
            .iter()
            .filter(|x| x.removed.is_some())
            .map(|x| x.owner.clone())
            .collect::<HashSet<_>>();
        self.end_consoles(now, Some(sign_in::End::AccessChanged), |_, c| {
            removed.contains(&c.member)
        });
        // An account that is gone or disabled has no sign-in either.
        let gone = self
            .consoles
            .values()
            .map(|c| c.member.clone())
            .filter(|key| self.scoped(key).is_none())
            .collect::<HashSet<_>>();
        self.end_consoles(now, Some(sign_in::End::AccessChanged), |_, c| {
            gone.contains(&c.member)
        });
        Ok(())
    }
}
impl MemberAuth {
    /// Takes the teams and the portal sign-ins from the state of the Core.
    pub fn attach(&self, store: StateStore) -> std::io::Result<sign_in::Restored> {
        let (directory, accounts) = {
            let txn = store.begin_read()?;
            (Directory::read(&txn)?, accounts::Book::load(&txn)?)
        };
        {
            let mut s = self.state.lock().unwrap();
            s.accounts = accounts;
            s.install(directory, self.clock_ms())
                .map_err(io::Error::other)?;
            s.store = Some(store.clone());
        }
        Ok(self.restore_sign_ins(&store))
    }
    pub fn access(&self, id: &str, team: Option<&str>) -> Option<String> {
        let s = self.state.lock().unwrap();
        match team {
            Some(t) => s.scoped(&s.directory.active(id, t)?.owner),
            None => s.scoped(id),
        }
    }
    pub fn desktop_access(&self, key: &str) -> Option<String> {
        self.scope_access(key)
            .filter(|_| self.allows(key, Engine::Rdp))
    }
    pub(crate) fn consent_binding(&self, key: &str) -> Option<(String, u64, u64, u64)> {
        self.state.lock().unwrap().binding(key)
    }
    pub fn scope_access(&self, key: &str) -> Option<String> {
        self.state.lock().unwrap().scoped(key)
    }
    pub fn team_of(&self, key: &str) -> Option<Membership> {
        self.state.lock().unwrap().directory.owner(key).cloned()
    }
    pub fn display_member(&self, key: &str) -> String {
        self.team_of(key).map_or_else(|| key.into(), |x| x.member)
    }
    /// Whether the person administers a team or the server.
    pub fn admin(&self, key: &str) -> bool {
        self.authority(key).is_some()
    }
    /// Whether the person administers the team this storage belongs to.
    pub fn administers(&self, key: &str, owner: &str) -> bool {
        match self.authority(key) {
            Some(accounts::Authority::Server) => true,
            Some(accounts::Authority::Team(team)) => {
                self.team_of(owner).is_some_and(|x| x.team == team)
            }
            None => false,
        }
    }
    pub fn allows(&self, key: &str, e: Engine) -> bool {
        Self::allowed(&self.state.lock().unwrap(), key, e)
    }
    pub(super) fn allowed(s: &State, key: &str, e: Engine) -> bool {
        let person = s.directory.owner(key).map_or(key, |x| &x.member);
        s.scoped(key).is_some()
            && s.account(person)
                .is_none_or(|a| !a.engines_off.contains(&e))
            && s.directory.owner(key).is_none_or(|x| {
                s.directory
                    .teams
                    .get(&x.team)
                    .is_some_and(|t| !t.disabled.contains(&e))
            })
    }
    /// Signing in is not browsing. Native API works with the person's own sign-in to a DP, so whoever has it may sign in
    /// there without having the browser: the sign-in page is shown to the person, and no tool reaches the pages.
    pub fn signs_in(&self, key: &str) -> bool {
        self.allows(key, Engine::Browser) || self.allows(key, Engine::Api)
    }
    pub fn signs_in_to(&self, key: &str, kind: crate::sites::Kind) -> bool {
        self.allows(key, Engine::Browser)
            || (kind == crate::sites::Kind::Dp && self.allows(key, Engine::Api))
    }
    /// Storage owners for the startup sweep, including invitees and secondary teams.
    pub fn active_owners(&self) -> Vec<String> {
        let s = self.state.lock().unwrap();
        s.roster.keys().flat_map(|id| s.keys(id)).collect()
    }
    pub fn global_keys(&self, key: &str) -> Vec<String> {
        let s = self.state.lock().unwrap();
        s.keys(s.directory.owner(key).map_or(key, |x| &x.member))
    }
    pub fn accepts_legacy(&self, key: &str, f: &str) -> bool {
        let s = self.state.lock().unwrap();
        s.scoped(key).is_some() && s.roster.get(key).is_some_and(|v| fingerprint(&v.seed) == f)
    }
    // External effects complete asynchronously. Append the result without
    // rewriting the authorization event, even if the actor was since removed.
    pub(crate) fn finish_management(
        &self,
        authorization: &Audit,
        result: Result<(), &str>,
    ) -> io::Result<()> {
        let _one_at_a_time = self.changing.lock().unwrap();
        let store = self.state.lock().unwrap().store.clone();
        let mut tx = store
            .ok_or_else(|| io::Error::other("missing team state"))?
            .begin()?;
        let mut d = Directory::decode(tx.get("team", "directory.json")?)?;
        let mut event = authorization.clone();
        event.time = self.clock_ms();
        event.outcome = match result {
            Ok(()) => "applied",
            Err("DENIED") => "refused:Forbidden",
            Err(_) => "outcome_unknown",
        }
        .into();
        event.before = d.teams[&event.team].revision;
        event.after = event.before;
        event.record(&mut tx, &mut d.audit)?;
        tx.put("team", "directory.json", serde_json::to_vec(&d)?)?;
        tx.commit()
    }
    pub fn apply_membership_change(
        &self,
        actor: &str,
        t: &str,
        m: &str,
        a: Action,
    ) -> Result<Change, Refusal> {
        self.membership_as(None, actor, t, m, a)
    }

    pub(crate) fn membership_as(
        &self,
        caller: Option<&Caller>,
        actor: &str,
        t: &str,
        m: &str,
        a: Action,
    ) -> Result<Change, Refusal> {
        // Changes follow one another here. The state itself is not locked while one is written: every call of every member
        // asks it who is calling.
        let _one_at_a_time = self.changing.lock().unwrap();
        let s = self.state.lock().unwrap();
        if caller.is_some_and(|c| c.actor.member != actor || !s.accepts(c))
            || s.closed
            || matches!(a, Action::Bootstrap(_))
        {
            return Err(Refusal::Forbidden);
        }
        let server = s.authority(actor) == Some(accounts::Authority::Server);
        let actor = if s.scoped(actor).is_some() {
            actor
        } else {
            "@unknown"
        };
        let files = s.files.iter().map(|r| r.id.clone()).collect();
        let store = s.store.clone().ok_or(Refusal::Unavailable)?;
        drop(s);
        let change = Directory::apply(&store, &files, actor, t, m, a, server, self.clock_ms())
            .map_err(|_| Refusal::Unavailable)??;
        let mut s = self.state.lock().unwrap();
        if s.install(change.directory.clone(), self.clock_ms())
            .is_err()
        {
            s.closed = true;
            s.consoles.clear();
            return Err(Refusal::Unavailable);
        }
        drop(s);
        // The change itself is written. A sign-in it ended is not taken over by the next start either way.
        let _ = self.save_sign_ins();
        Ok(change)
    }
}

#[test]
fn group_changes_and_refusals_reach_the_journal() {
    let root = tempfile::tempdir().unwrap();
    let store = StateStore::open(root.path()).unwrap();
    let files = HashSet::from(["alice".to_owned()]);
    for (time, success) in [(1, true), (2, false)] {
        assert_eq!(
            Directory::apply(
                &store,
                &files,
                "alice",
                "lab",
                "alice",
                Action::Bootstrap(false),
                false,
                time
            )
            .unwrap()
            .is_ok(),
            success
        );
    }
    let events = journal::events(&store).unwrap();
    assert_eq!(events.len(), 2);
    for e in events {
        assert_eq!(e.success, e.time == 1);
        assert_eq!(e.target, "alice");
        assert_eq!(e.team.as_deref(), Some("lab"));
    }
}
