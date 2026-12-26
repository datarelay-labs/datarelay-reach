//! The first epoch owns the pre-team storage key forever. Later epochs use
//! keys outside the roster alphabet. Never infer a new owner for an old key.
use super::*;
use base64::Engine as _;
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
    /// What a later version wrote and this one does not know; kept as it is.
    #[serde(flatten)]
    later: BTreeMap<String, serde_json::Value>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Invite {
    hash: String,
    expires: u64,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Audit {
    pub actor: String,
    pub team: String,
    pub target: String,
    pub action: String,
    pub outcome: String,
    pub before: u64,
    pub after: u64,
    pub time: u64,
}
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
    invites: BTreeMap<String, BTreeMap<String, Invite>>,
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
    AlreadyAdmin,
    Expired,
    /// Too many codes were tried for this invitation. Later ones are looked at again.
    Limited,
    Unavailable,
}
#[derive(Clone, Copy)]
pub enum Action<'a> {
    Bootstrap(bool),
    Invite,
    Cancel,
    Redeem(&'a str),
    Role(Role),
    Remove,
    Engine(Engine, bool),
    Read,
    EndWork,
    Disconnect,
}
impl Action<'_> {
    fn label(&self) -> &'static str {
        match self {
            Self::Bootstrap(_) => "bootstrap",
            Self::Invite => "invite",
            Self::Cancel => "enrollment_revoked",
            Self::Redeem(_) => "redeemed",
            Self::Role(Role::Member) => "demote",
            Self::Role(_) => "promote",
            Self::Remove => "removed",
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
    pub secret: Option<String>,
    pub ended: Option<String>,
    pub directory: Directory,
}
pub(crate) fn valid(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn secret() -> Result<String, Refusal> {
    let mut b = [0; 32];
    getrandom::fill(&mut b).map_err(|_| Refusal::Unavailable)?;
    Ok(URL_SAFE_NO_PAD.encode(b))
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
    pub fn pending(&self, t: &str) -> impl Iterator<Item = (&String, u64)> {
        self.invites
            .get(t)
            .into_iter()
            .flatten()
            .map(|(id, i)| (id, i.expires))
    }
    pub fn authorize(&self, actor: &str, t: &str) -> Result<(), Refusal> {
        self.owner(actor)
            .filter(|x| x.team == t && x.role == Role::TeamAdmin)
            .map(|_| ())
            .ok_or(Refusal::Forbidden)
    }
    fn add(&mut self, m: &str, t: &str, role: Role, now: u64) {
        let epoch = self.memberships.len() as u64 + 1;
        // An invited identifier may have belonged to a departed file member.
        // Its first login must never claim the departed user's unscoped state.
        let inherited =
            !self.dynamic.contains_key(m) && !self.memberships.iter().any(|x| x.member == m);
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
            now_ms(),
        )
    }
    fn apply(
        store: &StateStore,
        files: &HashSet<String>,
        actor: &str,
        t: &str,
        m: &str,
        a: Action<'_>,
        now: u64,
    ) -> io::Result<Result<Change, Refusal>> {
        let mut tx = store.begin()?;
        let mut d = Self::decode(tx.get("team", "directory.json")?)?;
        let before = d.teams.get(t).map_or(0, |x| x.revision);
        let actor_name = d.owner(actor).map_or(actor, |x| &x.member).to_owned();
        let mut code = None;
        let mut ended = None;
        let result = (|| {
            if !valid(t) || !valid(m) {
                return Err(Refusal::Invalid);
            }
            if !matches!(a, Action::Bootstrap(_) | Action::Redeem(_)) {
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
                Action::Invite => {
                    if known(m)
                        || d.memberships.iter().any(|x| x.member == m)
                        || d.pending(t).any(|(id, exp)| id == m && exp > now)
                    {
                        return Err(Refusal::Invalid);
                    }
                    let s = secret()?;
                    d.invites.entry(t.into()).or_default().insert(
                        m.into(),
                        Invite {
                            hash: hash_invitation(&s).unwrap(),
                            expires: now.saturating_add(86400000),
                        },
                    );
                    code = Some(s);
                }
                Action::Cancel => {
                    d.invites
                        .get_mut(t)
                        .and_then(|v| v.remove(m))
                        .ok_or(Refusal::Invalid)?;
                }
                Action::Redeem(input) => {
                    if known(m)
                        || d.memberships.iter().any(|x| x.member == m)
                        || files.len() + d.dynamic.len() >= 64
                    {
                        return Err(Refusal::Invalid);
                    }
                    let i = d
                        .invites
                        .get(t)
                        .and_then(|v| v.get(m))
                        .ok_or(Refusal::Invalid)?;
                    if !bool::from(
                        i.hash.as_bytes().ct_eq(
                            hash_invitation(input)
                                .map_err(|_| Refusal::Invalid)?
                                .as_bytes(),
                        ),
                    ) {
                        return Err(Refusal::Invalid);
                    }
                    if i.expires <= now {
                        return Err(Refusal::Expired);
                    }
                    let s = secret()?;
                    d.invites.get_mut(t).unwrap().remove(m);
                    d.dynamic.insert(m.into(), hash_invitation(&s).unwrap());
                    d.add(m, t, Role::Member, now);
                    code = Some(s);
                }
                Action::Remove | Action::Role(_) => {
                    let x = d
                        .memberships
                        .iter_mut()
                        .find(|x| x.team == t && x.member == m && x.removed.is_none())
                        .ok_or(Refusal::Invalid)?;
                    if x.role == Role::TeamAdmin
                        && known(m)
                        && admins <= 1
                        && !matches!(a, Action::Role(Role::TeamAdmin))
                    {
                        return Err(Refusal::LastAdmin);
                    }
                    if let Action::Role(role) = a {
                        x.role = role
                    } else {
                        x.removed = Some((actor_name.clone(), now));
                        ended = Some(x.owner.clone());
                        if !d
                            .memberships
                            .iter()
                            .any(|x| x.member == m && x.removed.is_none())
                        {
                            d.dynamic.remove(m);
                        }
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
        // A successful view is not an action, and an unauthenticated guess that
        // matches no pending enrollment must not grow stored state.
        let unrecorded = match (&a, &result) {
            (Action::Read, Ok(())) => true,
            (Action::Redeem(_), Err(_)) => !d.pending(t).any(|(id, _)| id == m),
            _ => false,
        };
        if unrecorded {
            return Ok(result.map(|_| Change {
                secret: None,
                ended: None,
                directory: d,
            }));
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
        d.audit.push(Audit {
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
        });
        retain_history(&mut d.audit);
        if let Some(owner) = &ended {
            reach_lease::work::WorkRegistry::update_scope_in(&mut tx, owner, t, Some(now))?;
        } else if result.is_ok() && matches!(a, Action::Bootstrap(_)) {
            reach_lease::work::WorkRegistry::update_scope_in(
                &mut tx,
                &d.active(m, t).unwrap().owner,
                t,
                None,
            )?;
        }
        tx.put("team", "directory.json", serde_json::to_vec(&d)?)?;
        tx.commit()?;
        Ok(result.map(|_| Change {
            secret: code,
            ended,
            directory: d,
        }))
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
            let hash = fingerprint(&self.roster.get(&x.member)?.invitation);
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
            Some(fingerprint(&self.roster.get(key)?.invitation))
        }
    }
    fn install(&mut self, d: Directory, now: u64) -> Result<(), &'static str> {
        let mut all = self.files.clone();
        all.extend(
            d.dynamic
                .iter()
                .filter(|(id, _)| !self.files.iter().any(|r| &r.id == *id))
                .map(|(id, h)| MemberRecord {
                    id: id.clone(),
                    code_hash: h.clone(),
                }),
        );
        let mut merged = roster(&all)?;
        for (k, v) in &mut merged {
            if let Some(old) = self.roster.get_mut(k) {
                v.failures = std::mem::take(&mut old.failures)
            }
        }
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
        Ok(())
    }
}
/// How many codes that do not fit may be tried for one invitation in one window.
const REDEEM_WINDOW_MS: u64 = 15 * 60 * 1000;
const REDEEM_PER_INVITATION: usize = 10;

/// When a code was recently tried for an invitation (team and member) that exists.
#[derive(Default)]
pub(super) struct Guesses(Vec<(u64, (String, String))>);

impl MemberAuth {
    /// Redeems an enrollment code. Anybody can call it: a code for an invitation that does not exist is turned away without
    /// a look at the store, and for one that does only so many are tried.
    pub fn redeem(&self, team: &str, member: &str, code: &str) -> Result<Change, Refusal> {
        let now = self.clock_ms();
        let known = {
            let s = self.state.lock().unwrap();
            let known = s.directory.pending(team).any(|(id, _)| id == member);
            known
        };
        if !known {
            return Err(Refusal::Forbidden);
        }
        let this = (team.to_owned(), member.to_owned());
        {
            let mut guesses = self.guesses.lock().unwrap();
            guesses
                .0
                .retain(|(at, _)| now.saturating_sub(*at) < REDEEM_WINDOW_MS);
            if guesses.0.iter().filter(|(_, who)| *who == this).count() >= REDEEM_PER_INVITATION {
                return Err(Refusal::Limited);
            }
            guesses.0.push((now, this.clone()));
        }
        let change = self.apply_membership_change("", team, member, Action::Redeem(code))?;
        // The right code: what was mistyped before it no longer counts.
        self.guesses
            .lock()
            .unwrap()
            .0
            .retain(|(_, who)| *who != this);
        Ok(change)
    }

    /// Takes the teams and the portal sign-ins from the state of the Core.
    pub fn attach(&self, store: StateStore) -> std::io::Result<sign_in::Restored> {
        let directory = Directory::load(&store)?;
        {
            let mut s = self.state.lock().unwrap();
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
    pub fn scope_access(&self, key: &str) -> Option<String> {
        self.state.lock().unwrap().scoped(key)
    }
    pub fn team_of(&self, key: &str) -> Option<Membership> {
        self.state.lock().unwrap().directory.owner(key).cloned()
    }
    pub(crate) fn removed_owner(&self, member: &str, team: &str) -> Option<String> {
        self.state
            .lock()
            .unwrap()
            .directory
            .memberships
            .iter()
            .rev()
            .find(|x| x.member == member && x.team == team)
            .filter(|x| x.removed.is_some())
            .map(|x| x.owner.clone())
    }
    pub fn display_member(&self, key: &str) -> String {
        self.team_of(key).map_or_else(|| key.into(), |x| x.member)
    }
    pub fn admin(&self, key: &str) -> bool {
        self.team_of(key).is_some_and(|x| x.role == Role::TeamAdmin)
            && self.scope_access(key).is_some()
    }
    pub fn allows(&self, key: &str, e: Engine) -> bool {
        let s = self.state.lock().unwrap();
        s.scoped(key).is_some()
            && s.directory.owner(key).is_none_or(|x| {
                s.directory
                    .teams
                    .get(&x.team)
                    .is_some_and(|t| !t.disabled.contains(&e))
            })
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
        s.scoped(key).is_some()
            && s.roster
                .get(key)
                .is_some_and(|v| fingerprint(&v.invitation) == f)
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
        d.audit.push(event);
        retain_history(&mut d.audit);
        tx.put("team", "directory.json", serde_json::to_vec(&d)?)?;
        tx.commit()
    }
    pub fn apply_membership_change(
        &self,
        actor: &str,
        t: &str,
        m: &str,
        a: Action<'_>,
    ) -> Result<Change, Refusal> {
        // Changes follow one another here. The state itself is not locked while one is written: every call of every member
        // asks it who is calling.
        let _one_at_a_time = self.changing.lock().unwrap();
        let s = self.state.lock().unwrap();
        if s.closed || matches!(a, Action::Bootstrap(_)) {
            return Err(Refusal::Forbidden);
        }
        let actor = if matches!(a, Action::Redeem(_)) {
            "invitee"
        } else if s.scoped(actor).is_some() {
            actor
        } else {
            "@unknown"
        };
        let files = s.files.iter().map(|r| r.id.clone()).collect();
        let store = s.store.clone().ok_or(Refusal::Unavailable)?;
        drop(s);
        let change = Directory::apply(&store, &files, actor, t, m, a, self.clock_ms())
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
