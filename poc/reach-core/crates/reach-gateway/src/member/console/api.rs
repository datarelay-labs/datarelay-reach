//! What the Administration pages ask and change, as JSON for the page that is signed in.
//!
//! Every call names nobody it acts as: that is the sign-in of the browser. What it may do is decided here and again where
//! the change is made, never by what the page showed. A change needs the page's own origin, and one that could lock people
//! out of this server needs the password again.
use super::desktops as desktops_page;
use super::*;
use crate::member::{
    accounts::{
        password_problem, Authority, Change, Credential, Draft, Effects, Grade, PasswordRefused,
        Proof, View, MAX_PASSWORD, MIN_PASSWORD,
    },
    journal,
    mfa::FactorRefused,
    team::{Engine, Refusal, Role},
};
use axum::extract::Path;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::LazyLock;

const BODY: usize = 256 * 1024;
/// How long a change that was looked at can be applied.
const PREVIEW_MS: u64 = 10 * 60_000;

/// Why a call came to nothing: the code for the page and the words for the person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    /// What the page can offer to do about it, as a value of its own.
    pub hint: Option<String>,
    pub risks: Vec<Value>,
}

impl Refused {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            hint: None,
            risks: Vec::new(),
        }
    }
    pub(super) fn hint(mut self, hint: String) -> Self {
        self.hint = Some(hint).filter(|hint| !hint.is_empty());
        self
    }
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "INVALID", message)
    }
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "REFUSED", message)
    }
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, "UNAVAILABLE", message)
    }
    pub(super) fn forbidden() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            Refusal::Forbidden.text(),
        )
    }
}

impl From<Refusal> for Refused {
    fn from(why: Refusal) -> Self {
        let (status, code) = match why {
            Refusal::Forbidden => (StatusCode::FORBIDDEN, "FORBIDDEN"),
            Refusal::Stale => (StatusCode::CONFLICT, "STALE"),
            Refusal::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "UNAVAILABLE"),
            Refusal::Invalid | Refusal::Password => (StatusCode::BAD_REQUEST, "INVALID"),
            _ => (StatusCode::CONFLICT, "REFUSED"),
        };
        Self::new(status, code, why.text())
    }
}

pub(super) type Answer = Result<Value, Refused>;

/// Who asks the server for something, for its own journal.
#[derive(Clone, Debug)]
pub struct Asker {
    /// The person.
    pub id: String,
    /// The revision of the public address the call came in through, as the edge in front of the Core states it.
    pub edge: Option<String>,
}

/// What administers the machine around the accounts: the public address, certificates, backups, retention, health.
/// Only calls of a platform administrator reach it, and the changing ones only with the password given again.
pub trait Platform: Send + Sync {
    /// The areas this deployment really has: `network`, `retention`, `backup`, `health`, `support`, `alerts`.
    fn offers(&self) -> Vec<&'static str>;
    fn read<'a>(&'a self, area: &'a str) -> BoxFuture<'a, Answer>;
    fn write<'a>(
        &'a self,
        asker: &'a Asker,
        area: &'a str,
        action: &'a str,
        input: Value,
    ) -> BoxFuture<'a, Answer>;
}

pub(super) fn routes() -> Router<Console> {
    Router::new()
        .route(
            "/native-login/member/api/{area}",
            get(read).post(write_area),
        )
        .route(
            "/native-login/member/api/{area}/{action}",
            get(|| async { status(StatusCode::NOT_FOUND) }).post(write),
        )
}

fn reply(answer: Answer) -> Response {
    let (code, body) = answered(answer);
    sent(code, &body)
}

fn answered(answer: Answer) -> (StatusCode, Value) {
    match answer {
        Ok(value) => (StatusCode::OK, value),
        Err(why) => {
            let mut told = json!({"error": why.code, "message": why.message});
            if why.code == "RISK" {
                told["risks"] = json!(why.risks);
            }
            if why.code == "BUSY" {
                told["retry_after_s"] = json!(2);
            }
            if let Some(hint) = why.hint {
                told["hint"] = json!(hint);
            }
            (why.status, told)
        }
    }
}

fn sent(code: StatusCode, body: &Value) -> Response {
    secured(
        response(code, "application/json; charset=utf-8", body.to_string()),
        false,
    )
}

/// The person at the browser, or why nobody is.
fn signed(c: &Console, headers: &HeaderMap) -> Result<(portal::Actor, HeaderValue), Refused> {
    portal::actor(c, headers).ok_or_else(|| {
        let standing = c.auth.standing(headers);
        let code = if standing == Standing::PasswordNeeded {
            "PASSWORD_NEEDED"
        } else {
            "SIGNED_OUT"
        };
        let text = standing.message().unwrap_or("Sign in to Reach first.");
        Refused::new(StatusCode::UNAUTHORIZED, code, text)
    })
}

async fn read(
    State(c): State<Console>,
    Path(area): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let Some(query) = fields(uri.query().unwrap_or_default().as_bytes(), 8) else {
        return reply(Err(Refused::invalid("Invalid request.")));
    };
    // The one thing that is asked before a password was chosen: what the rules for it are.
    if area == "password" {
        return reply(password_state(&c, &headers));
    }
    let (actor, cookie) = match signed(&c, &headers) {
        Ok(found) => found,
        Err(why) => return reply(Err(why)),
    };
    let answer = match area.as_str() {
        "users" => users(&c, &actor),
        "groups" => groups::read(&c, &actor, query.get("group")).await,
        "sessions" => sessions(
            &c,
            &headers,
            &actor,
            query.get("subject").map(String::as_str),
        ),
        "audit" => audit(&c, &actor, &query),
        "timezone" => Ok(timezone(&c, &actor)),
        "mfa" => Ok(factor(&c, &actor)),
        "desktops" => desktops_page::read(&c, &actor),
        "desktop-networks" => networks::read(&c, &actor).await,
        "application-access" => access::read(&c, &actor).await,
        "former-applications" => applications::former(&c, &actor.member),
        area => match platform(&c, &actor, area) {
            Ok(platform) => platform.read(area).await,
            Err(why) => Err(why),
        },
    };
    set_cookie(reply(answer), cookie)
}

fn platform<'a>(
    c: &'a Console,
    actor: &portal::Actor,
    area: &str,
) -> Result<&'a Arc<dyn Platform>, Refused> {
    if !c.auth.server_admin(&actor.member) {
        return Err(Refused::forbidden());
    }
    c.platform
        .as_ref()
        .filter(|platform| platform.offers().contains(&area))
        .ok_or_else(|| {
            Refused::new(
                StatusCode::NOT_FOUND,
                "NOT_OFFERED",
                "This server does not offer this.",
            )
        })
}

async fn write_area(state: State<Console>, Path(area): Path<String>, request: Request) -> Response {
    write(state, Path((area, String::new())), request).await
}

async fn write(
    State(c): State<Console>,
    Path((area, action)): Path<(String, String)>,
    request: Request,
) -> Response {
    if let Some(refused) = check_post(&c, request.headers()) {
        return refused;
    }
    let headers = request.headers().clone();
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.split(';').next() == Some("application/json"));
    if !json {
        return reply(Err(Refused::invalid("Invalid request.")));
    }
    let input = match to_bytes(request.into_body(), BODY).await {
        Ok(bytes) => serde_json::from_slice::<Value>(&bytes).ok(),
        Err(_) => None,
    };
    let Some(input) = input.filter(Value::is_object) else {
        return reply(Err(Refused::invalid("Invalid request.")));
    };
    // Also somebody who has to choose a password first: that is a change like the others.
    let person = c.auth.session_any(&headers, false).map(|(key, _, _)| key);
    if let (Some(person), "outcome") = (&person, area.as_str()) {
        return reply(c.outcomes.ask(person, c.auth.clock_ms(), &input));
    }
    let secret = matches!(area.as_str(), "mfa" | "password" | "confirm");
    let run = person.map(|person| {
        let now = c.auth.clock_ms();
        c.outcomes.begin(&person, &headers, now, secret)
    });
    let run = match run.transpose() {
        Ok(run) => run.flatten(),
        Err(why) => return reply(Err(why)),
    };
    // A page that goes away does not stop a change half way: it is finished, and its outcome is kept.
    let work = tokio::spawn(async move {
        let clock = c.auth.clone();
        let response = perform(c, &area, &action, &headers, input).await;
        if let Some(run) = run {
            run.done(response.0, &response.1, clock.clock_ms());
        }
        response
    });
    let (code, body, cookie) = work.await.unwrap_or_else(|_| {
        let broken = "Reach broke off, so it is not known whether this was done. Look at the page again before you repeat it.";
        let (code, body) = answered(Err(Refused::new(StatusCode::INTERNAL_SERVER_ERROR, "BROKEN", broken)));
        (code, body, None)
    });
    let response = sent(code, &body);
    match cookie {
        Some(cookie) => set_cookie(response, cookie),
        None => response,
    }
}

/// The change itself: its answer, and the sign-in to go on with where there still is one.
async fn perform(
    mut c: Console,
    area: &str,
    action: &str,
    headers: &HeaderMap,
    input: Value,
) -> (StatusCode, Value, Option<HeaderValue>) {
    let alone = |answer| {
        let (code, body) = answered(answer);
        (code, body, None)
    };
    if (area, action) == ("password", "") {
        return alone(change_password(&c, headers, input).await);
    }
    let (actor, cookie) = match signed(&c, headers) {
        Ok(found) => found,
        Err(why) => return alone(Err(why)),
    };
    c.caller = c.auth.caller(&actor, headers);
    if c.caller.is_none() {
        return alone(Err(Refused::forbidden()));
    }
    let answer = match (area, action) {
        ("confirm", "") => confirm(&c, headers, input).await,
        ("users", "preview") => preview(&c, &actor, input),
        ("users", "apply") => apply(&c, headers, &actor, input).await,
        ("groups", action @ ("create" | "delete")) => {
            team(&c, headers, &actor, action, input).await
        }
        ("applications", action) => {
            applications::write(&c, headers, &actor.member, action, input).await
        }
        ("desktops", action) => desktops_page::write(&c, &actor, action, input).await,
        ("desktop-networks", action) => networks::write(&c, headers, &actor, action, input).await,
        ("application-access", action) => access::write(&c, headers, &actor, action, input).await,
        ("groups", action) => groups::write(&c, &actor, action, input).await,
        ("sessions", "revoke") => revoke(&c, headers, &actor, input).await,
        ("timezone", "") => set_timezone(&c, &actor, input).await,
        ("mfa", "start") => start_factor(&c, headers, input).await,
        ("mfa", "confirm") => confirm_factor(&c, headers, input).await,
        ("mfa", "reset") => reset_factor(&c, headers, &actor, input).await,
        (area, action) => match platform(&c, &actor, area) {
            Err(why) => Err(why),
            Ok(_) if !c.auth.password_confirmed(headers) => Err(ask_password()),
            Ok(platform) => {
                let asker = Asker {
                    id: c.auth.display_member(&actor.member),
                    edge: headers
                        .get("x-reach-edge")
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_owned),
                };
                platform.write(&asker, area, action, input).await
            }
        },
    };
    let (code, body) = answered(answer);
    // The change may have ended this very sign-in.
    (code, body, c.auth.identify(headers).map(|_| cookie))
}

pub(super) fn ask_password() -> Refused {
    Refused::new(
        StatusCode::PRECONDITION_REQUIRED,
        "CONFIRM_PASSWORD",
        "Enter your password again to make this change.",
    )
}

pub(super) fn parsed<T: for<'de> Deserialize<'de>>(input: Value) -> Result<T, Refused> {
    serde_json::from_value(input).map_err(|_| Refused::invalid("Invalid request."))
}

fn proof(why: Proof) -> Refused {
    match why {
        Proof::Busy => Refused::new(
            StatusCode::TOO_MANY_REQUESTS,
            "BUSY",
            "Password checks are busy. Try again in 2 seconds.",
        ),
        Proof::Locked { retry_after_ms } => Refused::new(
            StatusCode::TOO_MANY_REQUESTS,
            "PAUSED",
            format!(
                "Several wrong passwords were entered. Try again in {} seconds.",
                retry_after_ms.div_ceil(1000).max(1)
            ),
        ),
        Proof::SignedOut => Refused::new(
            StatusCode::UNAUTHORIZED,
            "SIGNED_OUT",
            "Sign in to Reach first.",
        ),
        _ => Refused::new(
            StatusCode::FORBIDDEN,
            "WRONG_PASSWORD",
            "This is not your current password.",
        ),
    }
}

async fn confirm(c: &Console, headers: &HeaderMap, input: Value) -> Answer {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        password: String,
    }
    let input: Input = parsed(input)?;
    let (auth, headers) = (c.auth.clone(), headers.clone());
    match sign_ins::apart(move || auth.confirm_password(&headers, &input.password)).await {
        Some(Proof::Right) => Ok(json!({"confirmed": true})),
        Some(why) => Err(proof(why)),
        None => Err(Refused::unavailable(Refusal::Unavailable.text())),
    }
}

// ---- the person's own password

fn policy() -> Value {
    json!({"minimumLength": MIN_PASSWORD, "maximumLength": MAX_PASSWORD})
}

fn password_state(c: &Console, headers: &HeaderMap) -> Answer {
    let (key, _, _) = c
        .auth
        .session_any(headers, true)
        .ok_or_else(|| proof(Proof::SignedOut))?;
    let (id, count) = c.auth.credential_of(&key);
    Ok(
        json!({"username": id, "revision": count.to_string(), "credentialRevision": format!("password-{count}"),
        "sessionEpoch": count, "passwordPolicy": policy()}),
    )
}

async fn change_password(c: &Console, headers: &HeaderMap, input: Value) -> Answer {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct Input {
        current_password: String,
        new_password: String,
    }
    let input: Input = parsed(input)?;
    let done = password_changed(c, headers, input.current_password, input.new_password).await?;
    Ok(
        json!({"changed": true, "revision": done.credential.to_string(), "auditRef": done.audit,
        "credentialRevision": format!("password-{}", done.credential), "sessionEpoch": done.credential}),
    )
}

pub(super) async fn password_changed(
    c: &Console,
    headers: &HeaderMap,
    current: String,
    new: String,
) -> Result<crate::member::accounts::Applied, Refused> {
    let (auth, headers) = (c.auth.clone(), headers.clone());
    match sign_ins::apart(move || auth.change_password(&headers, &current, &new)).await {
        Some(Ok(done)) => Ok(done),
        Some(Err(PasswordRefused::Proof(why))) => Err(proof(why)),
        Some(Err(PasswordRefused::Unfit(why))) => Err(Refused::invalid(why)),
        _ => Err(Refused::unavailable(Refusal::Unavailable.text())),
    }
}

// ---- the second factor

fn factor(c: &Console, actor: &portal::Actor) -> Value {
    let status = c.auth.factor_status(&actor.member);
    json!({"on": status.on, "since": status.on.then(|| iso(status.since)), "recoveryLeft": status.recovery_left,
        "account": c.auth.display_member(&actor.member)})
}

fn factor_refused(why: FactorRefused) -> Refused {
    match why {
        FactorRefused::Proof(why) => proof(why),
        FactorRefused::Already => Refused::invalid("It is on already. Look at the page again."),
        FactorRefused::NoSetup => {
            Refused::invalid("The time to confirm it was over. Start again with your password.")
        }
        FactorRefused::Wrong => Refused::invalid(
            "This code is not right. Enter the one the app shows now, and check that the clock of your phone is right.",
        ),
        FactorRefused::Paused { retry_after_ms } => Refused::new(
            StatusCode::TOO_MANY_REQUESTS,
            "PAUSED",
            format!(
                "Several wrong codes were entered. Try again in {} seconds.",
                retry_after_ms.div_ceil(1000).max(1)
            ),
        ),
        FactorRefused::Unavailable => Refused::unavailable(Refusal::Unavailable.text()),
    }
}

async fn start_factor(c: &Console, headers: &HeaderMap, input: Value) -> Answer {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        password: String,
    }
    let input: Input = parsed(input)?;
    let (auth, headers) = (c.auth.clone(), headers.clone());
    let made = sign_ins::apart(move || auth.start_factor(&headers, &input.password))
        .await
        .unwrap_or(Err(FactorRefused::Unavailable))
        .map_err(factor_refused)?;
    Ok(
        json!({"account": made.account, "issuer": crate::member::mfa::ISSUER, "secret": made.secret,
        "uri": made.uri, "until": iso(made.until)}),
    )
}

async fn confirm_factor(c: &Console, headers: &HeaderMap, input: Value) -> Answer {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        code: String,
    }
    let input: Input = parsed(input)?;
    let (auth, headers) = (c.auth.clone(), headers.clone());
    let (codes, audit) = sign_ins::apart(move || auth.confirm_factor(&headers, &input.code))
        .await
        .unwrap_or(Err(FactorRefused::Unavailable))
        .map_err(factor_refused)?;
    Ok(json!({"codes": codes, "auditRef": audit}))
}

async fn reset_factor(
    c: &Console,
    headers: &HeaderMap,
    actor: &portal::Actor,
    input: Value,
) -> Answer {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        username: String,
    }
    let input: Input = parsed(input)?;
    if c.auth.authority(&actor.member).is_none() {
        return Err(Refused::forbidden());
    }
    if !c.auth.password_confirmed(headers) {
        return Err(ask_password());
    }
    let (auth, asker) = (c.auth.clone(), actor.member.clone());
    let caller = c.caller.clone().ok_or_else(Refused::forbidden)?;
    match sign_ins::apart(move || auth.reset_as(Some(&caller), Some(&asker), &input.username)).await
    {
        Some(Ok(audit)) => Ok(json!({"auditRef": audit})),
        Some(Err(Refusal::Forbidden)) => Err(Refused::forbidden()),
        Some(Err(why)) => Err(why.into()),
        None => Err(Refused::unavailable(Refusal::Unavailable.text())),
    }
}

// ---- accounts

const ROLES: [(&str, Grade); 3] = [
    ("member", Grade::Member),
    ("team_admin", Grade::TeamAdmin),
    ("server_admin", Grade::ServerAdmin),
];
pub(super) const ENGINES: [(&str, Engine, &str, &str); 3] = [
    (
        "browser",
        Engine::Browser,
        "Browser",
        "Web applications in a browser on this server",
    ),
    (
        "rdp",
        Engine::Rdp,
        "RDP",
        "Windows desktops through this server",
    ),
    (
        "api",
        Engine::Api,
        "Native API",
        "Product API calls with the person's own sign-in",
    ),
];
const DESKTOP: &str = "desktop:";

fn role_ref(grade: Grade) -> &'static str {
    ROLES
        .iter()
        .find(|(_, g)| *g == grade)
        .map_or("member", |(name, _)| name)
}

/// The desktops the person may use now, by the target's id. One that was deleted since is none.
pub(super) fn desktops(c: &Console, view: &View) -> Vec<String> {
    match (&view.desktops, &c.portal) {
        (Some(chosen), Some(api)) => {
            let known = api.desktop_catalog();
            chosen
                .iter()
                .filter(|id| known.iter().any(|target| target.id == **id))
                .cloned()
                .collect()
        }
        (Some(chosen), None) => chosen.clone(),
        (None, Some(api)) => api.default_desktops(&view.id),
        (None, None) => vec![],
    }
}

fn account(c: &Console, view: &View) -> Value {
    let mut features: Vec<String> = ENGINES
        .iter()
        .filter(|(_, engine, _, _)| !view.engines_off.contains(engine))
        .map(|(name, ..)| (*name).to_owned())
        .collect();
    features.extend(
        desktops(c, view)
            .into_iter()
            .map(|id| format!("{DESKTOP}{id}")),
    );
    let more = view
        .teams
        .iter()
        .skip(1)
        .map(|(team, _)| team.as_str())
        .collect::<Vec<_>>();
    let mut note = match view.credential {
        Credential::Code => "Signs in with the earlier code until a password is set",
        Credential::Initial => "Has to change the initial password",
        Credential::Own => "",
    }
    .to_owned();
    if !more.is_empty() {
        if !note.is_empty() {
            note.push_str(" · ");
        }
        note.push_str(&format!("Also in {}", more.join(", ")));
    }
    json!({"id": view.id, "username": view.id, "roleRef": role_ref(view.grade),
        "status": if view.disabled { "disabled" } else { "active" }, "mfaRequired": view.mfa,
        "createdAt": (view.created > 0).then(|| iso(view.created)), "lastSignInAt": view.signed_in.map(iso),
        "credentialRevision": format!("password-{}", view.revision),
        "teamRef": view.teams.first().map(|(team, _)| team), "featureRefs": features, "note": note})
}

fn catalog(c: &Console) -> Vec<portal::DesktopTarget> {
    c.portal
        .as_ref()
        .map_or_else(Vec::new, |api| api.desktop_catalog())
}

fn users(c: &Console, actor: &portal::Actor) -> Answer {
    let revision = c.auth.account_revision();
    let (authority, views, teams) = c
        .auth
        .accounts(&actor.member)
        .ok_or_else(Refused::forbidden)?;
    let server = authority == Authority::Server;
    let roles: Vec<_> = ROLES
        .iter()
        .filter(|(_, grade)| server || *grade != Grade::ServerAdmin)
        .map(|(name, grade)| {
            json!({"ref": name, "label": grade.label(), "administrator": *grade == Grade::ServerAdmin})
        })
        .collect();
    let mut features: Vec<_> = ENGINES
        .iter()
        .map(|(name, _, label, text)| json!({"ref": name, "label": label, "description": text}))
        .collect();
    features.extend(catalog(c).into_iter().map(|target| {
        json!({"ref": format!("{DESKTOP}{}", target.id), "label": format!("Desktop · {}", target.alias),
            "description": "May sign in to this desktop. Needs RDP."})
    }));
    Ok(
        json!({"revision": revision, "currentUserId": c.auth.display_member(&actor.member), "complete": true,
        "accounts": views.iter().map(|view| account(c, view)).collect::<Vec<_>>(), "roles": roles,
        "teams": teams.iter().map(|team| json!({"ref": team, "label": team})).collect::<Vec<_>>(),
        "canManageTeams": server, "mfaManaged": false, "features": features, "passwordPolicy": policy()}),
    )
}

/// A change as the shared page describes it.
#[derive(Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UserDraft {
    operation: String,
    account_id: Option<String>,
    username: String,
    role_ref: String,
    status: String,
    expected_revision: String,
    password_change: bool,
    #[serde(default)]
    team_ref: Option<String>,
    #[serde(default)]
    feature_refs: Vec<String>,
}

fn wanted(c: &Console, actor: &portal::Actor, draft: &UserDraft) -> Result<Change, Refused> {
    let invalid = || Refused::invalid("Invalid request.");
    if draft.operation == "delete" {
        return draft
            .account_id
            .clone()
            .map(Change::Delete)
            .ok_or_else(invalid);
    }
    let grade = ROLES
        .iter()
        .find(|(name, _)| *name == draft.role_ref)
        .ok_or_else(invalid)?
        .1;
    let disabled = match draft.status.as_str() {
        "active" => false,
        "disabled" => true,
        _ => return Err(invalid()),
    };
    let known = catalog(c);
    let mut chosen = Vec::new();
    for name in &draft.feature_refs {
        if let Some(id) = name.strip_prefix(DESKTOP) {
            if !known.iter().any(|target| target.id == id) {
                return Err(invalid());
            }
            chosen.push(id.to_owned());
        } else if !ENGINES.iter().any(|(engine, ..)| engine == name) {
            return Err(invalid());
        }
    }
    chosen.sort();
    chosen.dedup();
    let engines_off = ENGINES
        .iter()
        .filter(|(name, ..)| !draft.feature_refs.iter().any(|f| f == name))
        .map(|(_, engine, ..)| *engine)
        .collect();
    let mut wanted = Draft {
        id: draft.username.clone(),
        team: draft.team_ref.clone().filter(|team| !team.is_empty()),
        grade,
        disabled,
        engines_off,
        desktops: Some(chosen.clone()),
    };
    match (draft.operation.as_str(), &draft.account_id) {
        ("create", None) => Ok(Change::Create(wanted)),
        ("update", Some(id)) if *id == draft.username => {
            let (_, views, _) = c
                .auth
                .accounts(&actor.member)
                .ok_or_else(Refused::forbidden)?;
            let view = views
                .iter()
                .find(|view| view.id == *id)
                .ok_or(Refusal::Gone)?;
            // Nothing was chosen: what the server's own file says keeps counting.
            let mut now = desktops(c, view);
            now.sort();
            if now == chosen {
                wanted.desktops = view.desktops.clone();
            }
            Ok(Change::Update(wanted))
        }
        _ => Err(invalid()),
    }
}

/// Signs what was looked at, so that exactly this is applied by the one who looked, and only for a while.
fn token(actor: &str, draft: &Value, expires: u64) -> String {
    use sha2::{Digest as _, Sha256};
    static KEY: LazyLock<[u8; 32]> = LazyLock::new(|| {
        let mut key = [0; 32];
        // Without randomness nothing can be applied: the key would be known.
        getrandom::fill(&mut key).expect("system randomness");
        key
    });
    let mut hash = Sha256::new();
    for part in [
        KEY.as_slice(),
        &expires.to_be_bytes(),
        actor.as_bytes(),
        &[0],
        draft.to_string().as_bytes(),
        KEY.as_slice(),
    ] {
        hash.update(part);
    }
    format!("{expires}.{:x}", hash.finalize())
}

fn holds(c: &Console, actor: &str, draft: &Value, given: &str) -> bool {
    use subtle::ConstantTimeEq;
    given
        .split_once('.')
        .and_then(|(expires, _)| expires.parse::<u64>().ok())
        .is_some_and(|expires| {
            expires > c.auth.clock_ms()
                && bool::from(
                    token(actor, draft, expires)
                        .as_bytes()
                        .ct_eq(given.as_bytes()),
                )
        })
}

fn preview(c: &Console, actor: &portal::Actor, input: Value) -> Answer {
    let shown = input.get("draft").cloned().unwrap_or(Value::Null);
    let draft: UserDraft = parsed(shown.clone())?;
    let revision = c.auth.account_revision();
    let change = wanted(c, actor, &draft)?;
    let blocked = |text: &str| {
        Ok(
            json!({"allowed": false, "blockers": [text], "consequences": [], "expectedRevision": draft.expected_revision,
            "draft": shown, "token": "none", "expiresAt": 0}),
        )
    };
    // Nothing is decided on an old list: the page reads it again, keeps what was typed, and asks once more.
    if revision != draft.expected_revision {
        return Err(Refusal::Stale.into());
    }
    let (effects, _) = match c
        .auth
        .preview_account(&actor.member, &change, draft.password_change)
    {
        Ok(found) => found,
        Err(Refusal::Forbidden) => return Err(Refused::forbidden()),
        Err(why) => return blocked(why.text()),
    };
    let expires = c.auth.clock_ms() + PREVIEW_MS;
    Ok(
        json!({"allowed": true, "blockers": [], "consequences": consequences(c, actor, &change, &effects, draft.password_change),
        "expectedRevision": draft.expected_revision, "draft": shown,
        "token": token(&actor.member, &shown, expires), "expiresAt": expires}),
    )
}

/// What the change ends for the person, in words, with what is open now.
fn consequences(
    c: &Console,
    actor: &portal::Actor,
    change: &Change,
    effects: &Effects,
    password: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    let (mut works, mut grants) = (0, 0);
    if let Some(api) = &c.portal {
        for owner in effects.ended.iter().chain(&effects.cut) {
            if let Ok(open) = api.team_resources(actor, owner) {
                works += open.works.len();
                grants += open.grants.len();
            }
        }
    }
    let open = format!("{works} open Work and {grants} AI connections end now");
    match change {
        Change::Create(_) => out.push(
            "The person signs in with this password and has to choose another one first."
                .to_owned(),
        ),
        Change::Delete(_) => {
            out.push(format!(
                "{open}. Every browser is signed out and saved target sign-ins are deleted."
            ));
            out.push(
                "The account does not come back. A new account with this name starts empty."
                    .to_owned(),
            );
        }
        Change::Update(_) => {
            if !effects.ended.is_empty() {
                out.push(format!(
                    "{open}, because the person leaves the group. Applications and saved sign-ins stay with that group. The person can add the same applications here again, and signs in to them anew."
                ));
            }
            if !effects.cut.is_empty() {
                out.push(format!(
                    "{open}. Every browser is signed out. Registered applications and saved target sign-ins stay for when the account is enabled again; AI clients have to connect again."
                ));
            }
            if !effects.engines.is_empty() {
                out.push("What is open in an engine that is switched off closes now.".to_owned());
            }
            if password {
                out.push(
                    "Every browser of the person is signed out. The new password has to be changed at the next sign-in. AI connections go on."
                        .to_owned(),
                );
            }
        }
        _ => (),
    }
    out
}

/// Whether the change gives or takes the administration of the server.
fn weighty(c: &Console, actor: &portal::Actor, change: &Change) -> bool {
    let administers = |id: &str| {
        c.auth.accounts(&actor.member).is_some_and(|(_, views, _)| {
            views
                .iter()
                .any(|v| v.id == id && v.grade == Grade::ServerAdmin)
        })
    };
    match change {
        Change::Create(d) => d.grade == Grade::ServerAdmin,
        Change::Update(d) => d.grade == Grade::ServerAdmin || administers(&d.id),
        Change::Delete(id) => administers(id),
        _ => false,
    }
}

async fn apply(c: &Console, headers: &HeaderMap, actor: &portal::Actor, input: Value) -> Answer {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct Input {
        draft: Value,
        preview_token: String,
        #[serde(default)]
        password: Option<String>,
    }
    let input: Input = parsed(input)?;
    let draft: UserDraft = parsed(input.draft.clone())?;
    if !holds(c, &actor.member, &input.draft, &input.preview_token) {
        return Err(Refusal::Stale.into());
    }
    if draft.password_change != input.password.is_some() {
        return Err(Refused::invalid("Invalid request."));
    }
    if let Some(why) = input
        .password
        .as_deref()
        .and_then(|password| password_problem(&draft.username, password))
    {
        return Err(Refused::invalid(why));
    }
    let change = wanted(c, actor, &draft)?;
    if weighty(c, actor, &change) && !c.auth.password_confirmed(headers) {
        return Err(ask_password());
    }
    let done = changed(c, actor, draft.expected_revision, change, input.password).await?;
    Ok(done)
}

pub(super) async fn changed(
    c: &Console,
    actor: &portal::Actor,
    expected: String,
    change: Change,
    password: Option<String>,
) -> Answer {
    let before: HashMap<String, Vec<String>> = c
        .auth
        .accounts(&actor.member)
        .map(|(_, views, _)| {
            views
                .iter()
                .map(|view| (view.id.clone(), desktops(c, view)))
                .collect()
        })
        .unwrap_or_default();
    let done = {
        let (auth, asker) = (c.auth.clone(), actor.member.clone());
        let caller = c.caller.clone().ok_or_else(Refused::forbidden)?;
        sign_ins::apart(move || {
            auth.change_as(
                Some(&caller),
                &asker,
                &expected,
                &change,
                password.as_deref(),
            )
        })
        .await
        .unwrap_or(Err(Refusal::Unavailable))?
    };
    let taken = c
        .auth
        .accounts(&actor.member)
        .and_then(|(_, views, _)| views.into_iter().find(|view| view.id == done.account))
        .is_some_and(|view| {
            let now = desktops(c, &view);
            before
                .get(&view.id)
                .is_some_and(|had| had.iter().any(|id| !now.contains(id)))
        });
    let clean = c.settle(&done.effects, taken).await;
    let mut answer = json!({"applied": true, "revision": done.revision, "auditRef": done.audit,
        "accountId": done.account, "credentialRevision": format!("password-{}", done.credential)});
    if !clean {
        answer["warning"] = json!("Access is refused already. Something that was open could not be closed yet; look at the group's open Work.");
    }
    Ok(answer)
}

impl Console {
    /// Ends outside the state what a change of the accounts ended in it. Access is refused already.
    async fn settle(&self, effects: &Effects, desktops: bool) -> bool {
        let mut clean = true;
        for (owner, engine) in &effects.engines {
            if let Some(api) = &self.portal {
                clean &= api.disable_engine(owner, *engine).await;
            }
        }
        if desktops {
            if let Some(login) = &self.desktop_login {
                for owner in &effects.changed {
                    clean &= login.revoke_member(owner).await;
                }
            }
        }
        for owner in &effects.cut {
            clean &= self.end_owner(owner, false).await;
        }
        for owner in &effects.ended {
            clean &= self.end_owner(owner, true).await;
        }
        if let Some(mcp) = &self.mcp {
            for owner in effects
                .changed
                .iter()
                .chain(effects.engines.iter().map(|(owner, _)| owner))
            {
                mcp.tools_changed_for(owner);
            }
        }
        clean
    }
}

async fn team(
    c: &Console,
    headers: &HeaderMap,
    actor: &portal::Actor,
    action: &str,
    input: Value,
) -> Answer {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct Input {
        name: String,
        expected_revision: String,
    }
    let input: Input = parsed(input)?;
    if action == "delete"
        && !c.auth.password_confirmed(headers)
        && c.auth.server_admin(&actor.member)
    {
        return Err(ask_password());
    }
    let change = if action == "create" {
        Change::CreateTeam(input.name)
    } else {
        Change::DeleteTeam(input.name)
    };
    changed(c, actor, input.expected_revision, change, None).await
}

// ---- sign-ins

pub(super) fn iso(ms: u64) -> String {
    crate::sites::iso_date(ms)
}

fn subject(
    c: &Console,
    actor: &portal::Actor,
    asked: Option<&str>,
) -> Result<(String, Vec<String>, bool), Refused> {
    let own = c.auth.display_member(&actor.member);
    match asked {
        Some(id) if id != own => {
            let (_, views, _) = c
                .auth
                .accounts(&actor.member)
                .ok_or_else(Refused::forbidden)?;
            let view = views
                .into_iter()
                .find(|view| view.id == id)
                .ok_or_else(Refused::forbidden)?;
            Ok((view.id, view.owners, false))
        }
        _ => Ok((own, c.auth.global_keys(&actor.member), true)),
    }
}

fn session_rows(c: &Console, headers: &HeaderMap, keys: &[String]) -> (String, Vec<Value>) {
    let rows = c.auth.sign_ins_of(headers, keys);
    let revision = {
        use sha2::{Digest as _, Sha256};
        let mut hash = Sha256::new();
        for row in &rows {
            hash.update(row.id.as_bytes());
        }
        format!("{:x}", hash.finalize())[..32].to_owned()
    };
    let rows = rows
        .into_iter()
        .map(|row| {
            json!({"id": row.id, "deviceLabel": row.device, "createdAt": iso(row.since),
                "lastSeenAt": iso(row.used), "expiresAt": iso(row.expires), "current": row.current,
                "revocable": !row.current})
        })
        .collect();
    (revision, rows)
}

fn sessions(
    c: &Console,
    headers: &HeaderMap,
    actor: &portal::Actor,
    asked: Option<&str>,
) -> Answer {
    let (id, keys, _) = subject(c, actor, asked)?;
    let (revision, rows) = session_rows(c, headers, &keys);
    Ok(json!({"revision": revision, "subject": id, "complete": true, "sessions": rows}))
}

async fn revoke(c: &Console, headers: &HeaderMap, actor: &portal::Actor, input: Value) -> Answer {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct Input {
        subject_ref: String,
        session_id: uuid::Uuid,
        expected_revision: String,
        confirm: bool,
    }
    let input: Input = parsed(input)?;
    let (id, keys, own) = subject(c, actor, Some(&input.subject_ref))?;
    let (revision, _) = session_rows(c, headers, &keys);
    if !input.confirm || revision != input.expected_revision {
        return Err(Refused::from(Refusal::Stale));
    }
    let (auth, owners) = (c.auth.clone(), keys.clone());
    let caller = c.caller.clone().ok_or_else(Refused::forbidden)?;
    let target = id.clone();
    let ended =
        sign_ins::apart(move || auth.end_sign_in_of(&caller, &target, &owners, input.session_id))
            .await;
    match ended {
        Some(Ok(true)) => (),
        Some(Ok(false)) => return Err(Refusal::Gone.into()),
        Some(Err("FORBIDDEN")) => return Err(Refused::forbidden()),
        _ => return Err(Refused::unavailable(Refusal::Unavailable.text())),
    }
    let who = c.auth.display_member(&actor.member);
    let team = c.auth.team_of(&actor.member).map(|x| x.team);
    let audit = c.auth.note(journal::Entry {
        actor: &who,
        action: "sign_in_ended",
        kind: "sign_in",
        target: &id,
        team: team.as_deref(),
        success: true,
        summary: if own {
            "Signed out one of their own browsers".into()
        } else {
            format!("Signed out a browser of {id}")
        },
    });
    let (revision, rows) = session_rows(c, headers, &keys);
    Ok(
        json!({"revision": revision, "subject": id, "complete": true, "sessions": rows,
        "auditReference": audit.unwrap_or_else(|_| "not-written".into())}),
    )
}

// ---- audit

/// What the teams wrote before there was one journal, in its form.
fn earlier(e: &crate::member::team::Audit, index: usize) -> (u64, Value) {
    let good = matches!(e.outcome.as_str(), "applied" | "authorized");
    let (told, why) = admin::told(e);
    let why = why.map_or(String::new(), |why| format!(" \u{b7} {why}"));
    (
        e.time,
        json!({"id": format!("team-{index}"), "timestamp": iso(e.time), "actor": e.actor, "action": e.action,
            "entityType": "team", "entityId": e.target, "result": if good { "success" } else { "failure" },
            "summary": format!("{told} \u{b7} {}{why}", e.team)}),
    )
}

fn audit(c: &Console, actor: &portal::Actor, query: &HashMap<String, String>) -> Answer {
    let authority = c
        .auth
        .authority(&actor.member)
        .ok_or_else(Refused::forbidden)?;
    let number = |key: &str, default: usize, limit: usize| match query.get(key) {
        None => Ok(default),
        Some(text) => text
            .parse::<usize>()
            .ok()
            .filter(|n| *n <= limit)
            .ok_or_else(|| Refused::invalid("Invalid request.")),
    };
    let (limit, offset) = (
        number("limit", 50, 200)?.max(1),
        number("offset", 0, 1_000_000)?,
    );
    let store = c
        .auth
        .store()
        .ok_or_else(|| Refused::unavailable(Refusal::Unavailable.text()))?;
    let unreadable = |_| Refused::unavailable("The audit record cannot be read right now.");
    let events = journal::events(&store).map_err(unreadable)?;
    let directory = crate::member::team::Directory::load(&store).map_err(unreadable)?;
    // A group that had this name before was another one: what happened there is not for the administrator of this one.
    let visible = |team: Option<&str>, time: u64| match &authority {
        Authority::Server => true,
        Authority::Team(mine) => {
            team == Some(mine)
                && directory
                    .teams
                    .get(mine)
                    .is_some_and(|own| time >= own.created)
        }
    };
    let mut rows: Vec<(u64, Value)> = events
        .iter()
        .filter(|e| visible(e.team.as_deref(), e.time))
        .map(|e| {
            (
                e.time,
                json!({"id": format!("audit-{}", e.id), "timestamp": iso(e.time), "actor": e.actor,
                    "action": e.action, "entityType": e.kind, "entityId": e.target,
                    "result": if e.success { "success" } else { "failure" }, "summary": e.summary}),
            )
        })
        .collect();
    rows.extend(
        directory
            .audit
            .iter()
            .enumerate()
            .filter(|(_, e)| e.journal_id.is_none() && visible(Some(&e.team), e.time))
            .map(|(index, e)| earlier(e, index)),
    );
    for (key, field) in [
        ("action", "action"),
        ("entityType", "entityType"),
        ("result", "result"),
    ] {
        if let Some(wanted) = query.get(key).filter(|text| !text.is_empty()) {
            rows.retain(|(_, row)| row[field].as_str().is_some_and(|text| text == wanted));
        }
    }
    rows.sort_by_key(|(time, _)| std::cmp::Reverse(*time));
    let total = rows.len();
    let items: Vec<_> = rows
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|(_, row)| row)
        .collect();
    Ok(json!({"items": items, "total": total, "offset": offset, "limit": limit}))
}

// ---- time zone

const ZONE: &str = "UTC";

/// The zone the person's times are shown in: their own choice, or the one of this Reach.
pub(super) fn zone(c: &Console, member: &str) -> String {
    let (own, server) = c.auth.timezones(member);
    own.or(server).unwrap_or_else(|| ZONE.into())
}

fn timezone(c: &Console, actor: &portal::Actor) -> Value {
    let (own, server) = c.auth.timezones(&actor.member);
    crate::member::accounts::zone_view(own, server)
}

async fn set_timezone(c: &Console, actor: &portal::Actor, input: Value) -> Answer {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct Input {
        scope: String,
        timezone: Option<String>,
        expected_revision: String,
    }
    let input: Input = parsed(input)?;
    if timezone(c, actor)["revision"] != input.expected_revision {
        return Err(Refusal::Stale.into());
    }
    let server = match input.scope.as_str() {
        "personal" => false,
        "platform" => true,
        _ => return Err(Refused::invalid("Invalid request.")),
    };
    let (auth, key) = (c.auth.clone(), actor.member.clone());
    let caller = c.caller.clone().ok_or_else(Refused::forbidden)?;
    sign_ins::apart(move || {
        auth.set_zone_as(
            &key,
            input.timezone.as_deref(),
            server,
            Some((&caller, &input.expected_revision)),
        )
    })
    .await
    .unwrap_or(Err(Refusal::Unavailable))?;
    Ok(timezone(c, actor))
}

/// What the Administration pages may show and offer this person.
pub(super) fn facts(c: &Console, actor: &portal::Actor, task: &str) -> Value {
    let authority = c.auth.authority(&actor.member);
    let server = authority == Some(Authority::Server);
    let mut offers = c
        .platform
        .as_ref()
        .filter(|_| server)
        .map(|platform| platform.offers())
        .unwrap_or_default();
    // The desktops are not of the platform service, and their networks are administered like it.
    let desktops = c.portal.as_ref().and_then(|api| api.desktop_settings());
    if server && desktops.is_some() {
        offers.push("desktops");
    }
    let team = c.auth.team_of(&actor.member);
    let mut facts = json!({"task": task,
        "authority": match &authority { Some(Authority::Server) => "server", Some(Authority::Team(_)) => "team", None => "none" },
        "role": match (&authority, team.as_ref().map(|x| x.role)) {
            (Some(Authority::Server), _) => Grade::ServerAdmin.label(),
            (_, Some(Role::TeamAdmin)) => Grade::TeamAdmin.label(),
            _ => Grade::Member.label(),
        },
        "timezone": timezone(c, actor)["value"]["resolvedTimezone"],
        "offers": offers});
    if let Some(team) = team {
        facts["team"] = json!(team.team);
    }
    facts
}
