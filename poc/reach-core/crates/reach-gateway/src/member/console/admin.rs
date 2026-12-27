//! The page of a team: what its people have open, what the team may use, and what was done. Accounts are made and changed
//! in User Management (`api.rs`).
use super::*;
use crate::member::team::{Action, Engine, Role};
const ADMIN: &str = "/native-login/member/portal/team";
/// When something happened, for a person to read.
fn when(ms: u64) -> String {
    let iso = crate::sites::iso_date(ms);
    match (iso.get(..10), iso.get(11..16)) {
        (Some(day), Some(minute)) => format!("{day} {minute} UTC"),
        _ => iso,
    }
}
/// One line of the history: who did what to whom, and what came of it.
pub(super) fn told(e: &crate::member::team::Audit) -> (String, String) {
    let (who, whom) = (&e.actor, &e.target);
    let done = match e.action.as_str() {
        "bootstrap" => format!("{whom} made the first Team Administrator on the server"),
        "invite" => format!("{who} invited {whom}"),
        "enrollment_revoked" => format!("{who} took back the invitation of {whom}"),
        "redeemed" => format!("{whom} joined with the enrollment code"),
        "demote" => format!("{who} made {whom} a Member"),
        "promote" => format!("{who} made {whom} a Team Administrator"),
        "removed" => format!("{who} stopped the access of {whom}"),
        "end_work" => format!("{who} ended a Work of {whom}"),
        "disconnect" => format!("{who} revoked an AI connection of {whom}"),
        "read" => format!("{who} opened this page"),
        other => match other.rsplit_once('_') {
            Some((engine, on)) => {
                let engine = match engine {
                    "browser" => "Browser",
                    "rdp" => "RDP",
                    _ => "Native API",
                };
                let verb = if on == "on" { "allowed" } else { "disabled" };
                format!("{who} {verb} {engine} for the team")
            }
            None => format!("{who}: {other}"),
        },
    };
    let why = match e.outcome.as_str() {
        "applied" | "authorized" => return (done, when(e.time)),
        "outcome_unknown" => {
            let line = format!(
                "{} \u{b7} It is not known whether it was done",
                when(e.time)
            );
            return (done, line);
        }
        "refused:LastAdmin" => "The last Team Administrator has to stay",
        "refused:Forbidden" => "Not allowed",
        "refused:Expired" => "The enrollment code had expired",
        "refused:Limited" => "Too many codes were tried",
        _ => "It did not fit how the team was",
    };
    // What was refused did not happen, so the line does not begin as if it had.
    (
        format!("Refused: {done}"),
        format!("{} \u{b7} {why}", when(e.time)),
    )
}

impl Console {
    /// Ends what is open under a key whose access is over already. `gone` says it does not come back: saved target sign-ins
    /// are deleted too.
    pub(super) async fn end_owner(&self, owner: &str, gone: bool) -> bool {
        self.pending.lock().unwrap().retain(|p| p.member != owner);
        let mut clean = self
            .mcp
            .as_ref()
            .is_none_or(|mcp| mcp.revoke_member(owner).is_ok());
        if gone {
            self.profiles.lock().unwrap().remove(owner);
            clean &= self.workspace.revoke_scope(owner).await;
        } else {
            clean &= self.workspace.suspend(owner).await;
        }
        if let Some(d) = &self.desktop_login {
            clean &= d.revoke_member(owner).await
        }
        if let Some(p) = &self.portal {
            clean &= p.end_scope(owner).await
        }
        clean
    }
}
pub(super) async fn write(c: &Console, a: &portal::Actor, f: &HashMap<String, String>) -> Response {
    let read = |k: &str| f.get(k).map_or("", String::as_str);
    let team = read("surface");
    let m = if read("member").is_empty() {
        read("site")
    } else {
        read("member")
    };
    let op = read("action");
    let action = match op {
        "team_disconnect" => Action::Disconnect,
        "team_end" => Action::EndWork,
        "team_enable" | "team_disable" => Action::Engine(
            match read("id") {
                "Browser" => Engine::Browser,
                "Rdp" => Engine::Rdp,
                "Api" => Engine::Api,
                _ => return status(StatusCode::BAD_REQUEST),
            },
            op == "team_enable",
        ),
        _ => return status(StatusCode::BAD_REQUEST),
    };
    // What takes something away from another person is confirmed, here as on the page.
    if matches!(op, "team_disconnect" | "team_end" | "team_disable") && read("confirm") != "yes" {
        return status(StatusCode::BAD_REQUEST);
    }
    if op == "team_end" && read("generation").parse::<u64>().is_err() {
        return status(StatusCode::BAD_REQUEST);
    }
    if a.cancelled.is_cancelled() {
        return status(StatusCode::FORBIDDEN);
    }
    let change = match c.auth.apply_membership_change(&a.member, team, m, action) {
        Ok(v) => v,
        Err(why) => {
            use crate::member::team::Refusal;
            let text = match why {
                Refusal::Invalid => "This is not there any more. The page shows how it is now.",
                Refusal::Unavailable => return status(StatusCode::SERVICE_UNAVAILABLE),
                _ => return status(StatusCode::FORBIDDEN),
            };
            let notice = Some(("Nothing was changed", text));
            return show(c, a, Some(team), StatusCode::CONFLICT, notice);
        }
    };
    if let (Action::Engine(..), Some(mcp)) = (action, &c.mcp) {
        for row in &change.directory.memberships {
            if row.team == team && row.removed.is_none() {
                mcp.tools_changed_for(&row.owner);
            }
        }
    }
    if let Action::Engine(engine, false) = action {
        let Some(api) = &c.portal else {
            return status(StatusCode::SERVICE_UNAVAILABLE);
        };
        let mut clean = true;
        for row in change
            .directory
            .memberships
            .iter()
            .filter(|x| x.team == team && x.removed.is_none())
        {
            clean &= api.disable_engine(&row.owner, engine).await;
        }
        if !clean {
            return status(StatusCode::SERVICE_UNAVAILABLE);
        }
    }
    if matches!(op, "team_disconnect" | "team_end") {
        let Some(target) = change.directory.active(m, team) else {
            return status(StatusCode::FORBIDDEN);
        };
        let Some(api) = &c.portal else {
            return status(StatusCode::SERVICE_UNAVAILABLE);
        };
        let action = if op == "team_end" {
            let Ok(g) = read("generation").parse() else {
                return status(StatusCode::BAD_REQUEST);
            };
            portal::Action::End(read("id").into(), g)
        } else {
            portal::Action::Revoke(read("id").into())
        };
        let result = api.manage(a, &target.owner, action).await;
        if c.auth
            .finish_management(change.directory.audit.last().unwrap(), result)
            .is_err()
        {
            return status(StatusCode::SERVICE_UNAVAILABLE);
        }
        if result.is_err() {
            return status(StatusCode::CONFLICT);
        }
    }
    if !c.auth.admin(&a.member) {
        return redirect("/native-login/member/", true);
    }
    redirect(&format!("{ADMIN}?team={team}"), true)
}

pub(super) async fn page(
    State(c): State<Console>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let Some((a, cookie)) = portal::actor(&c, &headers) else {
        return signed_out(&c, &headers);
    };
    let Some(query) = fields(uri.query().unwrap_or_default().as_bytes(), 1) else {
        return status(StatusCode::BAD_REQUEST);
    };
    if query.keys().any(|k| k != "team") {
        return status(StatusCode::BAD_REQUEST);
    }
    let team = query.get("team").map(String::as_str);
    set_cookie(show(&c, &a, team, StatusCode::OK, None), cookie)
}

/// The team as it is now, with what the last action came to when there is something to say about it.
fn show(
    c: &Console,
    a: &portal::Actor,
    team: Option<&str>,
    code: StatusCode,
    notice: Option<(&str, &str)>,
) -> Response {
    let row = c.auth.team_of(&a.member);
    let person = c.auth.display_member(&a.member);
    let id = person.as_str();
    let Some((_, _, teams)) = c.auth.accounts(&a.member) else {
        return status(StatusCode::FORBIDDEN);
    };
    let first = teams.first().cloned();
    let Some(t) = team
        .or(row.as_ref().map(|x| x.team.as_str()))
        .or(first.as_deref())
    else {
        // A server without a team yet: accounts and teams are made in User Management.
        return redirect("/native-login/member/portal/administration/users", true);
    };
    let Ok(change) = c
        .auth
        .apply_membership_change(&a.member, t, id, Action::Read)
    else {
        return status(StatusCode::FORBIDDEN);
    };
    let d = change.directory;
    let Some(api) = &c.portal else {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    };
    let post = |op: &str, m: &str, label: &str| {
        Post::new("portal", label)
            .field("action", op)
            .field("surface", t)
            .field("site", m)
    };
    let mut people = Vec::new();
    for x in d
        .memberships
        .iter()
        .filter(|x| x.team == t && x.removed.is_none())
    {
        let m = &x.member;
        let role = if x.role == Role::Member {
            "Member"
        } else {
            "Team Administrator"
        };
        let mut row = Block::new(m, vec![role.to_owned()], vec![]);
        row.link(
            "Manage account",
            format!("{PREFIX}/portal/administration/users?user={m}"),
        );
        people.push(row);
        let Ok(resources) = api.team_resources(a, &x.owner) else {
            return status(StatusCode::SERVICE_UNAVAILABLE);
        };
        for g in resources.grants {
            let since = |label: &str, v: Option<u64>| match v {
                Some(ms) => format!("{label} {}", when(ms)),
                None => format!("{label}: not known"),
            };
            let host = if g.host.is_empty() {
                "not known"
            } else {
                &g.host
            };
            people.push(Block::new(
                &format!("{m} \u{b7} {}", model::client_label(&g.host)),
                vec![
                    format!("AI connection \u{b7} callback {host}"),
                    format!(
                        "{} \u{b7} {}",
                        since("Connected", g.created),
                        since("last used", g.last_used)
                    ),
                ],
                vec![post("team_disconnect", m, "Revoke connection")
                    .field("id", &g.id)
                    .confirmed("Confirm this item only")],
            ));
        }
        for (work, g) in resources.works {
            people.push(Block::new(
                &format!("{m} \u{b7} open Work"),
                vec![work.clone()],
                vec![post("team_end", m, "End Work")
                    .field("id", &work)
                    .field("generation", &g.to_string())
                    .confirmed("Confirm this item only")],
            ));
        }
    }
    let engines = [
        (Engine::Browser, "Browser"),
        (Engine::Rdp, "RDP"),
        (Engine::Api, "Native API"),
    ]
    .map(|(engine, label)| {
        let form = |op, text| post(op, id, text).field("id", &format!("{engine:?}"));
        if d.teams[t].disabled.contains(&engine) {
            let line = "Disabled for this team".to_owned();
            Block::new(label, vec![line], vec![form("team_enable", "Allow")])
        } else {
            let line = "Allowed, as far as this server offers it".to_owned();
            let off =
                form("team_disable", "Disable").confirmed("Disable it for the whole team now");
            Block::new(label, vec![line], vec![off])
        }
    });
    let history = d
        .audit
        .iter()
        .rev()
        .filter(|e| e.team == t)
        .take(200)
        .map(|e| {
            let (done, line) = told(e);
            Block::new(&done, vec![line], vec![])
        })
        .collect();
    let mut model = Model::member("team", id);
    model.team_menu(true);
    let mut body = portal::links(true) + "<main><h1>Teams</h1>";
    if let Some((title, text)) = notice {
        body.push_str(&format!(
            "<p role=\"alert\"><strong>{}</strong> {}</p>",
            escape(title),
            escape(text)
        ));
        model = model.notice("warning", title, text);
    }
    let others: Vec<_> = teams
        .iter()
        .filter(|name| teams.len() > 1 && !name.is_empty())
        .map(|name| {
            let line = if name == t {
                "Shown below"
            } else {
                "Not shown"
            };
            let mut row = Block::new(name, vec![line.to_owned()], vec![]);
            row.link("Show", format!("{ADMIN}?team={name}"));
            row
        })
        .collect();
    for (group, blocks) in [
        ("Choose a team".to_owned(), others),
        (format!("People of {t}"), people),
        ("What the team may use".to_owned(), engines.into()),
        ("History".to_owned(), history),
    ] {
        body.push_str(&format!("<h2>{}</h2>", escape(&group)));
        for block in &blocks {
            body.push_str(&block.team_html());
        }
        model.card(None, group, blocks);
    }
    if a.cancelled.is_cancelled() || !c.auth.admin(&a.member) {
        return status(StatusCode::FORBIDDEN);
    }
    model.render(code, body + "</main>")
}
