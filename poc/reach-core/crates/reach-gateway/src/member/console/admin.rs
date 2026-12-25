use super::*;
use crate::member::team::{Action, Engine, Role};
const ADMIN: &str = "/native-login/member/portal/team";
/// A page of its own, before or beside the portal: what it says, and what it asks for or shows.
fn alone(c: &Console, code: StatusCode, model: Model, body: &str) -> Response {
    let notice = model.told().map_or(String::new(), |(title, text)| {
        format!(
            "<p role=\"alert\"><strong>{}</strong> {}</p>",
            escape(title),
            escape(text)
        )
    });
    let title = escape(model.titled());
    let body = format!("<main><h1>{title}</h1>{notice}{body}</main>");
    portal::styled(c, code, body, false, model)
}
fn join_page(c: &Console, code: StatusCode, notice: Option<(&str, &str)>) -> Response {
    let mut model = Model::join();
    if let Some((title, text)) = notice {
        model = model.notice("warning", title, text);
    }
    alone(
        c,
        code,
        model,
        r#"<form method="post" action="/native-login/member/join" autocomplete="off"><label>Team <input required name="team"></label><label>Member ID <input required name="member"></label><label>Enrollment code <input type="password" required name="code"></label><button>Join</button></form>"#,
    )
}
pub(super) async fn join(State(c): State<Console>) -> Response {
    join_page(&c, StatusCode::OK, None)
}
/// A code that is shown once, with what to do with it.
fn once(c: &Console, title: &str, text: &str, secret: &str, back: (&str, &str)) -> Response {
    let model = Model::once(title, secret, back).notice(
        "info",
        "Copy this code now. It is not shown again.",
        text,
    );
    let body = format!(
        "<code>{}</code><p><a href=\"{}\">{}</a></p>",
        escape(secret),
        escape(back.1),
        escape(back.0)
    );
    alone(c, StatusCode::OK, model, &body)
}
/// When something happened, for a person to read.
fn when(ms: u64) -> String {
    let iso = crate::sites::iso_date(ms);
    match (iso.get(..10), iso.get(11..16)) {
        (Some(day), Some(minute)) => format!("{day} {minute} UTC"),
        _ => iso,
    }
}
/// One line of the history: who did what to whom, and what came of it.
fn told(e: &crate::member::team::Audit) -> (String, String) {
    let (who, whom) = (&e.actor, &e.target);
    let done = match e.action.as_str() {
        "bootstrap" => format!("{whom} made the first Team Admin on the server"),
        "invite" => format!("{who} invited {whom}"),
        "enrollment_revoked" => format!("{who} took back the invitation of {whom}"),
        "redeemed" => format!("{whom} joined with the enrollment code"),
        "demote" => format!("{who} made {whom} a Member"),
        "promote" => format!("{who} made {whom} a Team Admin"),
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
        "refused:LastAdmin" => "The last Team Admin has to stay",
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

pub(super) async fn redeem(State(c): State<Console>, request: Request) -> Response {
    if let Some(reply) = check_post(&c, request.headers()) {
        return reply;
    }
    let Some(f) = form(request, 1024, 3).await else {
        return status(StatusCode::BAD_REQUEST);
    };
    let (Some(t), Some(m), Some(code)) = (f.get("team"), f.get("member"), f.get("code")) else {
        return status(StatusCode::BAD_REQUEST);
    };
    match c.auth.redeem(t, m, code) {
        Ok(change) => match change.secret {
            Some(s) => once(
                &c,
                "Your private sign-in code",
                "Keep it where only you can read it. You sign in to Reach with your member ID and this code. Your team administrator does not see it.",
                &s,
                ("Sign in to Reach", &format!("{PREFIX}/")),
            ),
            None => status(StatusCode::FORBIDDEN),
        },
        Err(crate::member::team::Refusal::Limited) => join_page(
            &c,
            StatusCode::TOO_MANY_REQUESTS,
            Some((
                "Joining is paused",
                "Too many codes were tried for this invitation. The code you have stays valid. Wait 15 minutes, then enter it again.",
            )),
        ),
        Err(crate::member::team::Refusal::Unavailable) => status(StatusCode::SERVICE_UNAVAILABLE),
        // One answer for whatever does not fit, so that it tells nobody which teams, members and invitations there are.
        Err(_) => join_page(
            &c,
            StatusCode::FORBIDDEN,
            Some((
                "This did not work",
                "Check the team, the member ID and the code with your team administrator. A code works once and for 24 hours.",
            )),
        ),
    }
}
impl Console {
    async fn revoke_scope(&self, member: &str, team: &str) -> bool {
        let Some(key) = self.auth.removed_owner(member, team) else {
            return false;
        };
        let owner = key.as_str();
        self.pending.lock().unwrap().retain(|p| p.member != owner);
        self.profiles.lock().unwrap().remove(owner);
        let mut clean = self
            .mcp
            .as_ref()
            .is_none_or(|mcp| mcp.revoke_member(owner).is_ok());
        clean &= self.workspace.revoke_scope(owner).await;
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
        "team_invite" => Action::Invite,
        "team_cancel" => Action::Cancel,
        "team_remove" => Action::Remove,
        "team_promote" => Action::Role(Role::TeamAdmin),
        "team_demote" => Action::Role(Role::Member),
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
    if matches!(
        op,
        "team_remove" | "team_disconnect" | "team_end" | "team_disable"
    ) && read("confirm") != "yes"
    {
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
            let text = match (why, action) {
                (Refusal::LastAdmin, _) => {
                    "The last active Team Admin must remain. Promote another member first."
                }
                (Refusal::Invalid, Action::Invite) if !crate::member::team::valid(m) => {
                    "A member ID has up to 64 letters, digits, dots, hyphens and underscores, and no spaces."
                }
                (Refusal::Invalid, Action::Invite) => {
                    "This member ID is taken: by a member, by somebody who was one, or by an open invitation."
                }
                (Refusal::Invalid, _) => {
                    "This is not there any more. The page shows how it is now."
                }
                (Refusal::Unavailable, _) => return status(StatusCode::SERVICE_UNAVAILABLE),
                _ => return status(StatusCode::FORBIDDEN),
            };
            let notice = Some(("Nothing was changed", text));
            return show(c, a, Some(team), StatusCode::CONFLICT, notice);
        }
    };
    if let Some(s) = change.secret {
        let text = format!(
            "Send it to {m} yourself, with the team name {team} and the address {}{PREFIX}/join. It works once, for 24 hours.",
            c.auth.origin()
        );
        let title = format!("Enrollment code for {m}");
        return once(c, &title, &text, &s, ("Team administration", ADMIN));
    }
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
    if change.ended.is_some() && !c.revoke_scope(m, team).await {
        return status(StatusCode::SERVICE_UNAVAILABLE);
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
    redirect(
        if c.auth.admin(&a.member) {
            ADMIN
        } else {
            "/native-login/member/"
        },
        true,
    )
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
    let t = team.map_or_else(
        || row.as_ref().map_or("legacy", |x| x.team.as_str()),
        |team| team,
    );
    let id = row.as_ref().map_or(a.member.as_str(), |x| &x.member);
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
    for (m, expires) in d.pending(t) {
        people.push(Block::new(
            m,
            vec![format!(
                "Invited \u{b7} the code works until {}",
                when(expires)
            )],
            vec![post("team_cancel", m, "Take back")],
        ));
    }
    let active: Vec<_> = d
        .memberships
        .iter()
        .filter(|x| x.team == t && x.removed.is_none())
        .collect();
    let admins = active.iter().filter(|x| x.role != Role::Member).count();
    for x in &active {
        let m = &x.member;
        let mut lines = vec![];
        let mut forms = vec![];
        if x.role == Role::Member {
            lines.push("Member".to_owned());
            forms.push(post("team_promote", m, "Make Team Admin"));
        } else {
            lines.push("Team Admin".to_owned());
            if admins > 1 {
                forms.push(post("team_demote", m, "Make Member"));
            }
        }
        if x.role == Role::Member || admins > 1 {
            forms.push(
                post("team_remove", m, "Stop access")
                    .confirmed("End this person's access, Work and connections"),
            );
        } else {
            lines.push("The only Team Admin: make somebody else one before changing this.".into());
        }
        people.push(Block::new(m, lines, forms));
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
    let invite = Block::new(
        "New member",
        vec!["You get a code to send to the person. With it they get a sign-in code of their own, which you do not see.".into()],
        vec![post("team_invite", "", "Invite").input("member", "Member ID", None, true)],
    );
    let mut model = Model::member("team", id);
    model.team_menu(true);
    let mut body = portal::links(true) + "<main><h1>Team administration</h1>";
    if let Some((title, text)) = notice {
        body.push_str(&format!(
            "<p role=\"alert\"><strong>{}</strong> {}</p>",
            escape(title),
            escape(text)
        ));
        model = model.notice("warning", title, text);
    }
    for (group, blocks) in [
        (format!("Invite to {t}"), vec![invite]),
        ("People".to_owned(), people),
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
