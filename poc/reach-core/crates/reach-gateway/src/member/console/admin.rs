use super::*;
use crate::member::team::{Action, Engine, Role};
const ADMIN: &str = "/native-login/member/portal/team";
pub(super) async fn join() -> Response {
    html(StatusCode::OK,r#"<main><h1>Join a team</h1><form method="post" autocomplete="off"><label>Team <input required name="team"></label><label>Member <input required name="member"></label><label>Enrollment code <input type="password" required name="code"></label><button>Join</button></form></main>"#.into(),false)
}
fn once(label: &str, secret: &str) -> Response {
    html(StatusCode::OK,format!("<main><h1>{label}</h1><p>Copy this code now. It will only appear once.</p><code>{}</code><p><a href=\"{PREFIX}/\">Return to Reach</a></p></main>",escape(secret)),false)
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
            Some(s) => once("Your private sign-in code", &s),
            None => status(StatusCode::FORBIDDEN),
        },
        Err(crate::member::team::Refusal::Limited) => html(
            StatusCode::TOO_MANY_REQUESTS,
            format!("<main><h1>Joining is paused</h1><p>Too many codes were tried for this invitation. The code you have stays valid. Wait 15 minutes, then enter it again.</p><p><a href=\"{PREFIX}/join\">Join a team</a></p></main>"),
            false,
        ),
        Err(_) => status(StatusCode::FORBIDDEN),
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
        Err(crate::member::team::Refusal::LastAdmin) => {
            return html(
                StatusCode::CONFLICT,
                "The last active Team Admin must remain. Promote another member first.".into(),
                false,
            )
        }
        Err(_) => return status(StatusCode::FORBIDDEN),
    };
    if let Some(s) = change.secret {
        return once("Enrollment code · valid for 24 hours · share with the invitee for /native-login/member/join",&s);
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
    let row = c.auth.team_of(&a.member);
    let Some(query) = fields(uri.query().unwrap_or_default().as_bytes(), 1) else {
        return status(StatusCode::BAD_REQUEST);
    };
    if query.keys().any(|k| k != "team") {
        return status(StatusCode::BAD_REQUEST);
    }
    let t = query.get("team").map_or_else(
        || row.as_ref().map_or("legacy", |x| x.team.as_str()),
        String::as_str,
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
    let mut model = Model::member("sessions", id);
    model.team_menu(true);
    let mut body =
        portal::links(true) + &format!("<main><h1>Team administration</h1><p>{}</p>", escape(t));
    let mut add = |title: &str, detail: String, forms: Vec<Post>| {
        body.push_str(&format!(
            "<section><h2>{}</h2><p>{}</p>",
            escape(title),
            escape(&detail)
        ));
        for f in &forms {
            body.push_str(&f.team_html())
        }
        body.push_str("</section>");
        model.card(None, title, vec![Block::new(&detail, vec![], forms)]);
    };
    let post = |op: &str, m: &str, label: &str| {
        Post::new("portal", label)
            .field("action", op)
            .field("surface", t)
            .field("site", m)
    };
    add(
        "Invite member",
        format!("Team {t} · send the code and team name to the invitee for {PREFIX}/join"),
        vec![post("team_invite", "", "Invite").input("member", "Member ID", None, true)],
    );
    for (m, expires) in d.pending(t) {
        add(
            m,
            format!("Pending · expires {expires} ms UTC"),
            vec![post("team_cancel", m, "Revoke enrollment")],
        );
    }
    for x in d
        .memberships
        .iter()
        .filter(|x| x.team == t && x.removed.is_none())
    {
        let m = &x.member;
        let (role, button) = if x.role == Role::Member {
            ("Member", post("team_promote", m, "Make Team Admin"))
        } else {
            ("Team Admin", post("team_demote", m, "Make Member"))
        };
        add(
            m,
            format!("{role} · active"),
            vec![
                button,
                post("team_remove", m, "Stop access")
                    .confirmed("End this person's access, Work and connections"),
            ],
        );
        let Ok(resources) = api.team_resources(&a, &x.owner) else {
            return status(StatusCode::SERVICE_UNAVAILABLE);
        };
        for g in resources.grants {
            let stamp = |v: Option<u64>| v.map_or("unknown".into(), |x| x.to_string());
            add(
                m,
                format!(
                    "{} · active · callback {} · created {} · last used {} (ms UTC)",
                    model::client_label(&g.host),
                    if g.host.is_empty() {
                        "unknown"
                    } else {
                        &g.host
                    },
                    stamp(g.created),
                    stamp(g.last_used)
                ),
                vec![post("team_disconnect", m, "Revoke connection")
                    .field("id", &g.id)
                    .confirmed("Confirm this item only")],
            );
        }
        for (work, g) in resources.works {
            add(
                m,
                format!("Open Work {work}"),
                vec![post("team_end", m, "End Work")
                    .field("id", &work)
                    .field("generation", &g.to_string())
                    .confirmed("Confirm this item only")],
            );
        }
    }
    for (engine, label) in [
        (Engine::Browser, "Browser"),
        (Engine::Rdp, "RDP"),
        (Engine::Api, "Native API"),
    ] {
        let off = d.teams[t].disabled.contains(&engine);
        let (op, text, detail) = if off {
            ("team_enable", "Allow", "Disabled by team")
        } else {
            (
                "team_disable",
                "Disable",
                "Allowed subject to server policy",
            )
        };
        add(
            label,
            detail.into(),
            vec![{
                let form = post(op, id, text).field("id", &format!("{engine:?}"));
                if off {
                    form
                } else {
                    form.confirmed("Disable it for the whole team now")
                }
            }],
        );
    }
    for e in d.audit.iter().rev().filter(|e| e.team == t).take(200) {
        add(
            "Action history",
            format!(
                "{} · {} · {} → {} · {} · {} · revision {} → {}",
                e.time, e.team, e.actor, e.target, e.action, e.outcome, e.before, e.after
            ),
            vec![],
        );
    }
    if a.cancelled.is_cancelled() || !c.auth.admin(&a.member) {
        return status(StatusCode::FORBIDDEN);
    }
    set_cookie(model.render(StatusCode::OK, body + "</main>"), cookie)
}
