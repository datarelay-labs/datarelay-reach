//! Remote desktops in the portal: a Platform Administrator registers one, everybody chooses among those they were given.
//!
//! A desktop is an address inside the network of this server, so registering one is not for everybody, and where it may lie is
//! bounded by the networks Remote Desktop is allowed in (`networks`). Who may use it is the choice in the accounts that was
//! there before.
use super::api::{changed, desktops, parsed, Answer, Refused};
use super::portal::{Actor, DesktopRefusal, DesktopSetting, Portal};
use super::{Console, StatusCode};
use crate::member::{
    accounts::{Change, Draft},
    team::Engine,
};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Place {
    host: String,
    port: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wanted {
    #[serde(default)]
    id: String,
    name: String,
    host: String,
    port: u16,
    /// The certificate the person looked at and accepted.
    certificate: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct One {
    id: String,
}

/// `place` is what the person typed, or the name of a desktop whose address they do not get to see.
fn refused(why: DesktopRefusal, place: &str) -> Refused {
    let text = match why {
        DesktopRefusal::Address => format!("“{place}” is not a host name or an IP address. Enter it alone, without https:// and without the port."),
        DesktopRefusal::Name => "Enter a name of at most 64 characters.".into(),
        DesktopRefusal::Outside => format!("{place} is outside the networks Remote Desktop is allowed in, so Reach does not connect to it. Tell your Platform Administrator."),
        DesktopRefusal::Never => format!("{place} leads to this server itself, or to an address no desktop has. Reach never opens it."),
        DesktopRefusal::Unresolved => format!("No computer was found under {place}. Check the spelling, and whether the name is known where Reach runs."),
        DesktopRefusal::Unreachable => format!("{place} does not answer. Check the address and the port, whether the computer is on, and whether a firewall is between it and Reach."),
        DesktopRefusal::NoDesktop => format!("Something answers at {place}, but not a Remote Desktop that can be opened safely. Check the port, and that Remote Desktop is on with TLS or Network Level Authentication."),
        DesktopRefusal::Certificate => "Check the desktop first, and accept the certificate it shows.".into(),
        DesktopRefusal::Taken => "There is a desktop of this name already. Give this one another name.".into(),
        DesktopRefusal::Full => "There is no room for more desktops on this server.".into(),
        DesktopRefusal::Same => "Nothing is different from what is registered.".into(),
        DesktopRefusal::Gone => return Refused::new(StatusCode::CONFLICT, "STALE", "This desktop is not there any more."),
        DesktopRefusal::Fixed => "This desktop is set in the configuration file of the server and is changed there.".into(),
        DesktopRefusal::Unavailable | DesktopRefusal::Storage => return Refused::unavailable("This cannot be done right now. Try again in a moment."),
    };
    Refused::conflict(text)
}

/// The same for whoever administers the server, who can do something about a network that is not allowed: which address it
/// is, and where it is allowed.
async fn refused_there(api: &dyn Portal, why: DesktopRefusal, host: &str) -> Refused {
    if why != DesktopRefusal::Outside {
        return refused(why, host);
    }
    let outside = api.desktop_outside(host).await;
    let address = outside.first().cloned().unwrap_or_default();
    let place = if address.is_empty() || address == host {
        host.to_owned()
    } else {
        format!("{host} leads to {address}, which")
    };
    Refused::new(
        StatusCode::CONFLICT,
        "OUTSIDE",
        format!("{place} is outside the networks Remote Desktop is allowed in, so Reach does not connect to it. Allow it under Administration, Remote Desktop networks. That holds at once, and nothing is restarted."),
    )
    .hint(address)
}

fn offered(c: &Console) -> Result<&dyn Portal, Refused> {
    let api = c
        .portal
        .as_deref()
        .filter(|api| api.desktop_settings().is_some());
    api.ok_or_else(|| {
        Refused::new(
            StatusCode::NOT_FOUND,
            "NOT_OFFERED",
            "Remote Desktop is not set up on this server.",
        )
    })
}

fn may_register(c: &Console, actor: &Actor) -> Result<(), Refused> {
    if c.auth.server_admin(&actor.member) {
        return Ok(());
    }
    Err(Refused::new(
        StatusCode::FORBIDDEN,
        "FORBIDDEN",
        "Only a Platform Administrator registers a desktop. Ask one to register it and to give it to you.",
    ))
}

fn shown(d: &DesktopSetting) -> Value {
    json!({"id": d.id, "name": d.alias, "host": d.host, "port": d.port, "certificate": d.certificate, "managed": d.managed})
}

/// What the person may choose, and for a Platform Administrator what is registered and where a new one may lie.
pub(super) fn read(c: &Console, actor: &Actor) -> Answer {
    let settings = c.portal.as_ref().and_then(|api| api.desktop_settings());
    let mine: Vec<_> = c.portal.as_ref().map_or_else(Vec::new, |api| {
        api.desktop_targets(&actor.member)
            .iter()
            .map(|d| json!({"id": d.id, "name": d.alias}))
            .collect()
    });
    let mut answer = json!({"offered": settings.is_some(), "allowed": c.auth.allows(&actor.member, Engine::Rdp),
        "mine": mine, "mayRegister": false});
    if let (Some(all), true) = (settings, c.auth.server_admin(&actor.member)) {
        answer["mayRegister"] = json!(true);
        let inside = |host: &str| c.portal.as_ref().and_then(|api| api.desktop_inside(host));
        answer["registered"] = all
            .iter()
            .map(|d| {
                let mut row = shown(d);
                row["outside"] = json!(inside(&d.host) == Some(false));
                row
            })
            .collect();
        answer["networks"] = json!(c
            .portal
            .as_ref()
            .map_or_else(Vec::new, |api| api.desktop_networks()));
    }
    Ok(answer)
}

/// Gives a desktop to whoever registered it, by the same change an administrator makes for anybody else.
async fn give(c: &Console, actor: &Actor, id: &str) -> Result<(), Refused> {
    let revision = c.auth.account_revision();
    let own = c.auth.display_member(&actor.member);
    let (_, views, _) = c
        .auth
        .accounts(&actor.member)
        .ok_or_else(|| Refused::unavailable("Your account could not be read."))?;
    let view = views
        .iter()
        .find(|view| view.id == own)
        .ok_or_else(|| Refused::unavailable("Your account could not be read."))?;
    let mut chosen = desktops(c, view);
    chosen.push(id.to_owned());
    chosen.sort();
    chosen.dedup();
    let draft = Draft {
        id: view.id.clone(),
        team: view.teams.first().map(|(team, _)| team.clone()),
        grade: view.grade,
        disabled: view.disabled,
        engines_off: view.engines_off.clone(),
        desktops: Some(chosen),
    };
    changed(c, actor, revision, Change::Update(draft), None)
        .await
        .map(|_| ())
}

pub(super) async fn write(c: &Console, actor: &Actor, action: &str, input: Value) -> Answer {
    let api = offered(c)?;
    let caller = c.caller.as_ref().ok_or_else(Refused::forbidden)?;
    let now = c.auth.clock_ms();
    // Whoever has it hears of a change: their AI client is offered other desktops now.
    let holders = |id: &str| -> Vec<String> {
        c.auth
            .all_accounts()
            .iter()
            .filter(|view| desktops(c, view).iter().any(|d| d == id))
            .flat_map(|view| view.owners.clone())
            .collect()
    };
    let tell = |owners: Vec<String>| {
        if let Some(mcp) = &c.mcp {
            for owner in &owners {
                mcp.tools_changed_for(owner);
            }
        }
    };
    let left = "Access is refused already. A session that was open could not be closed yet; look at the open Work.";
    match action {
        "check" => {
            may_register(c, actor)?;
            let place: Place = parsed(input)?;
            let host = place.host.trim();
            let found = match api.desktop_certificate(host, place.port).await {
                Ok(found) => found,
                Err(why) => return Err(refused_there(api, why, host).await),
            };
            Ok(
                json!({"certificate": found.sha256, "subject": found.subject,
                "notAfter": (found.not_after > 0).then(|| super::api::iso(found.not_after))}),
            )
        }
        "add" => {
            may_register(c, actor)?;
            if !c.auth.allows(&actor.member, Engine::Rdp) {
                return Err(Refused::conflict(
                    "RDP is off for your account or your group. Turn it on under Administration, Users, then register the desktop.",
                ));
            }
            let wanted: Wanted = parsed(input)?;
            let name = wanted.name.trim().to_owned();
            let setting = DesktopSetting {
                id: String::new(),
                alias: name.clone(),
                host: wanted.host.trim().to_owned(),
                port: wanted.port,
                certificate: wanted.certificate,
                managed: true,
            };
            let place = setting.host.clone();
            let id = match api.keep_desktop(caller, now, setting).await {
                Ok((id, _)) => id,
                Err(why) => return Err(refused_there(api, why, &place).await),
            };
            let mut answer = json!({"id": id, "name": name});
            if let Err(why) = give(c, actor, &id).await {
                answer["warning"] = json!(format!("The desktop is registered, but it was not given to you: {} Choose it for yourself under Users.", why.message));
            }
            Ok(answer)
        }
        "change" => {
            may_register(c, actor)?;
            let wanted: Wanted = parsed(input)?;
            if wanted.id.is_empty() {
                return Err(Refused::invalid("Invalid request."));
            }
            let owners = holders(&wanted.id);
            let setting = DesktopSetting {
                id: wanted.id,
                alias: wanted.name.trim().to_owned(),
                host: wanted.host.trim().to_owned(),
                port: wanted.port,
                certificate: wanted.certificate,
                managed: true,
            };
            let place = setting.host.clone();
            let (id, clean) = match api.keep_desktop(caller, now, setting).await {
                Ok(done) => done,
                Err(why) => return Err(refused_there(api, why, &place).await),
            };
            tell(owners);
            Ok(json!({"id": id, "warning": (!clean).then_some(left)}))
        }
        "delete" => {
            may_register(c, actor)?;
            let one: One = parsed(input)?;
            let owners = holders(&one.id);
            let clean = api
                .forget_desktop(caller, now, &one.id)
                .await
                .map_err(|why| refused(why, ""))?;
            tell(owners);
            Ok(json!({"deleted": true, "warning": (!clean).then_some(left)}))
        }
        "test" => {
            let one: One = parsed(input)?;
            let gone = || refused(DesktopRefusal::Gone, "");
            let admin = c.auth.server_admin(&actor.member);
            let mine = api
                .desktop_targets(&actor.member)
                .iter()
                .any(|d| d.id == one.id);
            if !admin && !mine {
                return Err(gone());
            }
            let known = api
                .desktop_settings()
                .unwrap_or_default()
                .into_iter()
                .find(|d| d.id == one.id)
                .ok_or_else(gone)?;
            // Where a desktop lies is for the administrator. Whoever only uses it is told by its name.
            let place = if admin {
                known.host.clone()
            } else {
                known.alias.clone()
            };
            let found = match api.desktop_certificate(&known.host, known.port).await {
                Ok(found) => found,
                Err(why) if admin => return Err(refused_there(api, why, &known.host).await),
                Err(why) => return Err(refused(why, &place)),
            };
            if found.sha256 != known.certificate {
                return Err(Refused::conflict(if admin {
                    format!("{place} answers with another certificate than the one that was accepted, so Reach does not connect. If the computer got a new certificate, change the registration, check it again and accept it.")
                } else {
                    format!("{place} answers with another certificate than the one that was accepted, so Reach does not connect. Tell your Platform Administrator.")
                }));
            }
            Ok(
                json!({"message": format!("{place} answers, and its certificate is the accepted one. Whether you are signed in to Windows is a separate question.")}),
            )
        }
        _ => Err(Refused::new(
            StatusCode::NOT_FOUND,
            "NOT_OFFERED",
            "This server does not offer this.",
        )),
    }
}
