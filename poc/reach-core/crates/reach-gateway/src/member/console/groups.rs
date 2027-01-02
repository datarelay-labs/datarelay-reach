//! Groups: who is in one, what its people may use, and what they have open. A group is made of people. What a person
//! registered, their Work and their AI connections belong to that person and are shown under them; whoever administers the
//! group sees that they are there and can end them, and never gets a sign-in, a viewer or a file of theirs.
use super::{
    api::{iso, parsed, Answer, Refused, ENGINES},
    portal::{self, Action as Open},
    *,
};
use crate::member::{
    accounts::{Authority, View},
    team::{Action, Directory, Engine, Refusal, Role},
};
use serde::Deserialize;
use serde_json::{json, Value};

/// The groups the person administers, and whether they may make and delete some.
fn mine(c: &Console, actor: &portal::Actor) -> Result<(bool, Vec<View>, Vec<String>), Refused> {
    let (authority, views, groups) = c
        .auth
        .accounts(&actor.member)
        .ok_or_else(|| Refused::from(Refusal::Forbidden))?;
    Ok((authority == Authority::Server, views, groups))
}

fn directory(c: &Console, actor: &portal::Actor, group: &str) -> Result<Directory, Refused> {
    let person = c.auth.display_member(&actor.member);
    c.auth
        .apply_membership_change(&actor.member, group, &person, Action::Read)
        .map(|change| change.directory)
        .map_err(Refused::from)
}

pub(super) async fn read(c: &Console, actor: &portal::Actor, group: Option<&String>) -> Answer {
    let (server, views, groups) = mine(c, actor)?;
    match group {
        Some(group) if groups.contains(group) => detail(c, actor, group, server, &views).await,
        Some(_) => Err(Refusal::Gone.into()),
        None => {
            let people = |group: &str| {
                let inside = |view: &&View| view.teams.iter().any(|(name, _)| name == group);
                views.iter().filter(inside).count()
            };
            Ok(json!({"canManageGroups": server, "groups": groups.iter()
                .map(|name| json!({"name": name, "people": people(name)})).collect::<Vec<_>>()}))
        }
    }
}

async fn detail(
    c: &Console,
    actor: &portal::Actor,
    group: &str,
    server: bool,
    views: &[View],
) -> Answer {
    let directory = directory(c, actor, group)?;
    let team = directory.teams.get(group).ok_or(Refusal::Gone)?;
    let api = c
        .portal
        .as_ref()
        .ok_or_else(|| Refused::from(Refusal::Unavailable))?;
    let mut people = Vec::new();
    for x in &directory.memberships {
        if x.team != group || x.removed.is_some() {
            continue;
        }
        let Some(view) = views.iter().find(|view| view.id == x.member) else {
            continue;
        };
        let role = if view.grade == crate::member::accounts::Grade::ServerAdmin {
            view.grade.label()
        } else if x.role == Role::TeamAdmin {
            crate::member::accounts::Grade::TeamAdmin.label()
        } else {
            view.grade.label()
        };
        let capabilities: Vec<_> = ENGINES
            .iter()
            .map(|(name, engine, label, _)| {
                // The first thing that stands in the way is what the reader has to change.
                let why = if view.disabled {
                    Some("The account is disabled")
                } else if team.disabled.contains(engine) {
                    Some("Off for the group")
                } else if view.engines_off.contains(engine) {
                    Some("Off for this user")
                } else {
                    None
                };
                json!({"ref": name, "label": label, "allowed": why.is_none(), "why": why})
            })
            .collect();
        let open = api
            .person(actor, &x.owner)
            .await
            .map_err(|_| Refused::from(Refusal::Unavailable))?;
        // A list that cannot be read is not an empty one, and what is open is then not called something it may not be.
        let listed = c.sites.as_ref().map(|sites| sites.list(&x.owner));
        let known = !matches!(listed, Some(Err(_)));
        let sites = listed.and_then(Result::ok).unwrap_or_default();
        let place = |id: &str| {
            let named = sites.iter().find(|site| site.site_id.to_string() == id);
            match named {
                Some(site) => site.alias.clone(),
                None if known => "A public site".to_owned(),
                None => "Not known now".to_owned(),
            }
        };
        let applications: Vec<_> = sites
            .iter()
            .map(|site| {
                let id = site.site_id.to_string();
                let works: Vec<_> = open
                    .works
                    .iter()
                    .filter(|work| work.browsers.iter().any(|browser| browser.site == id))
                    .map(|work| work.id.as_str())
                    .collect();
                json!({"id": id, "name": site.alias, "address": site.origin,
                    "kind": if crate::sites::Kind::Dp == site.kind { "Stellar Cyber DP" } else { "Web application" },
                    "works": works})
            })
            .collect();
        let works: Vec<_> = open
            .works
            .iter()
            .map(|work| {
                let browsers: Vec<_> = work
                    .browsers
                    .iter()
                    .map(|browser| json!({"application": place(&browser.site), "control": browser.control}))
                    .collect();
                let desktops: Vec<_> = open
                    .desktops
                    .iter()
                    .filter(|d| d.work == work.id && !matches!(d.state.as_str(), "none" | "disconnected"))
                    .map(|d| json!({"desktop": d.alias, "state": d.state}))
                    .collect();
                json!({"id": work.id, "label": work.label, "generation": work.generation.to_string(), "client": work.client,
                    "started": iso(work.created), "lastUsed": iso(work.last_used), "browsers": browsers, "desktops": desktops})
            })
            .collect();
        // The connections count in seconds.
        let moment = |seconds: Option<u64>| seconds.map(|s| iso(s.saturating_mul(1000)));
        let named = crate::oauth::client_names(&open.grants);
        let clients: Vec<_> = open
            .grants
            .iter()
            .map(|grant| {
                json!({"id": grant.id, "label": named[&grant.id],
                    "host": (!grant.host.is_empty()).then_some(&grant.host),
                    "connected": moment(grant.created), "lastUsed": moment(grant.last_used)})
            })
            .collect();
        people.push(json!({"id": view.id, "role": role, "status": if view.disabled { "disabled" } else { "active" },
            "lastSignIn": view.signed_in.map(iso), "capabilities": capabilities,
            "desktops": open.desktop_targets.iter().map(|d| d.alias.as_str()).collect::<Vec<_>>(),
            "applications": known.then_some(applications), "works": works, "clients": clients}));
    }
    let capabilities: Vec<_> = ENGINES
        .iter()
        .map(|(name, engine, label, text)| {
            json!({"ref": name, "label": label, "description": text, "on": !team.disabled.contains(engine)})
        })
        .collect();
    let history: Vec<_> = directory
        .audit
        .iter()
        .rev()
        .filter(|e| e.team == group)
        .take(200)
        .map(|e| {
            let (text, result) = admin::told(e);
            json!({"time": iso(e.time), "text": text, "result": result})
        })
        .collect();
    Ok(
        json!({"canManageGroups": server, "name": group, "created": iso(team.created), "capabilities": capabilities,
        "people": people, "history": history}),
    )
}

pub(super) async fn write(
    c: &Console,
    actor: &portal::Actor,
    action: &str,
    input: Value,
) -> Answer {
    match action {
        "capability" => capability(c, actor, input).await,
        "end-work" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Input {
                group: String,
                person: String,
                work: String,
                generation: String,
            }
            let input: Input = parsed(input)?;
            let generation = input
                .generation
                .parse()
                .map_err(|_| Refused::invalid("Invalid request."))?;
            let what = Open::End(input.work, generation);
            end(c, actor, &input.group, &input.person, Action::EndWork, what).await
        }
        "disconnect" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Input {
                group: String,
                person: String,
                connection: String,
            }
            let input: Input = parsed(input)?;
            let what = Open::Revoke(input.connection);
            end(
                c,
                actor,
                &input.group,
                &input.person,
                Action::Disconnect,
                what,
            )
            .await
        }
        _ => Err(Refused::invalid("Invalid request.")),
    }
}

/// What the whole group may use. Switching something off closes what its people have open with it.
async fn capability(c: &Console, actor: &portal::Actor, input: Value) -> Answer {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        group: String,
        capability: String,
        on: bool,
    }
    let input: Input = parsed(input)?;
    let engine: Engine = ENGINES
        .iter()
        .find(|(name, ..)| *name == input.capability)
        .ok_or_else(|| Refused::invalid("Invalid request."))?
        .1;
    let person = c.auth.display_member(&actor.member);
    let caller = c.caller.clone().ok_or_else(Refused::forbidden)?;
    let change = c.auth.membership_as(
        Some(&caller),
        &actor.member,
        &input.group,
        &person,
        Action::Engine(engine, input.on),
    )?;
    let mut clean = true;
    for row in &change.directory.memberships {
        if row.team != input.group || row.removed.is_some() {
            continue;
        }
        if let Some(mcp) = &c.mcp {
            mcp.tools_changed_for(&row.owner);
        }
        if !input.on {
            clean &= match &c.portal {
                Some(api) => api.disable_engine(&row.owner, engine).await,
                None => false,
            };
        }
    }
    let mut answer = json!({"changed": true});
    if !clean {
        answer["warning"] =
            json!("It is off already. Something that was open could not be closed yet; look at the open Work below.");
    }
    Ok(answer)
}

/// Ends one Work or one AI connection of a person in the group, and writes down what came of it.
async fn end(
    c: &Console,
    actor: &portal::Actor,
    group: &str,
    person: &str,
    action: Action,
    what: Open,
) -> Answer {
    let change = c.auth.membership_as(
        Some(&c.caller.clone().ok_or_else(Refused::forbidden)?),
        &actor.member,
        group,
        person,
        action,
    )?;
    let target = change
        .directory
        .active(person, group)
        .ok_or(Refusal::Gone)?;
    let api = c
        .portal
        .as_ref()
        .ok_or_else(|| Refused::from(Refusal::Unavailable))?;
    let result = api.manage(actor, &target.owner, what).await;
    let written = change
        .directory
        .audit
        .last()
        .is_some_and(|entry| c.auth.finish_management(entry, result).is_ok());
    if !written {
        return Err(Refusal::Unavailable.into());
    }
    match result {
        Ok(()) => Ok(json!({"changed": true})),
        Err("OUTCOME_UNKNOWN") => Ok(json!({"changed": true,
            "warning": "Its access is over. Something that was open could not be closed yet; look at the page again in a moment."})),
        Err(_) => Err(Refused::conflict(
            "This is not there any more. The page shows how it is now.",
        )),
    }
}
