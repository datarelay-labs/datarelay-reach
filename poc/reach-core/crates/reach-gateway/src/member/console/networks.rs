//! The networks Remote Desktop is allowed in: a Platform Administrator reads and changes them, and a change holds at once.
//!
//! They bound what this server connects to, so changing them asks for the password like everything else that administers the
//! server. An attempt of somebody else is written to the journal.
use super::api::{ask_password, parsed, Answer, Refused};
use super::portal::{Actor, NetworkChange, NetworkImpact, NetworkRefusal, Portal};
use super::{Console, HeaderMap, StatusCode};
use crate::member::journal::Entry;
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct One {
    network: String,
    /// What `preview` answered with. What takes something away is done only as it was seen.
    #[serde(default)]
    review: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Move {
    from: String,
    network: String,
    #[serde(default)]
    review: Option<String>,
}

fn refused(why: NetworkRefusal, typed: &str) -> Refused {
    let text = match why {
        NetworkRefusal::Text => return Refused::invalid(format!("“{typed}” is neither an IP address nor a network. Enter one address, such as 10.20.30.5, or a network, such as 10.20.30.0/24.")),
        NetworkRefusal::Loose(network) => return Refused::invalid(format!("{typed} is an address inside the network {network}. Enter {network} for the whole network, or the address without the slash for that one computer.")),
        NetworkRefusal::Everything => return Refused::invalid("This would allow every address there is. Enter the networks your desktops are in."),
        NetworkRefusal::Never => return Refused::invalid(format!("{typed} is this server itself, or an address no desktop has. It cannot be allowed.")),
        NetworkRefusal::Taken => format!("{typed} is allowed already."),
        NetworkRefusal::Same => "Nothing is different from what is allowed now.".into(),
        NetworkRefusal::Full => "There is no room for more networks. Put several into one, or remove one.".into(),
        NetworkRefusal::Gone => return Refused::new(StatusCode::CONFLICT, "STALE", "This network is not in the list any more. Look at the page again."),
        NetworkRefusal::Changed => return Refused::new(StatusCode::CONFLICT, "STALE", "What this takes away is different now. Nothing was changed. Look at it again."),
        NetworkRefusal::Unavailable => return Refused::unavailable("This cannot be done right now. Nothing was changed. Try again in a moment."),
    };
    Refused::conflict(text)
}

fn service(c: &Console) -> Result<&dyn Portal, Refused> {
    c.portal.as_deref().ok_or_else(|| {
        Refused::new(
            StatusCode::NOT_FOUND,
            "NOT_OFFERED",
            "Remote Desktop is not set up on this server.",
        )
    })
}

fn administers(c: &Console, actor: &Actor) -> Result<(), Refused> {
    if c.auth.server_admin(&actor.member) {
        return Ok(());
    }
    Err(Refused::new(
        StatusCode::FORBIDDEN,
        "FORBIDDEN",
        "Only a Platform Administrator changes the networks Remote Desktop is allowed in.",
    ))
}

pub(super) async fn read(c: &Console, actor: &Actor) -> Answer {
    administers(c, actor)?;
    let state = service(c)?.desktop_network_state().await;
    let state = state.ok_or_else(|| {
        Refused::new(
            StatusCode::NOT_FOUND,
            "NOT_OFFERED",
            "Remote Desktop is not set up on this server.",
        )
    })?;
    let networks: Vec<_> = state
        .networks
        .iter()
        .map(|n| json!({"network": n.network, "desktops": n.desktops}))
        .collect();
    let source = if state.generation.is_some() {
        "portal"
    } else {
        "file"
    };
    Ok(
        json!({"networks": networks, "outside": state.outside, "readable": state.readable,
              "generation": state.generation, "source": source}),
    )
}

fn told(impact: &NetworkImpact) -> Value {
    json!({"desktops": impact.desktops, "sessions": impact.sessions, "review": impact.review})
}

pub(super) async fn write(
    c: &Console,
    headers: &HeaderMap,
    actor: &Actor,
    action: &str,
    input: Value,
) -> Answer {
    let own = c.auth.display_member(&actor.member);
    if let Err(why) = administers(c, actor) {
        let target = input["network"].as_str().unwrap_or_default().to_owned();
        let _ = c.auth.note(Entry {
            actor: &own,
            action: match action {
                "add" => "desktop_network_added",
                "change" => "desktop_network_changed",
                "remove" => "desktop_network_removed",
                _ => return Err(why),
            },
            kind: "desktop",
            target: &target,
            team: None,
            success: false,
            summary: why.message.clone(),
        });
        return Err(why);
    }
    let api = service(c)?;
    // `preview` says what a change takes away. It is asked like the change itself and changes nothing.
    let (preview, action) = match action.strip_prefix("preview-") {
        Some(action) => (true, action),
        None => (false, action),
    };
    let (typed, change, review) = match action {
        "add" | "remove" => {
            let one: One = parsed(input)?;
            let typed = one.network.trim().to_owned();
            let change = if action == "add" {
                NetworkChange::Add(one.network)
            } else {
                NetworkChange::Remove(one.network)
            };
            (typed, change, one.review)
        }
        "change" => {
            let to: Move = parsed(input)?;
            let typed = to.network.trim().to_owned();
            let change = NetworkChange::Change {
                from: to.from,
                to: to.network,
            };
            (typed, change, to.review)
        }
        _ => {
            return Err(Refused::new(
                StatusCode::NOT_FOUND,
                "NOT_OFFERED",
                "This server does not offer this.",
            ))
        }
    };
    if preview {
        let impact = api.desktop_network_impact(change).await;
        return impact
            .map(|impact| told(&impact))
            .map_err(|why| refused(why, &typed));
    }
    if review.is_none() && !matches!(change, NetworkChange::Add(_)) {
        return Err(refused(NetworkRefusal::Changed, &typed));
    }
    if !c.auth.password_confirmed(headers) {
        return Err(ask_password());
    }
    let done = api
        .change_desktop_networks(
            c.caller.as_ref().ok_or_else(Refused::forbidden)?,
            c.auth.clock_ms(),
            change,
            review,
        )
        .await
        .map_err(|why| refused(why, &typed))?;
    let mut answer = told(&done.impact);
    answer.as_object_mut().map(|answer| answer.remove("review"));
    answer["network"] = json!(done.network);
    answer["warning"] = json!((!done.clean).then_some("Access is refused already. A session that was open could not be closed yet; look at the open Work."));
    Ok(answer)
}
