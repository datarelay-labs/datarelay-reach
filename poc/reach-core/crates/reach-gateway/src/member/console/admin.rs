//! What the history of a group says, and what ends with somebody's access. The page itself is `groups.rs`.
use super::*;
/// One line of the history: who did what to whom, and what came of it when that is not simply that it was done.
pub(super) fn told(e: &crate::member::team::Audit) -> (String, Option<&'static str>) {
    let (who, whom) = (&e.actor, &e.target);
    let done = match e.action.as_str() {
        "bootstrap" => format!("{whom} made the first Group Administrator on the server"),
        "invite" => format!("{who} invited {whom}"),
        "enrollment_revoked" => format!("{who} took back the invitation of {whom}"),
        "redeemed" => format!("{whom} joined with the enrollment code"),
        "demote" => format!("{who} made {whom} a User"),
        "promote" => format!("{who} made {whom} a Group Administrator"),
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
                let verb = if on == "on" {
                    "allowed"
                } else {
                    "switched off"
                };
                format!("{who} {verb} {engine} for the group")
            }
            None => format!("{who}: {other}"),
        },
    };
    let why = match e.outcome.as_str() {
        "applied" | "authorized" => return (done, None),
        "outcome_unknown" => return (done, Some("It is not known whether it was done")),
        "refused:LastAdmin" => "The last Group Administrator has to stay",
        "refused:Forbidden" => "Not allowed",
        "refused:Expired" => "The enrollment code had expired",
        "refused:Limited" => "Too many codes were tried",
        _ => "It did not fit how the group was",
    };
    // What was refused did not happen, so the line does not begin as if it had.
    (format!("Refused: {done}"), Some(why))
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
