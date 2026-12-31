//! What a start looks at before it uses anything of the state: whether the configured key is the one of this state, and
//! whether this release honours every restriction that was set in it.
//!
//! A restriction that a release does not know would be passed over in silence, and what was withdrawn would be open again.
//! So whatever sets one leaves its name here in the same transaction, and a release that does not find the name in its own
//! list refuses the state. That is what makes going back to an earlier release safe without keeping a table of versions.
use crate::{invalid, native_intent::NativeIntentKey, Txn};
use std::io;

const NS: &str = "state-guard";
const KEY: &str = "key";

/// The restrictions this release honours. A name is never taken out again; a new kind of restriction adds one.
const HONOURED: [&str; 5] = [
    "evidence-collections",
    "application-access",
    "desktop-networks",
    "operating",
    "recovery-review",
];

/// The files that hold restrictions: writing one is setting one.
pub(crate) fn set_by(namespace: &str, key: &str) -> Option<&'static str> {
    match (namespace, key) {
        ("access", "applications.json") => Some("application-access"),
        ("desktops", "registered.json") => Some("desktop-networks"),
        ("administration", "operating.json") => Some("operating"),
        _ => None,
    }
}

/// Leaves the name of a restriction that is set in this transaction.
pub fn mark(txn: &mut Txn, restriction: &str) -> io::Result<()> {
    if txn.get(NS, restriction)?.is_none() {
        txn.put(NS, restriction, b"1".to_vec())?;
    }
    Ok(())
}

/// Refuses a state that holds a restriction this release would not see.
pub fn honoured(txn: &Txn) -> io::Result<()> {
    for name in txn.keys(NS)? {
        if name != KEY && !HONOURED.contains(&name.as_str()) {
            return Err(invalid(&format!(
                "the state holds a restriction of a later release ({name}) that this release would not honour"
            )));
        }
    }
    Ok(())
}

impl NativeIntentKey {
    /// Refuses a state that was kept under another key. One from before this was looked at says nothing.
    pub fn verify_state(&self, txn: &Txn) -> io::Result<()> {
        honoured(txn)?;
        match txn.get(NS, KEY)? {
            Some(tag) if !self.is_state_tag(tag) => Err(invalid(
                "state_key_file is not the key of this state; put the right key back, or recover from a backup file",
            )),
            _ => Ok(()),
        }
    }

    /// Ties the state to this key. Nothing of the state may be under another one by then.
    pub fn bind_state(&self, txn: &mut Txn) -> io::Result<()> {
        txn.put(NS, KEY, self.state_tag())
    }

    pub fn state_is_bound(txn: &Txn) -> io::Result<bool> {
        Ok(txn.get(NS, KEY)?.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StateStore;

    #[test]
    fn a_state_is_refused_with_another_key_and_by_a_release_that_would_pass_over_a_restriction() {
        let root = std::env::temp_dir().join(format!("reach-guard-test-{}", uuid::Uuid::new_v4()));
        crate::private_dir(&root).unwrap();
        let store = StateStore::open(root.join("state")).unwrap();
        let (own, other) = (
            NativeIntentKey::from_state_key(&[1; 32]),
            NativeIntentKey::from_state_key(&[2; 32]),
        );
        let mut txn = store.begin().unwrap();
        other.verify_state(&txn).unwrap();
        own.bind_state(&mut txn).unwrap();
        // Setting one of the kinds that are known leaves its name by itself, and leaves the state usable here.
        txn.put("access", "applications.json", b"{}".to_vec())
            .unwrap();
        txn.commit().unwrap();
        let mut txn = store.begin().unwrap();
        assert!(txn.get(NS, "application-access").unwrap().is_some());
        own.verify_state(&txn).unwrap();
        assert!(other.verify_state(&txn).is_err());
        mark(&mut txn, "something-of-a-later-release").unwrap();
        let refused = own.verify_state(&txn).unwrap_err().to_string();
        assert!(
            refused.contains("something-of-a-later-release"),
            "{refused}"
        );
        assert!(honoured(&txn).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }
}
