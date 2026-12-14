//! Read-only pre-flight of a Core configuration (`reach-core check-config CONFIG`).
//!
//! It runs every step `assemble` needs before the Core binds a port and touches nothing: no state directory is created,
//! no lock is taken, no worker is started. A deploy runs it before the Node gateway is stopped, so a configuration the
//! Core would refuse is found while the gateway is still serving.
use crate::{
    config::{invalid, secret_bytes, secret_text, Config},
    desktop,
};
use reach_gateway::{
    member::{self, MemberAuth},
    tls_probe::OpenSslProber,
};
use std::{fs, io, os::unix::fs::MetadataExt, path::Path};

#[derive(Debug, PartialEq, Eq)]
pub struct CheckReport {
    pub members: usize,
    pub desktop_targets: bool,
    pub owner_channel: bool,
}

/// An existing state directory must already be owner-only (the Core refuses to start otherwise); a missing one needs an
/// existing parent so it can be created.
fn state_directory(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.is_dir()
                || metadata.uid() != reach_supervisor::current_uid()
                || metadata.mode() & 0o7777 != 0o700
            {
                return Err(invalid("state directory must be owner-only"));
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let parent = path
                .parent()
                .ok_or_else(|| invalid("state directory has no parent"))?;
            if fs::metadata(parent)?.is_dir() {
                Ok(())
            } else {
                Err(invalid("state directory parent is not a directory"))
            }
        }
        Err(error) => Err(error),
    }
}

pub fn check_config(config: &Config) -> io::Result<CheckReport> {
    let roster = config.roster()?;
    let _auth = MemberAuth::new(member::Config::new(config.origin.clone()), &roster.members)
        .map_err(invalid)?;
    match (&roster.desktop, &config.rdp) {
        (Some(raw), Some(runtime)) => {
            desktop::Targets::new(raw, &roster.members)?;
            desktop::WorkerSpawner::new(runtime.clone())?;
        }
        (None, None) => (),
        _ => return Err(invalid("desktop targets and the rdp runtime go together")),
    }
    if let Some(owner) = &config.owner {
        secret_text(&owner.secret_file)?;
        secret_text(&owner.target_pin_file)?;
    }
    let policy = config.policy(&roster)?;
    reach_netproxy::DpPolicy::new(&policy).map_err(|_| invalid("invalid network policy"))?;
    OpenSslProber::new(config.openssl.clone()).map_err(invalid)?;
    if secret_bytes(&config.state_key_file, 32)?.len() != 32 {
        return Err(invalid("state key must contain 32 bytes"));
    }
    state_directory(&config.state_dir)?;
    Ok(CheckReport {
        members: roster.members.len(),
        desktop_targets: roster.desktop.is_some(),
        owner_channel: config.owner.is_some(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{os::unix::fs::PermissionsExt, path::PathBuf};

    struct Fixture {
        root: tempfile::TempDir,
        config: PathBuf,
    }

    impl Fixture {
        fn file(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
            let path = self.root.path().join(name);
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            path
        }

        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let fixture = Self {
                config: root.path().join("core.json"),
                root,
            };
            let key = fixture.file("key", &[7; 32], 0o600);
            let members = fixture.file(
                "members",
                json!([{
                    "id":"alice",
                    "code_hash":member::hash_invitation("fixture-invitation-1234567890123456").unwrap()
                }])
                .to_string()
                .as_bytes(),
                0o600,
            );
            fs::write(
                &fixture.config,
                json!({
                    "listen":"127.0.0.1:0","origin":"https://reach.example",
                    "state_dir":fixture.root.path().join("state"),
                    "state_key_file":key,"members_file":members,
                    "node":"/bin/sh","openssl":"/bin/sh","worker_script":"/bin/sh"
                })
                .to_string(),
            )
            .unwrap();
            fixture
        }

        fn check(&self) -> io::Result<CheckReport> {
            check_config(&Config::load(&self.config)?)
        }
    }

    #[test]
    fn a_complete_configuration_passes_and_nothing_is_created() {
        let fixture = Fixture::new();
        assert_eq!(
            fixture.check().unwrap(),
            CheckReport {
                members: 1,
                desktop_targets: false,
                owner_channel: false
            }
        );
        assert!(
            !fixture.root.path().join("state").exists(),
            "a check must not create the state directory"
        );
    }

    #[test]
    fn a_key_of_the_wrong_length_or_with_loose_permissions_is_refused() {
        let fixture = Fixture::new();
        fixture.file("key", &[7; 31], 0o600);
        assert!(fixture.check().is_err(), "31-byte key");
        fixture.file("key", &[7; 32], 0o640);
        assert!(fixture.check().is_err(), "group-readable key");
        fixture.file("key", &[7; 32], 0o600);
        assert!(fixture.check().is_ok());
    }

    #[test]
    fn an_unreadable_roster_or_a_loose_state_directory_is_refused() {
        let fixture = Fixture::new();
        fixture.file("members", b"not json", 0o600);
        assert!(fixture.check().is_err(), "broken roster");
        let fixture = Fixture::new();
        let state = fixture.root.path().join("state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(fixture.check().is_err(), "world-readable state directory");
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(fixture.check().is_ok());
    }

    #[test]
    fn a_state_directory_whose_parent_is_missing_is_refused() {
        let fixture = Fixture::new();
        let mut value: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&fixture.config).unwrap()).unwrap();
        value["state_dir"] = json!(fixture.root.path().join("missing/state"));
        fs::write(&fixture.config, value.to_string()).unwrap();
        assert!(fixture.check().is_err());
    }
}
