//! Takes over the Node gateway's state (`MS-6E`): OAuth grants, registered sites and saved sign-ins.

use crate::config::{
    invalid, lock_state, private_dir, require_private_dir, secret_bytes, Config, StateStartup,
};
use reach_gateway::{member::team::Directory, oauth::GrantStore};
use reach_lease::work::WorkRegistry;
use reach_state::{native_intent::NativeIntentKey, AdoptReport, StateStore, Txn};
use std::{fs, io, path::Path};
use zeroize::Zeroizing;

/// Delete the exact registration and its member-scoped ciphertext in one transaction.
pub(crate) fn retire_registrations(store: &StateStore) -> io::Result<()> {
    #[derive(serde::Deserialize)]
    struct Retired {
        site_id: String,
    }
    let ids: Vec<Retired> =
        serde_json::from_str(include_str!("../../../contract/retired-registrations.json"))?;
    let mut tx = store.begin()?;
    let mut removed = Vec::new();
    for key in tx.keys("registered-sites")? {
        let Some(member) = key.strip_suffix(".json") else {
            continue;
        };
        let Some(bytes) = tx.get("registered-sites", &key)? else {
            continue;
        };
        let mut sites: Vec<serde_json::Value> = serde_json::from_slice(bytes)?;
        let before = sites.len();
        for id in &ids {
            let count = sites.len();
            sites.retain(|site| site["site_id"].as_str() != Some(&id.site_id));
            if sites.len() != count {
                tx.delete("session-state", &format!("{member}/{}.enc", id.site_id))?;
                removed.extend(std::iter::repeat_n(
                    id.site_id.as_str(),
                    count - sites.len(),
                ));
            }
        }
        if before != sites.len() {
            tx.put("registered-sites", &key, serde_json::to_vec(&sites)?)?;
        }
    }
    if !removed.is_empty() {
        tx.commit()?;
        crate::observe::event(
            "registrations_retired",
            &[("count", &removed.len()), ("ids", &removed.join(","))],
        );
    }
    Ok(())
}

/// Called with the Core instance lock held after the registry validated the original book.
pub(crate) fn upgrade_works(store: &StateStore) -> io::Result<()> {
    if store.upgrade_work_document()?.is_some() {
        crate::observe::event("work_migrated", &[("format", &"2")]);
    }
    Ok(())
}

/// Copies the legacy state under `legacy` into the Core's state store, leaving the legacy files untouched.
///
/// The Node gateway and the Core must both be stopped: the Core's own instance lock is taken here, and the Node
/// writers cannot be detected. Nothing is written when the configured `state_key_file` is not the key the saved
/// sign-ins were sealed with (they would become unreadable), when a Core file differs from its legacy copy, or when
/// any legacy file fails validation. The store is backed up to `backup` before it changes.
pub fn migrate_state(config: &Config, legacy: &Path, backup: &Path) -> io::Result<AdoptReport> {
    if config.state_startup == StateStartup::ExistingNative {
        return Err(invalid(
            "initialized Native state cannot adopt legacy state",
        ));
    }
    let configured = secret_bytes(&config.state_key_file, 32)?;
    check_session_key(&legacy.join("session-state"), &configured)?;
    private_dir(&config.state_dir)?;
    let instance = lock_state(&config.state_dir)?;
    let metadata = config.state_dir.join("metadata");
    private_dir(&metadata)?;
    let store = instance.open_metadata(true)?;
    let report = store.adopt_legacy(legacy, backup)?;
    retire_registrations(&store)?;
    Ok(report)
}

/// Puts the Core's state back to a backup made by `migrate_state` (or `StateStore::snapshot_backup`). The Core must be
/// stopped: its instance lock is taken here, so a running Core makes this fail instead of changing the files under it.
/// The state as it was is not kept, so take a backup first when it matters.
///
/// What people ended after the backup was taken stays ended: connections, team memberships, work sessions, saved sign-ins
/// and the record of failed desktop sign-ins stay as they are now. Unreadable access state stops publication.
pub fn restore_state(config: &Config, backup: &Path) -> io::Result<()> {
    require_private_dir(&config.state_dir)?;
    let instance = lock_state(&config.state_dir)?;
    let metadata = config.state_dir.join("metadata");
    require_private_dir(&metadata)?;
    let key = maintenance_key(config)?;
    let roster = config.roster()?;
    restore_into(
        &instance.open_metadata(false)?,
        &config.state_startup,
        &key,
        backup,
        Files {
            config,
            desktop: roster.desktop.as_ref(),
            access: &config.policy(&roster)?,
        },
    )
}

/// What the configuration files say of the things that are followed from there.
pub(crate) struct Files<'a> {
    pub config: &'a Config,
    pub desktop: Option<&'a crate::config::DesktopRoster>,
    pub access: &'a reach_netproxy::PolicyConfig,
}

/// As `restore_state`, for whoever holds the state already.
pub(crate) fn restore_into(
    store: &StateStore,
    mode: &StateStartup,
    key: &NativeIntentKey,
    backup: &Path,
    files: Files<'_>,
) -> io::Result<()> {
    let grants = GrantStore::new(store.clone(), "oauth".to_owned());
    store.restore_preserving_native(
        backup,
        key,
        |txn| {
            crate::operating::verify(files.config, txn)?;
            verify_startup_history(mode, key, txn)
        },
        |now, restored| keep_what_was_ended(&grants, now, restored, &files),
    )?;
    retire_registrations(store)
}

fn keep_what_was_ended(
    grants: &GrantStore,
    now: &Txn,
    restored: &mut Txn,
    files: &Files<'_>,
) -> io::Result<()> {
    // A restriction of a later release cannot be carried by one that does not know it.
    reach_state::guard::honoured(now)?;
    if now.get("state-guard", "evidence-collections")?.is_some() {
        reach_state::guard::mark(restored, "evidence-collections")?;
    }
    let connections = grants.carry(now, restored)?;
    let works = WorkRegistry::carry(now, restored, crate::now())?;
    // A write that was sent stays on record, and one that was closed stays closed.
    reach_lease::origins::carry(now, restored)?;
    reach_lease::openings::carry(now, restored)?;
    Directory::verify(now)?;
    reach_gateway::member::accounts::verify(now)?;
    let teams = now.get("team", "directory.json")?.is_some();
    crate::desktop::carry_access(now, restored, files.desktop)?;
    crate::access::carry(now, restored, files.access)?;
    // Who may sign in and what was administered goes back as little as a membership does: a password that was changed, an
    // account that was disabled or deleted, and the record of it.
    for namespace in [
        "team",
        "registered-sites",
        reach_gateway::member::accounts::NAMESPACE,
        reach_gateway::member::journal::NAMESPACE,
        "session-state",
        "desktop-attempts",
        reach_gateway::member::sign_in::NAMESPACE,
    ] {
        if now
            .keys(namespace)?
            .iter()
            .any(|k| !now.is_sound(namespace, k))
        {
            return Err(invalid("current access state is unreadable"));
        }
        restored.copy_namespace(now, namespace)?;
    }
    crate::observe::event(
        "state_restored",
        &[
            ("connections_carried", &connections),
            ("work_sessions_carried", &works),
            ("teams_carried", &teams),
        ],
    );
    Ok(())
}

/// Takes a verified backup of the Core's state into `backup` (a directory that does not exist yet, outside the state
/// root), in the form `restore_state` reads. The Core must be stopped: its instance lock is taken here, so a running
/// Core makes this fail instead of copying a state that is changing. This is what a deploy takes before an upgrade.
pub fn backup_state(config: &Config, backup: &Path) -> io::Result<()> {
    require_private_dir(&config.state_dir)?;
    let instance = lock_state(&config.state_dir)?;
    let metadata = config.state_dir.join("metadata");
    require_private_dir(&metadata)?;
    let key = maintenance_key(config)?;
    instance
        .open_metadata(false)?
        .snapshot_backup_checked(backup, |txn| {
            crate::operating::verify(config, txn)?;
            verify_startup_history(&config.state_startup, &key, txn)
        })
}

/// First use only: creates the empty native intent history that every native write needs before it may be sent.
/// The Core must be stopped (its instance lock is taken here). A verified backup is taken into `backup` first.
/// Any existing namespace entry, valid or damaged, and a configuration that already declares initialized history
/// are refused: a lost history is evidence to investigate, never a reason to start an empty one.
pub fn provision_native_history(config: &Config, backup: &Path) -> io::Result<()> {
    if config.state_startup == StateStartup::ExistingNative {
        return Err(invalid(
            "configuration declares existing native intent history; refusing to create an empty one",
        ));
    }
    require_private_dir(&config.state_dir)?;
    let instance = lock_state(&config.state_dir)?;
    let metadata = config.state_dir.join("metadata");
    require_private_dir(&metadata)?;
    let key = maintenance_key(config)?;
    let store = instance.open_metadata(false)?;
    if !NativeIntentKey::state_is_bound(&*store.begin_read()?)? {
        check_session_key(&metadata.join("session-state"), &key_bytes(config)?)?;
    }
    store.snapshot_backup_checked(backup, |txn| {
        if NativeIntentKey::provisioned(txn) {
            return Err(invalid("native intent namespace already exists"));
        }
        verify_startup_history(&config.state_startup, &key, txn)
    })?;
    key.provision_new(&store)?;
    let txn = store.begin_read()?;
    key.verify(&txn)
}

pub(crate) fn verify_startup_history(
    mode: &StateStartup,
    key: &NativeIntentKey,
    txn: &reach_state::Txn,
) -> io::Result<()> {
    key.verify_state(txn)?;
    reach_gateway::member::team::Directory::verify(txn)?;
    reach_gateway::member::accounts::verify(txn)?;
    if *mode == StateStartup::ExistingNative {
        key.verify(txn)
    } else {
        key.verify_if_present(txn)
    }
}

fn key_bytes(config: &Config) -> io::Result<Zeroizing<Vec<u8>>> {
    secret_bytes(&config.state_key_file, 32)
}

pub(crate) fn maintenance_key(config: &Config) -> io::Result<NativeIntentKey> {
    let bytes = key_bytes(config)?;
    let mut key = Zeroizing::new([0u8; 32]);
    if bytes.len() != key.len() {
        return Err(invalid("invalid state key length"));
    }
    key.copy_from_slice(&bytes);
    Ok(NativeIntentKey::from_state_key(&key))
}

fn check_session_key(sessions: &Path, configured: &[u8]) -> io::Result<()> {
    match fs::read(sessions.join("state.key")) {
        Ok(key) => {
            let key = Zeroizing::new(key);
            if key.as_slice() != configured {
                return Err(invalid(
                    "state_key_file is not the key the saved sign-ins were sealed with",
                ));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if has_saved_sign_ins(sessions)? {
                return Err(invalid("saved sign-ins have no session key"));
            }
        }
        Err(error) => return Err(error),
    }
    Ok(())
}

fn has_saved_sign_ins(directory: &Path) -> io::Result<bool> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let path = entry?.path();
        let kind = fs::symlink_metadata(&path)?.file_type();
        if kind.is_dir() && has_saved_sign_ins(&path)? {
            return Ok(true);
        }
        if kind.is_file() && path.extension().is_some_and(|extension| extension == "enc") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Puts the saved sign-ins under the new key. One that the former key does not open, or whose application or person is gone,
/// is left out: the person signs in there again.
fn reseal_sign_ins(
    txn: &mut Txn,
    members: &[String],
    from: &[u8; 32],
    to: &[u8; 32],
) -> io::Result<(usize, usize)> {
    use reach_state::legacy;
    let (mut kept, mut left_out) = (0, 0);
    for path in txn.keys("session-state")? {
        let again = (|| {
            let (person, site) = path.strip_suffix(".enc")?.split_once('/')?;
            let member = members.iter().find(|m| legacy::member_hash(m) == person)?;
            let sites = txn
                .get("registered-sites", &format!("{person}.json"))
                .ok()??;
            let sites: Vec<serde_json::Value> = serde_json::from_slice(sites).ok()?;
            let origin = sites.iter().find(|s| s["site_id"] == site)?["origin"].as_str()?;
            let aad = legacy::saved_sign_in_aad(member, site, origin).ok()?;
            let sealed = txn.get("session-state", &path).ok()??;
            let state = legacy::open_envelope(from, &aad, sealed).ok()?;
            legacy::seal_envelope(to, &aad, &state).ok()
        })();
        if let Some(sealed) = again {
            txn.put("session-state", &path, sealed)?;
            kept += 1;
        } else {
            txn.delete("session-state", &path)?;
            left_out += usize::from(path.ends_with(".enc"));
        }
    }
    Ok((kept, left_out))
}

/// Only publish a fully checked candidate. No portable file replaces a live installation.
///
/// The recovered server gets a key of its own. The one in the backup file opens what is in that file once more, here, and
/// nothing afterwards: it may be the reason for the recovery.
pub fn recover(config: &Config, file: &Path, pass: &str) -> io::Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    if !crate::parcel::PASSPHRASE.contains(&pass.chars().count()) {
        return Err(invalid("invalid recovery passphrase length"));
    }
    let roster = config.roster()?;
    private_dir(&config.state_dir)?;
    let _instance = lock_state(&config.state_dir)?;
    for entry in fs::read_dir(&config.state_dir)? {
        if entry?.file_name() != "core.lock" {
            return Err(invalid("recovery requires an empty state directory"));
        }
    }
    if config.state_key_file.try_exists()? {
        return Err(invalid("recovery refuses to replace an existing key"));
    }
    let stage = tempfile::tempdir_in(&config.state_dir)?;
    let backup = stage.path().join("backup");
    let (_, admin, key) = crate::parcel::unpack(fs::File::open(file)?, pass, &backup)
        .map_err(|_| invalid("cannot authenticate format 2 backup"))?;
    let former = NativeIntentKey::from_state_key(&key);
    let mut new_key = Zeroizing::new([0; 32]);
    getrandom::fill(&mut new_key[..]).map_err(|_| invalid("no random key"))?;
    let native = NativeIntentKey::from_state_key(&new_key);
    let mut sign_ins = (0, 0);
    let candidate = stage.path().join("metadata");
    let store = StateStore::open(&candidate)?;
    store.recover_empty(&backup, |txn| {
        verify_startup_history(&config.state_startup, &former, txn)?;
        if NativeIntentKey::provisioned(txn) {
            former.rekey(&native, txn)?;
            native.recover_floor(txn)?;
        }
        native.bind_state(txn)?;
        reach_gateway::member::accounts::quarantine(
            txn,
            &roster.members,
            &admin,
            (&key, &new_key),
        )?;
        let members = reach_gateway::member::accounts::people(txn)?;
        sign_ins = reseal_sign_ins(txn, &members, &key, &new_key)?;
        let limits = crate::operating::verify(config, txn)?;
        crate::desktop::forget_attempts(txn, &limits)?;
        for ns in [
            "oauth",
            "grant-display",
            "grant-name",
            "reach-lease",
            reach_gateway::member::sign_in::NAMESPACE,
        ] {
            for name in txn.keys(ns)? {
                if ns == "reach-lease" && name == "native-origins.json" {
                    continue;
                }
                txn.delete(ns, &name)?;
            }
        }
        Ok(())
    })?;
    let view = store.begin_read()?;
    verify_startup_history(&config.state_startup, &native, &view)?;
    drop(view);
    let mut out = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&config.state_key_file)?;
    out.write_all(&new_key[..])?;
    out.sync_all()?;
    fs::File::open(
        config
            .state_key_file
            .parent()
            .ok_or_else(|| invalid("invalid key path"))?,
    )?
    .sync_all()?;
    fs::rename(candidate, config.state_dir.join("metadata"))?;
    fs::File::open(&config.state_dir)?.sync_all()?;
    crate::observe::event(
        "state_recovered",
        &[
            ("sign_ins", &sign_ins.0),
            ("sign_ins_left_out", &sign_ins.1),
        ],
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use reach_state::StateStore;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    const MEMBER: &str = "49268fb2628ef218a24534c9ce02cf9c893e0a01cfccf997190205c370e8a264";
    const GRANTS: &[u8] = include_bytes!("../../../contract/state/oauth/oauth-grants.enc");
    const SITES: &[u8] = include_bytes!(
        "../../../contract/state/registered-sites/49268fb2628ef218a24534c9ce02cf9c893e0a01cfccf997190205c370e8a264.json"
    );
    const SAVED: &[u8] = include_bytes!(
        "../../../contract/state/session-state/49268fb2628ef218a24534c9ce02cf9c893e0a01cfccf997190205c370e8a264/synthetic-site.enc"
    );

    struct Fixture {
        root: tempfile::TempDir,
        config: Config,
        path: std::path::PathBuf,
        legacy: std::path::PathBuf,
    }

    fn fixture(core_key: [u8; 32], legacy_key: Option<[u8; 32]>) -> Fixture {
        let root = tempfile::tempdir().unwrap();
        let file = |name: &str, bytes: &[u8]| {
            let path = root.path().join(name);
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            path
        };
        let secret = file("secret", b"fixture-owner-secret-1234567890123456");
        let pin = file(
            "pin",
            b"sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        );
        let key = file("key", &core_key);
        let members = file(
            "members",
            json!([{
                "id":"alice",
                "code_hash":reach_gateway::member::hash_invitation("fixture-invitation-1234567890123456").unwrap()
            }])
            .to_string()
            .as_bytes(),
        );
        let state = root.path().join("state");
        let path = root.path().join("core.json");
        fs::write(&path, json!({
            "listen":"127.0.0.1:0","origin":"https://reach.example","state_dir":state,
            "state_key_file":key,"members_file":members,"node":"/bin/sh","openssl":"/bin/sh",
            "worker_script":"/bin/sh",
            "owner":{"secret_file":secret,"target_origin":"https://site.example","target_pin_file":pin,"account":"owner"}
        }).to_string()).unwrap();
        let legacy = root.path().join("legacy");
        let mut files: Vec<(String, Vec<u8>)> = vec![
            ("oauth/oauth-grants.enc".into(), GRANTS.to_vec()),
            ("oauth/oauth-grants.key".into(), vec![42; 32]),
            (format!("registered-sites/{MEMBER}.json"), SITES.to_vec()),
            (
                format!("session-state/{MEMBER}/synthetic-site.enc"),
                SAVED.to_vec(),
            ),
        ];
        if let Some(key) = legacy_key {
            files.push(("session-state/state.key".into(), key.to_vec()));
        }
        for (name, bytes) in files {
            let target = legacy.join(name);
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::write(target, bytes).unwrap();
        }
        Fixture {
            config: Config::load(&path).unwrap(),
            path,
            root,
            legacy,
        }
    }

    fn adopted(fixture: &Fixture) -> bool {
        fixture.root.path().join("state/metadata/oauth").exists()
    }

    #[test]
    fn retired_registration_is_exact_on_adoption_restore_and_repeat() {
        let f = fixture([7; 32], Some([7; 32]));
        let retired = "bcac2123-f643-464d-826a-07f803b8bb54";
        let other = "badc2123-f643-464d-826a-07f803b8bb54";
        let mut sites: Vec<serde_json::Value> = serde_json::from_slice(SITES).unwrap();
        let member = reach_state::legacy::member_hash("alice");
        let registry = format!("registered-sites/{member}.json");
        fs::create_dir_all(f.legacy.join("session-state").join(&member)).unwrap();
        let saved = |id: &str| format!("session-state/{member}/{id}.enc");
        for id in [other, retired] {
            let mut site = sites[0].clone();
            site["site_id"] = json!(id);
            site["alias"] = json!(id);
            site["origin"] = json!("https://rdp.isoc.ooo");
            sites.push(site);
            fs::write(f.legacy.join(saved(id)), SAVED).unwrap();
        }
        fs::write(
            f.legacy.join(&registry),
            serde_json::to_vec(&sites).unwrap(),
        )
        .unwrap();
        let root = f.root.path();
        let metadata = f.config.state_dir.join("metadata");
        let old = root.join("old");
        let legacy_store = StateStore::open(root.join("source")).unwrap();
        legacy_store
            .adopt_legacy(&f.legacy, root.join("empty"))
            .unwrap();
        legacy_store.snapshot_backup(&old).unwrap();
        migrate_state(&f.config, &f.legacy, &root.join("before")).unwrap();
        let verify = || {
            let actual: Vec<serde_json::Value> =
                serde_json::from_slice(&fs::read(metadata.join(&registry)).unwrap()).unwrap();
            assert_eq!(actual, sites[..2]);
            assert!(!metadata.join(saved(retired)).exists());
            assert_eq!(fs::read(metadata.join(saved(other))).unwrap(), SAVED);
        };
        verify();
        restore_state(&f.config, &old).unwrap();
        verify();
        // Simulate an older binary restoring the snapshot without the retirement sweep.
        StateStore::open_existing(&metadata)
            .unwrap()
            .restore_backup(&old)
            .unwrap();
        assert!(metadata.join(saved(retired)).exists());
        // Starting and stopping again and again leaves nothing behind that holds the state: every start gets the lock.
        for _ in 0..8 {
            drop(
                crate::assemble(
                    Config::load(&f.path).unwrap(),
                    "127.0.0.1:4000".parse().unwrap(),
                )
                .unwrap(),
            );
            verify();
        }
    }

    fn opened(fixture: &Fixture) -> StateStore {
        StateStore::open_existing(fixture.config.state_dir.join("metadata")).unwrap()
    }

    /// An adopted state with two open work sessions, a member and a saved sign-in, and its backup.
    fn backed_up(fixture: &Fixture) -> (std::path::PathBuf, [String; 2]) {
        let root = fixture.root.path();
        migrate_state(&fixture.config, &fixture.legacy, &root.join("empty")).unwrap();
        let store = opened(fixture);
        let works = WorkRegistry::new(store.clone(), 4, None).unwrap();
        let ids = ["one", "two"].map(|label| works.open("alice", "p", label).unwrap().id);
        let mut tx = store.begin().unwrap();
        let team = json!({"teams":{},"memberships":[],"invites":{},"dynamic":{},"audit":[]});
        tx.put("team", "directory.json", serde_json::to_vec(&team).unwrap())
            .unwrap();
        tx.commit().unwrap();
        let backup = root.join("backup");
        backup_state(&fixture.config, &backup).unwrap();
        (backup, ids)
    }

    #[test]
    fn recovery_refuses_an_account_without_factor_state() {
        let f = fixture([7; 32], Some([7; 32]));
        let _ = backed_up(&f);
        let store = opened(&f);
        let mut tx = store.begin().unwrap();
        let account = json!({"seed":"a".repeat(64),"secret":{"code":"b".repeat(64)},"must_change":true,"server_admin":true,
            "disabled":null,"engines_off":[],"created":1,"password_at":1,"credential":1});
        tx.put(
            "accounts",
            "accounts.json",
            serde_json::to_vec(&json!({"accounts":{"admin":account},"deleted":{}})).unwrap(),
        )
        .unwrap();
        assert!(reach_gateway::member::accounts::quarantine(
            &mut tx,
            &[],
            "admin",
            (&[7; 32], &[8; 32])
        )
        .is_err());
    }

    #[test]
    fn empty_machine_recovery_quarantines_roster_and_keeps_the_floor() {
        let mut f = fixture([7; 32], Some([7; 32]));
        let _ = backed_up(&f);
        let store = opened(&f);
        let key = NativeIntentKey::from_state_key(&[7; 32]);
        key.provision_new(&store).unwrap();
        let request = key.mint_request(&store).unwrap();
        let mut tx = store.begin().unwrap();
        let account = json!({"seed":"a".repeat(64),"secret":{"code":"b".repeat(64)},"must_change":true,"server_admin":true,"mfa":null,
            "disabled":null,"engines_off":[],"created":1,"password_at":1,"credential":1});
        tx.put(
            "accounts",
            "accounts.json",
            serde_json::to_vec(&json!({"accounts":{"admin":account},"deleted":{}})).unwrap(),
        )
        .unwrap();
        // Alice has a saved sign-in, and something of hers was sealed under a key nobody has.
        let person = reach_state::legacy::member_hash("alice");
        let (site, lost) = (
            "badc2123-f643-464d-826a-07f803b8bb54",
            "cadc2123-f643-464d-826a-07f803b8bb54",
        );
        let place = |id: &str| format!("{person}/{id}.enc");
        let aad =
            reach_state::legacy::saved_sign_in_aad("alice", site, "https://app.example").unwrap();
        let sealed = |key: &[u8; 32]| {
            let state = json!({"savedAt":1,"state":{"cookies":[]}});
            reach_state::legacy::seal_envelope(key, &aad, &state).unwrap()
        };
        let row = |id: &str| {
            json!({"site_id":id,"alias":id,"origin":"https://app.example","kind":"generic",
                "created":"2026-01-01T00:00:00.000Z","updated":"2026-01-01T00:00:00.000Z"})
        };
        tx.put(
            "registered-sites",
            &format!("{person}.json"),
            serde_json::to_vec(&json!([row(site), row(lost)])).unwrap(),
        )
        .unwrap();
        tx.put("session-state", &place(site), sealed(&[7; 32]))
            .unwrap();
        tx.put("session-state", &place(lost), sealed(&[9; 32]))
            .unwrap();
        tx.commit().unwrap();
        let backup = f.root.path().join("portable");
        store.snapshot_backup(&backup).unwrap();
        let path = f.root.path().join("sealed");
        let pass = "fixture passphrase";
        crate::parcel::pack(
            &backup,
            1,
            "admin",
            pass,
            &[7; 32],
            fs::File::create(&path).unwrap(),
        )
        .unwrap();
        assert!(recover(&f.config, &path, pass).is_err());
        f.config.state_dir = f.root.path().join("empty-machine");
        f.config.state_key_file = f.root.path().join("new-key");
        recover(&f.config, &path, pass).unwrap();
        let new = opened(&f);
        // The server has a key of its own now, and the former one opens and signs nothing on it.
        let own: [u8; 32] = fs::read(&f.config.state_key_file)
            .unwrap()
            .try_into()
            .unwrap();
        assert_ne!(own, [7; 32]);
        let former = key;
        let key = NativeIntentKey::from_state_key(&own);
        assert!(former.mint_request(&new).is_err());
        assert!(key.check_request(&new, request).is_err());
        {
            let tx = new.begin_read().unwrap();
            assert!(verify_startup_history(&f.config.state_startup, &former, &tx).is_err());
            verify_startup_history(&f.config.state_startup, &key, &tx).unwrap();
            let kept = tx.get("session-state", &place(site)).unwrap().unwrap();
            assert!(reach_state::legacy::open_envelope(&own, &aad, kept).is_ok());
            assert!(reach_state::legacy::open_envelope(&[7; 32], &aad, kept).is_err());
            assert_eq!(tx.keys("session-state").unwrap(), [place(site)]);
        }
        let fresh = key.mint_request(&new).unwrap();
        key.check_request(&new, fresh).unwrap();
        let tx = new.begin_read().unwrap();
        assert!(tx.keys("oauth").unwrap().is_empty());
        assert!(tx.get("reach-lease", "works.json").unwrap().is_none());
        let data: serde_json::Value =
            serde_json::from_slice(tx.get("accounts", "accounts.json").unwrap().unwrap()).unwrap();
        assert_eq!(data["accounts"]["alice"]["recovery_review"], true);
        assert_eq!(data["accounts"]["admin"]["recovery_review"], false);
        drop(tx);
        use reach_gateway::member::{self, MemberAuth, SignIn};
        let roster = f.config.roster().unwrap();
        let auth = MemberAuth::new(
            member::Config::new(f.config.origin.clone()),
            &roster.members,
        )
        .unwrap();
        auth.attach(new.clone()).unwrap();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("origin", f.config.origin.parse().unwrap());
        let sign_in = || auth.sign_in(&headers, "alice", "fixture-invitation-1234567890123456");
        assert!(matches!(sign_in(), SignIn::Disabled));
        assert!(auth.release_recovered("alice", "alice").is_err());
        auth.release_recovered("admin", "alice").unwrap();
        assert!(matches!(sign_in(), SignIn::Accepted(_)));
        assert!(auth.recovery_review().is_empty());
        assert!(recover(&f.config, &path, pass).is_err());
    }

    /// The key file of another server beside the state: nothing is taken for useless and removed, the start is refused. And a
    /// state that holds a restriction this release does not know is neither served nor put over by an older one.
    #[test]
    fn a_wrong_key_and_an_unknown_restriction_stop_the_start_before_anything_is_touched() {
        let f = fixture([7; 32], Some([7; 32]));
        let (backup, _) = backed_up(&f);
        let start = || {
            crate::assemble(
                Config::load(&f.path).unwrap(),
                "127.0.0.1:4000".parse().unwrap(),
            )
            .map(drop)
            .map_err(|error| error.to_string())
        };
        start().unwrap();
        let everything = || {
            let store = opened(&f);
            let tx = store.begin_read().unwrap();
            tx.keys("session-state").unwrap().len()
        };
        let before = everything();
        fs::write(&f.config.state_key_file, [8; 32]).unwrap();
        assert!(start().unwrap_err().contains("not the key of this state"));
        assert!(crate::check_restrictions(&f.config).is_err());
        assert_eq!(everything(), before);
        fs::write(&f.config.state_key_file, [7; 32]).unwrap();
        start().unwrap();
        crate::check_restrictions(&f.config).unwrap();
        let store = opened(&f);
        let mut tx = store.begin().unwrap();
        reach_state::guard::mark(&mut tx, "of-a-later-release").unwrap();
        tx.commit().unwrap();
        drop(store);
        assert!(start().unwrap_err().contains("of-a-later-release"));
        assert!(crate::check_restrictions(&f.config).is_err());
        assert!(restore_state(&f.config, &backup).is_err());
        assert!(start().is_err(), "the restriction is still there");
    }

    #[test]
    fn what_was_ended_after_the_backup_stays_ended() {
        let f = fixture([7; 32], Some([7; 32]));
        let (backup, [closed, open]) = backed_up(&f);
        let store = opened(&f);
        let grants = GrantStore::new(store.clone(), "oauth".to_owned());
        let before = grants.load().unwrap().unwrap();
        assert!(!before.grants.is_empty() && !before.refresh.is_empty());
        // The connection is ended, one work session is closed, the member signs out of the site and is removed, and a
        // site is registered that the backup does not know.
        grants
            .change(|now| {
                now.grants.clear();
                now.refresh.clear();
                Ok(())
            })
            .unwrap();
        let works = WorkRegistry::new(store.clone(), 4, None).unwrap();
        works.close("alice", "p", &closed).unwrap();
        let saved = format!("{MEMBER}/synthetic-site.enc");
        let registry = format!("{MEMBER}.json");
        let team = json!({"teams":{"t":{"name":"T","created":1,"revision":1,"disabled":[]}},
            "memberships":[{"member":"alice","team":"t","epoch":1,"since":1,
            "role":"member","removed":["admin",2],"owner":"alice","inherited":true}],
            "invites":{},"dynamic":{},"audit":[]});
        let mut tx = store.begin().unwrap();
        tx.delete("session-state", &saved).unwrap();
        tx.put("team", "directory.json", serde_json::to_vec(&team).unwrap())
            .unwrap();
        tx.put("desktop-attempts", "ledger", b"locked".to_vec())
            .unwrap();
        tx.delete("registered-sites", &registry).unwrap();
        tx.commit().unwrap();

        restore_state(&f.config, &backup).unwrap();

        let now = grants.load().unwrap().unwrap();
        assert!(now.grants.is_empty() && now.refresh.is_empty());
        let works = WorkRegistry::new(store.clone(), 4, None).unwrap();
        assert!(!works.is_open("alice", &closed).unwrap());
        assert!(works.is_open("alice", &open).unwrap());
        let tx = store.begin_read().unwrap();
        assert!(tx.get("session-state", &saved).unwrap().is_none());
        assert!(tx.get("session-state", "state.key").unwrap().is_some());
        assert_eq!(
            tx.get("team", "directory.json").unwrap(),
            Some(&serde_json::to_vec(&team).unwrap()[..])
        );
        assert_eq!(
            tx.get("desktop-attempts", "ledger").unwrap(),
            Some(&b"locked"[..])
        );
        assert!(tx.get("registered-sites", &registry).unwrap().is_none());
    }

    #[test]
    fn a_backup_in_an_older_form_keeps_that_form_and_its_closed_work_sessions_closed() {
        let f = fixture([7; 32], Some([7; 32]));
        let root = f.root.path();
        migrate_state(&f.config, &f.legacy, &root.join("empty")).unwrap();
        let store = opened(&f);
        let works = WorkRegistry::new(store.clone(), 4, None).unwrap();
        let [closed, open] = ["one", "two"].map(|l| works.open("alice", "p", l).unwrap().id);
        let mut tx = store.begin().unwrap();
        let mut book: serde_json::Value =
            serde_json::from_slice(tx.get("reach-lease", "works.json").unwrap().unwrap()).unwrap();
        book.as_object_mut().unwrap().remove("work_format");
        tx.put(
            "reach-lease",
            "works.json",
            serde_json::to_vec(&book).unwrap(),
        )
        .unwrap();
        tx.commit().unwrap();
        let backup = root.join("backup");
        backup_state(&f.config, &backup).unwrap();
        upgrade_works(&store).unwrap();
        works.close("alice", "p", &closed).unwrap();
        restore_state(&f.config, &backup).unwrap();
        let tx = store.begin_read().unwrap();
        let book: serde_json::Value =
            serde_json::from_slice(tx.get("reach-lease", "works.json").unwrap().unwrap()).unwrap();
        assert!(book.get("work_format").is_none_or(|v| v.is_null()));
        assert_eq!(book["works"][&closed]["state"], "closed");
        assert_eq!(book["works"][&open]["state"], "open");
    }

    #[test]
    fn legacy_state_is_adopted_when_the_configured_key_is_the_session_key() {
        let fixture = fixture([7; 32], Some([7; 32]));
        let backup = fixture.root.path().join("backup");
        let report = migrate_state(&fixture.config, &fixture.legacy, &backup).unwrap();
        assert_eq!((report.copied, report.identical), (5, 0));
        let metadata = fixture.root.path().join("state/metadata");
        assert_eq!(
            fs::read(metadata.join("oauth/oauth-grants.enc")).unwrap(),
            GRANTS
        );
        assert_eq!(
            fs::read(metadata.join(format!("session-state/{MEMBER}/synthetic-site.enc"))).unwrap(),
            SAVED
        );
        assert_eq!(
            fs::read(metadata.join("session-state/state.key")).unwrap(),
            vec![7; 32]
        );
        // The same command again changes nothing, and does not need a new backup.
        let again = migrate_state(&fixture.config, &fixture.legacy, &backup).unwrap();
        assert_eq!((again.copied, again.identical, again.backup), (0, 5, None));
        // The Core assembles on the adopted state and restores the OAuth grants from it. Its start sweeps saved
        // sign-ins nobody can use any more: this one belongs to a member who is not on the roster.
        if let Err(error) = crate::assemble(
            Config::load(&fixture.path).unwrap(),
            "127.0.0.1:4000".parse().unwrap(),
        ) {
            panic!("assemble refused the adopted state: {error}");
        }
        assert!(!metadata
            .join(format!("session-state/{MEMBER}/synthetic-site.enc"))
            .exists());
        assert_eq!(
            fs::read(metadata.join("session-state/state.key")).unwrap(),
            vec![7; 32]
        );
        assert_eq!(
            fs::read(metadata.join("oauth/oauth-grants.enc")).unwrap(),
            GRANTS
        );
    }

    #[test]
    fn nothing_is_written_when_saved_sign_ins_would_become_unreadable() {
        let backup = |fixture: &Fixture| fixture.root.path().join("backup");
        // The Core's key is not the one the sign-ins were sealed with.
        let other = fixture([8; 32], Some([7; 32]));
        assert!(migrate_state(&other.config, &other.legacy, &backup(&other)).is_err());
        assert!(!adopted(&other) && !backup(&other).exists());
        // Sealed sign-ins whose key is gone.
        let keyless = fixture([7; 32], None);
        assert!(migrate_state(&keyless.config, &keyless.legacy, &backup(&keyless)).is_err());
        assert!(!adopted(&keyless) && !backup(&keyless).exists());
    }

    #[test]
    fn a_running_core_blocks_the_migration() {
        let fixture = fixture([7; 32], Some([7; 32]));
        private_dir(&fixture.config.state_dir).unwrap();
        let running = lock_state(&fixture.config.state_dir).unwrap();
        let backup = fixture.root.path().join("backup");
        assert!(migrate_state(&fixture.config, &fixture.legacy, &backup).is_err());
        assert!(!adopted(&fixture) && !backup.exists());
        drop(running);
        assert!(migrate_state(&fixture.config, &fixture.legacy, &backup).is_ok());
    }

    #[test]
    fn a_backup_puts_the_previous_state_back_and_a_running_core_blocks_it() {
        let fixture = fixture([7; 32], Some([7; 32]));
        let backup = fixture.root.path().join("backup");
        migrate_state(&fixture.config, &fixture.legacy, &backup).unwrap();
        let metadata = fixture.root.path().join("state/metadata");
        let grants = metadata.join("oauth/oauth-grants.enc");
        // A second backup of the adopted state, then the live state drifts away from it.
        let adopted = fixture.root.path().join("adopted");
        StateStore::open(&metadata)
            .unwrap()
            .snapshot_backup(&adopted)
            .unwrap();
        fs::write(&grants, b"changed after the switch").unwrap();
        // A running Core is not changed under its feet.
        private_dir(&fixture.config.state_dir).unwrap();
        let running = lock_state(&fixture.config.state_dir).unwrap();
        assert!(restore_state(&fixture.config, &adopted).is_err());
        assert_eq!(fs::read(&grants).unwrap(), b"changed after the switch");
        drop(running);
        // Which connections were ended since cannot be told: none comes back, and the restore is not refused for it.
        restore_state(&fixture.config, &adopted).unwrap();
        assert!(!grants.exists());
        fs::write(&grants, GRANTS).unwrap();
        restore_state(&fixture.config, &adopted).unwrap();
        assert_eq!(fs::read(&grants).unwrap(), GRANTS);
        // A backup that does not exist is refused and changes nothing.
        let missing = fixture.root.path().join("missing");
        assert!(restore_state(&fixture.config, &missing).is_err());
        assert_eq!(fs::read(&grants).unwrap(), GRANTS);
    }

    #[test]
    fn initialized_native_startup_and_maintenance_require_existing_authenticated_history() {
        let mut fixture = fixture([7; 32], Some([7; 32]));
        let mut configured: serde_json::Value =
            serde_json::from_slice(&fs::read(&fixture.path).unwrap()).unwrap();
        configured["state_startup"] = json!("existing_native");
        fs::write(&fixture.path, serde_json::to_vec(&configured).unwrap()).unwrap();
        fixture.config = Config::load(&fixture.path).unwrap();
        assert!(fixture.config.state_startup == StateStartup::ExistingNative);
        let state = &fixture.config.state_dir;
        let metadata = state.join("metadata");
        let backup = fixture.root.path().join("backup");
        let start = || {
            let config = Config::load(&fixture.path).unwrap();
            crate::assemble(config, "127.0.0.1:4000".parse().unwrap())
        };
        assert!(start().is_err());
        assert!(!state.exists());
        assert!(migrate_state(&fixture.config, &fixture.legacy, &backup).is_err());
        assert!(!state.exists());
        assert!(crate::check_config(&fixture.config).is_err());
        private_dir(state).unwrap();
        assert!(start().is_err());
        assert!(!metadata.exists());
        assert!(!state.join("artifacts").exists());
        private_dir(&metadata).unwrap();
        let store = StateStore::open_existing(&metadata).unwrap();
        assert!(start().is_err());
        assert!(!state.join("artifacts").exists());
        assert!(backup_state(&fixture.config, &backup).is_err());
        assert!(!backup.exists());
        let key = NativeIntentKey::from_state_key(&[7; 32]);
        key.provision_new(&store).unwrap();
        let request = uuid::Uuid::new_v4();
        let owner = ("fixture-member", "fixture-site");
        let input = json!({"name":"restart fixture"});
        let expected = key
            .bind_workflow(&store, request, owner, &input, |_| Ok(()))
            .unwrap();
        let ledger = metadata.join("native-intents/ledger.json");
        let before = fs::read(&ledger).unwrap();
        let app = start().unwrap();
        assert!(lock_state(state).is_err());
        assert!(backup_state(&fixture.config, &backup).is_err());
        assert!(start().is_err());
        drop(app);
        backup_state(&fixture.config, &backup).unwrap();
        let app = start().unwrap();
        drop(app);
        assert_eq!(
            key.bind_workflow(&store, request, owner, &input, |_| Ok(()))
                .unwrap(),
            expected
        );
        assert_eq!(fs::read(&ledger).unwrap(), before);
        let hidden = state.join("hidden-native");
        fs::rename(metadata.join("native-intents"), &hidden).unwrap();
        assert!(start().is_err());
        let empty = fixture.root.path().join("empty");
        store.snapshot_backup(&empty).unwrap();
        assert!(backup_state(&fixture.config, &fixture.root.path().join("denied")).is_err());
        assert!(restore_state(&fixture.config, &empty).is_err());
        assert!(!metadata.join("native-intents").exists());
        fs::rename(&hidden, metadata.join("native-intents")).unwrap();
        fs::write(&fixture.config.state_key_file, [8; 32]).unwrap();
        assert!(start().is_err());
        assert_eq!(fs::read(&ledger).unwrap(), before);
        fs::write(&fixture.config.state_key_file, [7; 32]).unwrap();
        assert!(start().is_ok());
        // Legacy config remains compatible, but direct migration is denied
        // even if the source's bytes would be identical.
        let mut legacy_config = Config::load(&fixture.path).unwrap();
        legacy_config.state_startup = StateStartup::Legacy;
        assert!(migrate_state(
            &legacy_config,
            &fixture.legacy,
            &fixture.root.path().join("legacy-denied")
        )
        .is_err());
        assert!(!fixture.root.path().join("legacy-denied").exists());
    }

    #[test]
    fn unsupported_continuity_format_fences_both_core_startup_modes_before_artifact_creation() {
        let fixture = fixture([7; 32], Some([7; 32]));
        let state = &fixture.config.state_dir;
        let metadata = state.join("metadata");
        let initial = fixture.root.path().join("initial");
        migrate_state(&fixture.config, &fixture.legacy, &initial).unwrap();
        let store = StateStore::open_existing(&metadata).unwrap();
        let key = NativeIntentKey::from_state_key(&[7; 32]);
        key.provision_new(&store).unwrap();
        let ledger = metadata.join("native-intents/ledger.json");
        let before = fs::read(&ledger).unwrap();
        let backup = fixture.root.path().join("valid");
        backup_state(&fixture.config, &backup).unwrap();
        private_dir(&metadata.join("continuity-candidate")).unwrap();
        assert!(!state.join("artifacts").exists());
        assert!(!state.join("evidence").exists());
        for mode in [StateStartup::Legacy, StateStartup::ExistingNative] {
            let mut config = Config::load(&fixture.path).unwrap();
            config.state_startup = mode;
            assert!(crate::check_native_history(&config).is_err());
            assert!(backup_state(&config, &fixture.root.path().join("denied")).is_err());
            assert!(restore_state(&config, &backup).is_err());
            assert!(crate::assemble(config, "127.0.0.1:4000".parse().unwrap()).is_err());
            assert!(!state.join("artifacts").exists());
            assert!(!state.join("evidence").exists());
            assert!(!fixture.root.path().join("denied").exists());
            assert_eq!(fs::read(&ledger).unwrap(), before);
        }
        assert!(metadata.join("continuity-candidate").is_dir());
        assert!(lock_state(state).is_ok());
    }

    #[test]
    fn native_history_is_provisioned_once_after_a_backup_and_never_over_evidence() {
        let fixture = fixture([7; 32], Some([7; 32]));
        let state = &fixture.config.state_dir;
        let metadata = state.join("metadata");
        let at = |name: &str| fixture.root.path().join(name);
        // No state at all is not first use of an existing Core.
        assert!(provision_native_history(&fixture.config, &at("none")).is_err());
        assert!(!at("none").exists());
        migrate_state(&fixture.config, &fixture.legacy, &at("initial")).unwrap();
        let namespace = metadata.join("native-intents");
        let grants = metadata.join("oauth");
        assert!(crate::check_native_history(&fixture.config).is_err());

        // A running Core, a declared history and an entry of any kind are all refused without a change.
        let running = lock_state(state).unwrap();
        assert!(provision_native_history(&fixture.config, &at("running")).is_err());
        drop(running);
        let mut declared = Config::load(&fixture.path).unwrap();
        declared.state_startup = StateStartup::ExistingNative;
        assert!(provision_native_history(&declared, &at("declared")).is_err());
        private_dir(&namespace).unwrap();
        assert!(provision_native_history(&fixture.config, &at("damaged")).is_err());
        assert_eq!(fs::read_dir(&namespace).unwrap().count(), 0);
        fs::remove_dir(&namespace).unwrap();
        for name in ["running", "declared", "damaged"] {
            assert!(!at(name).exists(), "{name}");
        }
        assert!(!namespace.exists());

        provision_native_history(&fixture.config, &at("first")).unwrap();
        crate::check_native_history(&fixture.config).unwrap();
        assert!(!at("first").join("native-intents").exists());
        assert!(grants.exists());
        let ledger = fs::read(namespace.join("ledger.json")).unwrap();
        assert!(provision_native_history(&fixture.config, &at("second")).is_err());
        assert!(!at("second").exists());
        assert_eq!(fs::read(namespace.join("ledger.json")).unwrap(), ledger);
        assert!(lock_state(state).is_ok());
    }

    #[test]
    fn maintenance_never_provisions_missing_state() {
        let fixture = fixture([7; 32], Some([7; 32]));
        let state = &fixture.config.state_dir;
        let absent_backup = fixture.root.path().join("absent-backup");
        assert!(backup_state(&fixture.config, &absent_backup).is_err());
        assert!(!state.exists());
        assert!(!absent_backup.exists());
        // First-use adoption remains explicit; ordinary maintenance is not
        // an implicit substitute for provisioning or lost-state recovery.
        migrate_state(
            &fixture.config,
            &fixture.legacy,
            &fixture.root.path().join("initial"),
        )
        .unwrap();
        let metadata = state.join("metadata");
        let backup = fixture.root.path().join("valid");
        backup_state(&fixture.config, &backup).unwrap();
        let displaced = state.join("displaced");
        fs::rename(&metadata, &displaced).unwrap();
        assert!(backup_state(&fixture.config, &absent_backup).is_err());
        assert!(restore_state(&fixture.config, &backup).is_err());
        assert!(!metadata.exists());
        assert!(!absent_backup.exists());
        assert!(displaced.join("oauth/oauth-grants.enc").exists());
        fs::rename(&displaced, &metadata).unwrap();
        backup_state(&fixture.config, &absent_backup).unwrap();
    }

    #[test]
    fn maintenance_authenticates_native_history_before_backup_or_restore() {
        let fixture = fixture([7; 32], Some([7; 32]));
        migrate_state(
            &fixture.config,
            &fixture.legacy,
            &fixture.root.path().join("initial"),
        )
        .unwrap();
        let metadata = fixture.config.state_dir.join("metadata");
        let store = StateStore::open(&metadata).unwrap();
        let key = reach_state::native_intent::NativeIntentKey::from_state_key(&[7; 32]);
        key.provision_new(&store).unwrap();
        let request = uuid::Uuid::new_v4();
        let owner = ("fixture-member", "fixture-site");
        let input = json!({"name":"maintenance fixture"});
        let record = key
            .bind_workflow(&store, request, owner, &input, |_| Ok(()))
            .unwrap();
        let backup = fixture.root.path().join("valid");
        backup_state(&fixture.config, &backup).unwrap();
        let before = fs::read(metadata.join("native-intents/ledger.json")).unwrap();
        let grants = metadata.join("oauth/oauth-grants.enc");
        // A wrong key must not certify a backup or publish even an otherwise
        // byte-identical native namespace during restore.
        fs::write(&fixture.config.state_key_file, [8; 32]).unwrap();
        let rejected = fixture.root.path().join("rejected");
        assert!(backup_state(&fixture.config, &rejected).is_err());
        assert!(!rejected.exists());
        fs::write(&grants, b"damaged").unwrap();
        assert!(restore_state(&fixture.config, &backup).is_err());
        assert_eq!(fs::read(&grants).unwrap(), b"damaged");
        assert_eq!(
            fs::read(metadata.join("native-intents/ledger.json")).unwrap(),
            before
        );
        fs::write(&fixture.config.state_key_file, [7; 32]).unwrap();
        fs::write(&grants, GRANTS).unwrap();
        restore_state(&fixture.config, &backup).unwrap();
        assert_eq!(fs::read(&grants).unwrap(), GRANTS);
        assert_eq!(
            key.bind_workflow(&store, request, owner, &input, |_| Ok(()))
                .unwrap(),
            record
        );
        assert_eq!(
            fs::read(metadata.join("native-intents/ledger.json")).unwrap(),
            before
        );
        // A manifest-valid backup of byte-identical but unauthenticated
        // history is not recovery material. Raw lower-level fixture backup
        // is intentional here: production maintenance must reject it.
        let mac = metadata.join("native-intents/history-v1");
        let original_mac = fs::read(&mac).unwrap();
        let mut wrong_mac = original_mac.clone();
        wrong_mac[0] ^= 1;
        fs::write(&mac, &wrong_mac).unwrap();
        let invalid_backup = fixture.root.path().join("manifest-valid-invalid-history");
        store.snapshot_backup(&invalid_backup).unwrap();
        assert!(backup_state(&fixture.config, &rejected).is_err());
        assert!(!rejected.exists());
        fs::write(&grants, b"must remain unchanged").unwrap();
        assert!(restore_state(&fixture.config, &invalid_backup).is_err());
        assert_eq!(fs::read(&grants).unwrap(), b"must remain unchanged");
        assert_eq!(fs::read(&mac).unwrap(), wrong_mac);
        fs::write(&mac, &original_mac).unwrap();
        fs::write(&grants, GRANTS).unwrap();
        restore_state(&fixture.config, &backup).unwrap();
        // Corrupt but syntactically valid native bytes may not be certified.
        let mut tampered: serde_json::Value = serde_json::from_slice(&before).unwrap();
        tampered["unexpected"] = json!(true);
        fs::write(
            metadata.join("native-intents/ledger.json"),
            serde_json::to_vec(&tampered).unwrap(),
        )
        .unwrap();
        assert!(backup_state(&fixture.config, &rejected).is_err());
        assert!(!rejected.exists());
        assert!(restore_state(&fixture.config, &backup).is_err());
    }

    #[test]
    fn maintenance_rejects_an_empty_native_namespace() {
        let fixture = fixture([7; 32], Some([7; 32]));
        migrate_state(
            &fixture.config,
            &fixture.legacy,
            &fixture.root.path().join("initial"),
        )
        .unwrap();
        let metadata = fixture.config.state_dir.join("metadata");
        let ns = metadata.join("native-intents");
        private_dir(&ns).unwrap();
        let rejected = fixture.root.path().join("rejected");
        assert!(backup_state(&fixture.config, &rejected).is_err());
        assert!(!rejected.exists());
        assert!(ns.is_dir());
        assert!(fs::read_dir(ns).unwrap().next().is_none());
    }

    #[test]
    fn an_unreadable_grant_store_never_revives_backup_connections() {
        let fixture = fixture([7; 32], Some([7; 32]));
        migrate_state(
            &fixture.config,
            &fixture.legacy,
            &fixture.root.path().join("first"),
        )
        .unwrap();
        let grants = fixture
            .root
            .path()
            .join("state/metadata/oauth/oauth-grants.enc");
        let taken = fixture.root.path().join("before-upgrade");
        // A running Core is not copied while it changes, and nothing is left behind by the refusal.
        let running = lock_state(&fixture.config.state_dir).unwrap();
        assert!(backup_state(&fixture.config, &taken).is_err());
        assert!(!taken.exists());
        drop(running);
        backup_state(&fixture.config, &taken).unwrap();
        // The backup is never written over, and never lands inside the state it protects.
        assert!(backup_state(&fixture.config, &taken).is_err());
        let inside = fixture.config.state_dir.join("metadata/inside");
        assert!(backup_state(&fixture.config, &inside).is_err());
        assert!(!inside.exists());
        // The backup cannot tell which connections were revoked since.
        fs::write(&grants, b"damaged by the upgrade").unwrap();
        restore_state(&fixture.config, &taken).unwrap();
        assert!(!grants.exists());
    }
}
