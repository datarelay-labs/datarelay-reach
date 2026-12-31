//! What the vault keeps on disk survives what a Core goes through: a restart, a reboot (a start after nothing was told to
//! the files), an upgrade, a save that was cut short, damage to what was kept, a full disk, and many members at once. The
//! cipher is the real one; the "restart" is a new vault over the same directory with the same state key.
use super::*;
use crate::tools::{ArtifactAnswer, ArtifactOp};
use reach_artifact::{Capture, RdpEvidence, ReadOptions, ReadOutcome};
use std::{
    os::unix::fs::{DirBuilderExt, FileExt},
    thread,
};

const KEY: [u8; 32] = [7; 32];
const MIB: usize = 1024 * 1024;

fn durable(root: &Path) -> Durable {
    Durable::new(root.to_path_buf(), &KEY)
}

fn vault_over(root: &Path) -> (Arc<EvidenceVault>, Arc<SharedUsage>) {
    let usage = Arc::new(SharedUsage::default());
    (
        EvidenceVault::new(usage.clone(), Some(durable(root))),
        usage,
    )
}

fn session(dir: &Path, usage: &Arc<SharedUsage>, member: &str) -> ArtifactStore<VaultEnv> {
    let spool = dir.join(format!("session-{member}"));
    fs::create_dir_all(&spool).unwrap();
    ArtifactStore::new(
        VaultEnv,
        StoreConfig {
            origin: "rdp:desk".to_owned(),
            evict_delivered: true,
            spool: Some(Spool::new(spool, usage.clone())),
            limits: Default::default(),
            shared: usage.clone(),
        },
    )
    .with_owner(member)
}

fn png(size: usize, mark: u8) -> Vec<u8> {
    let mut out: Vec<u8> = (0..size.max(40))
        .map(|n| ((n * 31 + mark as usize) % 251) as u8)
        .collect();
    out[..8].copy_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    out[8..12].copy_from_slice(&13u32.to_be_bytes());
    out[12..16].copy_from_slice(b"IHDR");
    out[16..20].copy_from_slice(&800u32.to_be_bytes());
    out[20..24].copy_from_slice(&600u32.to_be_bytes());
    out
}

/// A picture of a page, held in memory by the session.
fn page(live: &mut ArtifactStore<VaultEnv>, mark: u8) -> (String, Vec<u8>) {
    let bytes = png(20_000, mark);
    let reply = live.store_captures(
        &[Capture {
            bytes: bytes.clone(),
            expected: Some((800, 600)),
            tile: None,
        }],
        "page",
        None,
        None,
        None,
    );
    assert_eq!(reply.status, "OK");
    (
        reply.data.unwrap()["id"].as_str().unwrap().to_owned(),
        bytes,
    )
}

/// A frame of a desktop, a file in the session's spool when it is over what fits in memory.
fn frame(live: &mut ArtifactStore<VaultEnv>, size: usize, mark: u8) -> (String, Vec<u8>) {
    let bytes = png(size, mark);
    let reply = live.store_rdp_evidence(
        &bytes,
        "rdp",
        &RdpEvidence {
            width: 3840,
            height: 2160,
            sha256: format!("{:x}", Sha256::digest(&bytes)),
            captured_at: "2026-12-16T01:02:03.004Z".to_owned(),
            region: None,
            desktop_width: 3840,
            desktop_height: 2160,
        },
    );
    assert_eq!(reply.status, "OK");
    (
        reply.data.unwrap()["id"].as_str().unwrap().to_owned(),
        bytes,
    )
}

fn read_all(vault: &EvidenceVault, member: &str, id: &str, size: usize) -> Vec<u8> {
    let store = vault.store(member);
    let mut store = store.lock().unwrap();
    let mut out = Vec::new();
    while out.len() < size {
        let options = ReadOptions {
            offset: Some(out.len() as i64),
            ..Default::default()
        };
        match store.read(id, &options) {
            ReadOutcome::Data { bytes, .. } => out.extend_from_slice(&bytes),
            other => panic!("unexpected read {other:?}"),
        }
    }
    out
}

fn files_under(path: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(path).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files_under(&path));
        } else {
            found.push(path);
        }
    }
    found
}

fn plain_on_disk(root: &Path, bytes: &[u8]) -> bool {
    let needle = &bytes[100..164];
    files_under(root).iter().any(|path| {
        fs::read(path).is_ok_and(|content| content.windows(64).any(|window| window == needle))
    })
}

/// A kept picture, and the frames of a Full HD, a QHD and a UHD desktop (the last one over 14 MiB).
fn keep_all(
    vault: &EvidenceVault,
    live: &mut ArtifactStore<VaultEnv>,
    member: &str,
) -> Vec<(String, Vec<u8>)> {
    let kept = vec![
        page(live, 1),
        frame(live, 9 * MIB, 2),
        frame(live, 12 * MIB, 3),
        frame(live, 14 * MIB + 400_000, 4),
    ];
    for (id, _) in &kept {
        let reply = vault.keep(live, member, "site-a", id);
        assert_eq!(reply.status, "OK", "{id}");
        assert_eq!(reply.data.unwrap()["preserved"], "member");
    }
    kept
}

fn record_of(root: &Path, id: &str) -> PathBuf {
    files_under(root)
        .into_iter()
        .find(|path| {
            path.file_name().is_some_and(|name| name == RECORD)
                && path.parent().and_then(|parent| parent.file_name()) == Some(id.as_ref())
        })
        .unwrap()
}

fn blob_of(root: &Path, id: &str) -> PathBuf {
    files_under(root)
        .into_iter()
        .find(|path| {
            path.file_name().is_some_and(|name| name != RECORD)
                && path.parent().and_then(|parent| parent.file_name()) == Some(id.as_ref())
        })
        .unwrap()
}

#[test]
fn what_a_member_kept_is_there_after_a_restart_in_every_size_and_never_plain_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("evidence");
    let (first, usage) = vault_over(&root);
    let mut live = session(dir.path(), &usage, "alice");
    let kept = keep_all(&first, &mut live, "alice");
    // The session ends and then the process, with nothing said to the files.
    live.close();
    assert!(!files_under(dir.path())
        .iter()
        .any(|path| path.starts_with(dir.path().join("session-alice"))));
    drop(first);
    for (_, bytes) in &kept {
        assert!(!plain_on_disk(&root, bytes), "plain bytes reached the disk");
    }
    // Every artifact is a sealed file and a sealed record, nothing else.
    assert_eq!(files_under(&root).len(), 2 * kept.len());

    let (second, usage) = vault_over(&root);
    assert_eq!(
        second.restore(),
        Restored {
            kept: 4,
            discarded: 0,
            unread: 0
        }
    );
    for (id, bytes) in &kept {
        assert_eq!(&read_all(&second, "alice", id, bytes.len()), bytes);
    }
    assert_eq!(second.items("alice", "site-a").len(), 4);
    assert_eq!(second.items("alice", "site-b").len(), 0);
    assert!(second.items("bob", "").is_empty());
    assert_eq!(
        usage.owner_bytes("alice"),
        kept.iter()
            .map(|(_, bytes)| bytes.len() as u64)
            .sum::<u64>()
    );
    // And once more, after the periodic cleanup has been over a member who holds only files on disk.
    second.tick();
    assert_eq!(second.items("alice", "").len(), 4);
    let (id, bytes) = kept.last().unwrap();
    assert_eq!(&read_all(&second, "alice", id, bytes.len()), bytes);
}

#[test]
fn a_restart_with_another_key_takes_nothing_back_and_leaves_nothing_behind() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("evidence");
    let (first, usage) = vault_over(&root);
    let mut live = session(dir.path(), &usage, "alice");
    keep_all(&first, &mut live, "alice");
    drop(first);
    let other = EvidenceVault::new(
        Arc::new(SharedUsage::default()),
        Some(Durable::new(root.clone(), &[8; 32])),
    );
    assert_eq!(
        other.restore(),
        Restored {
            kept: 0,
            discarded: 4,
            unread: 0
        }
    );
    assert!(files_under(&root).is_empty());
    assert!(other.items("alice", "").is_empty());
}

#[test]
fn what_a_save_that_did_not_end_left_is_removed_and_what_was_kept_before_it_is_not() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("evidence");
    let (first, usage) = vault_over(&root);
    let mut live = session(dir.path(), &usage, "alice");
    let (id, bytes) = frame(&mut live, 9 * MIB, 5);
    assert_eq!(first.keep(&mut live, "alice", "site-a", &id).status, "OK");
    drop(first);
    let member = root.join(member_dir("alice"));
    // The process ended while the file was written: only its `.part`.
    let cut = member.join(Uuid::new_v4().to_string());
    fs::create_dir(&cut).unwrap();
    fs::write(cut.join("frame.png.part"), b"half of it").unwrap();
    // It ended after the file and before the record: a whole sealed file nobody committed.
    let uncommitted = member.join(Uuid::new_v4().to_string());
    fs::create_dir(&uncommitted).unwrap();
    fs::copy(blob_of(&root, &id), uncommitted.join("frame.png")).unwrap();
    // And something that is no artifact.
    fs::write(member.join("stray"), b"x").unwrap();

    let (second, _) = vault_over(&root);
    assert_eq!(
        second.restore(),
        Restored {
            kept: 1,
            discarded: 3,
            unread: 0
        }
    );
    assert!(!cut.exists() && !uncommitted.exists() && !member.join("stray").exists());
    assert_eq!(files_under(&root).len(), 2);
    assert_eq!(read_all(&second, "alice", &id, bytes.len()), bytes);
}

#[test]
fn damaged_files_are_never_served_and_never_hide_the_sound_ones() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("evidence");
    let (first, usage) = vault_over(&root);
    let mut live = session(dir.path(), &usage, "alice");
    let kept = keep_all(&first, &mut live, "alice");
    drop(first);
    // A byte of the sealed file changed in the middle; another file cut short; a record that changed; one left alone.
    let flipped = blob_of(&root, &kept[3].0);
    let middle = fs::metadata(&flipped).unwrap().len() / 2;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&flipped)
        .unwrap();
    let mut byte = [0u8];
    file.read_exact_at(&mut byte, middle).unwrap();
    file.write_all_at(&[byte[0] ^ 1], middle).unwrap();
    let cut = blob_of(&root, &kept[2].0);
    let length = fs::metadata(&cut).unwrap().len();
    fs::OpenOptions::new()
        .write(true)
        .open(&cut)
        .unwrap()
        .set_len(length - 1)
        .unwrap();
    let record = record_of(&root, &kept[1].0);
    let mut sealed = fs::read(&record).unwrap();
    let last = sealed.len() - 1;
    sealed[last] ^= 1;
    fs::write(&record, sealed).unwrap();

    let (second, usage) = vault_over(&root);
    assert_eq!(
        second.restore(),
        Restored {
            kept: 1,
            discarded: 3,
            unread: 0
        }
    );
    let (id, bytes) = &kept[0];
    assert_eq!(&read_all(&second, "alice", id, bytes.len()), bytes);
    assert_eq!(second.items("alice", "").len(), 1);
    for (gone, _) in &kept[1..] {
        let store = second.store("alice");
        let outcome = store.lock().unwrap().read(gone, &ReadOptions::default());
        assert!(matches!(outcome, ReadOutcome::Status(_)), "{gone}");
    }
    assert_eq!(usage.owner_bytes("alice"), bytes.len() as u64);
    assert_eq!(files_under(&root).len(), 2);
}

#[test]
fn another_member_reaches_nothing_and_a_directory_moved_to_another_member_is_not_theirs() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("evidence");
    let (first, usage) = vault_over(&root);
    let mut live = session(dir.path(), &usage, "alice");
    let (id, bytes) = frame(&mut live, 9 * MIB, 6);
    assert_eq!(first.keep(&mut live, "alice", "site-a", &id).status, "OK");
    let outcome = first
        .store("bob")
        .lock()
        .unwrap()
        .read(&id, &ReadOptions::default());
    assert!(matches!(outcome, ReadOutcome::Status(_)));
    assert!(first.items("bob", "").is_empty());
    drop(first);

    // Someone puts Alice's artifact in Bob's directory, with every byte of it as it was.
    let bobs = root.join(member_dir("bob"));
    fs::create_dir_all(&bobs).unwrap();
    let from = root.join(member_dir("alice")).join(&id);
    let to = bobs.join(&id);
    fs::create_dir(&to).unwrap();
    for file in fs::read_dir(&from).unwrap().flatten() {
        fs::copy(file.path(), to.join(file.file_name())).unwrap();
    }
    let (second, _) = vault_over(&root);
    assert_eq!(
        second.restore(),
        Restored {
            kept: 1,
            discarded: 1,
            unread: 0
        }
    );
    assert!(second.items("bob", "").is_empty());
    assert!(!to.exists());
    assert_eq!(read_all(&second, "alice", &id, bytes.len()), bytes);
}

#[test]
fn a_full_disk_refuses_what_does_not_fit_and_loses_nothing_of_the_session_or_of_what_was_kept() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("evidence");
    let usage = Arc::new(SharedUsage::default());
    let vault = EvidenceVault::new(
        usage.clone(),
        Some(Durable::new(root.clone(), &KEY).with_cap(20 * MIB as u64)),
    );
    let mut live = session(dir.path(), &usage, "alice");
    let (first, first_bytes) = frame(&mut live, 14 * MIB, 1);
    let (second, second_bytes) = frame(&mut live, 9 * MIB, 2);
    assert_eq!(
        vault.keep(&mut live, "alice", "site-a", &first).status,
        "OK"
    );
    let refused = vault.keep(&mut live, "alice", "site-a", &second);
    assert_eq!(refused.status, "FILE_QUOTA");
    assert!(live.holds(&second), "the session's own copy stays");
    assert_eq!(files_under(&root).len(), 2);
    assert_eq!(
        read_all(&vault, "alice", &first, first_bytes.len()),
        first_bytes
    );
    // Another member's room is the same room.
    let mut other = session(dir.path(), &usage, "bob");
    let (third, _) = frame(&mut other, 9 * MIB, 3);
    assert_eq!(
        vault.keep(&mut other, "bob", "site-a", &third).status,
        "FILE_QUOTA"
    );
    // Room is made by what is given up, and then it fits.
    vault.forget("alice");
    assert!(files_under(&root).is_empty());
    assert_eq!(
        vault.keep(&mut live, "alice", "site-a", &second).status,
        "OK"
    );
    assert_eq!(
        read_all(&vault, "alice", &second, second_bytes.len()),
        second_bytes
    );
}

#[test]
fn a_record_that_cannot_be_written_means_nothing_was_kept() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("evidence");
    let (vault, usage) = vault_over(&root);
    let mut live = session(dir.path(), &usage, "alice");
    let (id, bytes) = frame(&mut live, 9 * MIB, 7);
    // Where the record is written, something else is.
    let item = root.join(member_dir("alice")).join(&id);
    fs::create_dir_all(item.parent().unwrap()).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&item).unwrap();
    fs::create_dir(item.join(format!("{RECORD}.part"))).unwrap();
    let reply = vault.keep(&mut live, "alice", "site-a", &id);
    assert_ne!(reply.status, "OK");
    assert!(live.holds(&id), "the session still holds it");
    assert_eq!(
        usage.owner_bytes("alice"),
        bytes.len() as u64,
        "only the session's"
    );
    assert!(files_under(&root).is_empty());
    assert!(vault.items("alice", "").is_empty());
}

#[test]
fn what_has_outlived_its_lifetime_is_not_taken_back_and_what_has_not_is() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("evidence");
    let (first, usage) = vault_over(&root);
    let mut live = session(dir.path(), &usage, "alice");
    let (id, bytes) = frame(&mut live, 9 * MIB, 8);
    assert_eq!(first.keep(&mut live, "alice", "site-a", &id).status, "OK");
    drop(first);
    let hour = 3_600_000;
    let at = now() as i64;
    let (late, _) = vault_over(&root);
    assert_eq!(
        late.restore_at(at + 25 * hour),
        Restored {
            kept: 0,
            discarded: 1,
            unread: 0
        }
    );
    assert!(files_under(&root).is_empty());

    // The same, a restart that comes in time.
    let (first, usage) = vault_over(&root);
    let mut live = session(dir.path(), &usage, "alice");
    let (id, bytes_again) = frame(&mut live, 9 * MIB, 8);
    assert_eq!(bytes_again, bytes);
    assert_eq!(first.keep(&mut live, "alice", "site-a", &id).status, "OK");
    drop(first);
    let (soon, _) = vault_over(&root);
    assert_eq!(
        soon.restore_at(now() as i64 + 23 * hour),
        Restored {
            kept: 1,
            discarded: 0,
            unread: 0
        }
    );
    assert_eq!(read_all(&soon, "alice", &id, bytes.len()), bytes);
}

#[test]
fn signing_out_is_the_deletion_and_nothing_comes_back_at_the_next_start() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("evidence");
    let (first, usage) = vault_over(&root);
    let mut live = session(dir.path(), &usage, "alice");
    let mut bobs = session(dir.path(), &usage, "bob");
    keep_all(&first, &mut live, "alice");
    let (bob_id, bob_bytes) = frame(&mut bobs, 9 * MIB, 9);
    assert_eq!(first.keep(&mut bobs, "bob", "site-a", &bob_id).status, "OK");
    first.forget("alice");
    assert!(!root.join(member_dir("alice")).exists());
    assert_eq!(usage.owner_bytes("alice"), 0);
    assert!(first.items("alice", "").is_empty());
    drop(first);
    let (second, _) = vault_over(&root);
    assert_eq!(
        second.restore(),
        Restored {
            kept: 1,
            discarded: 0,
            unread: 0
        }
    );
    assert_eq!(
        read_all(&second, "bob", &bob_id, bob_bytes.len()),
        bob_bytes
    );
}

#[test]
fn members_that_save_and_ask_at_the_same_time_each_get_their_own_and_all_of_it_survives_a_restart()
{
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("evidence");
    let (vault, usage) = vault_over(&root);
    let members = ["m0", "m1", "m2", "m3"];
    let kept: Vec<(String, String, Vec<u8>)> = thread::scope(|scope| {
        let workers: Vec<_> = members
            .iter()
            .enumerate()
            .map(|(n, member)| {
                let (vault, usage, dir) = (&vault, &usage, dir.path());
                scope.spawn(move || {
                    let mut live = session(dir, usage, member);
                    let mut mine = Vec::new();
                    for round in 0..3u8 {
                        let (id, bytes) = if round == 0 {
                            page(&mut live, n as u8 * 10 + round)
                        } else {
                            frame(&mut live, (9 + round as usize) * MIB, n as u8 * 10 + round)
                        };
                        assert_eq!(vault.keep(&mut live, member, "s", &id).status, "OK");
                        // Asking while the others save.
                        assert_eq!(vault.items(member, "s").len(), mine.len() + 1);
                        assert_eq!(read_all(vault, member, &id, bytes.len()), bytes);
                        mine.push((member.to_string(), id, bytes));
                    }
                    mine
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap())
            .collect()
    });
    assert_eq!(kept.len(), 12);
    drop(vault);
    let (second, _) = vault_over(&root);
    assert_eq!(
        second.restore(),
        Restored {
            kept: 12,
            discarded: 0,
            unread: 0
        }
    );
    for (member, id, bytes) in &kept {
        assert_eq!(&read_all(&second, member, id, bytes.len()), bytes);
    }
}

#[test]
fn a_vault_without_a_place_on_disk_keeps_a_picture_in_memory_and_no_file_and_has_nothing_to_restore(
) {
    let usage = Arc::new(SharedUsage::default());
    let vault = EvidenceVault::new(usage.clone(), None);
    let mut live = ArtifactStore::new(
        VaultEnv,
        StoreConfig {
            origin: "https://app.example".to_owned(),
            evict_delivered: true,
            spool: None,
            limits: Default::default(),
            shared: usage.clone(),
        },
    )
    .with_owner("alice");
    let (id, bytes) = page(&mut live, 1);
    assert_eq!(vault.keep(&mut live, "alice", "s", &id).status, "OK");
    assert_eq!(read_all(&vault, "alice", &id, bytes.len()), bytes);
    assert_eq!(vault.restore(), Restored::default());
    let answer = vault.serve::<VaultEnv>(None, "alice", "s", ArtifactOp::List);
    assert!(matches!(answer, Ok(Some(ArtifactAnswer::Reply(_)))));
}

/// What the artifact tools read from: the vault of the member, with no site open.
struct Vaulted(Arc<EvidenceVault>);

impl crate::tools::ArtifactSource for Vaulted {
    fn artifact_op<'a>(
        &'a self,
        member: &'a str,
        site: &'a str,
        operation: ArtifactOp,
    ) -> futures_util::future::BoxFuture<'a, Option<ArtifactAnswer>> {
        Box::pin(async move {
            self.0
                .serve::<VaultEnv>(None, member, site, operation)
                .ok()
                .flatten()
        })
    }
}

async fn tool(source: &Vaulted, name: &str, input: Value) -> Value {
    let Value::Object(input) = input else {
        panic!("an object");
    };
    match crate::artifacts::serve(source, "alice", Some("site-a".to_owned()), name, input).await {
        reach_gateway::mcp::BindingReply::Status(value)
        | reach_gateway::mcp::BindingReply::Result(value) => value,
    }
}

#[tokio::test]
async fn the_artifact_tools_serve_what_was_kept_after_a_restart_a_picture_whole_and_a_frame_by_range(
) {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("evidence");
    let (first, usage) = vault_over(&root);
    let mut live = session(dir.path(), &usage, "alice");
    let (picture, picture_bytes) = page(&mut live, 3);
    let (big, big_bytes) = frame(&mut live, 9 * MIB, 4);
    for id in [&picture, &big] {
        assert_eq!(first.keep(&mut live, "alice", "site-a", id).status, "OK");
    }
    drop(first);
    let (second, _) = vault_over(&root);
    assert_eq!(
        second.restore(),
        Restored {
            kept: 2,
            discarded: 0,
            unread: 0
        }
    );
    let source = Vaulted(second);

    // The picture, whole, and a range of it as a caller may ask.
    for arguments in [
        json!({"id": picture}),
        json!({"id": picture, "offset": 0, "limit": 1024}),
    ] {
        let result = tool(&source, "artifact_fetch", arguments).await;
        assert_eq!(result["isError"], false, "{result}");
        let info = &result["structuredContent"];
        assert_eq!(
            info["sha256"],
            format!("{:x}", Sha256::digest(&picture_bytes))
        );
        assert_eq!(info["total_bytes"], picture_bytes.len());
        let blob = STANDARD
            .decode(result["content"][0]["resource"]["blob"].as_str().unwrap())
            .unwrap();
        assert_eq!(blob, picture_bytes[..blob.len()]);
    }
    // The frame, by range, to its end.
    let mut joined = Vec::new();
    while joined.len() < big_bytes.len() {
        let result = tool(
            &source,
            "artifact_fetch",
            json!({"id": big, "offset": joined.len()}),
        )
        .await;
        assert_eq!(result["isError"], false, "{result}");
        joined.extend(
            STANDARD
                .decode(result["content"][0]["resource"]["blob"].as_str().unwrap())
                .unwrap(),
        );
    }
    assert_eq!(joined, big_bytes);
    let listed = tool(&source, "artifact_list", json!({})).await;
    assert_eq!(listed["data"]["artifacts"].as_array().unwrap().len(), 2);
}

/// What keeping, reading and restoring cost, with the real cipher and the real disk: run with
/// `cargo test --release -p reach-core --lib bench_the_durable_vault -- --ignored --nocapture`.
#[test]
#[ignore]
fn bench_the_durable_vault() {
    use std::time::Instant;
    let ms = |started: Instant| started.elapsed().as_secs_f64() * 1000.0;
    // One member, one item of each size: keep, then read it all.
    for (label, size) in [("9 MiB frame", 9 * MIB), ("14.4 MB UHD frame", 14_400_000)] {
        let dir = tempfile::tempdir().unwrap();
        let (vault, usage) = vault_over(&dir.path().join("evidence"));
        let mut live = session(dir.path(), &usage, "m0");
        let (mut keep, mut read) = (Vec::new(), Vec::new());
        for round in 0..4u8 {
            let (id, bytes) = frame(&mut live, size, round);
            let started = Instant::now();
            assert_eq!(vault.keep(&mut live, "m0", "s", &id).status, "OK");
            keep.push(ms(started));
            let started = Instant::now();
            assert_eq!(read_all(&vault, "m0", &id, bytes.len()).len(), bytes.len());
            read.push(ms(started));
        }
        keep.sort_by(f64::total_cmp);
        read.sort_by(f64::total_cmp);
        println!(
            "{label}: keep median {:.1} ms, read median {:.1} ms (of 4)",
            keep[2], read[2]
        );
    }
    // Many members at once, three 9 MiB frames each, then all read at once, then a restart.
    for members in [1usize, 5, 10] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("evidence");
        let (vault, usage) = vault_over(&root);
        let started = Instant::now();
        let kept: Vec<(String, String, usize)> = thread::scope(|scope| {
            (0..members)
                .map(|n| {
                    let (vault, usage, dir) = (&vault, &usage, dir.path());
                    scope.spawn(move || {
                        let member = format!("m{n}");
                        let mut live = session(dir, usage, &member);
                        (0..3u8)
                            .map(|round| {
                                let (id, bytes) = frame(&mut live, 9 * MIB, n as u8 * 3 + round);
                                assert_eq!(vault.keep(&mut live, &member, "s", &id).status, "OK");
                                (member.clone(), id, bytes.len())
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .flat_map(|worker| worker.join().unwrap())
                .collect()
        });
        let keep_ms = ms(started);
        let started = Instant::now();
        thread::scope(|scope| {
            for (member, id, size) in &kept {
                let vault = &vault;
                scope.spawn(move || assert_eq!(read_all(vault, member, id, *size).len(), *size));
            }
        });
        let read_ms = ms(started);
        drop(vault);
        let total: usize = kept.iter().map(|(_, _, size)| size).sum();
        let (second, _) = vault_over(&root);
        let started = Instant::now();
        let restored = second.restore();
        let restore_ms = ms(started);
        assert_eq!(restored.kept, kept.len());
        println!(
            "{members} members x 3 x 9 MiB ({:.0} MiB): keep {:.0} ms, read all {:.0} ms, restore {:.0} ms ({:.0} MiB/s verified)",
            total as f64 / MIB as f64,
            keep_ms,
            read_ms,
            restore_ms,
            total as f64 / MIB as f64 / (restore_ms / 1000.0)
        );
    }
}

#[test]
fn portal_kept_scope_and_durable_delete() {
    use crate::runtime::portal::{access, Answer, Operation};
    use reach_gateway::member::console::portal::{Actor, Scope};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("evidence");
    let (vault, usage) = vault_over(&root);
    let mut live = session(dir.path(), &usage, "alice");
    let (id, bytes) = page(&mut live, 3);
    let a = Actor {
        member: "alice".into(),
        fingerprint: "synthetic".into(),
        cancelled: Default::default(),
    };
    let mut s = Scope {
        work: "work".into(),
        site: "site-a".into(),
        id,
        generation: 1,
        desktop: false,
    };
    assert!(matches!(
        access(&mut live, &vault, &a, &s, Operation::Retain),
        Ok(Answer::Done)
    ));
    assert!(access(&mut live, &vault, &a, &s, Operation::Read(0)).is_err());
    assert!(vault.peek("bob").is_none());
    s.work = "member".into();
    s.generation = 0;
    let store = vault.peek("alice").unwrap();
    let mut kept = store.lock().unwrap();
    let Ok(Answer::Files(rows)) = access(&mut kept, &vault, &a, &s, Operation::List) else {
        panic!("list unavailable")
    };
    assert!(rows.len() == 1 && rows[0].scope == s);
    s.site = "site-b".into();
    for op in [Operation::Read(0), Operation::Delete] {
        assert!(access(&mut kept, &vault, &a, &s, op).is_err())
    }
    s.site = "site-a".into();
    assert!(
        matches!(access(&mut kept,&vault,&a,&s,Operation::Read(0)),Ok(Answer::Chunk(c)) if c.bytes==bytes)
    );
    assert!(matches!(
        access(&mut kept, &vault, &a, &s, Operation::Delete),
        Ok(Answer::Done)
    ));
    assert!(access(&mut kept, &vault, &a, &s, Operation::Read(0)).is_err());
    drop(kept);
    drop(vault);
    assert_eq!(vault_over(&root).0.restore().kept, 0);
}

fn mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn what_cannot_be_read_at_a_start_is_left_where_it_is_and_served_once_it_can() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("evidence");
    let (first, usage) = vault_over(&root);
    let mut live = session(dir.path(), &usage, "alice");
    let (record_id, record_bytes) = page(&mut live, 1);
    let (blob_id, blob_bytes) = page(&mut live, 2);
    for id in [&record_id, &blob_id] {
        assert_eq!(first.keep(&mut live, "alice", "site-a", id).status, "OK");
    }
    drop(first);
    let closed = [record_of(&root, &record_id), blob_of(&root, &blob_id)];
    for path in &closed {
        mode(path, 0);
    }
    if fs::File::open(&closed[0]).is_ok() {
        return; // This account may read anything, so there is nothing to see here.
    }
    let (second, _) = vault_over(&root);
    assert_eq!(
        second.restore(),
        Restored {
            kept: 0,
            discarded: 0,
            unread: 2
        }
    );
    assert!(second.items("alice", "").is_empty());
    assert_eq!(files_under(&root).len(), 4, "nothing was thrown away");
    second.tick();
    assert_eq!(files_under(&root).len(), 4);
    for path in &closed {
        mode(path, 0o600);
    }
    *second.tried.lock().unwrap() = None;
    second.tick();
    assert_eq!(
        read_all(&second, "alice", &record_id, record_bytes.len()),
        record_bytes
    );
    assert_eq!(
        read_all(&second, "alice", &blob_id, blob_bytes.len()),
        blob_bytes
    );
}

#[test]
fn what_a_sign_out_could_not_delete_never_comes_back() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("evidence");
    let (first, usage) = vault_over(&root);
    let mut live = session(dir.path(), &usage, "alice");
    let (id, _) = page(&mut live, 1);
    let (next, next_bytes) = page(&mut live, 2);
    assert_eq!(first.keep(&mut live, "alice", "site-a", &id).status, "OK");
    let item = record_of(&root, &id).parent().unwrap().to_path_buf();
    mode(&item, 0o500);
    first.forget("alice");
    if !item.exists() {
        return; // This account may delete anything, so there is nothing to see here.
    }
    assert!(first.items("alice", "").is_empty());
    // Signed in again, nothing new is put beside what is to be deleted.
    let refused = first.keep(&mut live, "alice", "site-a", &next);
    assert_eq!(refused.status, "DOWNLOAD_FAILED");
    assert!(live.holds(&next));
    let (second, _) = vault_over(&root);
    assert_eq!(second.restore().kept, 0);
    assert!(second.items("alice", "").is_empty());
    mode(&item, 0o700);
    assert_eq!(
        second.keep(&mut live, "alice", "site-a", &next).status,
        "OK"
    );
    assert!(!item.exists());
    let (third, _) = vault_over(&root);
    assert_eq!(third.restore().kept, 1);
    assert_eq!(
        read_all(&third, "alice", &next, next_bytes.len()),
        next_bytes
    );
}

#[test]
fn a_download_makes_room_only_when_what_it_makes_room_for_is_safe() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("evidence");
    let usage = Arc::new(SharedUsage::default());
    let vault = EvidenceVault::new(
        usage.clone(),
        Some(Durable::new(root.clone(), &KEY).with_cap(20 * MIB as u64)),
    );
    let mut live = session(dir.path(), &usage, "alice");
    let (old, old_bytes) = frame(&mut live, 12 * MIB, 1);
    let (new, new_bytes) = frame(&mut live, 11 * MIB, 2);
    assert_eq!(
        vault
            .keep_download(&mut live, "alice", "site-a", "", &old)
            .status,
        "OK"
    );
    // The record of the new one cannot be written.
    let item = root.join(member_dir("alice")).join(&new);
    fs::DirBuilder::new().mode(0o700).create(&item).unwrap();
    let blocked = item.join(format!("{RECORD}.part"));
    fs::create_dir(&blocked).unwrap();
    assert_ne!(vault.keep(&mut live, "alice", "site-a", &new).status, "OK");
    assert!(live.holds(&new));
    assert_eq!(read_all(&vault, "alice", &old, old_bytes.len()), old_bytes);
    let _ = fs::remove_dir_all(&item);
    assert_eq!(vault.keep(&mut live, "alice", "site-a", &new).status, "OK");
    assert_eq!(read_all(&vault, "alice", &new, new_bytes.len()), new_bytes);
    assert_eq!(vault.items("alice", "").len(), 1);
    assert_eq!(files_under(&root).len(), 2);
}

#[test]
fn changing_the_quota_and_lifetime_leaves_old_files_and_other_people_alone() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("evidence");
    let (vault, usage) = vault_over(&root);
    let mut alice = session(dir.path(), &usage, "alice");
    let mut bob = session(dir.path(), &usage, "bob");
    let (old, _) = page(&mut alice, 1);
    assert_eq!(vault.keep(&mut alice, "alice", "s", &old).status, "OK");
    let mut limits = vault.limits.get();
    limits.kept_hours = 1;
    limits.kept_files = 1;
    vault.limits.apply(limits);
    let (next, _) = page(&mut alice, 2);
    let refused = vault.keep(&mut alice, "alice", "s", &next);
    assert_eq!(refused.status, "ARTIFACT_LIMIT");
    assert_eq!(refused.data.unwrap()["held_bytes"], 20000);
    let (short, _) = page(&mut bob, 3);
    assert_eq!(vault.keep(&mut bob, "bob", "s", &short).status, "OK");
    assert_eq!(vault.items("alice", "")[0]["id"], old);
    drop(vault);
    let (again, _) = vault_over(&root);
    let restored = again.restore_at(now() as i64 + 7_200_000);
    assert_eq!((restored.kept, restored.discarded), (1, 1));
    assert_eq!(again.items("alice", "")[0]["id"], old);
    assert!(again.items("bob", "").is_empty());
}

/// The one thread of this runtime serves everybody. Somebody's file is being saved, and they ask for their files, delete one and
/// are counted meanwhile: each of these waits for the file, and the requests of the others are answered as if nothing were.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn who_waits_for_their_own_large_file_keeps_nobody_else_waiting() {
    use std::{sync::mpsc, time::Duration};
    let dir = tempfile::tempdir().unwrap();
    let (vault, usage) = vault_over(&dir.path().join("evidence"));
    let mut live = session(dir.path(), &usage, "alice");
    let (id, _) = page(&mut live, 1);
    assert_eq!(vault.keep(&mut live, "alice", "s", &id).status, "OK");
    type Ask = fn(&EvidenceVault, String) -> bool;
    let asks: [(&str, Ask); 4] = [
        ("list", |vault, _| vault.items("alice", "s").len() == 1),
        ("report", |vault, _| vault.report().len() == 1),
        ("read", |vault, id| {
            let operation = ArtifactOp::Read {
                id,
                options: Default::default(),
            };
            let read = vault.serve::<VaultEnv>(None, "alice", "s", operation);
            matches!(
                read,
                Ok(Some(ArtifactAnswer::Read(
                    reach_artifact::ReadOutcome::Data { .. }
                )))
            )
        }),
        ("delete", |vault, id| {
            vault.delete_owned("alice", "", "s", &id).unwrap()
        }),
    ];
    for (name, ask) in asks {
        let (held, is_held) = mpsc::channel();
        let (saved, is_saved) = mpsc::channel::<()>();
        let store = vault.store("alice");
        let saving = thread::spawn(move || {
            let _file = store.lock().unwrap();
            held.send(()).unwrap();
            // It ends by itself, so that a failure is a failure and no test that never ends.
            is_saved.recv_timeout(Duration::from_secs(5)).is_ok()
        });
        is_held.recv().unwrap();
        let (asked, id) = (vault.clone(), id.clone());
        let waiting = tokio::spawn(async move { ask(&asked, id) });
        let start = std::time::Instant::now();
        tokio::time::sleep(Duration::from_millis(100)).await;
        tokio::spawn(async {}).await.unwrap();
        let other = start.elapsed();
        assert!(other < Duration::from_secs(2), "{name}: others {other:?}");
        assert!(!waiting.is_finished(), "{name} waits for the file");
        saved.send(()).unwrap();
        assert!(saving.join().unwrap(), "{name}");
        assert!(waiting.await.unwrap(), "{name}");
    }
}

/// One person keeps `files` files of `size` bytes, one after the other, while another one lists and keeps small ones all the time.
/// Answers how often they did, and what the longest of it took.
fn keeps_beside_large_ones(size: u64, files: u64) -> (u32, std::time::Duration) {
    use std::time::{Duration, Instant};
    let dir = tempfile::tempdir().unwrap();
    let (vault, _) = vault_over(&dir.path().join("evidence"));
    // What people work with is counted apart from what they keep, as in the service.
    let usage = Arc::new(SharedUsage::default());
    usage.set_policy(vault.limits.clone());
    let mut l = vault.limits.get();
    l.file_bytes = size;
    l.browser_bytes = size;
    l.member_bytes = size;
    l.working_bytes = 2 * size;
    l.kept_bytes = files * size;
    l.vault_bytes = l.vault_bytes.max(2 * files * size);
    l.kept_files = 1000;
    vault.limits.apply(l);
    let mut full = super::tests::spooled(&dir.path().join("full"), &usage);
    let mut bob = session(dir.path(), &usage, "bob");
    let path = dir.path().join("zeros");
    let source = fs::File::create(&path).unwrap();
    source.set_len(size + 1).unwrap();
    let refused = full.ingest(&path, "too-big.bin", None);
    assert_eq!(refused.status, "FILE_TOO_LARGE");
    assert_eq!(refused.data.unwrap()["limit_bytes"], size);
    // Each save must require a new original and exercise the pending byte reservation.
    let mut prefix = Sha256::new();
    for _ in 0..size / MIB as u64 - 1 {
        prefix.update(vec![0; MIB]);
    }
    prefix.update(vec![0; MIB - 8]);
    let (mut longest, mut times) = (Duration::ZERO, 0u32);
    for n in 0..files {
        let mut alice = super::tests::spooled(&dir.path().join(format!("alice-{n}")), &usage);
        let source = fs::File::create(&path).unwrap();
        source.write_all_at(&n.to_le_bytes(), size - 8).unwrap();
        drop(source);
        let sha = format!(
            "{:x}",
            prefix.clone().chain_update(n.to_le_bytes()).finalize()
        );
        let saved = alice.ingest(&path, "big.bin", None);
        assert_eq!(saved.status, "OK", "file {n}: {:?}", saved.data);
        let saved = saved.data.unwrap();
        assert_eq!(saved["sha256"], sha);
        let id = saved["id"].as_str().unwrap();
        thread::scope(|scope| {
            let before = vault.usage().sealed_bytes();
            let saving = scope.spawn(|| vault.keep(&mut alice, "alice", "s", id));
            let start = Instant::now();
            while vault.usage().sealed_bytes() < before + size {
                assert!(!saving.is_finished() && start.elapsed() < Duration::from_secs(10));
                thread::sleep(Duration::from_millis(1));
            }
            // At any time until the large file is there: its bytes do not all wait for the disk at once.
            while !saving.is_finished() {
                let (small, _) = page(&mut bob, 9 + (times % 200) as u8);
                let start = Instant::now();
                let kept = vault.keep(&mut bob, "bob", "s", &small);
                assert_eq!(kept.status, "OK", "after {times}: {:?}", kept.data);
                times += 1;
                assert_eq!(vault.items("bob", "").len(), times as usize);
                longest = longest.max(start.elapsed());
                thread::sleep(Duration::from_millis(100));
            }
            assert_eq!(saving.join().unwrap().data.unwrap()["sha256"], sha);
        });
        alice.close();
    }
    eprintln!(
        "{files} of {size} bytes: another member kept {times} times, the longest in {longest:?}"
    );
    assert_eq!(vault.items("alice", "").len(), files as usize);
    (times, longest)
}

/// What people do: files of 100 MiB. Nobody else notices.
#[test]
#[ignore = "writes and seals a GiB on disk"]
fn keeping_100_mib_does_not_delay_another_members_list_or_keep() {
    let (times, longest) = keeps_beside_large_ones(100 * MIB as u64, 10);
    assert!(times > 10 && longest < std::time::Duration::from_millis(500));
}

/// The extreme, which the default limits do not even allow. How long the longest wait was is written down and depends on the
/// disk; that the file is whole, nothing is refused and nobody waits for the end of it has to be so on any.
#[test]
#[ignore = "writes and seals a GiB on disk"]
fn a_gibibyte_keep_does_not_stop_another_members_list_or_keep() {
    let (times, longest) = keeps_beside_large_ones(1 << 30, 1);
    assert!(times > 10 && longest < std::time::Duration::from_secs(5));
}

/// Room for two is room for two, however the saves fall together: neither counts the other's bytes twice.
#[test]
fn two_members_that_fill_the_vault_together_both_get_their_room() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("kept");
    let usage = Arc::new(SharedUsage::default());
    let vault = EvidenceVault::new(usage.clone(), Some(durable(&root).with_cap(40_000)));
    let saves = |member: &'static str, mark: u8, together: &std::sync::Barrier| {
        let mut live = session(dir.path(), &Arc::new(SharedUsage::default()), member);
        for round in 0..150 {
            let (id, bytes) = page(&mut live, mark);
            assert_eq!(bytes.len(), 20_000);
            together.wait();
            let kept = vault.keep(&mut live, member, "s", &id);
            assert_eq!(kept.status, "OK", "{member} {round}: {:?}", kept.data);
            together.wait();
            vault.uncommit(member, &id).unwrap();
            vault.store(member).lock().unwrap().discard(&id);
        }
    };
    let together = std::sync::Barrier::new(2);
    thread::scope(|scope| {
        scope.spawn(|| saves("alice", 1, &together));
        scope.spawn(|| saves("bob", 2, &together));
    });
    assert_eq!(usage.sealed_bytes(), 0);
}

/// What makes room and what it makes room for: a start finds one of them, wherever the Core stopped, and a refusal keeps the old one.
#[test]
fn what_makes_room_is_there_until_the_new_one_is_and_never_beside_it() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("kept");
    let usage = Arc::new(SharedUsage::default());
    let vault = EvidenceVault::new(usage.clone(), Some(durable(&root).with_cap(40_000)));
    let mut live = session(dir.path(), &usage, "alice");
    let mut keep = |mark: u8, asked: bool| {
        let (id, _) = page(&mut live, mark);
        let reply = if asked {
            vault.keep(&mut live, "alice", "s", &id)
        } else {
            vault.keep_download(&mut live, "alice", "s", "", &id)
        };
        (id, reply)
    };
    let (old, first) = keep(1, false);
    let (_, second) = keep(2, true);
    assert_eq!((first.status, second.status), ("OK", "OK"));
    let item = root.join(member_dir("alice")).join(&old);
    // Its record cannot step aside: nothing is taken, and the old one is served on.
    fs::rename(item.join(RECORD), item.join("away")).unwrap();
    let (new, refused) = keep(3, true);
    assert_eq!(refused.status, "DOWNLOAD_FAILED");
    assert!(vault.store("alice").lock().unwrap().has(&old));
    assert!(!vault.store("alice").lock().unwrap().has(&new));
    assert_eq!(usage.sealed_bytes(), 40_000);
    fs::rename(item.join("away"), item.join(RECORD)).unwrap();
    // The Core stops after the old one stepped aside and before the new one is committed: the old one is back.
    vault
        .step_aside("alice", std::slice::from_ref(&old), &new)
        .unwrap();
    assert!(!item.join(RECORD).exists());
    let (again, _) = vault_over(&root);
    assert_eq!(again.restore().kept, 2);
    assert!(again.store("alice").lock().unwrap().has(&old));
    // It stops when the new one is committed and before the old one is gone: only the new one is there.
    let (newer, kept) = {
        let (id, _) = page(&mut live, 4);
        (id.clone(), vault.keep(&mut live, "alice", "s", &id))
    };
    assert_eq!(kept.status, "OK", "{:?}", kept.data);
    assert_eq!(kept.data.unwrap()["removed"][0]["id"], old);
    assert!(!item.exists());
    let left = root.join(member_dir("alice")).join(&newer);
    fs::create_dir(&item).unwrap();
    fs::copy(left.join(RECORD), aside_record(&item, &newer)).unwrap();
    let (last, counts) = vault_over(&root);
    assert_eq!(last.restore().kept, 2);
    assert!(!last.store("alice").lock().unwrap().has(&old));
    assert!(!item.exists());
    assert_eq!(counts.sealed_bytes(), 40_000);
}

/// Writes as it should and, when told to, still says of a record that it failed: the directory could not be written out.
struct LateFailure(ChunkSealer, std::sync::atomic::AtomicU8);
const STUCK: u8 = 2;
impl Sealer for LateFailure {
    fn seal_file(&self, from: &Path, to: &Path, aad: &[u8]) -> std::io::Result<(u64, String)> {
        self.0.seal_file(from, to, aad)
    }
    fn seal_bytes(&self, bytes: &[u8], to: &Path, aad: &[u8]) -> std::io::Result<()> {
        self.0.seal_bytes(bytes, to, aad)?;
        let how = self.1.load(std::sync::atomic::Ordering::SeqCst);
        if to.ends_with(RECORD) && how > 0 {
            if how == STUCK {
                // And it cannot be taken away either.
                fs::remove_file(to)?;
                fs::create_dir(to)?;
            }
            return Err(std::io::Error::other("not written out"));
        }
        Ok(())
    }
    fn read_at(&self, path: &Path, aad: &[u8], buf: &mut [u8], start: u64) -> std::io::Result<()> {
        self.0.read_at(path, aad, buf, start)
    }
}

/// The new record was there and its save was still reported as failed: a start finds the old one, and only it.
#[test]
fn a_save_that_failed_after_its_record_was_there_leaves_only_what_was_to_make_room() {
    for how in [1, STUCK] {
        save_that_fails_late(how);
    }
}

fn save_that_fails_late(how: u8) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("kept");
    let usage = Arc::new(SharedUsage::default());
    let disk = Arc::new(LateFailure(ChunkSealer::new(&KEY), 0.into()));
    let vault = EvidenceVault::new(
        usage.clone(),
        Some(durable(&root).through(disk.clone()).with_cap(40_000)),
    );
    let mut live = session(dir.path(), &usage, "alice");
    let (old, _) = page(&mut live, 1);
    assert_eq!(
        vault
            .keep_download(&mut live, "alice", "s", "", &old)
            .status,
        "OK"
    );
    let (second, _) = page(&mut live, 2);
    assert_eq!(vault.keep(&mut live, "alice", "s", &second).status, "OK");
    disk.1.store(how, std::sync::atomic::Ordering::SeqCst);
    let (new, _) = page(&mut live, 3);
    assert_eq!(
        vault.keep(&mut live, "alice", "s", &new).status,
        "DOWNLOAD_FAILED"
    );
    // The old one is back at once only where the new record is certainly gone. Else the next start decides.
    let item = root.join(member_dir("alice")).join(&old);
    assert_eq!(item.join(RECORD).exists(), how != STUCK);
    assert_eq!(aside_record(&item, &new).exists(), how == STUCK);
    assert!(vault.store("alice").lock().unwrap().has(&old));
    assert_eq!(usage.sealed_bytes(), 40_000);
    let (again, _) = vault_over(&root);
    assert_eq!(again.restore().kept, 2);
    assert!(again.store("alice").lock().unwrap().has(&old));
    assert!(!again.store("alice").lock().unwrap().has(&new));
}

/// The files of what was replaced could not be removed. It is not back when the one that replaced it is deleted.
#[test]
fn what_was_replaced_stays_replaced_when_the_new_one_is_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("kept");
    let usage = Arc::new(SharedUsage::default());
    let vault = EvidenceVault::new(usage.clone(), Some(durable(&root)));
    let mut live = session(dir.path(), &usage, "alice");
    let (new, _) = page(&mut live, 1);
    assert_eq!(vault.keep(&mut live, "alice", "s", &new).status, "OK");
    // As a stop between the commit and the removal leaves it, with a removal that goes on failing.
    let member = root.join(member_dir("alice"));
    let old = "f".repeat(8) + "-0000-4000-8000-000000000001";
    fs::create_dir(member.join(&old)).unwrap();
    fs::copy(
        member.join(&new).join(RECORD),
        aside_record(&member.join(&old), &new),
    )
    .unwrap();
    // Somebody's kept file can have such a name, and stays.
    let (other, _) = page(&mut live, 2);
    assert_eq!(vault.keep(&mut live, "alice", "s", &other).status, "OK");
    let named = aside_record(&member.join(&other), &new);
    fs::write(&named, b"a file").unwrap();
    vault.uncommit("alice", &new).unwrap();
    assert_eq!(fs::read_dir(member.join(&old)).unwrap().count(), 0);
    assert!(named.exists());
}

#[test]
fn members_without_a_place_on_disk_share_one_vault_too() {
    let usage = Arc::new(SharedUsage::default());
    let vault = EvidenceVault::new(Default::default(), None);
    let mut limits = vault.limits.get();
    limits.vault_bytes = 30_000;
    vault.limits.apply(limits);
    let keep = |member: &str, mark: u8| {
        let mut live = ArtifactStore::new(
            VaultEnv,
            StoreConfig {
                origin: "https://app.example".to_owned(),
                evict_delivered: true,
                spool: None,
                limits: Default::default(),
                shared: usage.clone(),
            },
        )
        .with_owner(member);
        let (id, _) = page(&mut live, mark);
        (vault.keep(&mut live, member, "s", &id), id)
    };
    let (first, id) = keep("alice", 1);
    assert_eq!(first.status, "OK");
    let (refused, _) = keep("bob", 2);
    let data = refused.data.unwrap();
    assert_eq!(
        (refused.status, &data["quota"], &data["limit_bytes"]),
        ("FILE_QUOTA", &json!("server"), &json!(30_000))
    );
    vault.store("alice").lock().unwrap().discard(&id);
    assert_eq!(keep("bob", 2).0.status, "OK");
}

#[test]
fn what_a_person_is_deleting_is_not_kept_again_meanwhile() {
    let dir = tempfile::tempdir().unwrap();
    let usage = Arc::new(SharedUsage::default());
    let vault = EvidenceVault::new(usage.clone(), Some(durable(&dir.path().join("kept"))));
    let mut live = session(dir.path(), &usage, "alice");
    let (id, _) = page(&mut live, 1);
    assert_eq!(
        vault
            .keep_download(&mut live, "alice", "s", "w", &id)
            .status,
        "OK"
    );
    let deleting = vault.deleting("alice", &id);
    assert!(vault.delete_owned("alice", "w", "s", &id).unwrap());
    // The browser still has its copy, and an AI asks to keep it before that is gone too.
    assert_eq!(
        vault.keep_for(&mut live, "alice", "s", "w", &id).status,
        "ARTIFACT_UNAVAILABLE"
    );
    assert!(vault.items("alice", "").is_empty());
    let (other, _) = page(&mut live, 2);
    assert_eq!(
        vault.keep_for(&mut live, "alice", "s", "w", &other).status,
        "OK"
    );
    drop(deleting);
    assert!(vault.deleting.lock().unwrap().is_empty());
}

#[test]
fn collections_share_only_the_members_original() {
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("kept");
    let usage = Arc::new(SharedUsage::default());
    let state = reach_state::StateStore::open(dir.path().join("metadata")).unwrap();
    let mut disk = durable(&root);
    disk.state = Some(state.clone());
    let vault = EvidenceVault::new(usage.clone(), Some(disk));
    let mut live = session(dir.path(), &usage, "alice");
    let (a, bytes) = page(&mut live, 9);
    let (b, _) = page(&mut live, 9);
    for (id, site) in [(&a, "first"), (&b, "second")] {
        assert_eq!(
            vault.keep_for(&mut live, "alice", site, site, id).status,
            "OK"
        );
    }
    assert!(state
        .begin()
        .unwrap()
        .get("state-guard", "evidence-collections")
        .unwrap()
        .is_some());
    let inode = |id: &str| fs::metadata(blob_of(&root, id)).unwrap().ino();
    assert_eq!(inode(&a), inode(&b));
    assert_eq!(usage.owner_bytes("alice"), bytes.len() as u64);
    let mut other = session(dir.path(), &usage, "bob");
    let (c, _) = page(&mut other, 9);
    assert_eq!(vault.keep(&mut other, "bob", "first", &c).status, "OK");
    assert_ne!(inode(&a), inode(&c));
    vault.store("alice").lock().unwrap().discard(&a);
    let (again, counts) = vault_over(&root);
    assert_eq!(again.restore().kept, 2);
    assert_eq!(read_all(&again, "alice", &b, bytes.len()), bytes);
    assert_eq!(counts.owner_bytes("alice"), bytes.len() as u64);
    again.store("alice").lock().unwrap().discard(&b);
    assert_eq!(counts.owner_bytes("alice"), 0);
    assert_eq!(read_all(&again, "bob", &c, bytes.len()), bytes);
}
