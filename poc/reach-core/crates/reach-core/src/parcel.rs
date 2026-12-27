//! A backup as one file, to keep somewhere else and to bring back.
//!
//! A backup holds what signs people in and what opens saved sign-ins, so the file is sealed with a passphrase the
//! administrator chooses (Argon2id, AES-256-GCM); nothing of it can be read without. What comes back is taken apart beside
//! the backups and becomes one of them only when every name, every byte and the manifest are right.
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm,
};
use argon2::Argon2;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"REACHBK1";
const SALT: usize = 16;
const NONCE: usize = 12;
/// The largest file that is made or taken.
pub(crate) const LIMIT: usize = 64 * 1024 * 1024;
const FILES: usize = 20_000;
pub(crate) const PASSPHRASE: std::ops::RangeInclusive<usize> = 12..=128;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Packed {
    created: u64,
    actor: String,
    files: Vec<PackedFile>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackedFile {
    path: String,
    /// Without it, a directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    data: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Unfit {
    /// It is no such file.
    Foreign,
    /// The passphrase is another one, or the file was changed or cut off.
    Sealed,
    TooLarge,
    Io,
}

impl From<io::Error> for Unfit {
    fn from(_: io::Error) -> Self {
        Unfit::Io
    }
}

fn cipher(passphrase: &str, salt: &[u8]) -> Result<Aes256Gcm, Unfit> {
    let mut key = Zeroizing::new([0; 32]);
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
        .map_err(|_| Unfit::Io)?;
    Ok(Aes256Gcm::new((&*key).into()))
}

fn gather(
    root: &Path,
    at: &Path,
    out: &mut Vec<PackedFile>,
    size: &mut usize,
) -> Result<(), Unfit> {
    let mut entries = fs::read_dir(root.join(at))?.collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = at.join(entry.file_name());
        let name = path.to_str().ok_or(Unfit::Io)?.to_owned();
        let kind = entry.file_type()?;
        if out.len() >= FILES {
            return Err(Unfit::TooLarge);
        }
        if kind.is_dir() {
            out.push(PackedFile {
                path: name,
                data: None,
            });
            gather(root, &path, out, size)?;
        } else if kind.is_file() {
            let bytes = fs::read(root.join(&path))?;
            *size += bytes.len();
            if *size > LIMIT / 2 {
                return Err(Unfit::TooLarge);
            }
            out.push(PackedFile {
                path: name,
                data: Some(STANDARD.encode(bytes)),
            });
        } else {
            return Err(Unfit::Io);
        }
    }
    Ok(())
}

/// The directory as one sealed file.
pub(crate) fn pack(
    directory: &Path,
    created: u64,
    actor: &str,
    passphrase: &str,
) -> Result<Vec<u8>, Unfit> {
    let mut files = Vec::new();
    gather(directory, Path::new(""), &mut files, &mut 0)?;
    let plain = Zeroizing::new(
        serde_json::to_vec(&Packed {
            created,
            actor: actor.to_owned(),
            files,
        })
        .map_err(|_| Unfit::Io)?,
    );
    let mut head = Vec::with_capacity(plain.len() + 64);
    head.extend_from_slice(MAGIC);
    let mut random = [0; SALT + NONCE];
    getrandom::fill(&mut random).map_err(|_| Unfit::Io)?;
    head.extend_from_slice(&random);
    let (salt, nonce) = random.split_at(SALT);
    let nonce: [u8; NONCE] = nonce.try_into().map_err(|_| Unfit::Io)?;
    let sealed = cipher(passphrase, salt)?
        .encrypt(
            &nonce.into(),
            Payload {
                msg: &plain,
                aad: MAGIC,
            },
        )
        .map_err(|_| Unfit::Io)?;
    head.extend_from_slice(&sealed);
    Ok(head)
}

fn inside(name: &str) -> Option<PathBuf> {
    let path = Path::new(name);
    let plain = !name.is_empty()
        && name.len() <= 512
        && path
            .components()
            .all(|part| matches!(part, Component::Normal(_)));
    plain.then(|| path.to_owned())
}

/// Takes the file apart into `to`, which must not be there yet. Returns when and by whom the backup was made.
pub(crate) fn unpack(bytes: &[u8], passphrase: &str, to: &Path) -> Result<(u64, String), Unfit> {
    if bytes.len() > LIMIT {
        return Err(Unfit::TooLarge);
    }
    let rest = bytes.strip_prefix(MAGIC).ok_or(Unfit::Foreign)?;
    if rest.len() < SALT + NONCE + 16 {
        return Err(Unfit::Foreign);
    }
    let (salt, rest) = rest.split_at(SALT);
    let (nonce, sealed) = rest.split_at(NONCE);
    let nonce: [u8; NONCE] = nonce.try_into().map_err(|_| Unfit::Io)?;
    let plain = Zeroizing::new(
        cipher(passphrase, salt)?
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: sealed,
                    aad: MAGIC,
                },
            )
            .map_err(|_| Unfit::Sealed)?,
    );
    let packed: Packed = serde_json::from_slice(&plain).map_err(|_| Unfit::Foreign)?;
    if packed.files.len() > FILES {
        return Err(Unfit::TooLarge);
    }
    fs::DirBuilder::new().mode(0o700).create(to)?;
    for file in &packed.files {
        let place = to.join(inside(&file.path).ok_or(Unfit::Foreign)?);
        match &file.data {
            None => fs::DirBuilder::new().mode(0o700).create(place)?,
            Some(data) => {
                let bytes = STANDARD.decode(data).map_err(|_| Unfit::Foreign)?;
                let mut out = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(place)?;
                out.write_all(&bytes)?;
                out.sync_all()?;
            }
        }
    }
    Ok((packed.created, packed.actor))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS: &str = "a passphrase of mine";

    fn seal(packed: &Packed) -> Vec<u8> {
        let salt = [1; SALT];
        let sealed = cipher(PASS, &salt)
            .unwrap()
            .encrypt(
                &[2; NONCE].into(),
                Payload {
                    msg: &serde_json::to_vec(packed).unwrap(),
                    aad: MAGIC,
                },
            )
            .unwrap();
        [&MAGIC[..], &salt, &[2; NONCE], &sealed].concat()
    }

    #[test]
    fn a_backup_comes_back_as_it_was_and_only_with_its_passphrase() {
        let root = tempfile::tempdir().unwrap();
        let store = reach_state::StateStore::open(root.path().join("metadata")).unwrap();
        let mut txn = store.begin().unwrap();
        txn.put(
            "fixture",
            "value.json",
            b"\"a secret of the state\"".to_vec(),
        )
        .unwrap();
        txn.commit().unwrap();
        let place = root.path().join("b1");
        store.snapshot_backup_checked(&place, |_| Ok(())).unwrap();
        let file = pack(&place, 7, "rick", PASS).unwrap();
        for hidden in ["a secret of the state", "fixture", "rick"] {
            assert!(!file.windows(hidden.len()).any(|w| w == hidden.as_bytes()));
        }
        let to = root.path().join("b2");
        assert_eq!(unpack(&file, PASS, &to), Ok((7, "rick".to_owned())));
        store.restore_backup(&to).unwrap();
        let again = root.path().join("b3");
        assert_eq!(
            unpack(&file, "another passphrase", &again),
            Err(Unfit::Sealed)
        );
        let mut changed = file.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert_eq!(unpack(&changed, PASS, &again), Err(Unfit::Sealed));
        assert_eq!(
            unpack(&file[..file.len() - 9], PASS, &again),
            Err(Unfit::Sealed)
        );
        assert_eq!(
            unpack(b"{\"connectors\": []}", PASS, &again),
            Err(Unfit::Foreign)
        );
        assert!(!again.exists());
    }

    #[test]
    fn no_name_in_a_file_leads_out_of_its_place() {
        let root = tempfile::tempdir().unwrap();
        for (turn, bad) in ["../out", "/tmp/out", "a/../../out", "", "."]
            .iter()
            .enumerate()
        {
            let file = seal(&Packed {
                created: 1,
                actor: "rick".into(),
                files: vec![PackedFile {
                    path: (*bad).into(),
                    data: Some(String::new()),
                }],
            });
            let to = root.path().join(format!("b{turn}"));
            assert_eq!(unpack(&file, PASS, &to), Err(Unfit::Foreign), "{bad}");
            assert_eq!(fs::read_dir(&to).unwrap().count(), 0);
        }
        assert!(!root.path().join("out").exists());
    }
}
