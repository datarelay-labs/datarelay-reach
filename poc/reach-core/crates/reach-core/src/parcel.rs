//! Portable backup v2. A fresh salt selects a key for one stream. The header,
//! frame number, kind and size are authenticated, including the final frame.
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm,
};
use argon2::{Algorithm, Argon2, Params, Version};
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
enum Source {
    Key,
    Snapshot,
    Excluded,
}

const CONTENTS:&[(&str,Source)]=&[
    ("Wrapped state key",Source::Key),
    ("Core metadata including accounts, MFA, teams, engines, sites, desktops, networks, pins, policies, saved sign-ins, revocations, audit, alerts and active native history",Source::Snapshot),
    ("Evidence and retired native segments",Source::Excluded),
    ("External roster, service configuration and edge certificates",Source::Excluded),
];

pub(crate) fn contents() -> Vec<(&'static str, bool)> {
    CONTENTS
        .iter()
        .map(|(name, source)| (*name, !matches!(source, Source::Excluded)))
        .collect()
}

const MAGIC: &[u8; 8] = b"REACHBK2";
const CHUNK: usize = 128 * 1024;
const COST: [u32; 3] = [19456, 2, 1];
pub(crate) const PASSPHRASE: std::ops::RangeInclusive<usize> = 12..=128;
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Unfit {
    Foreign,
    Sealed,
    Io,
}
impl From<io::Error> for Unfit {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            Self::Sealed
        } else {
            Self::Io
        }
    }
}

struct Stream {
    header: [u8; 36],
    cipher: Aes256Gcm,
    index: u64,
}
impl Stream {
    fn new(header: [u8; 36], pass: &str) -> Result<Self, Unfit> {
        // Reject unsupported costs before allocating any attacker-selected memory.
        if &header[..8] != MAGIC || header[8..20] != COST.map(u32::to_be_bytes).concat() {
            return Err(Unfit::Foreign);
        }
        let [m, t, p] = COST;
        let params = Params::new(m, t, p, Some(32)).map_err(|_| Unfit::Io)?;
        let mut key = Zeroizing::new([0; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(pass.as_bytes(), &header[20..], &mut *key)
            .map_err(|_| Unfit::Io)?;
        Ok(Self {
            header,
            cipher: Aes256Gcm::new((&*key).into()),
            index: 0,
        })
    }
    fn context(&mut self, frame: &[u8]) -> Result<([u8; 12], Vec<u8>), Unfit> {
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&self.index.to_be_bytes());
        self.index = self.index.checked_add(1).ok_or(Unfit::Foreign)?;
        Ok((nonce, [&self.header[..], &nonce, frame].concat()))
    }
    fn send(&mut self, out: &mut impl Write, kind: u8, msg: &[u8]) -> Result<(), Unfit> {
        if msg.len() > CHUNK {
            return Err(Unfit::Foreign);
        }
        let frame = [&[kind][..], &(msg.len() as u32).to_be_bytes()].concat();
        let (nonce, aad) = self.context(&frame)?;
        let data = self
            .cipher
            .encrypt(&nonce.into(), Payload { msg, aad: &aad })
            .map_err(|_| Unfit::Io)?;
        out.write_all(&frame)?;
        out.write_all(&data)?;
        Ok(())
    }
    fn receive(&mut self, input: &mut impl Read) -> Result<(u8, Zeroizing<Vec<u8>>), Unfit> {
        let mut frame = [0; 5];
        input.read_exact(&mut frame)?;
        let len = u32::from_be_bytes(frame[1..].try_into().unwrap()) as usize;
        if len > CHUNK {
            return Err(Unfit::Sealed);
        }
        let mut data = vec![0; len + 16];
        input.read_exact(&mut data)?;
        let (nonce, aad) = self.context(&frame)?;
        let plain = self
            .cipher
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: &data,
                    aad: &aad,
                },
            )
            .map_err(|_| Unfit::Sealed)?;
        Ok((frame[0], Zeroizing::new(plain)))
    }
    fn gather(
        &mut self,
        out: &mut impl Write,
        root: &Path,
        at: &Path,
        buf: &mut [u8],
    ) -> Result<(), Unfit> {
        for entry in fs::read_dir(root.join(at))? {
            let entry = entry?;
            let path = at.join(entry.file_name());
            let name = path.to_str().ok_or(Unfit::Foreign)?;
            inside(name)?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                self.send(out, 1, name.as_bytes())?;
                self.gather(out, root, &path, buf)?;
            } else if kind.is_file() {
                self.send(out, 2, name.as_bytes())?;
                let mut file = fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(entry.path())?;
                loop {
                    let n = file.read(buf)?;
                    if n == 0 {
                        break;
                    }
                    self.send(out, 3, &buf[..n])?;
                }
                self.send(out, 4, &[])?;
            } else {
                return Err(Unfit::Foreign);
            }
        }
        Ok(())
    }
}

fn inside(name: &str) -> Result<PathBuf, Unfit> {
    let path = Path::new(name);
    if name.is_empty()
        || name.len() > 512
        || !path.components().all(|p| matches!(p, Component::Normal(_)))
    {
        return Err(Unfit::Foreign);
    }
    Ok(path.to_owned())
}

pub(crate) fn pack(
    directory: &Path,
    created: u64,
    actor: &str,
    pass: &str,
    state_key: &[u8; 32],
    mut out: impl Write,
) -> Result<(), Unfit> {
    let mut header = [0; 36];
    header[..8].copy_from_slice(MAGIC);
    header[8..20].copy_from_slice(&COST.map(u32::to_be_bytes).concat());
    getrandom::fill(&mut header[20..]).map_err(|_| Unfit::Io)?;
    let mut stream = Stream::new(header, pass)?;
    out.write_all(&header)?;
    stream.send(
        &mut out,
        0,
        &serde_json::to_vec(&(created, actor)).map_err(|_| Unfit::Io)?,
    )?;
    for (_, source) in CONTENTS {
        match source {
            Source::Key => stream.send(&mut out, 6, state_key)?,
            Source::Snapshot => stream.gather(
                &mut out,
                directory,
                Path::new(""),
                &mut Zeroizing::new(vec![0; CHUNK]),
            )?,
            Source::Excluded => {}
        }
    }
    stream.send(&mut out, 5, &[])?;
    out.flush()?;
    Ok(())
}

pub(crate) fn unpack(
    mut input: impl Read,
    pass: &str,
    to: &Path,
) -> Result<(u64, String, Zeroizing<[u8; 32]>), Unfit> {
    let mut header = [0; 36];
    input
        .read_exact(&mut header[..8])
        .map_err(|_| Unfit::Foreign)?;
    if &header[..8] != MAGIC {
        return Err(Unfit::Foreign);
    }
    input.read_exact(&mut header[8..])?;
    let mut stream = Stream::new(header, pass)?;
    let (kind, meta) = stream.receive(&mut input)?;
    if kind != 0 {
        return Err(Unfit::Foreign);
    }
    let (created, actor): (u64, String) =
        serde_json::from_slice(&meta).map_err(|_| Unfit::Foreign)?;
    let (kind, wrapped) = stream.receive(&mut input)?;
    if kind != 6 || wrapped.len() != 32 {
        return Err(Unfit::Foreign);
    }
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&wrapped);
    let stage = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir_in(to.parent().ok_or(Unfit::Io)?)?;
    let mut file: Option<fs::File> = None;
    loop {
        let (kind, data) = stream.receive(&mut input)?;
        match kind {
            1 | 2 if file.is_none() => {
                let path = stage.path().join(inside(
                    std::str::from_utf8(&data).map_err(|_| Unfit::Foreign)?,
                )?);
                if kind == 1 {
                    fs::DirBuilder::new().mode(0o700).create(path)?;
                } else {
                    file = Some(
                        fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .mode(0o600)
                            .open(path)?,
                    );
                }
            }
            3 => file.as_mut().ok_or(Unfit::Foreign)?.write_all(&data)?,
            4 if data.is_empty() => file.take().ok_or(Unfit::Foreign)?.sync_all()?,
            5 if data.is_empty() && file.is_none() => {
                if input.read(&mut [0])? != 0 {
                    return Err(Unfit::Sealed);
                }
                if to.try_exists()? {
                    return Err(Unfit::Io);
                }
                fs::rename(stage.path(), to)?;
                return Ok((created, actor, key));
            }
            _ => return Err(Unfit::Foreign),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_backup_round_trips_more_than_twenty_thousand_entries() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src");
        fs::create_dir(&src).unwrap();
        for i in 0..=20_000 {
            fs::File::create(src.join(i.to_string())).unwrap();
        }
        let mut sealed = Vec::new();
        pack(&src, 7, "actor", "fixture phrase", &[3; 32], &mut sealed).unwrap();
        let fresh = tempfile::tempdir().unwrap();
        let dst = fresh.path().join("out");
        unpack(sealed.as_slice(), "fixture phrase", &dst).unwrap();
        assert_eq!(fs::read_dir(dst).unwrap().count(), 20_001);
    }

    #[test]
    fn stream_round_trip_and_authenticated_end() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src");
        fs::create_dir(&src).unwrap();
        let mut file = fs::File::create(src.join("data")).unwrap();
        let block = vec![17; CHUNK];
        for _ in 0..513 {
            file.write_all(&block).unwrap();
        }
        let mut sealed = tempfile::tempfile().unwrap();
        let pass = "fixture phrase";
        pack(&src, 7, "actor", pass, &[3; 32], &mut sealed).unwrap();
        use std::io::Seek;
        sealed.rewind().unwrap();
        let dst = root.path().join("out");
        let (time, actor, key) = unpack(&mut sealed, pass, &dst).unwrap();
        assert_eq!((time, actor), (7, "actor".into()));
        assert!(*key == [3; 32]);
        let mut read = fs::File::open(dst.join("data")).unwrap();
        let mut buf = vec![0; CHUNK];
        for _ in 0..513 {
            read.read_exact(&mut buf).unwrap();
            assert!(buf == block);
        }
        assert_eq!(read.read(&mut buf).unwrap(), 0);
    }
    #[test]
    fn rejects_wrong_key_truncation_reordering_and_trailing_bytes() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("one"), vec![1; CHUNK * 2]).unwrap();
        let mut data = vec![];
        pack(
            root.path(),
            1,
            "actor",
            "fixture phrase",
            &[3; 32],
            &mut data,
        )
        .unwrap();
        let to = root.path().join("out");
        assert!(unpack(&data[..], "wrong", &to).is_err());
        assert!(unpack(&data[..data.len() - 1], "fixture phrase", &to).is_err());
        data.push(1);
        assert!(unpack(&data[..], "fixture phrase", &to).is_err());
        data.pop();
        let start = 36 + 53 + 21 + serde_json::to_vec(&(1, "actor")).unwrap().len() + 21 + 3;
        data[start..start + 2 * (CHUNK + 21)].rotate_left(CHUNK + 21);
        assert!(unpack(&data[..], "fixture phrase", &to).is_err());
        assert!(!to.exists());
        for bad in ["../out", "/tmp/out", "a/../../out", "", "."] {
            assert!(inside(bad).is_err());
        }
    }
}
