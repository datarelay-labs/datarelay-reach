//! What puts the evidence a member kept on disk: every byte of it goes through here sealed, and nothing plain is ever written.
//!
//! A sealed file is a header followed by chunks of 64 KiB, each sealed with AES-256-GCM under a key made for that one file
//! (from the Core's state key and a salt in the header, so no two files share a key and a counter is a safe nonce). A chunk
//! is bound to what the file is for (whose, where it was taken, which one), to its place and to the length of the whole, so
//! that a chunk cannot be moved, repeated or cut off without the file failing to open. Chunks are independent: a read of
//! the part of a large frame that a caller asks for opens only the chunks that hold it, and a file is sealed (and its
//! SHA-256 taken) in one pass over its source without being held in memory.
//!
//! A file appears under its name only when it is whole: it is written beside it, flushed, and renamed (the directory
//! flushed too), so a process that ends in the middle leaves a `.part` that nothing reads and the next start removes.
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm,
};
use reach_artifact::Sealer;
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use uuid::Uuid;
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"RCEV1\0\0\0";
/// How much of a file one sealed chunk holds.
pub const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;
const HEADER: usize = 8 + 4 + 8 + 16;
/// The most a sealed record (not a file of evidence) may hold.
const MAX_RECORD: u64 = 1024 * 1024;

pub struct ChunkSealer {
    key: Zeroizing<[u8; 32]>,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn chunks(len: u64) -> u64 {
    len.div_ceil(CHUNK as u64).max(1)
}

/// What a chunk is bound to besides the file's key: the binding of the file, its place, whether it is the last, the length.
fn chunk_aad(aad: &[u8], index: u64, last: bool, len: u64) -> Vec<u8> {
    let mut bound = Vec::with_capacity(aad.len() + 14);
    bound.extend_from_slice(aad);
    bound.push(0);
    bound.extend_from_slice(&(index as u32).to_be_bytes());
    bound.push(last as u8);
    bound.extend_from_slice(&len.to_be_bytes());
    bound
}

fn nonce(index: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[8..].copy_from_slice(&(index as u32).to_be_bytes());
    nonce
}

/// How much of a large file may wait for the disk. Whoever saves something small meanwhile waits for what is there, on a file
/// system that writes all of it out together: without this, for the whole file of somebody else.
const UNWRITTEN: u64 = 16 << 20;

fn part_path(to: &Path) -> PathBuf {
    let mut name: OsString = to.as_os_str().to_owned();
    name.push(".part");
    PathBuf::from(name)
}

impl ChunkSealer {
    pub fn new(state_key: &[u8; 32]) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"reach-evidence-key-v1");
        hash.update(state_key);
        ChunkSealer {
            key: Zeroizing::new(hash.finalize().into()),
        }
    }

    fn cipher(&self, salt: &[u8; 16]) -> Aes256Gcm {
        let mut hash = Sha256::new();
        hash.update(b"reach-evidence-file-v1");
        hash.update(*self.key);
        hash.update(salt);
        let key: Zeroizing<[u8; 32]> = Zeroizing::new(hash.finalize().into());
        Aes256Gcm::new((&*key).into())
    }

    /// Seals `len` bytes read from `input` into `to`, and gives their SHA-256. `input` must hold exactly `len` bytes.
    fn seal_stream(
        &self,
        mut input: impl Read,
        len: u64,
        to: &Path,
        aad: &[u8],
    ) -> io::Result<String> {
        let salt: [u8; 16] = *Uuid::new_v4().as_bytes();
        let cipher = self.cipher(&salt);
        let part = part_path(to);
        let _ = fs::remove_file(&part);
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&part)?;
        let sealed = (|| {
            let mut head = Vec::with_capacity(HEADER);
            head.extend_from_slice(MAGIC);
            head.extend_from_slice(&(CHUNK as u32).to_be_bytes());
            head.extend_from_slice(&len.to_be_bytes());
            head.extend_from_slice(&salt);
            out.write_all(&head)?;
            let total = chunks(len);
            let mut hash = Sha256::new();
            let mut plain = vec![0u8; CHUNK];
            let mut left = len;
            for index in 0..total {
                let take = left.min(CHUNK as u64) as usize;
                input.read_exact(&mut plain[..take])?;
                left -= take as u64;
                hash.update(&plain[..take]);
                let sealed = cipher
                    .encrypt(
                        &nonce(index).into(),
                        Payload {
                            msg: &plain[..take],
                            aad: &chunk_aad(aad, index, index + 1 == total, len),
                        },
                    )
                    .map_err(|_| invalid("sealing failed"))?;
                out.write_all(&sealed)?;
                if (index + 1) % (UNWRITTEN / CHUNK as u64) == 0 {
                    out.sync_data()?;
                }
            }
            if input.read(&mut [0u8; 1])? != 0 {
                return Err(invalid("the source changed while it was sealed"));
            }
            out.sync_all()?;
            Ok(format!("{:x}", hash.finalize()))
        })();
        match sealed {
            Ok(sha) => {
                if let Err(error) = fs::rename(&part, to) {
                    let _ = fs::remove_file(&part);
                    return Err(error);
                }
                if let Some(parent) = to.parent() {
                    File::open(parent)?.sync_all()?;
                }
                Ok(sha)
            }
            Err(error) => {
                let _ = fs::remove_file(&part);
                Err(error)
            }
        }
    }

    /// The length and salt of a sealed file, and that the file is exactly as long as a file of that length is.
    fn header(file: &File) -> io::Result<(u64, [u8; 16])> {
        let mut head = [0u8; HEADER];
        file.read_exact_at(&mut head, 0)?;
        if &head[..8] != MAGIC
            || u32::from_be_bytes(head[8..12].try_into().unwrap()) != CHUNK as u32
        {
            return Err(invalid("not a sealed file"));
        }
        let len = u64::from_be_bytes(head[12..20].try_into().unwrap());
        let expected = HEADER as u64 + len + TAG as u64 * chunks(len);
        if file.metadata()?.len() != expected {
            return Err(invalid("a sealed file of another length"));
        }
        Ok((len, head[20..].try_into().unwrap()))
    }

    fn open_chunk(
        file: &File,
        cipher: &Aes256Gcm,
        aad: &[u8],
        index: u64,
        len: u64,
    ) -> io::Result<Vec<u8>> {
        let plain = (len - index * CHUNK as u64).min(CHUNK as u64) as usize;
        let mut sealed = vec![0u8; plain + TAG];
        file.read_exact_at(&mut sealed, HEADER as u64 + index * (CHUNK + TAG) as u64)?;
        cipher
            .decrypt(
                &nonce(index).into(),
                Payload {
                    msg: &sealed,
                    aad: &chunk_aad(aad, index, index + 1 == chunks(len), len),
                },
            )
            .map_err(|_| invalid("a sealed chunk that does not open"))
    }

    /// How many bytes a sealed file holds.
    pub fn length(path: &Path) -> io::Result<u64> {
        Ok(Self::header(&File::open(path)?)?.0)
    }

    /// Opens the whole of a sealed file, once, to say how many bytes it holds and their SHA-256 (nothing is kept).
    pub fn verify(&self, path: &Path, aad: &[u8]) -> io::Result<(u64, String)> {
        let file = File::open(path)?;
        let (len, salt) = Self::header(&file)?;
        let cipher = self.cipher(&salt);
        let mut hash = Sha256::new();
        for index in 0..chunks(len) {
            hash.update(Self::open_chunk(&file, &cipher, aad, index, len)?);
        }
        Ok((len, format!("{:x}", hash.finalize())))
    }

    /// A small sealed record, whole.
    pub fn open_record(&self, path: &Path, aad: &[u8]) -> io::Result<Vec<u8>> {
        let len = Self::length(path)?;
        if len > MAX_RECORD {
            return Err(invalid("a record that is too large"));
        }
        let mut bytes = vec![0u8; len as usize];
        self.read_at(path, aad, &mut bytes, 0)?;
        Ok(bytes)
    }
}

impl Sealer for ChunkSealer {
    fn seal_file(&self, from: &Path, to: &Path, aad: &[u8]) -> io::Result<(u64, String)> {
        let file = File::open(from)?;
        let len = file.metadata()?.len();
        let sha = self.seal_stream(file, len, to, aad)?;
        Ok((len, sha))
    }

    fn seal_bytes(&self, bytes: &[u8], to: &Path, aad: &[u8]) -> io::Result<()> {
        self.seal_stream(bytes, bytes.len() as u64, to, aad)
            .map(|_| ())
    }

    fn read_at(&self, path: &Path, aad: &[u8], buf: &mut [u8], start: u64) -> io::Result<()> {
        let file = File::open(path)?;
        let (len, salt) = Self::header(&file)?;
        let end = start
            .checked_add(buf.len() as u64)
            .filter(|end| *end <= len)
            .ok_or_else(|| invalid("a read past the end"))?;
        if buf.is_empty() {
            return Ok(());
        }
        let cipher = self.cipher(&salt);
        let mut copied = 0;
        for index in start / CHUNK as u64..=(end - 1) / CHUNK as u64 {
            let plain = Self::open_chunk(&file, &cipher, aad, index, len)?;
            let from = (start.max(index * CHUNK as u64) - index * CHUNK as u64) as usize;
            let upto = plain.len().min(from + buf.len() - copied);
            buf[copied..copied + upto - from].copy_from_slice(&plain[from..upto]);
            copied += upto - from;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AAD: &[u8] = b"member\0site\0id";

    fn sealer(byte: u8) -> ChunkSealer {
        ChunkSealer::new(&[byte; 32])
    }

    fn bytes(len: usize) -> Vec<u8> {
        (0..len).map(|n| (n * 31 % 251) as u8).collect()
    }

    fn sealed(dir: &Path, plain: &[u8]) -> PathBuf {
        let to = dir.join("blob");
        sealer(1).seal_bytes(plain, &to, AAD).unwrap();
        to
    }

    fn read(path: &Path, aad: &[u8], start: u64, len: usize) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; len];
        sealer(1).read_at(path, aad, &mut buf, start)?;
        Ok(buf)
    }

    #[test]
    fn what_was_sealed_reads_back_whole_and_in_parts_across_chunk_edges() {
        let dir = tempfile::tempdir().unwrap();
        for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 17] {
            let plain = bytes(len);
            let path = sealed(dir.path(), &plain);
            assert_eq!(read(&path, AAD, 0, len).unwrap(), plain, "whole {len}");
            if len > 10 {
                for (start, part) in [
                    (0, 7),
                    (len - 7, 7),
                    (CHUNK.min(len) - 3, 6.min(len - CHUNK.min(len) + 3)),
                    (5, len - 10),
                ] {
                    assert_eq!(
                        read(&path, AAD, start as u64, part).unwrap(),
                        plain[start..start + part],
                        "part {start}+{part} of {len}"
                    );
                }
            }
            assert_eq!(
                sealer(1).verify(&path, AAD).unwrap(),
                (len as u64, format!("{:x}", Sha256::digest(&plain)))
            );
            assert_eq!(ChunkSealer::length(&path).unwrap(), len as u64);
        }
    }

    #[test]
    fn no_plain_byte_is_on_disk_and_no_part_file_is_left() {
        let dir = tempfile::tempdir().unwrap();
        let plain = bytes(5 * CHUNK);
        let path = sealed(dir.path(), &plain);
        let stored = fs::read(&path).unwrap();
        assert_eq!(stored.len(), HEADER + plain.len() + 5 * TAG);
        assert!(!stored
            .windows(64)
            .any(|window| window == &plain[1000..1064]));
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![OsString::from("blob")]);
    }

    #[test]
    fn a_file_sealed_from_a_file_gives_its_size_and_sha_and_fails_if_the_source_is_not_as_long_as_it_was(
    ) {
        let dir = tempfile::tempdir().unwrap();
        let plain = bytes(2 * CHUNK + 5);
        let from = dir.path().join("plain");
        fs::write(&from, &plain).unwrap();
        let to = dir.path().join("sealed");
        let (len, sha) = sealer(1).seal_file(&from, &to, AAD).unwrap();
        assert_eq!(
            (len, sha),
            (plain.len() as u64, format!("{:x}", Sha256::digest(&plain)))
        );
        assert_eq!(read(&to, AAD, 0, plain.len()).unwrap(), plain);
        // A source that is shorter than it was said to be leaves no file behind.
        let again = dir.path().join("again");
        assert!(sealer(1)
            .seal_stream(&plain[..100], 200, &again, AAD)
            .is_err());
        assert!(!again.exists() && !part_path(&again).exists());
        // One that is longer is not sealed as if it had stayed the same.
        assert!(sealer(1)
            .seal_stream(&plain[..300], 200, &again, AAD)
            .is_err());
        assert!(!again.exists() && !part_path(&again).exists());
    }

    #[test]
    fn a_changed_byte_a_cut_a_longer_file_another_binding_or_another_key_never_opens() {
        let dir = tempfile::tempdir().unwrap();
        let plain = bytes(3 * CHUNK);
        let path = sealed(dir.path(), &plain);
        let stored = fs::read(&path).unwrap();
        let broken = |name: &str, content: Vec<u8>| {
            let path = dir.path().join(name);
            fs::write(&path, content).unwrap();
            path
        };
        for at in [
            0,
            12,
            30,
            HEADER + 5,
            HEADER + CHUNK + TAG + 9,
            stored.len() - 1,
        ] {
            let mut flipped = stored.clone();
            flipped[at] ^= 1;
            let path = broken("flipped", flipped);
            assert!(sealer(1).verify(&path, AAD).is_err(), "byte {at}");
        }
        let cut = broken("cut", stored[..stored.len() - 1].to_vec());
        assert!(sealer(1).verify(&cut, AAD).is_err());
        let mut longer = stored.clone();
        longer.push(0);
        assert!(sealer(1).verify(&broken("longer", longer), AAD).is_err());
        // Chunks swapped place, and a chunk dropped from the end with the length left as it was.
        let step = CHUNK + TAG;
        let mut swapped = stored.clone();
        swapped[HEADER..HEADER + step].copy_from_slice(&stored[HEADER + step..HEADER + 2 * step]);
        swapped[HEADER + step..HEADER + 2 * step].copy_from_slice(&stored[HEADER..HEADER + step]);
        assert!(sealer(1).verify(&broken("swapped", swapped), AAD).is_err());
        assert!(read(&path, b"another", 0, 10).is_err());
        assert!(sealer(2).verify(&path, AAD).is_err());
        assert!(
            read(&path, AAD, 3 * CHUNK as u64 - 5, 6).is_err(),
            "past the end"
        );
        assert!(sealer(1).verify(&path, AAD).is_ok());
    }

    #[test]
    fn a_record_opens_whole_and_one_that_is_too_large_does_not() {
        let dir = tempfile::tempdir().unwrap();
        let path = sealed(dir.path(), b"{\"id\":1}");
        assert_eq!(sealer(1).open_record(&path, AAD).unwrap(), b"{\"id\":1}");
        let large = sealed(dir.path(), &bytes(MAX_RECORD as usize + 1));
        assert!(sealer(1).open_record(&large, AAD).is_err());
    }

    /// A file sealed by the first version of the format. It must keep opening: what members kept before an upgrade of the
    /// Core is taken back by the Core that is installed after it. Changing the format means a new magic and a way to open
    /// this one, not a change to this test.
    #[test]
    fn a_file_sealed_by_the_first_version_of_the_format_still_opens() {
        const GOLDEN: &str = "524345563100000000010000000000000000001a918abcb384c443eb82d4a1a90f91151d419cc436ad95b933c103d6cda7867197e81bfb2e57644b5cf749e8e222262db2d2c2a892cb709a3c6f42";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("golden");
        let bytes: Vec<u8> = (0..GOLDEN.len() / 2)
            .map(|n| u8::from_str_radix(&GOLDEN[2 * n..2 * n + 2], 16).unwrap())
            .collect();
        fs::write(&path, bytes).unwrap();
        let sealer = ChunkSealer::new(&[9; 32]);
        assert_eq!(
            sealer.open_record(&path, b"golden").unwrap(),
            b"golden evidence 0123456789"
        );
        assert!(sealer.open_record(&path, b"another").is_err());
        assert!(ChunkSealer::new(&[8; 32])
            .open_record(&path, b"golden")
            .is_err());
    }
}
