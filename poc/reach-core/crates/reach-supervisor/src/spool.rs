//! Result spool. A result too large for one frame travels as a file in the worker's
//! verified tmpfs profile directory plus a small handle in the RESPONSE (`spool`).
//! Format and checks follow `poc/worker-host/result_spool.mjs`: the handle names a
//! lower-case UUID file, the generation that wrote it, a digest and an exact length;
//! the file must be a regular file owned by this UID, opened without following links,
//! of exactly the stated length and digest. The file is deleted after the read, even on
//! failure, and a result nobody is waiting for is discarded unread.

use crate::reap::current_uid;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

pub const MEDIA_TYPE: &str = "application/json";
pub const MAX_RESULT_BYTES: u64 = 4 * 1024 * 1024;
/// An artifact the Core takes over travels as raw bytes: no encoding, no frame.
pub const EXPORT_MEDIA_TYPE: &str = "application/octet-stream";
/// The artifact store's per-file limit.
pub const MAX_EXPORT_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug)]
pub enum SpoolError {
    InvalidHandle,
    InvalidFile,
    InvalidDigest,
    InvalidResult,
    Io(io::Error),
}

pub(crate) fn lower_uuid(id: &str) -> bool {
    let groups: Vec<&str> = id.split('-').collect();
    let lengths = [8, 4, 4, 4, 12];
    groups.len() == 5
        && groups.iter().zip(lengths).all(|(group, len)| {
            group.len() == len
                && group
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

fn canonical_u64(text: &str) -> Option<u64> {
    let canonical = text == "0"
        || (!text.is_empty()
            && text.len() <= 20
            && !text.starts_with('0')
            && text.bytes().all(|b| b.is_ascii_digit()));
    if canonical {
        text.parse().ok()
    } else {
        None
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn digest_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

struct Handle<'a> {
    id: &'a str,
    sha256: &'a str,
    size: u64,
}

fn parse<'a>(
    spool: &'a Value,
    generation: u64,
    media: &str,
    max: u64,
) -> Result<Handle<'a>, SpoolError> {
    let text = |key: &str| spool.get(key).and_then(Value::as_str);
    let id = text("id").filter(|id| lower_uuid(id));
    let sha256 = text("sha256").filter(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    let size = text("byteLength")
        .and_then(canonical_u64)
        .filter(|n| *n <= max);
    let owner = text("ownerGeneration") == Some(generation.to_string().as_str());
    match (id, sha256, size) {
        (Some(id), Some(sha256), Some(size)) if owner && text("mediaType") == Some(media) => {
            Ok(Handle { id, sha256, size })
        }
        _ => Err(SpoolError::InvalidHandle),
    }
}

/// Read (or, with `discard`, only delete) the spooled result. The file is always removed.
pub fn read_result(
    directory: &Path,
    spool: &Value,
    generation: u64,
    discard: bool,
) -> Result<Option<Value>, SpoolError> {
    let handle = parse(spool, generation, MEDIA_TYPE, MAX_RESULT_BYTES)?;
    let path = directory.join(handle.id);
    let result = (|| {
        if discard {
            return Ok(None);
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .map_err(SpoolError::Io)?;
        let info = file.metadata().map_err(SpoolError::Io)?;
        if !info.is_file() || info.uid() != current_uid() || info.size() != handle.size {
            return Err(SpoolError::InvalidFile);
        }
        let mut bytes = Vec::with_capacity(handle.size as usize + 1);
        file.take(handle.size + 1)
            .read_to_end(&mut bytes)
            .map_err(SpoolError::Io)?;
        if bytes.len() as u64 != handle.size || digest_hex(&bytes) != handle.sha256 {
            return Err(SpoolError::InvalidDigest);
        }
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| SpoolError::InvalidResult)?;
        if value.is_object() {
            Ok(Some(value))
        } else {
            Err(SpoolError::InvalidResult)
        }
    })();
    let _ = fs::remove_file(&path);
    result
}

/// An artifact a worker hands to the Core: the verified open file (a regular file of this UID, opened without following
/// links, of exactly the stated length) and the digest the worker states. The digest is checked by whoever reads the bytes
/// (the artifact store hashes while it copies), so nothing is read twice. The file is deleted when this is dropped.
pub struct Export {
    file: fs::File,
    path: std::path::PathBuf,
    size: u64,
    sha256: String,
}

impl Export {
    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

impl Read for Export {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.file.read(buffer)
    }
}

impl Drop for Export {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Open an exported artifact. A handle that does not parse names no file and deletes nothing; a parsed handle whose file
/// is not what it states is deleted (a link is unlinked, never followed).
pub fn open_export(directory: &Path, spool: &Value, generation: u64) -> Result<Export, SpoolError> {
    let handle = parse(spool, generation, EXPORT_MEDIA_TYPE, MAX_EXPORT_BYTES)?;
    let path = directory.join(handle.id);
    let opened = (|| {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .map_err(SpoolError::Io)?;
        let info = file.metadata().map_err(SpoolError::Io)?;
        if !info.is_file() || info.uid() != current_uid() || info.size() != handle.size {
            return Err(SpoolError::InvalidFile);
        }
        Ok(file)
    })();
    match opened {
        Ok(file) => Ok(Export {
            file,
            path,
            size: handle.size,
            sha256: handle.sha256.to_owned(),
        }),
        Err(error) => {
            let _ = fs::remove_file(&path);
            Err(error)
        }
    }
}

/// Producer side (worker or test double): publish `result` as a spool handle when it
/// does not fit `max_payload`. Used by tests and by a Rust worker.
pub fn publish_result(
    directory: &Path,
    result: &Value,
    generation: u64,
    max_payload: usize,
    id: &str,
) -> io::Result<Value> {
    let inline = serde_json::json!({ "status": "OK", "result": result });
    if serde_json::to_vec(&inline)?.len() <= max_payload {
        return Ok(inline);
    }
    let bytes = serde_json::to_vec(result)?;
    if bytes.len() as u64 > MAX_RESULT_BYTES {
        return Err(io::Error::other("Result exceeds spool capacity"));
    }
    let response = serde_json::json!({
        "status": "OK",
        "spool": {
            "id": id,
            "sha256": digest_hex(&bytes),
            "byteLength": bytes.len().to_string(),
            "mediaType": MEDIA_TYPE,
            "ownerGeneration": generation.to_string(),
        }
    });
    if serde_json::to_vec(&response)?.len() > max_payload {
        return Err(io::Error::other("Result handle exceeds frame limit"));
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join(id))?;
    io::Write::write_all(&mut file, &bytes)?;
    Ok(response)
}

/// A random lower-case version-4 UUID, the form of a spool file name.
pub fn random_id() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let h = hex(&bytes);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

/// Core side of the other direction: stage `value` (a saved browser state) as a spool file in
/// the worker's directory and return the handle the worker reads once. The worker verifies the
/// generation, length and digest exactly as the Core does for a result, and deletes the file.
pub fn stage_state(
    directory: &Path,
    value: &Value,
    generation: u64,
    id: &str,
) -> io::Result<Value> {
    if !lower_uuid(id) || !value.is_object() {
        return Err(io::Error::other("Invalid staged state"));
    }
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() as u64 > MAX_RESULT_BYTES {
        return Err(io::Error::other("State exceeds spool capacity"));
    }
    let handle = serde_json::json!({
        "id": id,
        "sha256": digest_hex(&bytes),
        "byteLength": bytes.len().to_string(),
        "mediaType": MEDIA_TYPE,
        "ownerGeneration": generation.to_string(),
    });
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join(id))?;
    io::Write::write_all(&mut file, &bytes)?;
    Ok(handle)
}

/// Core side of lending a file to a worker: copy `source` (exactly `size` bytes whose digest is `sha256`, at most
/// `MAX_EXPORT_BYTES`) into the worker's directory as a new private file named `id`, and return the handle the worker checks
/// and consumes. The copy is verified while it is written; a source that is short, long or different leaves no file.
pub fn stage_import(
    directory: &Path,
    source: &mut dyn Read,
    size: u64,
    sha256: &str,
    generation: u64,
    id: &str,
) -> io::Result<Value> {
    if !lower_uuid(id) || size > MAX_EXPORT_BYTES || sha256.len() != 64 || !is_lower_hex(sha256) {
        return Err(io::Error::other("Invalid staged import"));
    }
    let path = directory.join(id);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    let copied = (|| -> io::Result<()> {
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; 256 * 1024];
        let mut total = 0u64;
        loop {
            let read = source.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            total += read as u64;
            if total > size {
                return Err(io::Error::other("Import is longer than described"));
            }
            hasher.update(&buffer[..read]);
            io::Write::write_all(&mut file, &buffer[..read])?;
        }
        if total != size || hex(&hasher.finalize()) != sha256 {
            return Err(io::Error::other("Import is not what it was described as"));
        }
        Ok(())
    })();
    drop(file);
    if let Err(error) = copied {
        let _ = fs::remove_file(&path);
        return Err(error);
    }
    Ok(serde_json::json!({
        "id": id,
        "sha256": sha256,
        "byteLength": size.to_string(),
        "mediaType": EXPORT_MEDIA_TYPE,
        "ownerGeneration": generation.to_string(),
    }))
}

fn is_lower_hex(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ID: &str = "0b9f3a1e-2c44-4d7a-9a51-6f0f5c2d8e11";

    fn dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("reach-spool-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn big() -> Value {
        json!({ "rows": (0..1000).map(|n| format!("row-{n}")).collect::<Vec<_>>() })
    }

    #[test]
    fn small_results_stay_inline_large_ones_spool_and_are_read_once_then_deleted() {
        let d = dir("roundtrip");
        let inline = publish_result(&d, &json!({ "a": 1 }), 5, 4096, ID).unwrap();
        assert_eq!(inline["result"]["a"], 1);
        let handle = publish_result(&d, &big(), 5, 4096, ID).unwrap();
        assert!(handle.get("result").is_none());
        let spool = &handle["spool"];
        assert!(d.join(ID).exists());
        assert_eq!(read_result(&d, spool, 5, false).unwrap().unwrap(), big());
        assert!(
            !d.join(ID).exists(),
            "the spool file is deleted after the read"
        );
        assert!(matches!(
            read_result(&d, spool, 5, false),
            Err(SpoolError::Io(_))
        ));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_discarded_result_is_deleted_unread() {
        let d = dir("discard");
        let handle = publish_result(&d, &big(), 5, 4096, ID).unwrap();
        assert!(read_result(&d, &handle["spool"], 5, true)
            .unwrap()
            .is_none());
        assert!(!d.join(ID).exists());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_handle_from_another_generation_or_with_bad_fields_is_refused() {
        let d = dir("handle");
        let handle = publish_result(&d, &big(), 5, 4096, ID).unwrap();
        let spool = handle["spool"].clone();
        assert!(matches!(
            read_result(&d, &spool, 6, false),
            Err(SpoolError::InvalidHandle)
        ));
        for (key, value) in [
            ("id", json!("../../etc/passwd")),
            ("id", json!(ID.to_uppercase())),
            ("sha256", json!("abc")),
            ("byteLength", json!("0123")),
            ("byteLength", json!("5000000")),
            ("mediaType", json!("text/plain")),
            ("ownerGeneration", json!("05")),
        ] {
            let mut bad = spool.clone();
            bad[key] = value;
            assert!(
                matches!(
                    read_result(&d, &bad, 5, false),
                    Err(SpoolError::InvalidHandle)
                ),
                "{key}"
            );
        }
        assert!(read_result(&d, &json!(null), 5, false).is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn tampered_length_digest_links_and_non_objects_are_refused_and_deleted() {
        let d = dir("tamper");
        // Digest mismatch.
        let handle = publish_result(&d, &big(), 5, 4096, ID).unwrap();
        let mut bytes = fs::read(d.join(ID)).unwrap();
        bytes[3] ^= 1;
        fs::write(d.join(ID), &bytes).unwrap();
        assert!(matches!(
            read_result(&d, &handle["spool"], 5, false),
            Err(SpoolError::InvalidDigest)
        ));
        assert!(!d.join(ID).exists());
        // Length mismatch.
        let handle = publish_result(&d, &big(), 5, 4096, ID).unwrap();
        fs::write(d.join(ID), b"short").unwrap();
        assert!(matches!(
            read_result(&d, &handle["spool"], 5, false),
            Err(SpoolError::InvalidFile)
        ));
        // A symlink in place of the file is never followed.
        let handle = publish_result(&d, &big(), 5, 4096, ID).unwrap();
        fs::remove_file(d.join(ID)).unwrap();
        fs::write(d.join("target"), b"{}").unwrap();
        std::os::unix::fs::symlink(d.join("target"), d.join(ID)).unwrap();
        assert!(read_result(&d, &handle["spool"], 5, false).is_err());
        assert!(d.join("target").exists(), "the link target is untouched");
        // A valid file whose content is not a JSON object.
        let array = b"[1,2,3]";
        fs::write(d.join(ID), array).unwrap();
        let spool = json!({
            "id": ID, "sha256": digest_hex(array), "byteLength": array.len().to_string(),
            "mediaType": MEDIA_TYPE, "ownerGeneration": "5",
        });
        assert!(matches!(
            read_result(&d, &spool, 5, false),
            Err(SpoolError::InvalidResult)
        ));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn oversize_results_cannot_be_published() {
        let d = dir("oversize");
        let huge = json!({ "blob": "x".repeat(5 * 1024 * 1024) });
        assert!(publish_result(&d, &huge, 5, 4096, ID).is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    fn export_handle(d: &std::path::Path, bytes: &[u8]) -> Value {
        fs::write(d.join(ID), bytes).unwrap();
        json!({
            "id": ID, "sha256": digest_hex(bytes), "byteLength": bytes.len().to_string(),
            "mediaType": EXPORT_MEDIA_TYPE, "ownerGeneration": "5",
        })
    }

    #[test]
    fn an_export_opens_as_a_verified_open_file_and_is_deleted_when_the_taker_is_done() {
        let d = dir("export");
        let bytes: Vec<u8> = (0..200_000u32).map(|n| (n % 251) as u8).collect();
        let handle = export_handle(&d, &bytes);
        let mut export = open_export(&d, &handle, 5).unwrap();
        assert_eq!(export.size(), bytes.len() as u64);
        assert_eq!(export.sha256(), digest_hex(&bytes));
        let mut read = Vec::new();
        export.read_to_end(&mut read).unwrap();
        assert_eq!(read, bytes);
        assert!(d.join(ID).exists());
        drop(export);
        assert!(!d.join(ID).exists(), "the export file goes with its taker");
        assert!(
            open_export(&d, &handle, 5).is_err(),
            "an export is taken once"
        );
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_export_handle_from_another_generation_or_with_bad_fields_is_refused() {
        let d = dir("export-handle");
        let handle = export_handle(&d, b"payload");
        assert!(matches!(
            open_export(&d, &handle, 6),
            Err(SpoolError::InvalidHandle)
        ));
        for (key, value) in [
            ("id", json!("../../etc/passwd")),
            ("sha256", json!("abc")),
            ("byteLength", json!("0123")),
            ("byteLength", json!((MAX_EXPORT_BYTES + 1).to_string())),
            ("mediaType", json!(MEDIA_TYPE)),
            ("ownerGeneration", json!("05")),
        ] {
            let mut bad = handle.clone();
            bad[key] = value;
            assert!(
                matches!(open_export(&d, &bad, 5), Err(SpoolError::InvalidHandle)),
                "{key}"
            );
        }
        assert!(
            d.join(ID).exists(),
            "a refused handle names no file the Core may delete"
        );
        // A result handle is not an export handle, and the reverse.
        let mut result = handle.clone();
        result["mediaType"] = json!(MEDIA_TYPE);
        assert!(open_export(&d, &result, 5).is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_wrong_length_or_a_link_is_refused_and_the_export_is_deleted() {
        let d = dir("export-tamper");
        let handle = export_handle(&d, b"payload");
        fs::write(d.join(ID), b"short").unwrap();
        assert!(matches!(
            open_export(&d, &handle, 5),
            Err(SpoolError::InvalidFile)
        ));
        assert!(!d.join(ID).exists());
        let handle = export_handle(&d, b"payload");
        fs::remove_file(d.join(ID)).unwrap();
        fs::write(d.join("target"), b"payload").unwrap();
        std::os::unix::fs::symlink(d.join("target"), d.join(ID)).unwrap();
        assert!(open_export(&d, &handle, 5).is_err());
        assert!(d.join("target").exists(), "the link target is untouched");
        fs::remove_dir_all(&d).unwrap();
    }
}

#[cfg(test)]
mod import_tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    const ID: &str = "5a1f0c52-8b1e-4f7d-bb3a-2d9c4e6f7a10";

    fn directory(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("reach-import-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_lent_file_is_copied_verified_and_named_by_a_handle() {
        let d = directory("ok");
        let bytes: Vec<u8> = (0..700_000u32).map(|n| (n % 251) as u8).collect();
        let sha = digest_hex(&bytes);
        let handle =
            stage_import(&d, &mut bytes.as_slice(), bytes.len() as u64, &sha, 9, ID).unwrap();
        assert_eq!(
            handle,
            json!({"id": ID, "sha256": sha, "byteLength": bytes.len().to_string(),
                   "mediaType": EXPORT_MEDIA_TYPE, "ownerGeneration": "9"})
        );
        assert_eq!(fs::read(d.join(ID)).unwrap(), bytes);
        assert_eq!(
            fs::metadata(d.join(ID)).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // A name that is already taken is never overwritten.
        assert!(stage_import(&d, &mut bytes.as_slice(), bytes.len() as u64, &sha, 9, ID).is_err());
        assert_eq!(fs::read(d.join(ID)).unwrap(), bytes);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_source_that_is_not_what_it_was_described_as_leaves_no_file() {
        let d = directory("bad");
        let bytes = b"described bytes".to_vec();
        let sha = digest_hex(&bytes);
        let size = bytes.len() as u64;
        let mut other = bytes.clone();
        other[0] ^= 1;
        let mut longer = bytes.clone();
        longer.push(b'x');
        struct Breaks(usize);
        impl Read for Breaks {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                if self.0 == 0 {
                    return Err(io::Error::other("source failed"));
                }
                self.0 -= 1;
                buffer[0] = b'd';
                Ok(1)
            }
        }
        type Case = (&'static str, Box<dyn Read>, u64, String, &'static str);
        let cases: Vec<Case> = vec![
            (
                "different",
                Box::new(std::io::Cursor::new(other)),
                size,
                sha.clone(),
                ID,
            ),
            (
                "longer",
                Box::new(std::io::Cursor::new(longer)),
                size,
                sha.clone(),
                ID,
            ),
            (
                "shorter",
                Box::new(std::io::Cursor::new(bytes[..5].to_vec())),
                size,
                sha.clone(),
                ID,
            ),
            ("failing", Box::new(Breaks(3)), size, sha.clone(), ID),
            (
                "size",
                Box::new(std::io::Cursor::new(bytes.clone())),
                MAX_EXPORT_BYTES + 1,
                sha.clone(),
                ID,
            ),
            (
                "digest",
                Box::new(std::io::Cursor::new(bytes.clone())),
                size,
                "ABC".into(),
                ID,
            ),
            (
                "id",
                Box::new(std::io::Cursor::new(bytes.clone())),
                size,
                sha.clone(),
                "../escape",
            ),
        ];
        for (name, mut source, size, sha, id) in cases {
            assert!(
                stage_import(&d, &mut *source, size, &sha, 1, id).is_err(),
                "{name}"
            );
            assert_eq!(fs::read_dir(&d).unwrap().count(), 0, "{name} left a file");
        }
        let _ = fs::remove_dir_all(&d);
    }
}
