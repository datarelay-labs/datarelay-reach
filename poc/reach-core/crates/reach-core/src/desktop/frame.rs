//! A frame the RDP worker captured: its description, and the PNG it wrote to the session's private spool (the Node
//! `rdp_v1.mjs` capture checks and `rdp_frame_spool.mjs`).
//!
//! Frame bytes never travel through the control channel. The worker answers a capture with the frame's description
//! and a handle (`id`, `byteLength`, `sha256`) of a file in the `frames` directory beside its socket. The Core reads
//! that file once, only if it is the private regular file the worker owns, of exactly the announced size and
//! digest, and removes it afterwards in every case.

use reach_supervisor::current_uid;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

/// The largest PNG the worker may hand over.
pub(crate) const MAX_FRAME_BYTES: u64 = 40 * 1024 * 1024;
const MAX_WIDTH: u64 = 3840;
const MAX_HEIGHT: u64 = 2160;
const MAX_REVISION: u64 = 1 << 53;

/// The handle of a spooled picture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Spool {
    /// `image/png`, or `image/jpeg` for a working picture.
    pub(crate) media: &'static str,
    pub(crate) id: String,
    pub(crate) byte_length: u64,
    pub(crate) sha256: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Rect {
    pub(crate) x: u64,
    pub(crate) y: u64,
    pub(crate) width: u64,
    pub(crate) height: u64,
}

/// What the capture asked for, to check the answer against.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Asked {
    /// An exact revision.
    pub(crate) revision: Option<u64>,
    /// Only a frame newer than this one.
    pub(crate) since: Option<u64>,
    /// Only the part of the desktop that changed.
    pub(crate) cropped: bool,
    /// Only this part of the desktop.
    pub(crate) region: Option<Rect>,
    /// The picture may be reduced or enlarged, and says what it measures.
    pub(crate) scaled: bool,
    /// A picture to look at while working, which may be a JPEG. Evidence never is.
    pub(crate) working: bool,
}

/// The most time (ten minutes, in microseconds) a worker may say one stage of a capture took.
const MAX_TIMING_US: u64 = 600_000_000;

/// A described and spooled frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Frame {
    /// The size of the whole desktop.
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) revision: u64,
    pub(crate) captured_at: String,
    pub(crate) damage: Rect,
    /// The cropped region the picture holds, when the capture asked for the damage only or for a region.
    pub(crate) region: Option<Rect>,
    /// What the picture itself measures when it was reduced or enlarged; the region's own size otherwise.
    pub(crate) image: Option<(u32, u32)>,
    /// Where the worker's time for this capture went (copy, shape, encode, publish), in microseconds, when it said.
    pub(crate) timing: Option<[u64; 4]>,
    pub(crate) spool: Spool,
}

impl Frame {
    /// The size of the picture in pixels.
    pub(crate) fn picture(&self) -> (u32, u32) {
        self.image
            .or_else(|| {
                self.region
                    .map(|region| (region.width as u32, region.height as u32))
            })
            .unwrap_or((self.width, self.height))
    }
}

fn exact(object: &serde_json::Map<String, Value>, names: &[&str]) -> bool {
    object.len() == names.len() && names.iter().all(|name| object.contains_key(*name))
}

fn is_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(super) fn rect(value: &Value) -> Option<Rect> {
    let fields = value.as_object()?;
    if !exact(fields, &["x", "y", "width", "height"]) {
        return None;
    }
    let get = |name: &str| fields.get(name)?.as_u64().filter(|n| *n <= MAX_REVISION);
    Some(Rect {
        x: get("x")?,
        y: get("y")?,
        width: get("width")?,
        height: get("height")?,
    })
}

/// `YYYY-MM-DDTHH:MM:SS.mmmZ`, the one form `Date.toISOString` writes, naming a real moment.
fn is_iso_instant(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != 24 || !text.is_ascii() {
        return false;
    }
    for (at, expected) in [
        (4, b'-'),
        (7, b'-'),
        (10, b'T'),
        (13, b':'),
        (16, b':'),
        (19, b'.'),
        (23, b'Z'),
    ] {
        if bytes[at] != expected {
            return false;
        }
    }
    let number = |from: usize, to: usize| -> Option<u32> {
        let part = &text[from..to];
        part.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| part.parse().ok())
            .flatten()
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        number(0, 4),
        number(5, 7),
        number(8, 10),
        number(11, 13),
        number(14, 16),
        number(17, 19),
    ) else {
        return false;
    };
    if number(20, 23).is_none() {
        return false;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&day) && hour < 24 && minute < 60 && second < 60
}

/// Parses the handle of a spooled picture of the given `format` for the worker `generation`.
pub(crate) fn parse_spool(value: &Value, generation: u64, format: &str) -> Option<Spool> {
    let media = match format {
        "png" => "image/png",
        "jpeg" => "image/jpeg",
        _ => return None,
    };
    let fields = value.as_object()?;
    if !exact(
        fields,
        &["id", "ownerGeneration", "mediaType", "sha256", "byteLength"],
    ) {
        return None;
    }
    let id = fields.get("id")?.as_str()?;
    let sha256 = fields.get("sha256")?.as_str()?;
    let length = fields.get("byteLength")?.as_str()?;
    // A decimal string without a sign or leading zero.
    let canonical = length == "0"
        || (!length.is_empty()
            && length.len() <= 20
            && !length.starts_with('0')
            && length.bytes().all(|b| b.is_ascii_digit()));
    let byte_length: u64 = canonical.then(|| length.parse().ok()).flatten()?;
    (is_hex(id, 16)
        && is_hex(sha256, 64)
        && fields.get("ownerGeneration")?.as_str()? == generation.to_string()
        && fields.get("mediaType")?.as_str()? == media
        && (1..=MAX_FRAME_BYTES).contains(&byte_length))
    .then(|| Spool {
        media,
        id: id.to_owned(),
        byte_length,
        sha256: sha256.to_owned(),
    })
}

/// Checks a capture answer against what was asked. `None` for anything the worker may not say.
pub(crate) fn parse(result: &Value, spool: &Value, generation: u64, asked: Asked) -> Option<Frame> {
    let fields = result.as_object()?;
    let format = fields.get("format")?.as_str()?;
    if format != "png" && !(asked.working && format == "jpeg") {
        return None;
    }
    let spool = parse_spool(spool, generation, format)?;
    let mut names = vec![
        "width",
        "height",
        "format",
        "capturedAt",
        "revision",
        "damage",
    ];
    if asked.cropped || asked.region.is_some() {
        names.push("region");
    }
    // The picture says what it measures only when it is not the region's own size, and only when it may have been scaled.
    let has_image = fields.contains_key("image");
    if has_image && !asked.scaled {
        return None;
    }
    if has_image {
        names.push("image");
    }
    if fields.contains_key("timing") {
        names.push("timing");
    }
    if !exact(fields, &names) {
        return None;
    }
    let width = fields
        .get("width")?
        .as_u64()
        .filter(|n| (1..=MAX_WIDTH).contains(n))?;
    let height = fields
        .get("height")?
        .as_u64()
        .filter(|n| (1..=MAX_HEIGHT).contains(n))?;
    let revision = fields
        .get("revision")?
        .as_u64()
        .filter(|n| (1..=MAX_REVISION).contains(n))?;
    if asked.revision.is_some_and(|wanted| wanted != revision)
        || asked.since.is_some_and(|since| since >= revision)
    {
        return None;
    }
    let captured_at = fields.get("capturedAt")?.as_str()?;
    if !is_iso_instant(captured_at) {
        return None;
    }
    let damage = rect(fields.get("damage")?)?;
    if damage.width == 0
        || damage.height == 0
        || damage.x + damage.width > width
        || damage.y + damage.height > height
    {
        return None;
    }
    let region = if asked.cropped || asked.region.is_some() {
        let region = rect(fields.get("region")?)?;
        match asked.region {
            // A region capture holds exactly the region asked for, wholly on the desktop.
            Some(wanted) => {
                if region != wanted
                    || region.width == 0
                    || region.height == 0
                    || region.x + region.width > width
                    || region.y + region.height > height
                {
                    return None;
                }
            }
            // A cropped capture holds exactly the damaged part.
            None => {
                if region != damage {
                    return None;
                }
            }
        }
        Some(region)
    } else {
        None
    };
    let image = if has_image {
        let size = fields.get("image")?.as_object()?;
        if !exact(size, &["width", "height"]) {
            return None;
        }
        let side =
            |name: &str, most: u64| size.get(name)?.as_u64().filter(|n| (1..=most).contains(n));
        Some((
            side("width", MAX_WIDTH)? as u32,
            side("height", MAX_HEIGHT)? as u32,
        ))
    } else {
        None
    };
    // What the worker measured of its own time, as four plain counts (a worker may say nothing of it).
    let timing = match fields.get("timing") {
        None => None,
        Some(value) => {
            let object = value.as_object()?;
            if !exact(object, &["copy_us", "shape_us", "encode_us", "publish_us"]) {
                return None;
            }
            let count = |name: &str| object.get(name)?.as_u64().filter(|n| *n <= MAX_TIMING_US);
            Some([
                count("copy_us")?,
                count("shape_us")?,
                count("encode_us")?,
                count("publish_us")?,
            ])
        }
    };
    Some(Frame {
        width: width as u32,
        height: height as u32,
        revision,
        captured_at: captured_at.to_owned(),
        damage,
        region,
        image,
        timing,
        spool,
    })
}

/// Reads the spooled PNG from the session's `frames` directory and removes it. The file must be the private regular
/// file of this process's user, of exactly the announced size, and its SHA-256 must be the announced one.
pub(crate) fn read(frames: &Path, spool: &Spool) -> io::Result<Vec<u8>> {
    let path = frames.join(&spool.id);
    let result = read_verified(&path, spool);
    // The file is consumed whatever happened: a frame is read once.
    let _ = fs::remove_file(&path);
    result
}

fn read_verified(path: &Path, spool: &Spool) -> io::Result<Vec<u8>> {
    let bad = |message: &'static str| io::Error::new(io::ErrorKind::InvalidData, message);
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != current_uid()
        || meta.mode() & 0o777 != 0o600
        || meta.len() != spool.byte_length
    {
        return Err(bad("frame file is not the announced private file"));
    }
    // One byte more than announced, so a file that grew is noticed.
    let mut bytes = Vec::with_capacity(spool.byte_length as usize + 1);
    (&mut file)
        .take(spool.byte_length + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 != spool.byte_length {
        return Err(bad("frame file changed size"));
    }
    if format!("{:x}", Sha256::digest(&bytes)) != spool.sha256 {
        return Err(bad("frame digest mismatch"));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    fn handle(generation: u64) -> Value {
        json!({"id": "00000000000000a1", "ownerGeneration": generation.to_string(),
               "mediaType": "image/png", "sha256": "ab".repeat(32), "byteLength": "1234"})
    }

    fn result() -> Value {
        json!({"width": 1920, "height": 1080, "format": "png", "capturedAt": "2026-12-15T01:02:03.004Z",
               "revision": 7, "damage": {"x": 0, "y": 0, "width": 1920, "height": 1080}})
    }

    #[test]
    fn a_capture_answer_is_checked_field_by_field() {
        let frame = parse(&result(), &handle(5), 5, Asked::default()).unwrap();
        assert_eq!((frame.width, frame.height, frame.revision), (1920, 1080, 7));
        assert_eq!(frame.spool.byte_length, 1234);
        assert_eq!(frame.spool.id, "00000000000000a1");
        assert!(frame.region.is_none());
        // Exact revision and "newer than" are both held to the answer.
        let exact_revision = |revision| Asked {
            revision: Some(revision),
            ..Asked::default()
        };
        assert!(parse(&result(), &handle(5), 5, exact_revision(7)).is_some());
        assert!(parse(&result(), &handle(5), 5, exact_revision(6)).is_none());
        let since = |since| Asked {
            since: Some(since),
            ..Asked::default()
        };
        assert!(parse(&result(), &handle(5), 5, since(6)).is_some());
        assert!(parse(&result(), &handle(5), 5, since(7)).is_none());
        assert!(parse(&result(), &handle(5), 5, since(8)).is_none());
        for (name, change) in [
            ("zero width", json!({"width": 0})),
            ("wide", json!({"width": 3841})),
            ("tall", json!({"height": 2161})),
            ("other format", json!({"format": "jpeg"})),
            ("zero revision", json!({"revision": 0})),
            ("huge revision", json!({"revision": (1u64 << 53) + 1})),
            ("fractional revision", json!({"revision": 1.5})),
            ("string revision", json!({"revision": "7"})),
            ("loose time", json!({"capturedAt": "2026-12-15T01:02:03Z"})),
            (
                "offset time",
                json!({"capturedAt": "2026-12-15T01:02:03.004+00:00"}),
            ),
            (
                "impossible day",
                json!({"capturedAt": "2026-02-30T01:02:03.004Z"}),
            ),
            (
                "impossible hour",
                json!({"capturedAt": "2026-12-15T24:02:03.004Z"}),
            ),
            (
                "empty damage",
                json!({"damage": {"x": 0, "y": 0, "width": 0, "height": 5}}),
            ),
            (
                "damage outside",
                json!({"damage": {"x": 1000, "y": 0, "width": 1000, "height": 5}}),
            ),
            (
                "damage with extra",
                json!({"damage": {"x": 0, "y": 0, "width": 1, "height": 1, "z": 0}}),
            ),
            ("unknown field", json!({"extra": 1})),
        ] {
            let mut bad = result();
            bad.as_object_mut()
                .unwrap()
                .extend(change.as_object().unwrap().clone());
            assert!(
                parse(&bad, &handle(5), 5, Asked::default()).is_none(),
                "{name}"
            );
        }
        let mut missing = result();
        missing.as_object_mut().unwrap().remove("damage");
        assert!(parse(&missing, &handle(5), 5, Asked::default()).is_none());
        let leap = json!({"capturedAt": "2028-02-29T23:59:59.999Z"});
        let mut result = result();
        result
            .as_object_mut()
            .unwrap()
            .extend(leap.as_object().unwrap().clone());
        assert!(parse(&result, &handle(5), 5, Asked::default()).is_some());
    }

    #[test]
    fn a_cropped_capture_holds_exactly_the_damaged_region() {
        let cropped = Asked {
            cropped: true,
            ..Asked::default()
        };
        let mut answer = result();
        answer["damage"] = json!({"x": 10, "y": 20, "width": 30, "height": 40});
        // Without the region the answer is not what was asked for.
        assert!(parse(&answer, &handle(5), 5, cropped).is_none());
        answer["region"] = json!({"x": 10, "y": 20, "width": 30, "height": 40});
        let frame = parse(&answer, &handle(5), 5, cropped).unwrap();
        assert_eq!(frame.region, Some(frame.damage));
        assert_eq!((frame.width, frame.height), (1920, 1080));
        answer["region"] = json!({"x": 10, "y": 20, "width": 30, "height": 41});
        assert!(parse(&answer, &handle(5), 5, cropped).is_none());
        // A region the capture did not ask for is not accepted.
        answer["region"] = json!({"x": 10, "y": 20, "width": 30, "height": 40});
        assert!(parse(&answer, &handle(5), 5, Asked::default()).is_none());
    }

    #[test]
    fn the_spool_handle_must_be_this_workers_png_within_the_limit() {
        assert!(parse_spool(&handle(5), 5, "png").is_some());
        assert!(parse_spool(&handle(5), 6, "png").is_none());
        for (name, change) in [
            ("short id", json!({"id": "a1"})),
            ("upper id", json!({"id": "00000000000000A1"})),
            ("other media", json!({"mediaType": "image/jpeg"})),
            ("short digest", json!({"sha256": "ab"})),
            ("number length", json!({"byteLength": 1234})),
            ("zero length", json!({"byteLength": "0"})),
            ("leading zero", json!({"byteLength": "0123"})),
            ("signed length", json!({"byteLength": "-5"})),
            (
                "too large",
                json!({"byteLength": (MAX_FRAME_BYTES + 1).to_string()}),
            ),
            ("extra field", json!({"path": "/etc/passwd"})),
        ] {
            let mut bad = handle(5);
            bad.as_object_mut()
                .unwrap()
                .extend(change.as_object().unwrap().clone());
            assert!(parse_spool(&bad, 5, "png").is_none(), "{name}");
        }
        let largest = json!({"byteLength": MAX_FRAME_BYTES.to_string()});
        let mut ok = handle(5);
        ok.as_object_mut()
            .unwrap()
            .extend(largest.as_object().unwrap().clone());
        assert!(parse_spool(&ok, 5, "png").is_some());
    }

    fn spool_of(bytes: &[u8]) -> Spool {
        Spool {
            id: "00000000000000a1".into(),
            byte_length: bytes.len() as u64,
            sha256: format!("{:x}", Sha256::digest(bytes)),
            media: "image/png",
        }
    }

    fn place(dir: &Path, name: &str, bytes: &[u8], mode: u32) {
        let path = dir.join(name);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn a_frame_is_read_once_when_file_size_and_digest_match_and_is_gone_afterwards() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = b"\x89PNG synthetic frame".to_vec();
        let spool = spool_of(&bytes);
        place(dir.path(), &spool.id, &bytes, 0o600);
        assert_eq!(read(dir.path(), &spool).unwrap(), bytes);
        assert!(!dir.path().join(&spool.id).exists());
        assert!(read(dir.path(), &spool).is_err());
    }

    #[test]
    fn a_frame_file_that_is_not_what_was_announced_is_refused_and_still_removed() {
        let bytes = b"\x89PNG synthetic frame".to_vec();
        let spool = spool_of(&bytes);
        let refused = |prepare: &dyn Fn(&Path)| {
            let dir = tempfile::tempdir().unwrap();
            prepare(dir.path());
            let result = read(dir.path(), &spool);
            assert!(result.is_err());
            // Whatever was there is not left behind (a symlink is removed, not followed).
            assert!(fs::symlink_metadata(dir.path().join(&spool.id)).is_err());
        };
        // Readable by others.
        refused(&|dir| place(dir, &spool.id, &bytes, 0o644));
        refused(&|dir| place(dir, &spool.id, &bytes, 0o660));
        // Other contents of the same size, shorter, longer.
        refused(&|dir| place(dir, &spool.id, &vec![1; bytes.len()], 0o600));
        refused(&|dir| place(dir, &spool.id, &bytes[..bytes.len() - 1], 0o600));
        refused(&|dir| place(dir, &spool.id, &[bytes.clone(), vec![0]].concat(), 0o600));
        // A symlink to a correct file, and a directory.
        refused(&|dir| {
            place(dir, "elsewhere", &bytes, 0o600);
            std::os::unix::fs::symlink(dir.join("elsewhere"), dir.join(&spool.id)).unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join(&spool.id)).unwrap();
        assert!(read(dir.path(), &spool).is_err());
    }
}
