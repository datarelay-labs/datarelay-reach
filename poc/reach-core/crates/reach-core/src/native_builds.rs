//! The product builds the Native API may be used on, as far as this deployment decides it.
//!
//! A release ships its own approvals with the worker (`poc/browser/build_approvals.json`). This file of the operator adds
//! builds to them or withdraws some. A new build goes through two steps: as a candidate it is only read, and Core notes
//! which of the reviewed reads it answered in the form they are checked for; with all of them noted it can be approved,
//! and what may be written there is named one by one. The worker checks every entry again and knows nothing of a build
//! without one.
use crate::config::{invalid, secret_bytes, Config};
use reach_state::StateStore;
use reach_sync::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    io::Write as _,
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
};

/// What an approval can allow, besides reading lists. The worker says what each word means.
pub(crate) const WORDS: [&str; 8] = [
    "alert.read",
    "ath.create",
    "case.comment",
    "case.tags",
    "alert.status",
    "alert.tag",
    "query.preview",
    "ath.history",
];
/// The words that can be narrowed to named tenants.
const FOR_TENANTS: [&str; 2] = ["query.preview", "ath.history"];
/// The reads a candidate has to answer before it is approved. Every one is checked field by field when it is read.
pub(crate) const TRIAL: [&str; 4] = [
    "soc.case.list",
    "soc.case.inventory",
    "soc.case.evidence",
    "soc.alert.detail",
];
const NAMESPACE: &str = "native-builds";
const MAX_BUILDS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Candidate,
    Approved,
    Withdrawn,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Build {
    pub build_sha256: String,
    pub label: String,
    pub origins: Vec<String>,
    pub stage: Stage,
    pub allow: Vec<String>,
    /// The tenants a word of `allow` is for. A word that is not named here is for every tenant of the account.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tenants: BTreeMap<String, Vec<String>>,
    /// What the approval rests on: when each read of the trial was last answered (milliseconds, UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified: Option<BTreeMap<String, u64>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u32,
    builds: Vec<Build>,
}

pub(crate) fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn origin(value: &str) -> bool {
    value.len() <= 300
        && url::Url::parse(value)
            .is_ok_and(|url| url.scheme() == "https" && url.origin().ascii_serialization() == value)
}

impl Build {
    fn sound(&self) -> bool {
        let distinct = |rows: &[String]| rows.iter().collect::<BTreeSet<_>>().len() == rows.len();
        digest(&self.build_sha256)
            && !self.label.trim().is_empty()
            && self.label.len() <= 128
            && !self.label.chars().any(char::is_control)
            && (1..=16).contains(&self.origins.len())
            && distinct(&self.origins)
            && self.origins.iter().all(|value| origin(value))
            && distinct(&self.allow)
            && self.allow.iter().all(|word| WORDS.contains(&&**word))
            && self.tenants.iter().all(|(word, ids)| {
                FOR_TENANTS.contains(&&**word)
                    && self.allow.contains(word)
                    && (1..=64).contains(&ids.len())
                    && distinct(ids)
                    && ids.iter().all(|id| {
                        (1..=128).contains(&id.len())
                            && id
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    })
            })
            && (self.stage != Stage::Candidate
                || self.allow.iter().all(|word| word == "alert.read"))
    }

    fn meets(&self, other: &Build) -> bool {
        self.build_sha256 == other.build_sha256
            && self
                .origins
                .iter()
                .any(|value| other.origins.contains(value))
    }
}

fn read(path: &Path) -> io::Result<Vec<Build>> {
    if !path.try_exists()? {
        return Ok(Vec::new());
    }
    let document: Document = serde_json::from_slice(&secret_bytes(path, 1 << 20)?)
        .map_err(|_| invalid("invalid native builds file"))?;
    check(&document.builds)?;
    if document.version != 1 {
        return Err(invalid("invalid native builds file"));
    }
    Ok(document.builds)
}

fn check(builds: &[Build]) -> io::Result<()> {
    let twice = |(index, build): (usize, &Build)| {
        builds[index + 1..].iter().any(|other| {
            build.meets(other) && build.stage != Stage::Withdrawn && other.stage != Stage::Withdrawn
        })
    };
    if builds.len() > MAX_BUILDS
        || !builds.iter().all(Build::sound)
        || builds.iter().enumerate().any(twice)
    {
        return Err(invalid("invalid native builds file"));
    }
    Ok(())
}

fn write(path: &Path, builds: Vec<Build>) -> io::Result<()> {
    check(&builds)?;
    let parent = path
        .parent()
        .filter(|_| path.is_absolute())
        .ok_or_else(|| invalid("native builds file requires an absolute path"))?;
    let staged = parent.join(format!(".native-builds-{}", uuid::Uuid::new_v4()));
    let written = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staged)?;
        file.write_all(&serde_json::to_vec_pretty(&Document {
            version: 1,
            builds,
        })?)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        fs::rename(&staged, path)?;
        fs::File::open(parent)?.sync_all()
    })();
    if written.is_err() {
        let _ = fs::remove_file(&staged);
    }
    written
}

/// The builds in force in a running Core. A browser that opens takes them along.
pub(crate) struct NativeBuilds {
    path: Option<PathBuf>,
    builds: Mutex<Vec<Build>>,
    /// What the release approves.
    shipped: Vec<Build>,
}

/// The approvals of the release, from the very file the worker reads, so that both say the same. A worker script without one
/// beside it is not of a release (`Config::verify_installed` asks for every file of those); the one this was built with counts.
fn shipped(worker: &Path) -> io::Result<Vec<Build>> {
    let beside = worker
        .parent()
        .and_then(Path::parent)
        .map(|root| root.join("browser/build_approvals.json"));
    let read = beside.map(fs::read).transpose();
    let bytes = match read {
        Ok(Some(bytes)) => bytes,
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => include_bytes!("../../../../browser/build_approvals.json").to_vec(),
    };
    let document: Document = serde_json::from_slice(&bytes)
        .map_err(|_| invalid("the product builds approved with this release cannot be read"))?;
    Ok(document.builds)
}

impl NativeBuilds {
    pub(crate) fn load(path: Option<PathBuf>, worker: &Path) -> io::Result<Self> {
        let builds = path.as_deref().map_or(Ok(Vec::new()), read)?;
        Ok(Self {
            path,
            builds: Mutex::new(builds),
            shipped: shipped(worker)?,
        })
    }

    /// Reads the file again. A bad one is refused and what was in force stays.
    pub(crate) fn reload(&self) -> io::Result<usize> {
        let builds = self.path.as_deref().map_or(Ok(Vec::new()), read)?;
        let count = builds.len();
        *self.builds.lock().unwrap() = builds;
        Ok(count)
    }

    pub(crate) fn admits(&self, origin: &str, build: &str, operation: &str) -> bool {
        let rows = self.builds.lock().unwrap();
        let matches = |b: &&Build| b.build_sha256 == build && b.origins.iter().any(|o| o == origin);
        if rows
            .iter()
            .filter(matches)
            .any(|b| b.stage == Stage::Withdrawn)
        {
            return false;
        }
        if let Some(b) = rows.iter().find(matches) {
            return b.stage == Stage::Approved && b.allow.iter().any(|word| word == operation);
        }
        self.shipped.iter().any(|b| {
            b.build_sha256 == build
                && b.stage == Stage::Approved
                && (b.origins.is_empty() || b.origins.iter().any(|o| o == origin))
                && b.allow
                    .iter()
                    .any(|word| word == "everything" || word == operation)
        })
    }

    /// The entries for one site, as its worker takes them.
    pub(crate) fn wire(&self, origin: &str) -> Value {
        let builds = self.builds.lock().unwrap();
        json!(builds
            .iter()
            .filter(|build| build.origins.iter().any(|value| value == origin))
            .map(|build| Build {
                verified: None,
                ..build.clone()
            })
            .collect::<Vec<_>>())
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Trial {
    /// Address, then operation, then when it was last answered.
    reads: BTreeMap<String, BTreeMap<String, u64>>,
}

/// Notes that a candidate answered a reviewed read. One entry per read and day, so a busy trial does not write for each.
pub(crate) fn note(
    store: &StateStore,
    build: &str,
    origin: &str,
    operation: &str,
    now: u64,
) -> io::Result<()> {
    if !TRIAL.contains(&operation) || !digest(build) {
        return Ok(());
    }
    let recent = |at: &u64| at.saturating_add(86_400_000) > now;
    if trial(store, build)?
        .reads
        .get(origin)
        .and_then(|reads| reads.get(operation))
        .is_some_and(recent)
    {
        return Ok(());
    }
    let mut txn = store.begin()?;
    let key = format!("{build}.json");
    let mut trial: Trial = txn
        .get(NAMESPACE, &key)?
        .and_then(|bytes| serde_json::from_slice(bytes).ok())
        .unwrap_or_default();
    trial
        .reads
        .entry(origin.to_owned())
        .or_default()
        .insert(operation.to_owned(), now);
    txn.put(NAMESPACE, &key, serde_json::to_vec(&trial)?)?;
    txn.commit()
}

fn trial(store: &StateStore, build: &str) -> io::Result<Trial> {
    let txn = store.begin_read()?;
    Ok(txn
        .get(NAMESPACE, &format!("{build}.json"))?
        .and_then(|bytes| serde_json::from_slice(bytes).ok())
        .unwrap_or_default())
}

/// What the operator asks for on the command line.
pub enum Request<'a> {
    List,
    Candidate {
        build: &'a str,
        origin: &'a str,
        label: &'a str,
    },
    Approve {
        build: &'a str,
        origin: &'a str,
        allow: Vec<&'a str>,
    },
    Withdraw {
        build: &'a str,
        origin: &'a str,
    },
}

/// Shows or changes the operator's file. The Core may run: it takes a change with SIGHUP or at its next start.
pub fn command(config: &Config, request: Request<'_>) -> io::Result<()> {
    let path = config
        .native_builds_file
        .as_deref()
        .ok_or_else(|| invalid("native_builds_file is not configured"))?;
    // Lock a stable sibling because publishing replaces the file inode.
    let mut lock = path.as_os_str().to_owned();
    lock.push(".lock");
    let lock = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(lock)?;
    lock.lock()?;
    let original = read(path)?;
    let mut builds = original.clone();
    let detach = |rows: &mut Vec<Build>, build: &str, origin: &str| {
        for row in rows.iter_mut().filter(|r| r.build_sha256 == build) {
            row.origins.retain(|o| o != origin);
        }
        rows.retain(|r| !r.origins.is_empty());
    };
    let store = StateStore::open_existing(config.state_dir.join("metadata"))?;
    let same = |entry: &Build, build: &str, origin: &str| {
        entry.build_sha256 == build && entry.origins.iter().any(|value| value == origin)
    };
    match request {
        Request::List => {
            for entry in &builds {
                let trial = trial(&store, &entry.build_sha256)?;
                let seen = |origin: &String| {
                    let reads = trial.reads.get(origin);
                    TRIAL.map(|name| {
                        let at = reads.and_then(|reads| reads.get(name));
                        (name, at.copied())
                    })
                };
                println!(
                    "{}",
                    json!({"build_sha256": entry.build_sha256, "label": entry.label, "stage": entry.stage,
                        "allow": entry.allow, "origins": entry.origins.iter().map(|origin| json!({
                            "origin": origin, "trial": seen(origin).into_iter().collect::<BTreeMap<_, _>>()
                        })).collect::<Vec<_>>()})
                );
            }
            return Ok(());
        }
        Request::Candidate {
            build,
            origin,
            label,
        } => {
            if builds
                .iter()
                .any(|entry| same(entry, build, origin) && entry.stage != Stage::Withdrawn)
            {
                return Err(invalid("this build has an entry for this address already"));
            }
            // A new review must observe fresh reads at this address.
            let mut txn = store.begin()?;
            let key = format!("{build}.json");
            if let Some(bytes) = txn.get(NAMESPACE, &key)? {
                let mut observed: Trial = serde_json::from_slice(bytes)?;
                observed.reads.remove(origin);
                txn.put(NAMESPACE, &key, serde_json::to_vec(&observed)?)?;
                txn.commit()?;
            }
            detach(&mut builds, build, origin);
            builds.push(Build {
                build_sha256: build.to_owned(),
                label: label.to_owned(),
                origins: vec![origin.to_owned()],
                stage: Stage::Candidate,
                allow: vec!["alert.read".to_owned()],
                tenants: BTreeMap::new(),
                verified: None,
            });
        }
        Request::Approve {
            build,
            origin,
            allow,
        } => {
            let reads = trial(&store, build)?
                .reads
                .remove(origin)
                .unwrap_or_default();
            let missing = TRIAL
                .iter()
                .filter(|name| !reads.contains_key(**name))
                .copied()
                .collect::<Vec<_>>();
            let mut entry = builds
                .iter()
                .find(|entry| same(entry, build, origin) && entry.stage != Stage::Withdrawn)
                .cloned()
                .ok_or_else(|| invalid("this build is no candidate at this address"))?;
            if !missing.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "the trial is not complete; not answered yet: {}",
                        missing.join(", ")
                    ),
                ));
            }
            entry.stage = Stage::Approved;
            entry.allow = std::iter::once("alert.read")
                .chain(allow.into_iter().filter(|word| *word != "alert.read"))
                .map(str::to_owned)
                .collect();
            entry.verified = Some(reads);
            detach(&mut builds, build, origin);
            entry.origins = vec![origin.to_owned()];
            builds.push(entry);
        }
        Request::Withdraw { build, origin } => {
            detach(&mut builds, build, origin);
            builds.push(Build {
                build_sha256: build.to_owned(),
                label: "withdrawn".to_owned(),
                origins: vec![origin.to_owned()],
                stage: Stage::Withdrawn,
                allow: Vec::new(),
                tenants: BTreeMap::new(),
                verified: None,
            });
        }
    }
    if read(path)? != original {
        return Err(invalid("native builds changed during review"));
    }
    write(path, builds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    const DP: &str = "https://dp.example.com";

    fn build(extra: Value) -> Build {
        let mut value = json!({"build_sha256": "c".repeat(64), "label": "DP 8.0", "origins": [DP],
            "stage": "approved", "allow": ["alert.read"]});
        for (name, field) in extra.as_object().unwrap() {
            value[name] = field.clone();
        }
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn an_entry_names_one_build_exact_addresses_and_known_words() {
        assert!(build(json!({})).sound());
        for bad in [
            json!({"build_sha256": "C".repeat(64)}),
            json!({"origins": []}),
            json!({"origins": ["https://dp.example.com/"]}),
            json!({"origins": ["http://dp.example.com"]}),
            json!({"origins": [DP, DP]}),
            json!({"allow": ["everything"]}),
            json!({"allow": ["alert.read", "alert.read"]}),
            json!({"label": "\u{7}"}),
            json!({"stage": "candidate", "allow": ["case.comment"]}),
        ] {
            assert!(!build(bad.clone()).sound(), "{bad}");
        }
        let other = |stage: &str| build(json!({"stage": stage, "label": "again", "allow": []}));
        assert!(check(&[build(json!({})), other("approved")]).is_err());
        assert!(check(&[build(json!({})), other("withdrawn")]).is_ok());
    }

    #[test]
    fn a_build_is_approved_only_after_every_read_of_its_trial() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let store = StateStore::open(state.join("metadata")).unwrap();
        let file = root.path().join("builds.json");
        let path = root.path().join("core.json");
        fs::write(
            &path,
            json!({"listen":"127.0.0.1:0","origin":"https://reach.example","state_dir":state,
                "state_key_file":root.path().join("key"),"members_file":root.path().join("members"),"node":"/bin/sh",
                "openssl":"/bin/sh","worker_script":"/bin/sh","native_reads":true,"native_builds_file":file})
            .to_string(),
        )
        .unwrap();
        let config = Config::load(&path).unwrap();
        let sha = "c".repeat(64);
        let in_force =
            NativeBuilds::load(config.native_builds_file.clone(), &config.worker_script).unwrap();
        assert_eq!(in_force.wire(DP), json!([]));
        let approve = |allow| {
            command(
                &config,
                Request::Approve {
                    build: &sha,
                    origin: DP,
                    allow,
                },
            )
        };
        assert!(approve(vec![]).is_err());
        let candidate = || {
            command(
                &config,
                Request::Candidate {
                    build: &sha,
                    origin: DP,
                    label: "DP 8.0",
                },
            )
        };
        candidate().unwrap();
        assert!(candidate().is_err());
        assert_eq!(in_force.reload().unwrap(), 1);
        assert_eq!(in_force.wire(DP)[0]["stage"], "candidate");
        assert_eq!(in_force.wire("https://dp2.example.com"), json!([]));
        for (index, operation) in TRIAL.into_iter().enumerate() {
            assert!(approve(vec!["ath.create"]).is_err());
            // A read somewhere else, or one that is not of the trial, says nothing about this address.
            note(&store, &sha, "https://dp2.example.com", operation, 5).unwrap();
            note(&store, &sha, DP, "ath.create", 5).unwrap();
            note(&store, &sha, DP, operation, index as u64).unwrap();
        }
        assert!(approve(vec!["ath.delete"]).is_err());
        approve(vec!["ath.create"]).unwrap();
        in_force.reload().unwrap();
        let [entry] = in_force
            .wire(DP)
            .as_array()
            .unwrap()
            .clone()
            .try_into()
            .unwrap();
        assert_eq!(entry["stage"], "approved");
        assert_eq!(entry["allow"], json!(["alert.read", "ath.create"]));
        assert!(entry.get("verified").is_none());
        assert_eq!(read(&file).unwrap()[0].verified.as_ref().unwrap().len(), 4);
        let mut shared = read(&file).unwrap();
        let other = "https://dp2.example.com";
        shared[0].origins.push(other.to_owned());
        write(&file, shared).unwrap();
        command(
            &config,
            Request::Withdraw {
                build: &sha,
                origin: DP,
            },
        )
        .unwrap();
        in_force.reload().unwrap();
        assert_eq!(in_force.wire(DP)[0]["stage"], "withdrawn");
        assert!(!in_force.admits(DP, &sha, "ath.create"));
        assert!(in_force.admits(other, &sha, "ath.create"));
        command(
            &config,
            Request::Candidate {
                build: &sha,
                origin: DP,
                label: "review",
            },
        )
        .unwrap();
        in_force.reload().unwrap();
        assert_eq!(in_force.wire(DP)[0]["stage"], "candidate");
        assert!(approve(vec!["case.comment"]).is_err());
        for operation in TRIAL {
            note(&store, &sha, DP, operation, 10).unwrap();
        }
        approve(vec!["case.comment"]).unwrap();
        in_force.reload().unwrap();
        assert!(in_force.admits(DP, &sha, "case.comment"));
        assert!(!in_force.admits(DP, &sha, "ath.create"));
        assert!(in_force.admits(other, &sha, "ath.create"));
        command(
            &config,
            Request::Withdraw {
                build: &sha,
                origin: DP,
            },
        )
        .unwrap();
        in_force.reload().unwrap();
        // A damaged file changes nothing in a running Core.
        fs::write(&file, "{}").unwrap();
        assert!(in_force.reload().is_err());
        assert_eq!(in_force.wire(DP)[0]["stage"], "withdrawn");
        assert!(NativeBuilds::load(Some(file), Path::new("/w")).is_err());
    }
}
