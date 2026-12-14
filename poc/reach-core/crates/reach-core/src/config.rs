use reach_gateway::member::MemberRecord;
use reach_netproxy::PolicyConfig;
use serde::Deserialize;
use std::{
    env,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read},
    net::SocketAddr,
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub(crate) listen: SocketAddr,
    pub(crate) origin: String,
    pub(crate) state_dir: PathBuf,
    pub(crate) state_key_file: PathBuf,
    pub(crate) members_file: PathBuf,
    pub(crate) node: PathBuf,
    pub(crate) worker_script: PathBuf,
    pub(crate) openssl: PathBuf,
    pub(crate) owner: Owner,
    #[serde(default)]
    pub(crate) network: Network,
    #[serde(default = "idle_ms")]
    pub(crate) idle_ms: u64,
    pub(crate) max_workers: Option<usize>,
    #[serde(default)]
    pub(crate) headed: bool,
}

fn idle_ms() -> u64 {
    900_000
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Owner {
    pub secret_file: PathBuf,
    pub target_origin: String,
    pub target_pin_file: PathBuf,
    pub account: String,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Network {
    allow_cidrs: Vec<String>,
    allow_hosts: Option<Vec<String>>,
    approved_pins: Vec<ApprovedPin>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovedPin {
    address: String,
    pin_file: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    id: String,
    code_hash: String,
}

pub(crate) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

impl Config {
    pub fn load(path: &Path) -> io::Result<Self> {
        let text = fs::read_to_string(path).map_err(|_| invalid("cannot read configuration"))?;
        let config: Self = match path.extension().and_then(|ext| ext.to_str()) {
            Some("json") => {
                serde_json::from_str(&text).map_err(|_| invalid("invalid JSON configuration"))?
            }
            Some("toml") => {
                toml::from_str(&text).map_err(|_| invalid("invalid TOML configuration"))?
            }
            _ => return Err(invalid("configuration requires a .json or .toml extension")),
        };
        config.validate()
    }

    /// Environment mode uses the same schema, including validation of nested keys.
    pub fn from_environment() -> io::Result<Self> {
        let mut fields = serde_json::Map::new();
        for (key, value) in env::vars_os() {
            let Some(key) = key.to_str().and_then(|key| key.strip_prefix("REACH_CORE_")) else {
                continue;
            };
            let value = value
                .into_string()
                .map_err(|_| invalid("invalid environment configuration"))?;
            let value = match key {
                "NETWORK" | "OWNER" | "MAX_WORKERS" | "IDLE_MS" | "HEADED" => {
                    serde_json::from_str(&value)
                        .map_err(|_| invalid("invalid environment configuration"))?
                }
                _ => serde_json::Value::String(value),
            };
            fields.insert(key.to_ascii_lowercase(), value);
        }
        let config: Self = serde_json::from_value(fields.into())
            .map_err(|_| invalid("invalid environment configuration"))?;
        config.validate()
    }

    fn validate(self) -> io::Result<Self> {
        if !self.listen.ip().is_loopback()
            || !(1..=2_147_483_647).contains(&self.idle_ms)
            || self
                .max_workers
                .is_some_and(|limit| !(1..=64).contains(&limit))
            || ![
                &self.state_dir,
                &self.state_key_file,
                &self.members_file,
                &self.node,
                &self.worker_script,
                &self.openssl,
                &self.owner.secret_file,
                &self.owner.target_pin_file,
            ]
            .into_iter()
            .all(|path| path.is_absolute())
        {
            return Err(invalid("invalid Core listener, limits or paths"));
        }
        if ![&self.node, &self.openssl, &self.worker_script]
            .into_iter()
            .all(|path| path.is_file())
        {
            return Err(invalid("Core executable or worker script unavailable"));
        }
        Ok(self)
    }

    pub(crate) fn policy(&self) -> io::Result<PolicyConfig> {
        let approved_pins = self
            .network
            .approved_pins
            .iter()
            .map(|entry| Ok((entry.address.clone(), secret_text(&entry.pin_file)?)))
            .collect::<io::Result<_>>()?;
        Ok(PolicyConfig {
            allow_cidrs: self.network.allow_cidrs.clone(),
            allow_hosts: self.network.allow_hosts.clone(),
            approved_pins,
            timeout_ms: 5_000,
            ..PolicyConfig::default()
        })
    }

    pub(crate) fn members(&self) -> io::Result<Vec<MemberRecord>> {
        let bytes = secret_bytes(&self.members_file, 1 << 20)?;
        let members: Vec<Member> =
            serde_json::from_slice(&bytes).map_err(|_| invalid("invalid member roster"))?;
        Ok(members
            .into_iter()
            .map(|member| MemberRecord {
                id: member.id,
                code_hash: member.code_hash,
            })
            .collect())
    }
}

pub(crate) fn private_dir(path: &Path) -> io::Result<()> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error),
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.uid() != reach_supervisor::current_uid()
        || metadata.mode() & 0o7777 != 0o700
    {
        return Err(invalid("state directory must be owner-only"));
    }
    Ok(())
}

pub(crate) fn lock_state(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path.join("core.lock"))?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != reach_supervisor::current_uid()
        || metadata.mode() & 0o7777 != 0o600
    {
        return Err(invalid("invalid state ownership lock"));
    }
    // SAFETY: The descriptor is valid for the lifetime of the returned file.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::other("state directory is in use"));
    }
    Ok(file)
}

pub(crate) fn secret_bytes(path: &Path, max: u64) -> io::Result<Zeroizing<Vec<u8>>> {
    fn read(path: &Path, max: u64) -> io::Result<Zeroizing<Vec<u8>>> {
        if !path.is_absolute() {
            return Err(invalid("secret requires an absolute path"));
        }
        let file: File = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != reach_supervisor::current_uid()
            || metadata.mode() & 0o7777 != 0o600
        {
            return Err(invalid("secret must be an owner-only file"));
        }
        let mut contents = Zeroizing::new(Vec::new());
        file.take(max + 1).read_to_end(&mut contents)?;
        if contents.len() as u64 > max {
            return Err(invalid("secret file too large"));
        }
        Ok(contents)
    }
    read(path, max).map_err(|_| invalid("cannot read owner-only secret file"))
}

pub(crate) fn secret_text(path: &Path) -> io::Result<String> {
    let bytes = secret_bytes(path, 4096)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid("invalid secret encoding"))?;
    Ok(text.strip_suffix('\n').unwrap_or(text).to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn configuration_rejects_unknown_nested_and_top_level_keys_and_public_listener() {
        let mut value = json!({
            "listen":"127.0.0.1:0", "origin":"https://reach.example",
            "state_dir":"/state", "state_key_file":"/key", "members_file":"/members",
            "node":"/bin/sh", "openssl":"/bin/sh", "worker_script":"/bin/sh",
            "owner":{"secret_file":"/secret","target_origin":"https://example.org",
                     "target_pin_file":"/pin","account":"owner"}
        });
        assert!(serde_json::from_value::<Config>(value.clone())
            .unwrap()
            .validate()
            .is_ok());
        value["owner"]["secret"] = json!("inline");
        assert!(serde_json::from_value::<Config>(value.clone()).is_err());
        value["owner"].as_object_mut().unwrap().remove("secret");
        value["unknown"] = json!(true);
        assert!(serde_json::from_value::<Config>(value.clone()).is_err());
        value.as_object_mut().unwrap().remove("unknown");
        value["listen"] = json!("0.0.0.0:0");
        assert!(serde_json::from_value::<Config>(value)
            .unwrap()
            .validate()
            .is_err());
    }

    #[test]
    fn secret_reader_rejects_excess_permissions_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("secret");
        fs::write(&file, b"fixture").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(&**secret_bytes(&file, 16).unwrap(), b"fixture");
        let symlink = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &symlink).unwrap();
        assert!(secret_bytes(&symlink, 16).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(secret_bytes(&file, 16).is_err());
    }
}
