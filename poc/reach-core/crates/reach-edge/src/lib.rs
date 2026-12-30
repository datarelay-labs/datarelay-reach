//! The public side of a Reach: its address, ports and certificate, and the nginx configuration made of them.
//!
//! The Core runs without any right to the machine's web server. What an administrator chooses in the portal is carried out
//! by this small service, which owns one nginx file and nothing else of nginx. A change goes live on trial: unless an
//! administrator reaches the new address and confirms it there, the address of before comes back by itself.
pub mod certificate;
pub mod render;
pub mod service;
pub mod system;

use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// What happens on the plain HTTP port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Http {
    /// Browsers are sent to the HTTPS address.
    Redirect,
    /// Nothing listens.
    Off,
    /// A proxy of the operator ends HTTPS in front of this server and forwards plain HTTP from the approved addresses.
    TrustedProxy,
}

/// Where this Reach is reached.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Settings {
    /// A DNS name or an IPv4 address.
    pub host: String,
    pub https_port: u16,
    pub http_port: u16,
    pub http: Http,
    /// Address blocks whose plain HTTP is accepted when `http` is `trusted_proxy`.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// The HTTPS port people use, when a router or proxy in front forwards another one to `https_port`.
    #[serde(default)]
    pub public_port: Option<u16>,
    /// The certificate in use, by its identifier.
    pub certificate: String,
}

impl Settings {
    pub fn port(&self) -> u16 {
        self.public_port.unwrap_or(self.https_port)
    }
    /// The address as browsers and AI clients name it.
    pub fn origin(&self) -> String {
        match self.port() {
            443 => format!("https://{}", self.host),
            port => format!("https://{}:{port}", self.host),
        }
    }

    /// What is wrong with the values themselves, before anything of the machine is looked at.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !valid_host(&self.host) {
            out.push(
                "The address has to be a DNS name or an IPv4 address, without https:// or a path."
                    .into(),
            );
        }
        if self.https_port == 0 || self.http_port == 0 || self.public_port == Some(0) {
            out.push("A port is a number from 1 to 65535.".into());
        }
        if self.http != Http::Off && self.http_port == self.https_port {
            out.push("HTTP and HTTPS need two different ports.".into());
        }
        if self.http == Http::TrustedProxy && self.trusted_proxies.is_empty() {
            out.push("Name the addresses of the proxy whose HTTP is accepted.".into());
        }
        if self.trusted_proxies.len() > 16 {
            out.push("Up to 16 proxy addresses are possible.".into());
        }
        for block in &self.trusted_proxies {
            match block_width(block) {
                None => out.push(format!("{block} is not an address or an address block.")),
                Some((v6, width)) if width < if v6 { 48 } else { 16 } => out.push(format!(
                    "{block} covers too many addresses to be trusted. Name the proxy itself."
                )),
                _ => (),
            }
        }
        out
    }
}

pub fn valid_host(host: &str) -> bool {
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    let labels: Vec<_> = host.split('.').collect();
    host.len() <= 253
        && labels.iter().all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        // The last label of a name is never a number: that would be a malformed address.
        && labels
            .last()
            .is_some_and(|label| !label.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether it is IPv6, and the width of the block.
fn block_width(text: &str) -> Option<(bool, u8)> {
    let (address, width) = match text.split_once('/') {
        Some((address, width)) => (address, Some(width.parse::<u8>().ok()?)),
        None => (text, None),
    };
    let address: std::net::IpAddr = address.parse().ok()?;
    let full = if address.is_ipv6() { 128 } else { 32 };
    let width = width.unwrap_or(full);
    (width <= full).then_some((address.is_ipv6(), width))
}

/// The sizes the Core takes, from the very file it takes them from.
#[path = "../../reach-gateway/src/limits.rs"]
#[allow(dead_code)]
mod limits;

/// What the operator sets once on the machine (`/etc/reach-edge/edge.json`). The portal cannot change it.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Machine {
    /// Where the Core reaches this service.
    pub socket: PathBuf,
    /// The user the Core runs as. Nobody else but root is answered.
    pub core_uid: u32,
    pub state_dir: PathBuf,
    /// The one nginx file this service writes.
    pub nginx_file: PathBuf,
    /// Checks the whole nginx configuration, and takes it over.
    pub nginx_test: Vec<String>,
    pub nginx_reload: Vec<String>,
    /// The Core's own loopback address.
    pub core: String,
    /// Restarts the Core, which takes its public address from `origin_file` at a start.
    pub core_restart: Vec<String>,
    pub origin_file: PathBuf,
    #[serde(default = "openssl")]
    pub openssl: PathBuf,
    #[serde(default = "curl")]
    pub curl: PathBuf,
    /// Without it certificates are not requested from Let's Encrypt.
    pub certbot: Option<PathBuf>,
    #[serde(default)]
    pub certbot_args: Vec<String>,
    /// Where the answers to Let's Encrypt are served from.
    pub acme_webroot: PathBuf,
    /// How long a new address waits for its confirmation.
    #[serde(default = "trial_seconds")]
    pub trial_seconds: u64,
    /// The address this Reach has when the service starts for the first time.
    pub initial: Initial,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Initial {
    pub host: String,
    pub https_port: u16,
    pub http_port: u16,
    pub http: Http,
    #[serde(default)]
    pub public_port: Option<u16>,
    /// The certificate and key that serve now. Without them a self-signed certificate is made.
    pub certificate_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    /// The name certbot renews it under, if it does.
    pub certbot_name: Option<String>,
}

fn openssl() -> PathBuf {
    "/usr/bin/openssl".into()
}
fn curl() -> PathBuf {
    "/usr/bin/curl".into()
}
fn trial_seconds() -> u64 {
    300
}

impl Machine {
    pub fn load(path: &Path) -> io::Result<Self> {
        let bytes = fs::read(path)?;
        let machine: Self = serde_json::from_slice(&bytes)
            .map_err(|error| io::Error::other(format!("{}: {error}", path.display())))?;
        let absolute = [
            &machine.socket,
            &machine.state_dir,
            &machine.nginx_file,
            &machine.origin_file,
            &machine.openssl,
            &machine.curl,
            &machine.acme_webroot,
        ]
        .into_iter()
        .chain(&machine.certbot)
        .all(|path| path.is_absolute());
        let commands = [
            &machine.nginx_test,
            &machine.nginx_reload,
            &machine.core_restart,
        ]
        .iter()
        .all(|command| command.first().is_some_and(|name| name.starts_with('/')));
        let loopback = machine
            .core
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|address| address.ip().is_loopback() && address.port() != 0);
        if !absolute || !commands || !loopback || !(30..=3600).contains(&machine.trial_seconds) {
            return Err(io::Error::other(
                "edge configuration needs absolute paths, a loopback Core address and 30 to 3600 trial seconds",
            ));
        }
        Ok(machine)
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Replaces a file as a whole. What reads it sees the old one or the new one.
pub fn replace(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let next = path.with_extension("reach-next");
    let _ = fs::remove_file(&next);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&next)?;
    file.write_all(bytes)?;
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    file.sync_all()?;
    fs::rename(&next, path)?;
    if let Some(parent) = path.parent() {
        fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn settings() -> Settings {
        Settings {
            host: "reach.example".into(),
            https_port: 443,
            http_port: 80,
            http: Http::Redirect,
            trusted_proxies: vec![],
            public_port: None,
            certificate: "c1".into(),
        }
    }

    #[test]
    fn the_origin_names_a_port_only_when_people_have_to() {
        let mut s = settings();
        assert_eq!(s.origin(), "https://reach.example");
        s.https_port = 8443;
        assert_eq!(s.origin(), "https://reach.example:8443");
        s.public_port = Some(443);
        assert_eq!(s.origin(), "https://reach.example");
    }

    #[test]
    fn a_host_is_a_name_or_an_address_and_nothing_that_could_leave_its_place_in_a_file() {
        for good in [
            "reach.example",
            "a.b-c.kr",
            "10.0.0.7",
            "reach",
            "xn--9n2bp8q.kr",
        ] {
            assert!(valid_host(good), "{good}");
        }
        for bad in [
            "",
            "https://reach.example",
            "reach.example/",
            "reach.example:443",
            "Reach.example",
            "a..b",
            "-a.b",
            "a b",
            "a;return 200",
            "10.0.0.999",
            "::1",
            "a_b.example",
            "x\n",
        ] {
            assert!(!valid_host(bad), "{bad:?}");
        }
    }

    #[test]
    fn plain_http_is_accepted_only_from_named_proxies() {
        let mut s = settings();
        s.http = Http::TrustedProxy;
        assert_eq!(s.problems().len(), 1);
        for (block, good) in [
            ("10.0.0.5", true),
            ("10.0.0.0/24", true),
            ("fd00::/64", true),
            ("0.0.0.0/0", false),
            ("10.0.0.0/8", false),
            ("::/0", false),
            ("proxy", false),
            ("10.0.0.0/33", false),
        ] {
            s.trusted_proxies = vec![block.into()];
            assert_eq!(s.problems().is_empty(), good, "{block}");
        }
    }

    #[test]
    fn two_listeners_never_share_a_port() {
        let mut s = settings();
        s.http_port = 443;
        assert_eq!(s.problems().len(), 1);
        s.http = Http::Off;
        assert!(s.problems().is_empty());
    }
}
