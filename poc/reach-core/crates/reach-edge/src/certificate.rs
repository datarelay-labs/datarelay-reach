//! Certificates: made here, brought by the administrator, or issued by Let's Encrypt. Keys never leave this service.
use crate::{now_ms, replace, system, valid_host};
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

const LIMIT: Duration = Duration::from_secs(20);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// Made and signed by this Reach itself. Browsers warn, and AI services on the internet refuse it.
    SelfSigned,
    Imported,
    LetsEncrypt,
    /// The files the operator named when the service was set up.
    Existing,
}

/// A certificate this Reach may serve, without its key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Certificate {
    pub id: String,
    pub source: Source,
    pub names: Vec<String>,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    /// Seconds since 1970, for comparing.
    pub expires: u64,
    pub fingerprint: String,
    /// A certificate authority this machine trusts vouches for it.
    pub trusted: bool,
    pub chain: PathBuf,
    pub key: PathBuf,
    /// The name certbot renews it under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certbot_name: Option<String>,
}

impl Certificate {
    pub fn expired(&self) -> bool {
        self.expires <= now_ms() / 1000
    }

    /// Whether browsers take it for this address.
    pub fn covers(&self, host: &str) -> bool {
        self.names.iter().any(|name| {
            name == host
                || name.strip_prefix("*.").is_some_and(|zone| {
                    host.split_once('.')
                        .is_some_and(|(label, rest)| !label.is_empty() && rest == zone)
                })
        })
    }
}

pub struct Store<'a> {
    pub openssl: &'a Path,
    pub directory: PathBuf,
}

fn refused(text: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, text.into())
}

impl Store<'_> {
    fn openssl(&self, args: &[&str]) -> io::Result<system::Outcome> {
        system::run(Command::new(self.openssl).args(args), LIMIT)
    }

    fn place(&self) -> io::Result<(String, PathBuf)> {
        let id = format!("c{}", now_ms());
        let path = self.directory.join(&id);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.directory)?;
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok((id, path))
    }

    pub fn list(&self) -> Vec<Certificate> {
        let Ok(entries) = fs::read_dir(&self.directory) else {
            return vec![];
        };
        let mut all: Vec<Certificate> = entries
            .flatten()
            .filter_map(|entry| fs::read(entry.path().join("certificate.json")).ok())
            .filter_map(|bytes| serde_json::from_slice(&bytes).ok())
            .collect();
        all.sort_by(|a, b| b.id.cmp(&a.id));
        all
    }

    /// The certificate as its files are now: one that certbot renewed has changed.
    pub fn get(&self, id: &str) -> io::Result<Certificate> {
        if !id.bytes().all(|b| b.is_ascii_alphanumeric()) || id.is_empty() {
            return Err(refused("There is no such certificate."));
        }
        let bytes = fs::read(self.directory.join(id).join("certificate.json"))
            .map_err(|_| refused("There is no such certificate."))?;
        let kept: Certificate = serde_json::from_slice(&bytes)?;
        let mut now = self.inspect(&kept.id, kept.source, &kept.chain, &kept.key)?;
        now.certbot_name = kept.certbot_name;
        Ok(now)
    }

    /// Reads a certificate and makes sure the key is its own.
    pub fn inspect(
        &self,
        id: &str,
        source: Source,
        chain: &Path,
        key: &Path,
    ) -> io::Result<Certificate> {
        let (chain_text, key_text) = (chain.to_string_lossy(), key.to_string_lossy());
        let shown = self.openssl(&[
            "x509",
            "-in",
            &chain_text,
            "-noout",
            "-issuer",
            "-startdate",
            "-enddate",
            "-fingerprint",
            "-sha256",
            "-ext",
            "subjectAltName",
            "-nameopt",
            "RFC2253,utf8",
        ])?;
        if !shown.ok {
            return Err(refused("This is not a certificate in PEM form."));
        }
        let field = |name: &str| {
            shown
                .text
                .lines()
                .find_map(|line| line.trim().strip_prefix(name))
                .map(|text| text.trim_start_matches('=').trim().to_owned())
                .unwrap_or_default()
        };
        let mut names = Vec::new();
        for line in shown.text.lines() {
            for part in line.split(',') {
                let part = part.trim();
                if let Some(name) = part.strip_prefix("DNS:") {
                    names.push(name.to_ascii_lowercase());
                } else if let Some(address) = part.strip_prefix("IP Address:") {
                    names.push(address.to_owned());
                }
            }
        }
        if names.is_empty() {
            return Err(refused(
                "The certificate names no address (it has no subject alternative name). Browsers refuse such a certificate.",
            ));
        }
        let public = self.openssl(&["x509", "-in", &chain_text, "-noout", "-pubkey"])?;
        // A key with a passphrase is refused rather than waited for.
        let own = self.openssl(&["pkey", "-in", &key_text, "-passin", "pass:", "-pubout"])?;
        if !own.ok {
            return Err(refused(
                "The private key cannot be read. It has to be in PEM form and without a passphrase.",
            ));
        }
        if public.text.trim() != own.text.trim() {
            return Err(refused(
                "The private key does not belong to the certificate.",
            ));
        }
        let trusted = self
            .openssl(&[
                "verify",
                "-purpose",
                "sslserver",
                "-untrusted",
                &chain_text,
                &chain_text,
            ])?
            .ok;
        let not_after = field("notAfter");
        let expires = parse_date(&not_after)
            .ok_or_else(|| refused("The certificate has no readable end date."))?;
        Ok(Certificate {
            id: id.to_owned(),
            source,
            names,
            issuer: field("issuer"),
            not_before: field("notBefore"),
            not_after,
            expires,
            fingerprint: field("sha256 Fingerprint"),
            trusted,
            chain: chain.to_owned(),
            key: key.to_owned(),
            certbot_name: None,
        })
    }

    fn keep(&self, certificate: &Certificate) -> io::Result<()> {
        replace(
            &self
                .directory
                .join(&certificate.id)
                .join("certificate.json"),
            &serde_json::to_vec_pretty(certificate)?,
            0o600,
        )
    }

    /// Takes a certificate with its chain, and its key.
    pub fn import(&self, chain: &str, key: &str) -> io::Result<Certificate> {
        if !chain.contains("-----BEGIN CERTIFICATE-----") {
            return Err(refused("This is not a certificate in PEM form."));
        }
        if !key.contains("PRIVATE KEY-----") {
            return Err(refused("This is not a private key in PEM form."));
        }
        let (id, place) = self.place()?;
        let files = (place.join("fullchain.pem"), place.join("privkey.pem"));
        let done = (|| {
            replace(&files.0, chain.as_bytes(), 0o600)?;
            replace(&files.1, key.as_bytes(), 0o600)?;
            let certificate = self.inspect(&id, Source::Imported, &files.0, &files.1)?;
            if certificate.expired() {
                return Err(refused("The certificate has expired."));
            }
            self.keep(&certificate)?;
            Ok(certificate)
        })();
        if done.is_err() {
            let _ = fs::remove_dir_all(&place);
        }
        done
    }

    /// Makes a certificate this Reach signs itself.
    pub fn make(&self, names: &[String], days: u32) -> io::Result<Certificate> {
        if names.is_empty() || names.len() > 32 || !names.iter().all(|name| valid_host(name)) {
            return Err(refused("Name 1 to 32 DNS names or IPv4 addresses."));
        }
        if !(1..=825).contains(&days) {
            return Err(refused("A certificate lasts 1 to 825 days."));
        }
        let (id, place) = self.place()?;
        let files = (place.join("fullchain.pem"), place.join("privkey.pem"));
        let alternatives = names
            .iter()
            .map(|name| {
                if name.parse::<std::net::Ipv4Addr>().is_ok() {
                    format!("IP:{name}")
                } else {
                    format!("DNS:{name}")
                }
            })
            .collect::<Vec<_>>()
            .join(",");
        let done = (|| {
            let made = self.openssl(&[
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-sha256",
                "-days",
                &days.to_string(),
                "-subj",
                "/CN=DataRelay Reach",
                "-addext",
                &format!("subjectAltName={alternatives}"),
                "-addext",
                "extendedKeyUsage=serverAuth",
                "-keyout",
                &files.1.to_string_lossy(),
                "-out",
                &files.0.to_string_lossy(),
            ])?;
            if !made.ok {
                return Err(io::Error::other("The certificate could not be made."));
            }
            let certificate = self.inspect(&id, Source::SelfSigned, &files.0, &files.1)?;
            self.keep(&certificate)?;
            Ok(certificate)
        })();
        if done.is_err() {
            let _ = fs::remove_dir_all(&place);
        }
        done
    }

    /// Takes files that are kept and renewed elsewhere, where they are.
    pub fn adopt(
        &self,
        source: Source,
        chain: &Path,
        key: &Path,
        certbot_name: Option<&str>,
    ) -> io::Result<Certificate> {
        if let Some(known) = self
            .list()
            .into_iter()
            .find(|known| known.chain == chain && known.key == key)
        {
            return self.get(&known.id);
        }
        let (id, place) = self.place()?;
        let done = self.inspect(&id, source, chain, key).and_then(|mut found| {
            found.certbot_name = certbot_name.map(str::to_owned);
            self.keep(&found)?;
            Ok(found)
        });
        if done.is_err() {
            let _ = fs::remove_dir_all(&place);
        }
        done
    }

    /// Removes certificates nothing uses any more, but for the newest few.
    pub fn tidy(&self, used: &[&str]) {
        for old in self
            .list()
            .iter()
            .filter(|old| !used.contains(&old.id.as_str()))
            .skip(5)
        {
            let _ = fs::remove_dir_all(self.directory.join(&old.id));
        }
    }
}

/// `Mar  7 09:05:01 2027 GMT`, as openssl writes it.
fn parse_date(text: &str) -> Option<u64> {
    let mut parts = text.split_whitespace();
    let month = parts.next()?;
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|name| *name == month)? as i64
        + 1;
    let day: i64 = parts.next()?.parse().ok()?;
    let mut clock = parts.next()?.split(':').map(|n| n.parse::<i64>().ok());
    let (hour, minute, second) = (clock.next()??, clock.next()??, clock.next()??);
    let year: i64 = parts.next()?.parse().ok()?;
    // Days since 1970 of a date of the Gregorian calendar.
    let (y, m) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let era = y.div_euclid(400);
    let of_era = y.rem_euclid(400);
    let of_year = (153 * m + 2) / 5 + day - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
    u64::try_from(days * 86_400 + hour * 3600 + minute * 60 + second).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Root(PathBuf);
    impl Root {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "reach-edge-{name}-{}-{}",
                std::process::id(),
                now_ms()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn dates_are_read_as_openssl_writes_them() {
        assert_eq!(parse_date("Jan  1 00:00:00 1970 GMT"), Some(0));
        assert_eq!(parse_date("Mar  1 12:00:01 2028 GMT"), Some(1_835_524_801));
        assert_eq!(parse_date("nonsense"), None);
    }

    #[test]
    fn a_made_certificate_covers_its_names_and_only_its_own_key_fits() {
        let root = Root::new("make");
        let store = Store {
            openssl: Path::new("/usr/bin/openssl"),
            directory: root.0.join("certificates"),
        };
        let made = store
            .make(&["reach.example".into(), "10.0.0.7".into()], 30)
            .unwrap();
        assert!(made.covers("reach.example") && made.covers("10.0.0.7"));
        assert!(!made.covers("other.example") && !made.trusted && !made.expired());
        assert_eq!(store.get(&made.id).unwrap(), made);
        std::thread::sleep(Duration::from_millis(3));
        let other = store.make(&["other.example".into()], 30).unwrap();
        let read = |path: &Path| fs::read_to_string(path).unwrap();
        let error = store
            .import(&read(&made.chain), &read(&other.key))
            .unwrap_err();
        assert!(error.to_string().contains("does not belong"));
        std::thread::sleep(Duration::from_millis(3));
        let taken = store.import(&read(&made.chain), &read(&made.key)).unwrap();
        assert_eq!(
            (taken.source, &taken.fingerprint),
            (Source::Imported, &made.fingerprint)
        );
        for (chain, key) in [("x", "y"), (&*read(&made.chain), "y")] {
            assert!(store.import(chain, key).is_err());
        }
        assert_eq!(store.list().len(), 3, "what was refused leaves nothing");
        for bad in ["a;b", "", "https://x"] {
            assert!(store.make(&[bad.into()], 30).is_err());
        }
    }

    #[test]
    fn a_wildcard_covers_one_label() {
        let mut c = Certificate {
            id: "c1".into(),
            source: Source::Imported,
            names: vec!["*.example.com".into()],
            issuer: String::new(),
            not_before: String::new(),
            not_after: String::new(),
            expires: 0,
            fingerprint: String::new(),
            trusted: true,
            chain: PathBuf::new(),
            key: PathBuf::new(),
            certbot_name: None,
        };
        assert!(c.covers("reach.example.com") && c.expired());
        for host in ["example.com", "a.b.example.com", "evil-example.com"] {
            assert!(!c.covers(host), "{host}");
        }
        c.expires = u64::MAX;
        assert!(!c.expired());
    }
}
