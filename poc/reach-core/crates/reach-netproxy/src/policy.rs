//! Destination policy: which numeric address a member-typed DP address may be
//! dialed at, and which public key may answer there.
//!
//! This is the decision half of `mcp/dp_target.mjs`. Name resolution and the
//! TLS probe are injected, so every decision here is a pure function of the
//! configuration, the DNS answer and the observed certificate.

use std::collections::{HashMap, HashSet};

use crate::address::{parse_address, Address};
use crate::ip::{any_contains, Cidr, Ip};
use crate::pin::{decode_pin, is_pin};
use crate::url;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    AddressInvalid,
    AddressForbidden,
    AddressUnresolved,
    DnsBusy,
    TlsUnreachable,
    TlsUntrusted,
}

impl Refusal {
    pub fn code(self) -> &'static str {
        match self {
            Refusal::AddressInvalid => "DP_ADDRESS_INVALID",
            Refusal::AddressForbidden => "DP_ADDRESS_FORBIDDEN",
            Refusal::DnsBusy => "DNS_BUSY",
            Refusal::AddressUnresolved => "DP_ADDRESS_UNRESOLVED",
            Refusal::TlsUnreachable => "DP_TLS_UNREACHABLE",
            Refusal::TlsUntrusted => "DP_TLS_UNTRUSTED",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// A DP typed into the trusted Gateway page.
    Dp,
    /// An operator-listed generic target, matched by its exact spelling.
    Generic,
    /// A registered site origin.
    Site,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Ca,
    Operator,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Ca => "ca",
            Source::Operator => "operator",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub origin: String,
    pub connect_address: String,
    pub pin: String,
    pub source: Source,
}

/// Why something that was opened under another policy does not hold under this one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lost {
    Name,
    Network,
    Certificate,
}

/// What the TLS probe saw at the numeric address.
#[derive(Clone, Debug)]
pub struct Observed {
    pub authorized: bool,
    pub hostname_ok: bool,
    pub pin: String,
}

/// The resolver or the probe could not answer; the reason is not part of the decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unavailable;

pub trait Resolver {
    fn resolve(&self, hostname: &str) -> Result<Vec<String>, Unavailable>;
    fn resolve_for(&self, _member: &str, hostname: &str) -> Result<Vec<String>, Refusal> {
        self.resolve(hostname)
            .map_err(|_| Refusal::AddressUnresolved)
    }
}

pub struct MemberResolver<'a>(pub &'a dyn Resolver, pub &'a str);
impl Resolver for MemberResolver<'_> {
    fn resolve(&self, host: &str) -> Result<Vec<String>, Unavailable> {
        self.0.resolve_for(self.1, host).map_err(|_| Unavailable)
    }
    fn resolve_for(&self, _member: &str, host: &str) -> Result<Vec<String>, Refusal> {
        self.0.resolve_for(self.1, host)
    }
}

pub trait Prober {
    fn probe(
        &self,
        address: &str,
        hostname: &str,
        port: u16,
        timeout_ms: u64,
    ) -> Result<Observed, Unavailable>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError(pub &'static str);

#[derive(Clone, Debug, Default)]
pub struct PolicyConfig {
    pub allow_cidrs: Vec<String>,
    /// `None` accepts every name; entries are exact names or `*.suffix`.
    pub allow_hosts: Option<Vec<String>>,
    /// `host:port` to pin.
    pub approved_pins: Vec<(String, String)>,
    /// `(origin, optional pin)`.
    pub generic_targets: Vec<(String, Option<String>)>,
    pub timeout_ms: u64,
}

fn block(entries: &[(&str, u8)]) -> Vec<Cidr> {
    entries
        .iter()
        .map(|(address, prefix)| {
            Cidr::new(Ip::parse(address).expect("static address"), *prefix).expect("static prefix")
        })
        .collect()
}

pub struct DpPolicy {
    operator: Vec<Cidr>,
    hosts: Option<Vec<String>>,
    pins: HashMap<String, String>,
    targets: HashMap<String, Option<String>>,
    timeout_ms: u64,
    forbidden: Vec<Cidr>,
    non_public: Vec<Cidr>,
    local_translation: Vec<Cidr>,
}

pub fn host_rule(rule: &str) -> bool {
    let name = rule.strip_prefix("*.").unwrap_or(rule);
    let bytes = name.as_bytes();
    let edge = |b: &u8| b.is_ascii_digit() || b.is_ascii_lowercase();
    !bytes.is_empty()
        && bytes.len() <= 253
        && edge(&bytes[0])
        && edge(&bytes[bytes.len() - 1])
        && bytes.iter().all(|b| edge(b) || *b == b'.' || *b == b'-')
}

pub fn pin_key(key: &str) -> bool {
    let Some((host, port)) = key.rsplit_once(':') else {
        return false;
    };
    (1..=260).contains(&host.len())
        && host.bytes().all(|b| {
            b.is_ascii_digit()
                || b.is_ascii_lowercase()
                || matches!(b, b'.' | b':' | b'[' | b']' | b'-')
        })
        && (1..=5).contains(&port.len())
        && port.bytes().all(|b| b.is_ascii_digit())
}

/// `settings(origin, pin)` from `browser/target_settings.mjs`: the origin must already be canonical.
fn canonical_origin(origin: &str) -> Option<String> {
    let parsed = url::parse(origin)?;
    (parsed.scheme == "https"
        && !parsed.has_userinfo
        && parsed.path == "/"
        && !parsed.has_query
        && !parsed.has_fragment
        && parsed.origin() == origin)
        .then(|| parsed.origin())
}

impl DpPolicy {
    pub fn new(config: &PolicyConfig) -> Result<DpPolicy, ConfigError> {
        let bad = ConfigError("Invalid DP target policy");
        if config.allow_cidrs.len() > 64 || !(1..=30000).contains(&config.timeout_ms) {
            return Err(bad);
        }
        if let Some(hosts) = &config.allow_hosts {
            if hosts.len() > 256 || !hosts.iter().all(|rule| host_rule(rule)) {
                return Err(bad);
            }
        }
        if config.approved_pins.len() > 256
            || !config
                .approved_pins
                .iter()
                .all(|(key, pin)| pin_key(key) && is_pin(pin))
        {
            return Err(bad);
        }
        let operator = config
            .allow_cidrs
            .iter()
            .map(|entry| Cidr::parse(entry))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| bad.clone())?;
        if config.generic_targets.len() > 256 {
            return Err(bad);
        }
        let mut targets = HashMap::new();
        for (origin, pin) in &config.generic_targets {
            let valid = pin.as_deref().is_none_or(|pin| decode_pin(pin).is_some())
                && canonical_origin(origin).is_some()
                && parse_address(origin, false).is_some()
                && !targets.contains_key(origin);
            if !valid {
                return Err(bad);
            }
            targets.insert(origin.clone(), pin.clone());
        }
        Ok(DpPolicy {
            operator,
            hosts: config.allow_hosts.clone(),
            pins: config.approved_pins.iter().cloned().collect(),
            targets,
            timeout_ms: config.timeout_ms,
            // Never reachable by a member, whatever the operator allows.
            forbidden: block(&[
                ("0.0.0.0", 8),
                ("169.254.0.0", 16),
                ("224.0.0.0", 4),
                ("240.0.0.0", 4),
                ("100.100.100.200", 32),
                ("::", 128),
                ("fd00:ec2::254", 128),
                ("fe80::", 10),
                ("ff00::", 8),
            ]),
            // Not publicly routable: only when the operator names the range.
            non_public: block(&[
                ("10.0.0.0", 8),
                ("172.16.0.0", 12),
                ("192.168.0.0", 16),
                ("100.64.0.0", 10),
                ("127.0.0.0", 8),
                ("192.0.0.0", 24),
                ("192.0.2.0", 24),
                ("198.18.0.0", 15),
                ("198.51.100.0", 24),
                ("203.0.113.0", 24),
                ("::1", 128),
                ("fc00::", 7),
                ("2001:db8::", 32),
            ]),
            // RFC 8215 translation is local to the operator's network.
            local_translation: block(&[("64:ff9b:1::", 48)]),
        })
    }

    fn permitted(&self, raw: &str) -> bool {
        let Some(ip) = Ip::parse(raw).map(|ip| ip.normalized()) else {
            return false;
        };
        if any_contains(&self.forbidden, &ip) {
            return false;
        }
        if any_contains(&self.non_public, &ip) {
            return any_contains(&self.operator, &ip);
        }
        true
    }

    /// Whether the address is in a range that is not the public internet's (private, loopback, link-local and the like).
    fn non_public(&self, raw: &str) -> bool {
        Ip::parse(raw).is_some_and(|ip| any_contains(&self.non_public, &ip.normalized()))
    }

    /// Whether a connection to this very address may be there. `resolve_destination` decides about a name; this is asked
    /// about a connection that is made or is open already.
    pub fn reaches(&self, address: &str, public_context: bool) -> bool {
        self.permitted(address)
            && (!public_context
                || !self.non_public(address)
                    && (!Ip::parse(address).is_some_and(|ip| ip.is_v6())
                        || self.translation_permitted(address)))
    }

    /// Whether this policy would let a member open `target` as it was opened. Nothing is looked up: the address and the
    /// key are the ones the connection was made with.
    pub fn upholds(&self, mode: Mode, target: &Target) -> Result<(), Lost> {
        let Some(Address { hostname, port, .. }) = parse_address(&target.origin, false) else {
            return Err(Lost::Name);
        };
        let listed = self.targets.contains_key(&target.origin);
        let named = match mode {
            Mode::Generic => listed,
            Mode::Dp => !listed && self.host_allowed(&hostname),
            Mode::Site => self.host_allowed(&hostname),
        };
        if !named {
            return Err(Lost::Name);
        }
        if !self.reaches(&target.connect_address, false) {
            return Err(Lost::Network);
        }
        let approved = self.approved(&target.origin, &hostname, port);
        let own = approved.iter().any(|pin| **pin == target.pin);
        let kept = match (mode, target.source) {
            // An approval says which key a web application has, whoever signed it.
            (Mode::Site, _) if !approved.is_empty() => {
                approved.iter().all(|pin| **pin == target.pin)
            }
            (_, Source::Operator) => own,
            (_, Source::Ca) => true,
        };
        kept.then_some(()).ok_or(Lost::Certificate)
    }

    /// The keys that were approved for an address, however it is written there.
    fn approved(&self, origin: &str, hostname: &str, port: u16) -> Vec<&String> {
        let authority = url::parse(origin).map(|u| format!("{}:{port}", u.host.hostname()));
        [
            self.targets.get(origin).and_then(Option::as_ref),
            self.pins.get(&format!("{hostname}:{port}")),
            authority.and_then(|key| self.pins.get(&key)),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    pub fn host_allowed(&self, hostname: &str) -> bool {
        match &self.hosts {
            None => true,
            Some(rules) => rules.iter().any(|rule| match rule.strip_prefix("*.") {
                Some(suffix) => {
                    hostname.len() > suffix.len() + 1 && hostname.ends_with(&format!(".{suffix}"))
                }
                None => hostname == rule,
            }),
        }
    }

    fn translation_permitted(&self, address: &str) -> bool {
        let Some(Ip::V6(groups)) = Ip::parse(address).map(|ip| ip.normalized()) else {
            return true;
        };
        let ip = Ip::V6(groups);
        if any_contains(&self.local_translation, &ip) && !any_contains(&self.operator, &ip) {
            return false;
        }
        // RFC 6052 well-known prefix: the embedded IPv4 address is a destination too.
        if groups[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
            let embedded = format!(
                "{}.{}.{}.{}",
                groups[6] >> 8,
                groups[6] & 255,
                groups[7] >> 8,
                groups[7] & 255
            );
            return self.permitted(&embedded) && !self.non_public(&embedded);
        }
        true
    }

    /// Every address the name resolves to must be permitted; the first one is dialed.
    pub fn resolve_destination(
        &self,
        resolver: &dyn Resolver,
        hostname: &str,
        public_context: bool,
        all: bool,
    ) -> Result<Vec<String>, Refusal> {
        let unresolved = Refusal::AddressUnresolved;
        let addresses = if Ip::parse(hostname).is_some() {
            vec![hostname.to_string()]
        } else {
            let answer = resolver.resolve_for("", hostname)?;
            if answer.is_empty() || answer.len() > 16 {
                return Err(unresolved);
            }
            answer
        };
        let allowed = addresses.iter().all(|address| {
            if !self.permitted(address) {
                return false;
            }
            // What the operator allows of the private ranges is for the applications members register. The public
            // context opens any address a page names, so no page may use it to reach a private one.
            if public_context && self.non_public(address) {
                return false;
            }
            if !public_context || !Ip::parse(address).is_some_and(|ip| ip.is_v6()) {
                return true;
            }
            self.translation_permitted(address)
        });
        if !allowed {
            return Err(Refusal::AddressForbidden);
        }
        let normalized: Vec<String> = addresses
            .iter()
            .map(|address| {
                Ip::parse(address).map_or_else(|| address.clone(), |ip| ip.normalized().canonical())
            })
            .collect();
        if all {
            let mut seen = HashSet::new();
            Ok(normalized
                .into_iter()
                .filter(|address| seen.insert(address.clone()))
                .collect())
        } else {
            Ok(normalized.into_iter().take(1).collect())
        }
    }

    pub fn validate(
        &self,
        mode: Mode,
        input: &str,
        resolver: &dyn Resolver,
        prober: &dyn Prober,
    ) -> Result<Target, Refusal> {
        let input = if mode == Mode::Site {
            canonical_site_origin(input)?
        } else {
            input.to_string()
        };
        let Address {
            hostname,
            port,
            trailing_dot,
            ..
        } = parse_address(&input, mode == Mode::Dp).ok_or(Refusal::AddressInvalid)?;
        let host_text = if Ip::parse(&hostname).is_some_and(|ip| ip.is_v6()) {
            format!("[{hostname}]")
        } else {
            hostname.clone()
        };
        let origin = url::parse(&format!("https://{host_text}:{port}"))
            .ok_or(Refusal::AddressInvalid)?
            .origin();
        let forbidden = match mode {
            Mode::Generic => !self.targets.contains_key(&input),
            Mode::Dp => self.targets.contains_key(&origin) || !self.host_allowed(&hostname),
            Mode::Site => !self.host_allowed(&hostname),
        };
        if forbidden {
            return Err(Refusal::AddressForbidden);
        }
        if trailing_dot {
            return Err(Refusal::AddressInvalid);
        }
        let connect_address = self
            .resolve_destination(resolver, &hostname, false, false)?
            .remove(0);
        // Probe the very address that passed the policy; a fresh DNS answer is never trusted here.
        let observed = prober
            .probe(&connect_address, &hostname, port, self.timeout_ms)
            .map_err(|Unavailable| Refusal::TlsUnreachable)?;
        if !is_pin(&observed.pin) {
            return Err(Refusal::TlsUnreachable);
        }
        // `settings(origin, pin)` rejects a pin whose base64 is not canonical.
        if decode_pin(&observed.pin).is_none() && mode != Mode::Site {
            return Err(Refusal::TlsUntrusted);
        }
        let key = format!("{hostname}:{port}");
        let configured = self.targets.get(&origin).and_then(|pin| pin.as_ref());
        let untrusted = Err(Refusal::TlsUntrusted);
        let done = |source| {
            Ok(Target {
                origin: origin.clone(),
                connect_address: connect_address.clone(),
                pin: observed.pin.clone(),
                source,
            })
        };
        match mode {
            Mode::Site => {
                let approved = self.approved(&origin, &hostname, port);
                let trusted = if approved.is_empty() {
                    observed.authorized && observed.hostname_ok
                } else {
                    approved.iter().all(|pin| **pin == observed.pin)
                };
                if !trusted {
                    return untrusted;
                }
                done(if approved.is_empty() {
                    Source::Ca
                } else {
                    Source::Operator
                })
            }
            Mode::Generic | Mode::Dp => {
                let generic = mode == Mode::Generic;
                if generic && configured == Some(&observed.pin) {
                    done(Source::Operator)
                } else if (!generic || configured.is_none())
                    && observed.authorized
                    && observed.hostname_ok
                {
                    done(Source::Ca)
                } else if !generic && self.pins.get(&key) == Some(&observed.pin) {
                    done(Source::Operator)
                } else {
                    untrusted
                }
            }
        }
    }
}

/// `canonicalSiteOrigin`: a registered site is an exact, canonical HTTPS origin.
pub fn canonical_site_origin(input: &str) -> Result<String, Refusal> {
    let invalid = Refusal::AddressInvalid;
    parse_address(input, false).ok_or(invalid)?;
    if !input.starts_with("https://") || input.contains('\\') {
        return Err(invalid);
    }
    let origin = url::parse(input).ok_or(invalid)?.origin();
    if input != origin && input != format!("{origin}/") {
        return Err(invalid);
    }
    Ok(origin)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pin::encode_pin;

    fn policy(networks: &[&str], names: Option<&[&str]>, pins: &[(&str, &str)]) -> DpPolicy {
        let texts = |list: &[&str]| list.iter().map(|text| (*text).to_owned()).collect();
        DpPolicy::new(&PolicyConfig {
            allow_cidrs: texts(networks),
            allow_hosts: names.map(texts),
            approved_pins: pins
                .iter()
                .map(|(address, pin)| ((*address).into(), (*pin).into()))
                .collect(),
            generic_targets: vec![],
            timeout_ms: 5000,
        })
        .unwrap()
    }

    #[test]
    fn what_is_open_holds_only_while_its_name_its_address_and_its_key_are_allowed() {
        let (own, other) = (encode_pin(&[1; 32]), encode_pin(&[2; 32]));
        let target = |address: &str, source| Target {
            origin: "https://dp.lab".into(),
            connect_address: address.into(),
            pin: own.clone(),
            source,
        };
        let private = target("10.0.0.5", Source::Operator);
        let approved = [("dp.lab:443", own.as_str())];
        let all = policy(&["10.0.0.0/8"], None, &approved);
        for (now, meant) in [
            (
                policy(&["10.0.0.0/24"], Some(&["*.lab"]), &approved),
                Ok(()),
            ),
            (
                policy(&["10.0.0.0/8"], Some(&["lab"]), &approved),
                Err(Lost::Name),
            ),
            (
                policy(&["192.168.0.0/16"], None, &approved),
                Err(Lost::Network),
            ),
            (policy(&["10.0.0.0/8"], None, &[]), Err(Lost::Certificate)),
            (
                policy(&["10.0.0.0/8"], None, &[("dp.lab:443", other.as_str())]),
                Err(Lost::Certificate),
            ),
        ] {
            assert_eq!(all.upholds(Mode::Dp, &private), Ok(()));
            assert_eq!(now.upholds(Mode::Dp, &private), meant);
            assert_eq!(now.upholds(Mode::Site, &private), meant);
        }
        // An application on the internet that an authority vouches for rests on none of this.
        let public = target("93.184.216.34", Source::Ca);
        let none = policy(&[], None, &[]);
        assert_eq!(none.upholds(Mode::Site, &public), Ok(()));
        assert!(none.reaches("93.184.216.34", true) && !none.reaches("10.0.0.5", false));
        assert!(all.reaches("10.0.0.5", false) && !all.reaches("10.0.0.5", true));
        // A key that was approved for a web application is the one it has to have.
        let other = policy(&[], None, &[("dp.lab:443", other.as_str())]);
        assert_eq!(other.upholds(Mode::Site, &public), Err(Lost::Certificate));
        assert_eq!(other.upholds(Mode::Dp, &public), Ok(()));
    }
}
