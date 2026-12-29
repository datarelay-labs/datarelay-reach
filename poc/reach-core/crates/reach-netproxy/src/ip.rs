//! IP literals as the Node destination policy sees them.
//!
//! Only strict textual forms are accepted: dotted-decimal IPv4 without leading
//! zeros and IPv6 without a zone. Everything else is not an IP literal here.

use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ip {
    V4([u8; 4]),
    V6([u16; 8]),
}

impl Ip {
    pub fn parse(text: &str) -> Option<Ip> {
        if let Ok(address) = text.parse::<Ipv4Addr>() {
            return Some(Ip::V4(address.octets()));
        }
        if let Ok(address) = text.parse::<Ipv6Addr>() {
            return Some(Ip::V6(address.segments()));
        }
        None
    }

    pub fn is_v6(&self) -> bool {
        matches!(self, Ip::V6(_))
    }

    /// WHATWG serialization: lower case, no leading zeros, the first longest
    /// run of two or more zero groups compressed, IPv4 suffixes never kept.
    pub fn canonical(&self) -> String {
        match self {
            Ip::V4(o) => format!("{}.{}.{}.{}", o[0], o[1], o[2], o[3]),
            Ip::V6(g) => {
                let (mut best_start, mut best_len) = (usize::MAX, 0usize);
                let mut i = 0;
                while i < 8 {
                    if g[i] == 0 {
                        let start = i;
                        while i < 8 && g[i] == 0 {
                            i += 1;
                        }
                        if i - start > best_len {
                            best_start = start;
                            best_len = i - start;
                        }
                    } else {
                        i += 1;
                    }
                }
                if best_len < 2 {
                    best_start = usize::MAX;
                }
                let mut out = String::new();
                let mut i = 0;
                while i < 8 {
                    if i == best_start {
                        out.push_str(if i == 0 { "::" } else { ":" });
                        i += best_len;
                        continue;
                    }
                    out.push_str(&format!("{:x}", g[i]));
                    if i != 7 {
                        out.push(':');
                    }
                    i += 1;
                }
                out
            }
        }
    }

    /// IPv4-mapped IPv6 addresses are the IPv4 address they carry.
    pub fn normalized(&self) -> Ip {
        if let Ip::V6(g) = self {
            if g[..5] == [0; 5] && g[5] == 0xffff {
                return Ip::V4([(g[6] >> 8) as u8, g[6] as u8, (g[7] >> 8) as u8, g[7] as u8]);
            }
        }
        *self
    }
}

/// An address block. A rule of one family never matches the other family:
/// stricter than Node's `BlockList`, which lets an IPv6 rule such as `::/0`
/// match IPv4 addresses (see the interface change log).
#[derive(Clone, Copy, Debug)]
pub struct Cidr {
    network: Ip,
    prefix: u8,
}

impl Cidr {
    pub fn new(network: Ip, prefix: u8) -> Option<Cidr> {
        let limit = if network.is_v6() { 128 } else { 32 };
        (prefix <= limit).then_some(Cidr { network, prefix })
    }

    pub fn parse(text: &str) -> Option<Cidr> {
        let (address, prefix) = text.split_once('/')?;
        if prefix.is_empty() || prefix.len() > 3 || !prefix.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if address.is_empty()
            || !address
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return None;
        }
        Cidr::new(Ip::parse(address)?, prefix.parse().ok()?)
    }

    /// The same block written from its first address: `10.0.0.5/24` is `10.0.0.0/24`.
    pub fn masked(&self) -> Cidr {
        let network = match self.network {
            Ip::V4(n) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                Ip::V4((u32::from_be_bytes(n) & mask).to_be_bytes())
            }
            Ip::V6(n) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                let bytes = (bits(&n) & mask).to_be_bytes();
                Ip::V6(std::array::from_fn(|i| {
                    u16::from_be_bytes([bytes[2 * i], bytes[2 * i + 1]])
                }))
            }
        };
        Cidr {
            network,
            prefix: self.prefix,
        }
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn canonical(&self) -> String {
        format!("{}/{}", self.network.canonical(), self.prefix)
    }

    /// Whether every address of `other` is one of this block.
    pub fn covers(&self, other: &Cidr) -> bool {
        other.prefix >= self.prefix && self.contains(&other.network)
    }

    pub fn contains(&self, ip: &Ip) -> bool {
        match (self.network, ip) {
            (Ip::V4(n), Ip::V4(a)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(self.prefix))
                };
                u32::from_be_bytes(n) & mask == u32::from_be_bytes(*a) & mask
            }
            (Ip::V6(n), Ip::V6(a)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(self.prefix))
                };
                bits(&n) & mask == bits(a) & mask
            }
            _ => false,
        }
    }
}

fn bits(groups: &[u16; 8]) -> u128 {
    groups
        .iter()
        .fold(0u128, |acc, g| (acc << 16) | u128::from(*g))
}

pub fn any_contains(blocks: &[Cidr], ip: &Ip) -> bool {
    blocks.iter().any(|block| block.contains(ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_is_written_from_its_first_address_and_covers_what_lies_in_it() {
        let block = |text: &str| Cidr::parse(text).unwrap();
        for (text, masked) in [
            ("10.0.0.5/24", "10.0.0.0/24"),
            ("10.0.0.5/32", "10.0.0.5/32"),
            ("10.0.0.5/0", "0.0.0.0/0"),
            ("fd00:1::5/64", "fd00:1::/64"),
            ("fd00:1::5/128", "fd00:1::5/128"),
            ("fd00:1::5/0", "::/0"),
        ] {
            assert_eq!(block(text).masked().canonical(), masked);
        }
        assert!(block("10.0.0.0/8").covers(&block("10.1.0.0/16")));
        assert!(block("10.0.0.0/8").covers(&block("10.0.0.0/8")));
        assert!(!block("10.1.0.0/16").covers(&block("10.0.0.0/8")));
        assert!(!block("0.0.0.0/0").covers(&block("::/64")));
    }

    fn canon(text: &str) -> String {
        Ip::parse(text).expect("ip").canonical()
    }

    #[test]
    fn serialization_matches_whatwg() {
        assert_eq!(canon("1:0:0:2:0:0:0:3"), "1:0:0:2::3");
        assert_eq!(canon("1:0:0:2:0:0:3:4"), "1::2:0:0:3:4");
        assert_eq!(canon("1:0:2:3:4:5:6:0"), "1:0:2:3:4:5:6:0");
        assert_eq!(canon("0:0:2:0:0:5:6:7"), "::2:0:0:5:6:7");
        assert_eq!(canon("::ffff:1.2.3.4"), "::ffff:102:304");
        assert_eq!(canon("0:0:0:0:0:0:0:1"), "::1");
        assert_eq!(canon("::"), "::");
        assert_eq!(canon("2001:DB8::1"), "2001:db8::1");
    }

    #[test]
    fn mapped_addresses_are_their_ipv4_address() {
        assert_eq!(
            Ip::parse("::ffff:7f00:1").unwrap().normalized(),
            Ip::V4([127, 0, 0, 1])
        );
        assert_eq!(
            Ip::parse("::ffff:0:0").unwrap().normalized(),
            Ip::V4([0, 0, 0, 0])
        );
        assert!(Ip::parse("::7f00:1").unwrap().normalized().is_v6());
    }

    #[test]
    fn only_strict_literals_parse() {
        for text in [
            "010.1.1.1",
            "1.2.3",
            "0x7f.1",
            "127.1",
            "::1%eth0",
            "1.2.3.4.5",
            " 1.2.3.4",
            "",
        ] {
            assert!(Ip::parse(text).is_none(), "{text}");
        }
    }

    #[test]
    fn blocks_never_match_across_families() {
        let v6_all = Cidr::parse("::/0").unwrap();
        assert!(v6_all.contains(&Ip::parse("::1").unwrap()));
        assert!(!v6_all.contains(&Ip::parse("10.0.0.1").unwrap()));
        let v4 = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(v4.contains(&Ip::parse("10.9.9.9").unwrap()));
        assert!(!v4.contains(&Ip::parse("::ffff:10.9.9.9").unwrap()));
        assert!(Cidr::parse("10.0.0.0/33").is_none());
        assert!(Cidr::parse("::/129").is_none());
        assert!(Cidr::parse("10.0.0.0").is_none());
        assert!(Cidr::parse("example.com/8").is_none());
    }
}
