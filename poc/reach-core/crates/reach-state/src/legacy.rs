//! Version-one Node file envelopes. Callers supply keys and the original
//! member/site/origin identity when authenticating saved sign-ins.
use crate::invalid;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

pub const OAUTH_AAD: &[u8] = b"isoc-oauth-grants-v1";
const LIMIT: usize = 8 * 1024 * 1024;

pub fn member_hash(member: &str) -> String {
    format!("{:x}", Sha256::digest(member.as_bytes()))
}

fn identifier(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
}

pub fn saved_sign_in_aad(member: &str, site: &str, origin: &str) -> io::Result<Vec<u8>> {
    if !(1..=512).contains(&member.encode_utf16().count())
        || !(1..=2048).contains(&origin.encode_utf16().count())
        || !(1..=64).contains(&site.len())
        || !site.as_bytes()[0].is_ascii_alphanumeric()
        || !site.bytes().all(identifier)
    {
        return Err(invalid("invalid saved sign-in identity"));
    }
    Ok(format!("isoc-session-state-v1\0{member}\0{site}\0{origin}").into_bytes())
}

fn check_envelope(bytes: &[u8]) -> io::Result<()> {
    if !(29..=LIMIT + 29).contains(&bytes.len()) || bytes[0] != 1 {
        return Err(invalid("invalid encrypted state envelope"));
    }
    Ok(())
}

pub fn open_envelope(key: &[u8; 32], aad: &[u8], bytes: &[u8]) -> io::Result<Value> {
    let plaintext = decrypt(key, aad, bytes)?;
    let value =
        serde_json::from_slice(&plaintext).map_err(|_| invalid("invalid encrypted state JSON"))?;
    validate_plaintext(aad, &value)?;
    Ok(value)
}

pub(crate) fn decrypt(key: &[u8; 32], aad: &[u8], bytes: &[u8]) -> io::Result<Vec<u8>> {
    check_envelope(bytes)?;
    let nonce: [u8; 12] = bytes[1..13].try_into().expect("checked envelope length");
    Aes256Gcm::new(key.into())
        .decrypt(
            &nonce.into(),
            Payload {
                msg: &bytes[13..],
                aad,
            },
        )
        .map_err(|_| invalid("encrypted state authentication failed"))
}

/// Opens an envelope whose associated data is not at hand. Only for one that lies in a record which was authenticated as a
/// whole under the same key: the tag of the envelope itself is not looked at.
pub(crate) fn open_authenticated(
    key: &[u8; 32],
    bytes: &[u8],
) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    check_envelope(bytes)?;
    let nonce: [u8; 12] = bytes[1..13].try_into().expect("checked envelope length");
    let sealed = &bytes[13..bytes.len() - 16];
    // What GCM makes of zeros is the stream it adds to a text.
    let stream = zeroize::Zeroizing::new(
        Aes256Gcm::new(key.into())
            .encrypt(&nonce.into(), vec![0; sealed.len()].as_slice())
            .map_err(|_| invalid("encrypted state authentication failed"))?,
    );
    Ok(zeroize::Zeroizing::new(
        sealed
            .iter()
            .zip(stream.iter())
            .map(|(a, b)| a ^ b)
            .collect(),
    ))
}

pub fn seal_envelope(key: &[u8; 32], aad: &[u8], value: &Value) -> io::Result<Vec<u8>> {
    validate_plaintext(aad, value)?;
    let plaintext = serde_json::to_vec(value)?;
    if plaintext.len() > LIMIT {
        return Err(invalid("encrypted state too large"));
    }
    seal_bytes(key, aad, &plaintext)
}

pub(crate) fn seal_bytes(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> io::Result<Vec<u8>> {
    if plaintext.len() > LIMIT {
        return Err(invalid("encrypted state too large"));
    }
    let mut nonce = [0; 12];
    File::open("/dev/urandom")?.read_exact(&mut nonce)?;
    encrypt(key, aad, nonce, plaintext)
}

fn encrypt(key: &[u8; 32], aad: &[u8], nonce: [u8; 12], plaintext: &[u8]) -> io::Result<Vec<u8>> {
    let encrypted = Aes256Gcm::new(key.into())
        .encrypt(
            &nonce.into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| invalid("encrypted state sealing failed"))?;
    let mut body = Vec::with_capacity(13 + encrypted.len());
    body.push(1);
    body.extend(nonce);
    body.extend(encrypted);
    Ok(body)
}

fn exact(value: &Value, required: &[&str], optional: &[&str]) -> bool {
    value.as_object().is_some_and(|fields| {
        required.iter().all(|name| fields.contains_key(*name))
            && fields
                .keys()
                .all(|name| required.contains(&name.as_str()) || optional.contains(&name.as_str()))
    })
}

fn natural(value: &Value) -> bool {
    value.as_f64().is_some_and(|value| {
        (0.0..=9_007_199_254_740_991.0).contains(&value) && value.fract() == 0.0
    })
}

fn bounded_list(value: &Value, limit: usize, valid: impl Fn(&Value) -> bool) -> bool {
    value
        .as_array()
        .is_some_and(|rows| rows.len() <= limit && rows.iter().all(valid))
}

fn grant_id(value: &Value) -> bool {
    value.as_str().is_some_and(|id| {
        (1..=2048).contains(&id.len()) && id.bytes().all(|byte| (b'!'..=b'~').contains(&byte))
    })
}

fn hex_digest(value: &Value) -> bool {
    value.as_str().is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

/// The connections of AI clients one installation keeps: every account at the largest personal limit. How many there may be is
/// decided where they are made (`reach-gateway`, `MAX_GRANTS`, and a test there holds the two together). Here it only bounds
/// what is read. 32 connections and 64 clients used to stand here, below the default of 40, so that the 33rd could not be saved.
pub const MAX_CONNECTIONS: usize = 1024 * 64;

fn grant_snapshot(snapshot: &Value) -> bool {
    let digest_entry = |entry: &Value, timestamp: &str| {
        exact(entry, &["digest", "owner", "client", timestamp], &[])
            && hex_digest(&entry["digest"])
            && entry["owner"].is_string()
            && entry["client"].is_string()
            && natural(&entry[timestamp])
    };
    exact(
        snapshot,
        &["clients", "grants", "refresh", "savedAt", "spent"],
        &[],
    ) && natural(&snapshot["savedAt"])
        && bounded_list(&snapshot["clients"], MAX_CONNECTIONS + 512, |entry| {
            let metadata = &entry["metadata"];
            exact(entry, &["metadata", "lastUsed"], &[])
                && natural(&entry["lastUsed"])
                && exact(
                    metadata,
                    &["client_id", "redirect_uris"],
                    &["client_id_issued_at"],
                )
                && grant_id(&metadata["client_id"])
                && metadata.get("client_id_issued_at").is_none_or(natural)
                && bounded_list(&metadata["redirect_uris"], 4, |uri| {
                    uri.as_str()
                        .is_some_and(|uri| uri.encode_utf16().count() <= 2048)
                })
        })
        && bounded_list(&snapshot["grants"], MAX_CONNECTIONS, |entry| {
            exact(entry, &["id", "client", "expires", "hard"], &["extra"])
                && grant_id(&entry["id"])
                && grant_id(&entry["client"])
                && natural(&entry["expires"])
                && natural(&entry["hard"])
                && entry.get("extra").is_none_or(|extra| {
                    extra
                        .as_str()
                        .is_some_and(|extra| (1..=512).contains(&extra.encode_utf16().count()))
                })
        })
        && bounded_list(&snapshot["refresh"], MAX_CONNECTIONS * 4, |entry| {
            digest_entry(entry, "expires")
        })
        && bounded_list(&snapshot["spent"], MAX_CONNECTIONS * 128, |entry| {
            digest_entry(entry, "at")
        })
}

fn validate_plaintext(aad: &[u8], value: &Value) -> io::Result<()> {
    let valid = if aad == OAUTH_AAD {
        grant_snapshot(value)
    } else if aad == b"reach-grant-rotation-v1" {
        value.as_object().is_some_and(|entries| {
            entries.len() <= MAX_CONNECTIONS
                && entries.iter().all(|(id, pair)| {
                    id.len() == 64
                        && id.bytes().all(|b| b.is_ascii_hexdigit())
                        && pair.as_array().is_some_and(|p| {
                            p.len() == 3
                                && p[..2].iter().all(|v| {
                                    v.as_str().is_some_and(|token| {
                                        token.len() == 43
                                            && token.bytes().all(|b| {
                                                b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
                                            })
                                    })
                                })
                                && natural(&p[2])
                        })
                })
        })
    } else if aad.starts_with(b"reach-grant-display-v1\0") {
        exact(value, &["host", "created"], &[])
            && value["created"].is_u64()
            && value["host"].is_string()
    } else if aad.starts_with(b"reach-grant-name-v1\0") {
        exact(value, &["name"], &[])
            && value["name"].as_str().is_some_and(|name| {
                (1..=40).contains(&name.chars().count()) && !name.chars().any(char::is_control)
            })
    } else if aad.starts_with(b"isoc-session-state-v1\0") {
        value["savedAt"].is_number() && value["state"].is_object()
    } else {
        false
    };
    valid
        .then_some(())
        .ok_or_else(|| invalid("invalid legacy state payload"))
}

/// Check the Rust writer against the original Node bytes with the fixture's
/// nonce. Production sealing always uses a fresh nonce.
#[cfg(test)]
pub(crate) fn assert_node_ciphertext(key: &[u8; 32], aad: &[u8], bytes: &[u8]) {
    let raw = decrypt(key, aad, bytes).unwrap();
    let nonce = bytes[1..13].try_into().unwrap();
    assert_eq!(&encrypt(key, aad, nonce, &raw).unwrap(), bytes);
}

pub(crate) fn private_file(path: &Path) -> bool {
    path.starts_with("team")
        || path.starts_with("native-intents")
        || path.starts_with("registered-sites")
        || path.starts_with("session-state")
        || path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                matches!(name, "oauth-grants.key" | "oauth-grants.enc" | "state.key")
            })
}

pub(crate) fn validate_file(path: &Path, bytes: &[u8]) -> io::Result<Option<Value>> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| invalid("invalid state filename"))?;
    if matches!(name, "state.key" | "oauth-grants.key") && bytes.len() != 32 {
        return Err(invalid("invalid state key length"));
    }
    if path.extension().is_some_and(|ext| ext == "enc") {
        check_envelope(bytes)?;
    }
    if path.extension().is_some_and(|ext| ext == "json") {
        let value: Value =
            serde_json::from_slice(bytes).map_err(|_| invalid("invalid state JSON"))?;
        if path.starts_with("registered-sites")
            && !value.as_array().is_some_and(|rows| {
                rows.iter().all(|row| {
                    ["site_id", "alias", "origin", "kind", "created", "updated"]
                        .iter()
                        .all(|key| row[key].is_string())
                })
            })
        {
            return Err(invalid("invalid site registry shape"));
        }
        if name == "members.json"
            && (value["version"] != 1
                || !value["captureSurfaces"].is_array()
                || !value["dp"].is_object()
                || !value["members"].as_array().is_some_and(|members| {
                    members.iter().all(|member| {
                        exact(member, &["id", "codeHash"], &[])
                            && member["id"].is_string()
                            && hex_digest(&member["codeHash"])
                    })
                }))
        {
            return Err(invalid("invalid member roster shape"));
        }
        return Ok(Some(value));
    }
    Ok(None)
}
