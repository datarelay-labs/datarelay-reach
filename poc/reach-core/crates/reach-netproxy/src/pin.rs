//! `sha256//<base64 SPKI hash>` public-key pins.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// `^sha256\/\/[A-Za-z0-9+/]{43}=$`
pub fn is_pin(text: &str) -> bool {
    let Some(body) = text.strip_prefix("sha256//") else {
        return false;
    };
    body.len() == 44 && body.ends_with('=') && body[..43].bytes().all(|b| ALPHABET.contains(&b))
}

/// The 32-byte hash, only when the text is a pin whose base64 is canonical.
pub fn decode_pin(text: &str) -> Option<[u8; 32]> {
    if !is_pin(text) {
        return None;
    }
    let body = &text.as_bytes()[8..51];
    let mut out = [0u8; 33];
    let mut bits = 0u32;
    let mut count = 0usize;
    let mut at = 0usize;
    for b in body {
        bits = (bits << 6) | ALPHABET.iter().position(|a| a == b)? as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            out[at] = (bits >> count) as u8;
            at += 1;
            bits &= (1 << count) - 1;
        }
    }
    // 43 characters carry 258 bits: the 2 left over must be zero for the text to be canonical.
    if bits != 0 || at != 32 {
        return None;
    }
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&out[..32]);
    Some(hash)
}

pub fn encode_pin(hash: &[u8; 32]) -> String {
    let mut out = String::from("sha256//");
    let mut bits = 0u32;
    let mut count = 0u32;
    for byte in hash {
        bits = (bits << 8) | u32::from(*byte);
        count += 8;
        while count >= 6 {
            count -= 6;
            out.push(ALPHABET[((bits >> count) & 63) as usize] as char);
        }
        bits &= (1 << count) - 1;
    }
    out.push(ALPHABET[((bits << (6 - count)) & 63) as usize] as char);
    out.push('=');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let hash: [u8; 32] = std::array::from_fn(|i| (i * 7 + 3) as u8);
        let pin = encode_pin(&hash);
        assert!(is_pin(&pin));
        assert_eq!(decode_pin(&pin), Some(hash));
    }

    #[test]
    fn rejects_malformed_and_non_canonical() {
        let zero = encode_pin(&[0; 32]);
        assert_eq!(zero, "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        // The last character carries two padding bits that must be zero.
        let mut loose = zero.clone();
        loose.replace_range(50..51, "B");
        assert!(is_pin(&loose));
        assert!(decode_pin(&loose).is_none());
        for text in [
            "",
            "sha256//short",
            "sha1//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
        ] {
            assert!(decode_pin(text).is_none(), "{text}");
        }
    }
}
