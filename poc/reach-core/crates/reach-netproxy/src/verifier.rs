//! Native certificate policy: a certificate is accepted against an explicit
//! public-key pin, and the request URL must stay on the pinned origin.
//! Decision half of `cert-verify/verifier.mjs`.
//!
//! Parsing the certificate is the TLS stack's job; this module decides from
//! the facts it extracted (key hash and validity window).

use crate::pin::decode_pin;
use crate::url;

pub const MAX_CERTIFICATE_TEXT: usize = 131_072;

/// Chromium net error codes the policy distinguishes.
pub const ERR_OK: i32 = 0;
pub const ERR_CERT_COMMON_NAME_INVALID: i32 = -200;
pub const ERR_CERT_AUTHORITY_INVALID: i32 = -202;

/// Chromium `setCertificateVerifyProc` results.
pub const VERDICT_ACCEPT: i32 = 0;
pub const VERDICT_REJECT: i32 = -2;
pub const VERDICT_DEFAULT: i32 = -3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierError(pub &'static str);

/// What the TLS stack read from the presented certificate.
#[derive(Clone, Copy, Debug)]
pub struct CertificateFacts {
    pub spki_sha256: [u8; 32],
    pub not_before_ms: i64,
    pub not_after_ms: i64,
}

#[derive(Clone, Debug)]
pub struct Verifier {
    origin: String,
    hostname: String,
    expected: [u8; 32],
}

impl Verifier {
    pub fn new(origin: &str, pin: &str) -> Result<Verifier, VerifierError> {
        let explicit = VerifierError("Explicit HTTPS origin required");
        if origin.chars().any(url::is_js_space_or_control) {
            return Err(explicit);
        }
        let parsed = url::parse(origin).ok_or(explicit.clone())?;
        if parsed.scheme != "https"
            || parsed.has_userinfo
            || parsed.port == Some(0)
            || parsed.path != "/"
            || parsed.has_query
            || parsed.has_fragment
        {
            return Err(explicit);
        }
        let expected = decode_pin(pin).ok_or(VerifierError("Explicit SPKI required"))?;
        Ok(Verifier {
            origin: parsed.origin(),
            hostname: parsed.host.bare(),
            expected,
        })
    }

    /// The URL belongs to the pinned origin: same `https` origin, or `wss` to the same host and port.
    pub fn allows(&self, request_url: &str) -> bool {
        let Some(parsed) = url::parse(request_url) else {
            return false;
        };
        if parsed.has_userinfo {
            return false;
        }
        match parsed.scheme.as_str() {
            "https" => parsed.origin() == self.origin,
            "wss" => format!("https://{}", parsed.host_port()) == self.origin,
            _ => false,
        }
    }

    /// `facts` is `None` when no certificate text was presented, or it was
    /// over-long, or it could not be read.
    pub fn decision(
        &self,
        hostname: &str,
        error_code: i32,
        facts: Option<&CertificateFacts>,
        now_ms: i64,
    ) -> i32 {
        let Some(facts) = facts else {
            return VERDICT_REJECT;
        };
        if hostname != self.hostname || facts.spki_sha256 != self.expected {
            return VERDICT_REJECT;
        }
        // Expiry, revocation, weak signatures and every other error stay Chromium's call:
        // only the trust chain and the host name may be overridden by the pin.
        if now_ms < facts.not_before_ms || now_ms > facts.not_after_ms {
            return VERDICT_REJECT;
        }
        match error_code {
            ERR_OK => VERDICT_DEFAULT,
            ERR_CERT_COMMON_NAME_INVALID | ERR_CERT_AUTHORITY_INVALID => VERDICT_ACCEPT,
            _ => VERDICT_REJECT,
        }
    }
}
