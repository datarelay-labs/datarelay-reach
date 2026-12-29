//! Destination and certificate decisions for the Reach network proxy.
//!
//! Everything here is a synchronous, side-effect-free decision. Name
//! resolution and the TLS probe are injected (`Resolver`, `Prober`); sockets
//! belong to the dialer built on top of these decisions.

pub mod address;
pub mod ip;
pub mod live;
pub mod pin;
pub mod policy;
pub mod proxy;
pub mod url;
pub mod verifier;

pub use live::{InForce, LivePolicy};
pub use policy::{
    canonical_site_origin, ConfigError, DpPolicy, Lost, Mode, Observed, PolicyConfig, Prober,
    Refusal, Resolver, Source, Target, Unavailable,
};
pub use verifier::{CertificateFacts, Verifier, VerifierError};
