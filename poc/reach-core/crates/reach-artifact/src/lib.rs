//! Artifact store of the Reach Core: captures in memory, files in a tmpfs
//! spool, quotas, lifetimes, delivery bookkeeping and attachments.

pub mod png;
pub mod store;
pub mod text;

pub use store::{
    ArtifactStore, AttachOutcome, AttachedFile, Capture, Env, Evidence, Limits, OriginalDownload,
    Payload, RdpEvidence, ReadOptions, ReadOutcome, Reply, Retention, SharedUsage, Spool,
    StoreConfig, StoreUsage, Ticket, FILE_CHUNK, MAX_EVIDENCE_BYTES, MAX_EVIDENCE_ITEMS,
    MAX_PINNED_ITEMS,
};
