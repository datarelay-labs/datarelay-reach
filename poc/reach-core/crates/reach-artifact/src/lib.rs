//! Artifact store of the Reach Core: captures in memory, files in a tmpfs
//! spool, quotas, lifetimes, delivery bookkeeping and attachments.

pub mod png;
pub mod store;
pub mod text;

pub use store::{
    download_failure, seal_aad, storage_status, ArtifactStore, AttachOutcome, AttachedFile,
    Capture, Env, Evidence, Limits, OriginalDownload, Payload, RdpEvidence, ReadOptions,
    ReadOutcome, Reply, Retention, Sealer, SharedUsage, Spool, StoreConfig, StoreUsage, Ticket,
    EVIDENCE_RECORD, FILE_CHUNK, MAX_EVIDENCE_BYTES, MAX_EVIDENCE_ITEMS, MAX_PINNED_ITEMS,
};
