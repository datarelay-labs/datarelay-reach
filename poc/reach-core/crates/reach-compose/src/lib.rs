//! Composition of the Core crates: the glue that is not part of any one of them.
//!
//! Today this is the decision path between the Browser Worker and the policy crates: a worker
//! parks a destination or registered-origin decision, the supervisor asks its `DecisionPolicy`,
//! and [`CoreDecisions`] answers from the destination policy of `reach-netproxy` and the
//! member's own site directory.

mod artifacts;
mod decisions;

pub use artifacts::{
    adopt_artifact, lend_artifacts, return_lent, Adopted, ArtifactSink, ArtifactSource, Lending,
    Lent,
};
pub use decisions::{CoreDecisions, SiteDirectory, SiteLookup};
