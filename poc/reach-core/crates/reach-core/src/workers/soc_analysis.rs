//! Private admission of externally authored analysis against Core-produced
//! source receipts. No DP write permit or public MCP registration.
use super::*;
use crate::native::{package_from_receipts, AnalysisSource};
use sha2::{Digest, Sha256};

pub(super) fn allocation_digest(lease: &Lease, site: &Site) -> String {
    // Do not expose original lease/session identifiers in the artifact.
    format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&(lease, site)).expect("serializable scope"))
    )
}

impl Workers {
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_analysis_artifact(
        &self,
        member: &str,
        site: &str,
        page: &str,
        tenant: &str,
        target: &AnalysisSource<'_>,
        collections: &[AnalysisSource<'_>],
        analysis: &[u8],
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some((worker, control, lease, record)) = self.native_route(member, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let artifacts = {
            let live = self.live.lock().await;
            live.get(&(member.to_owned(), site.to_owned()))
                .filter(|entry| {
                    Arc::ptr_eq(&entry.worker, &worker)
                        && Arc::ptr_eq(&entry.control, &control)
                        && entry.lease == lease
                        && entry.site == record
                })
                .map(|entry| entry.artifacts.clone())
        };
        let Some(artifacts) = artifacts else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let check = || {
            if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
                return Err("DEADLINE_REACHED");
            }
            if !self.connection_current(member)
                || !control.ready.load(Ordering::Acquire)
                || control.closed.load(Ordering::Acquire)
                || worker.ended().is_some()
                || self.settings.leases.native_lease_current(&lease).is_err()
                || !self
                    .settings
                    .registry
                    .list(member)
                    .is_ok_and(|sites| sites.contains(&record))
            {
                return Err("ROUTE_UNAVAILABLE");
            }
            Ok(())
        };
        let reply = tokio::task::block_in_place(|| {
            let mut store = artifacts.lock().unwrap();
            let package = match package_from_receipts(
                &mut store,
                tenant,
                target,
                collections,
                analysis,
                site,
                page,
                &allocation_digest(&lease, &record),
                now(),
                check,
            ) {
                Ok(v) => v,
                Err(code) => return reach_artifact::Reply::refused(code),
            };
            store.store_generated_json(&package, check)
        });
        match reply.data {
            Some(data) if reply.status == "OK" => {
                crate::pages::annotate(json!({"status":"OK","data":data}), site, Some(page))
            }
            _ => crate::tools::status(reply.status),
        }
    }
}
