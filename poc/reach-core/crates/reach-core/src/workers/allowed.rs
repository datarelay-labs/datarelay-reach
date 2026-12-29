//! What is open and rests on what applications may be opened (see [`crate::access`]).
use super::*;
use reach_netproxy::DpPolicy;

impl Live {
    fn holds(&self, policy: &DpPolicy) -> bool {
        policy.upholds(self.site.kind.mode(), &self.target).is_ok()
    }
}

impl Workers {
    pub(crate) fn access(&self) -> &Arc<crate::access::Access> {
        &self.settings.access
    }

    #[cfg(test)]
    pub(crate) fn destinations(&self) -> Arc<dyn Destinations> {
        self.settings.destinations.clone()
    }

    /// The registry and the accounts, for whoever looks through everybody's applications.
    pub(crate) fn registered(&self) -> (&Registry, &MemberAuth) {
        (&self.settings.registry, &self.settings.auth)
    }

    /// Whether a browser that was started a moment ago may still be there. Asked under the lock of `live`.
    pub(super) fn still_allowed(&self, entry: &Live) -> bool {
        entry.holds(&self.settings.policy.now().policy)
    }

    /// The browsers that would end under another policy.
    pub(crate) async fn resting_on_less(&self, policy: &DpPolicy) -> Vec<String> {
        let live = self.live.lock().await;
        let mut keys: Vec<_> = live
            .iter()
            .filter(|(_, entry)| !entry.holds(policy))
            .map(|((member, work, site), _)| format!("{member}:{work}:{site}"))
            .collect();
        keys.sort();
        keys
    }

    /// Ends what rests on something that is not allowed any more, and nothing else: the browsers of an application whose
    /// name, network or certificate is not allowed, and of the others only the connections to an address that is not. The
    /// sign-ins are saved. Returns how many browsers there were and whether all of them are closed.
    pub(crate) async fn end_out_of_policy(&self) -> (usize, bool) {
        let policy = self.settings.policy.now().policy.clone();
        let (ended, mut proxies): (Vec<Live>, Vec<Arc<Proxy>>) = {
            let mut live = self.live.lock().await;
            let keys: Vec<_> = live
                .iter()
                .filter(|(_, entry)| !entry.holds(&policy))
                .map(|(key, _)| key.clone())
                .collect();
            let ended = keys.iter().filter_map(|key| live.remove(key)).collect();
            (ended, live.values().map(|e| e.proxy.clone()).collect())
        };
        let public = self.public.lock().await;
        proxies.extend(public.values().map(|context| context.proxy.clone()));
        drop(public);
        let closing: Vec<_> = ended.iter().map(|entry| entry.proxy.clone()).collect();
        let cut = tokio::task::spawn_blocking(move || {
            // Nothing passes from here on, while the browser is still being closed.
            closing.iter().for_each(|proxy| proxy.close());
            proxies
                .iter()
                .map(|proxy| proxy.end_out_of_reach())
                .sum::<usize>()
        })
        .await
        .unwrap_or_default();
        let count = ended.len();
        if count > 0 || cut > 0 {
            crate::observe::event(
                "out_of_policy_ended",
                &[("browsers", &count), ("connections", &cut)],
            );
        }
        for entry in &ended {
            self.ended.lock().unwrap().insert(
                (
                    entry.lease.member.clone(),
                    entry.work.clone(),
                    entry.site.site_id.to_string(),
                ),
                "not_allowed".into(),
            );
        }
        let results =
            futures_util::future::join_all(ended.into_iter().map(|e| self.close(e, true))).await;
        (count, results.into_iter().all(|clean| clean))
    }
}
