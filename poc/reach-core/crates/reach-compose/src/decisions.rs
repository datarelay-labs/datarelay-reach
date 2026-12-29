use reach_netproxy::policy::Resolver;
use reach_netproxy::proxy::Destinations;
use reach_netproxy::LivePolicy;
use reach_supervisor::{registry_unavailable, DecisionPolicy};
use serde_json::{json, Value};
use std::{net::IpAddr, sync::Arc};

/// The outcome of looking an origin up in one member's site registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SiteLookup {
    /// The origin is a site this member registered.
    Registered(String),
    /// The registry answered and the origin is not one of the member's sites.
    Unregistered,
    /// The registry could not answer (unreadable, being changed).
    Unavailable,
}

/// The member-scoped registry of registered sites. An implementation answers only from the
/// records of `member`; there is no way to ask across members.
pub trait SiteDirectory: Send + Sync + 'static {
    fn lookup(&self, member: &str, origin: &str) -> SiteLookup;
}

/// Answers the decisions a Browser Worker parks.
///
/// * Destination: every address the worker may dial for `hostname` is decided by the address
///   policy in its public-context form (all answers checked, translation prefixes included).
///   A refusal of any kind is `null`: the worker's browser does not dial.
/// * Registered origin: answered from the asking member's own registry. A lookup that failed
///   leaves the worker parked until the decision deadline denies it, never "not registered".
pub struct CoreDecisions<R> {
    policy: LivePolicy,
    resolver: R,
    sites: Arc<dyn SiteDirectory>,
}

impl<R: Resolver + Send + Sync + 'static> CoreDecisions<R> {
    pub fn new(policy: impl Into<LivePolicy>, resolver: R, sites: Arc<dyn SiteDirectory>) -> Self {
        Self {
            policy: policy.into(),
            resolver,
            sites,
        }
    }

    fn addresses(&self, member: &str, hostname: &str) -> Value {
        match self.policy.now().policy.resolve_destination(
            &reach_netproxy::policy::MemberResolver(&self.resolver, member),
            hostname,
            true,
            true,
        ) {
            Ok(addresses) => json!(addresses),
            Err(_) => Value::Null,
        }
    }
}

/// The Core's own proxy asks the same address policy a worker's parked decision asks: one decision, two ways in. A
/// refusal of any kind (or an answer that is not numeric) is `None`: nothing is dialled.
impl<R: Resolver + Send + Sync + 'static> Destinations for CoreDecisions<R> {
    fn public(&self, hostname: &str, _port: u16) -> Option<Vec<IpAddr>> {
        self.public_for("", hostname, _port)
    }

    fn public_for(&self, member: &str, hostname: &str, _port: u16) -> Option<Vec<IpAddr>> {
        let Value::Array(list) = self.addresses(member, hostname) else {
            return None;
        };
        let addresses = list
            .iter()
            .map(|address| address.as_str()?.parse().ok())
            .collect::<Option<Vec<IpAddr>>>()?;
        (!addresses.is_empty()).then_some(addresses)
    }

    fn site(&self, hostname: &str) -> Option<IpAddr> {
        self.site_for("", hostname)
    }

    fn site_for(&self, member: &str, hostname: &str) -> Option<IpAddr> {
        self.site_destination_for(member, hostname)
            .as_str()?
            .parse()
            .ok()
    }

    fn holds(&self, address: IpAddr, public: bool) -> bool {
        self.policy
            .now()
            .policy
            .reaches(&address.to_string(), public)
    }
}

impl<R: Resolver + Send + Sync + 'static> DecisionPolicy for CoreDecisions<R> {
    fn destination(&self, hostname: &str, _port: u16) -> Value {
        self.addresses("", hostname)
    }

    fn destination_for(&self, member: &str, hostname: &str, _port: u16) -> Value {
        self.addresses(member, hostname)
    }

    /// A resource of a registered site's page: the member's own site dials exactly one address,
    /// decided by the same address policy in its default (non-public) form, the form the Node
    /// registered-site path uses. Any refusal is `null`; the browser does not dial.
    fn site_destination_for(&self, member: &str, hostname: &str) -> Value {
        match self.policy.now().policy.resolve_destination(
            &reach_netproxy::policy::MemberResolver(&self.resolver, member),
            hostname,
            false,
            false,
        ) {
            Ok(addresses) => addresses
                .into_iter()
                .next()
                .map_or(Value::Null, Value::String),
            Err(_) => Value::Null,
        }
    }

    /// Without a member there is no registry to ask, and an unknown member is never allowed to
    /// look like "not registered".
    fn registered_origin(&self, _origin: &str) -> Value {
        registry_unavailable()
    }

    fn registered_origin_for(&self, member: &str, origin: &str) -> Value {
        match self.sites.lookup(member, origin) {
            SiteLookup::Registered(site) => Value::String(site),
            SiteLookup::Unregistered => Value::Null,
            SiteLookup::Unavailable => registry_unavailable(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reach_netproxy::{DpPolicy, PolicyConfig, Unavailable};
    use std::collections::HashMap;

    struct Names(HashMap<&'static str, Vec<&'static str>>);

    impl Resolver for Names {
        fn resolve(&self, hostname: &str) -> Result<Vec<String>, Unavailable> {
            self.0
                .get(hostname)
                .map(|list| list.iter().map(|a| (*a).to_owned()).collect())
                .ok_or(Unavailable)
        }
    }

    struct Directory(HashMap<(&'static str, &'static str), SiteLookup>);

    impl SiteDirectory for Directory {
        fn lookup(&self, member: &str, origin: &str) -> SiteLookup {
            self.0
                .get(&(member, origin))
                .cloned()
                .unwrap_or(SiteLookup::Unregistered)
        }
    }

    fn decisions(allow: &[&str]) -> CoreDecisions<Names> {
        let policy = DpPolicy::new(&PolicyConfig {
            allow_cidrs: allow.iter().map(|c| (*c).to_owned()).collect(),
            allow_hosts: None,
            approved_pins: Vec::new(),
            generic_targets: Vec::new(),
            timeout_ms: 5000,
        })
        .expect("policy");
        let names = Names(HashMap::from([
            ("public.test", vec!["93.184.216.34"]),
            ("internal.test", vec!["10.0.0.5"]),
            ("metadata.test", vec!["169.254.169.254"]),
            ("mixed.test", vec!["93.184.216.34", "10.0.0.5"]),
            ("loop.test", vec!["127.0.0.1"]),
        ]));
        let sites = Directory(HashMap::from([
            (
                ("alice", "https://crm.example"),
                SiteLookup::Registered("crm".into()),
            ),
            (("bob", "https://crm.example"), SiteLookup::Unavailable),
        ]));
        CoreDecisions::new(policy, names, Arc::new(sites))
    }

    #[test]
    fn a_public_name_decides_to_its_addresses() {
        let core = decisions(&[]);
        assert_eq!(
            core.destination("public.test", 443),
            json!(["93.184.216.34"])
        );
        assert_eq!(
            core.destination_for("alice", "public.test", 443),
            json!(["93.184.216.34"])
        );
        assert_eq!(
            core.destination("93.184.216.34", 443),
            json!(["93.184.216.34"])
        );
    }

    #[test]
    fn the_cores_proxy_gets_the_same_decisions_as_a_parked_worker() {
        let core = decisions(&[]);
        assert_eq!(
            Destinations::public(&core, "public.test", 443),
            Some(vec!["93.184.216.34".parse().unwrap()])
        );
        for host in [
            "internal.test",
            "metadata.test",
            "mixed.test",
            "loop.test",
            "unknown.test",
        ] {
            assert_eq!(Destinations::public(&core, host, 443), None, "{host}");
            assert_eq!(core.destination(host, 443), Value::Null, "{host}");
        }
        assert_eq!(
            Destinations::site(&core, "public.test"),
            Some("93.184.216.34".parse().unwrap())
        );
        assert_eq!(Destinations::site(&core, "unknown.test"), None);
        // What the operator allows of the private ranges is for registered sites: the public context reaches none of
        // it, whatever name a page gives it, while the member's registered site still dials it.
        let open = decisions(&["127.0.0.1/32"]);
        assert_eq!(Destinations::public(&open, "loop.test", 443), None);
        assert_eq!(
            Destinations::site(&open, "loop.test"),
            Some("127.0.0.1".parse().unwrap())
        );
    }

    #[test]
    fn every_refusal_decides_null() {
        let core = decisions(&[]);
        for host in [
            "internal.test",
            "metadata.test",
            "mixed.test",
            "loop.test",
            "169.254.169.254",
            "unknown.test",
        ] {
            assert_eq!(core.destination(host, 443), Value::Null, "{host}");
        }
    }

    #[test]
    fn the_operator_allow_list_opens_exactly_what_it_names() {
        let core = decisions(&["127.0.0.1/32"]);
        // It opens the named range to a registered site's own pages, and to nothing in the public context.
        assert_eq!(
            core.site_destination_for("", "loop.test"),
            json!("127.0.0.1")
        );
        assert_eq!(core.destination("loop.test", 8080), Value::Null);
        assert_eq!(core.site_destination_for("", "internal.test"), Value::Null);
        assert_eq!(core.destination("metadata.test", 80), Value::Null);
        assert_eq!(core.site_destination_for("", "metadata.test"), Value::Null);
    }

    #[test]
    fn a_site_resource_dials_one_checked_address_or_nothing() {
        let core = decisions(&[]);
        assert_eq!(
            core.site_destination_for("alice", "public.test"),
            json!("93.184.216.34")
        );
        for host in [
            "internal.test",
            "metadata.test",
            "mixed.test",
            "loop.test",
            "unknown.test",
        ] {
            assert_eq!(
                core.site_destination_for("alice", host),
                Value::Null,
                "{host}"
            );
        }
        let open = decisions(&["10.0.0.5/32"]);
        assert_eq!(
            open.site_destination_for("alice", "internal.test"),
            json!("10.0.0.5")
        );
    }

    #[test]
    fn a_registered_origin_is_answered_from_the_asking_members_registry_only() {
        let core = decisions(&[]);
        assert_eq!(
            core.registered_origin_for("alice", "https://crm.example"),
            json!("crm")
        );
        assert_eq!(
            core.registered_origin_for("carol", "https://crm.example"),
            Value::Null
        );
        assert_eq!(
            core.registered_origin_for("alice", "https://other.example"),
            Value::Null
        );
    }

    #[test]
    fn a_registry_that_cannot_answer_is_never_not_registered() {
        let core = decisions(&[]);
        let failed = core.registered_origin_for("bob", "https://crm.example");
        assert_eq!(failed, registry_unavailable());
        assert_ne!(failed, Value::Null);
        // Asked without a member there is no registry to read.
        assert_eq!(
            core.registered_origin("https://crm.example"),
            registry_unavailable()
        );
    }
}
