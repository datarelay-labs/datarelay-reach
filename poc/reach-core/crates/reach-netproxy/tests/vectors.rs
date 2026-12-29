//! Replays the decisions frozen from the Node destination policy and certificate verifier.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use reach_netproxy::pin::decode_pin;
use reach_netproxy::{
    CertificateFacts, DpPolicy, Mode, Observed, PolicyConfig, Prober, Resolver, Unavailable,
    Verifier,
};
use serde_json::Value;

fn load(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../contract")
        .join(name);
    serde_json::from_slice(&fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
        .expect("json")
}

struct Dns(HashMap<String, Option<Vec<String>>>);
impl Resolver for Dns {
    fn resolve(&self, hostname: &str) -> Result<Vec<String>, Unavailable> {
        self.0.get(hostname).cloned().flatten().ok_or(Unavailable)
    }
}

struct Probes(HashMap<String, Option<Observed>>);
impl Prober for Probes {
    fn probe(
        &self,
        address: &str,
        hostname: &str,
        port: u16,
        _timeout_ms: u64,
    ) -> Result<Observed, Unavailable> {
        self.0
            .get(&format!("{address}|{hostname}|{port}"))
            .cloned()
            .flatten()
            .ok_or(Unavailable)
    }
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .expect("array")
        .iter()
        .map(|v| v.as_str().expect("string").to_string())
        .collect()
}

fn config(value: &Value) -> PolicyConfig {
    PolicyConfig {
        allow_cidrs: strings(&value["allowCidrs"]),
        allow_hosts: value["allowHosts"]
            .as_array()
            .map(|_| strings(&value["allowHosts"])),
        approved_pins: value["approvedPins"]
            .as_object()
            .expect("pins")
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().expect("pin").to_string()))
            .collect(),
        generic_targets: value["genericTargets"]
            .as_array()
            .expect("targets")
            .iter()
            .map(|t| {
                (
                    t["origin"].as_str().expect("origin").to_string(),
                    t.get("pin").map(|p| p.as_str().expect("pin").to_string()),
                )
            })
            .collect(),
        timeout_ms: 5000,
    }
}

#[test]
fn destination_policy_decides_like_node() {
    let vectors = load("netproxy-policy.vectors.json");
    let dns = Dns(vectors["dns"]
        .as_object()
        .expect("dns")
        .iter()
        .map(|(host, answer)| (host.clone(), answer.is_array().then(|| strings(answer))))
        .collect());
    let probes = Probes(
        vectors["probes"]
            .as_object()
            .expect("probes")
            .iter()
            .map(|(key, answer)| {
                let seen = answer.is_object().then(|| Observed {
                    authorized: answer["authorized"].as_bool().expect("authorized"),
                    hostname_ok: answer["hostnameOk"].as_bool().expect("hostnameOk"),
                    pin: answer["pin"].as_str().expect("pin").to_string(),
                });
                (key.clone(), seen)
            })
            .collect(),
    );
    let policies: HashMap<String, DpPolicy> = vectors["configs"]
        .as_object()
        .expect("configs")
        .iter()
        .map(|(name, value)| (name.clone(), DpPolicy::new(&config(value)).expect("config")))
        .collect();

    let mut compared = 0;
    for case in vectors["validate"].as_array().expect("validate") {
        let policy = &policies[case["config"].as_str().expect("config")];
        let mode = match case["mode"].as_str().expect("mode") {
            "dp" => Mode::Dp,
            "generic" => Mode::Generic,
            _ => Mode::Site,
        };
        let input = case["input"].as_str().expect("input");
        let got = policy.validate(mode, input, &dns, &probes);
        let expect = &case["expect"];
        let label = format!("{} {:?} {input:?}", case["config"], mode);
        match (got, expect.get("ok"), expect.get("err")) {
            (Ok(target), Some(ok), None) => {
                assert_eq!(target.origin, ok["origin"].as_str().unwrap(), "{label}");
                assert_eq!(
                    target.connect_address,
                    ok["connectAddress"].as_str().unwrap(),
                    "{label}"
                );
                assert_eq!(target.pin, ok["pin"].as_str().unwrap(), "{label}");
                assert_eq!(
                    target.source.as_str(),
                    ok["source"].as_str().unwrap(),
                    "{label}"
                );
            }
            (Err(refusal), None, Some(code)) => {
                assert_eq!(refusal.code(), code.as_str().unwrap(), "{label}")
            }
            (got, ..) => panic!("{label}: {got:?} vs {expect}"),
        }
        compared += 1;
    }
    for case in vectors["resolve"].as_array().expect("resolve") {
        let policy = &policies[case["config"].as_str().expect("config")];
        let host = case["host"].as_str().expect("host");
        let (public, all) = (
            case["publicContext"].as_bool().unwrap(),
            case["all"].as_bool().unwrap(),
        );
        let got = policy.resolve_destination(&dns, host, public, all);
        let label = format!(
            "{} resolve {host:?} public={public} all={all}",
            case["config"]
        );
        let expect = &case["expect"];
        match (got, expect.get("ok"), expect.get("err")) {
            (Ok(list), Some(ok), None) => {
                let want: Vec<String> = if all {
                    strings(ok)
                } else {
                    vec![ok.as_str().unwrap().to_string()]
                };
                assert_eq!(list, want, "{label}");
            }
            (Err(refusal), None, Some(code)) => {
                assert_eq!(refusal.code(), code.as_str().unwrap(), "{label}")
            }
            (got, ..) => panic!("{label}: {got:?} vs {expect}"),
        }
        compared += 1;
    }
    assert!(compared > 400, "{compared}");
}

#[test]
fn certificate_verifier_decides_like_node() {
    let vectors = load("netproxy-verifier.vectors.json");
    let origin = vectors["origin"].as_str().unwrap();
    let pins = [
        ("match", vectors["pin"].as_str().unwrap()),
        ("mismatch", vectors["otherPin"].as_str().unwrap()),
    ];
    let verifiers: HashMap<&str, Verifier> = pins
        .iter()
        .map(|(name, pin)| (*name, Verifier::new(origin, pin).expect("verifier")))
        .collect();
    let hex = vectors["spkiSha256Hex"].as_str().unwrap();
    let spki: [u8; 32] =
        std::array::from_fn(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap());
    assert_eq!(decode_pin(vectors["pin"].as_str().unwrap()), Some(spki));
    let facts = CertificateFacts {
        spki_sha256: spki,
        not_before_ms: vectors["validFromMs"].as_i64().unwrap(),
        not_after_ms: vectors["validToMs"].as_i64().unwrap(),
    };

    for case in vectors["decisions"].as_array().expect("decisions") {
        let now = vectors["clocks"][case["clock"].as_str().unwrap()]
            .as_i64()
            .unwrap();
        let presented = case.get("certificate").is_none().then_some(&facts);
        let got = verifiers[case["pin"].as_str().unwrap()].decision(
            case["hostname"].as_str().unwrap(),
            case["errorCode"].as_i64().unwrap() as i32,
            presented,
            now,
        );
        assert_eq!(i64::from(got), case["expect"].as_i64().unwrap(), "{case}");
    }
    let verifier = &verifiers["match"];
    for case in vectors["allows"].as_array().expect("allows") {
        assert_eq!(
            verifier.allows(case["url"].as_str().unwrap()),
            case["expect"].as_bool().unwrap(),
            "{case}"
        );
    }
    for case in vectors["constructors"].as_array().expect("constructors") {
        let built = Verifier::new(
            case["origin"].as_str().unwrap(),
            case["pin"].as_str().unwrap(),
        );
        assert_eq!(built.is_ok(), case["expect"] == "ok", "{case}");
    }
}
