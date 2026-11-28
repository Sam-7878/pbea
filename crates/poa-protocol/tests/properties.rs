//! Task 205 W14: property-based tests for strict parsing, policy normalization,
//! and the policy digest. Seed fixed (205) so failures are reproducible; the
//! number of cases is recorded in the test log by the harness.
use poa_protocol::{canonicalize_value, policy_digest, strict_json, validate_value};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed};
use serde_json::{Value, json};

fn cfg() -> Config {
    Config {
        cases: 512,
        rng_seed: RngSeed::Fixed(205),
        failure_persistence: None,
        ..Config::default()
    }
}

/// Arbitrary JSON values without floats (the policy schema has no floats).
fn arb_json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| json!(n)),
        "[a-zA-Z0-9 _./\\\\\"\u{e9}\u{1F600}-]{0,12}".prop_map(Value::String),
    ];
    leaf.prop_recursive(4, 48, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::btree_map("[a-z_]{1,6}", inner, 0..6)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

/// Serialize with object members in a permuted order (serde_json sorts keys).
fn to_text_permuted(v: &Value, rot: usize) -> String {
    match v {
        Value::Object(m) => {
            let mut items: Vec<_> = m.iter().collect();
            if !items.is_empty() {
                let k = rot % items.len();
                items.rotate_left(k);
                items.reverse();
            }
            let parts: Vec<String> = items
                .iter()
                .map(|(k, v)| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap(),
                        to_text_permuted(v, rot + 1)
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(a) => format!(
            "[{}]",
            a.iter()
                .map(|x| to_text_permuted(x, rot + 1))
                .collect::<Vec<_>>()
                .join(",")
        ),
        other => serde_json::to_string(other).unwrap(),
    }
}

fn policy_template() -> Value {
    json!({
      "$schema":"https://schema.hete.io/poa/v1.json","protocol_id":"prop.policy","version":"1.0.0","mode":"production",
      "operations":[
        {"name":"reserve","allowed_actors":["agent","clerk","ops"],"required_context":["expiry","policy_digest","request_id"]},
        {"name":"cancel","allowed_actors":["clerk","ops"],"required_context":["expiry","policy_digest","request_id"]},
        {"name":"read_document","allowed_actors":["agent"],"required_context":["expiry","request_id"]}],
      "process_constraints":{"os_backend":"linux","pledge_promises":["cpath","inet","rpath","stdio","wpath"],
        "unveil_paths":[{"path":"/srv/a","permissions":"r"},{"path":"/srv/b","permissions":"rwc"},{"path":"/srv/c","permissions":"rx"}],
        "lock_after_initialization":true},
      "data_constraints":{"input_schema":"schema.json","maximum_message_bytes":65536,"canonical_encoding":"JCS","maximum_nesting_depth":24},
      "failure_policy":{"invalid_request":"reject","policy_violation":"reject","repeated_violation":"quarantine","internal_error":"abort","quarantine_threshold":3},
      "network_policy":{"inbound":[{"protocol":"tcp","address":"127.0.0.1","port":7000}],
        "outbound":[{"protocol":"tcp","address":"127.0.0.1","port":7001},{"protocol":"tcp","address":"10.0.0.1","port":7002}],"dns_enabled":false}
    })
}

fn schema() -> Value {
    serde_json::from_str(include_str!(
        "../../../protocol/schema/poa-protocol-v1.schema.json"
    ))
    .unwrap()
}

fn digest_of(v: &Value) -> String {
    policy_digest(&validate_value(v, &schema()).expect("valid policy")).unwrap()
}

fn shuffle<T: Clone>(xs: &[T], seed: u64) -> Vec<T> {
    let mut v = xs.to_vec();
    let n = v.len();
    let mut s = seed | 1;
    for i in (1..n).rev() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        v.swap(i, (s as usize) % (i + 1));
    }
    v
}

proptest! {
    #![proptest_config(cfg())]

    /// On duplicate-free documents the strict parser agrees with serde_json.
    #[test]
    fn prop_strict_parse_agrees_without_duplicates(v in arb_json()) {
        let text = serde_json::to_vec(&v).unwrap();
        prop_assert_eq!(strict_json::parse(&text).unwrap(), serde_json::from_slice::<Value>(&text).unwrap());
    }

    /// Any object with a repeated member name is rejected, at any depth.
    #[test]
    fn prop_duplicate_member_rejected(v in arb_json(), key in "[a-z]{1,5}", depth in 0usize..3) {
        let mut inner = format!("{{\"{key}\":1,\"{key}\":{}}}", serde_json::to_string(&v).unwrap());
        for _ in 0..depth {
            inner = format!("{{\"wrap\":[{inner}]}}");
        }
        prop_assert!(strict_json::parse(inner.as_bytes()).is_err());
    }

    /// Normalization is idempotent.
    #[test]
    fn prop_canonicalization_idempotent(v in arb_json()) {
        let once = canonicalize_value(&v).unwrap();
        let again = canonicalize_value(&serde_json::from_slice::<Value>(&once).unwrap()).unwrap();
        prop_assert_eq!(once, again);
    }

    /// Member order in the source text does not change the canonical bytes.
    #[test]
    fn prop_member_order_invariant(v in arb_json(), rot in 0usize..7) {
        let text = to_text_permuted(&v, rot);
        let parsed = strict_json::parse(text.as_bytes()).unwrap();
        prop_assert_eq!(canonicalize_value(&parsed).unwrap(), canonicalize_value(&v).unwrap());
    }

    /// Order of set-like policy arrays (actors, promises, paths, endpoints,
    /// operations) does not change the policy digest.
    #[test]
    fn prop_set_like_arrays_permutation_invariant(seed in any::<u64>()) {
        let base = policy_template();
        let mut p = base.clone();
        let ops = p["operations"].as_array().unwrap().clone();
        let mut ops = shuffle(&ops, seed);
        for (i, op) in ops.iter_mut().enumerate() {
            let a = op["allowed_actors"].as_array().unwrap().clone();
            op["allowed_actors"] = Value::Array(shuffle(&a, seed.wrapping_add(i as u64 + 1)));
            let c = op["required_context"].as_array().unwrap().clone();
            op["required_context"] = Value::Array(shuffle(&c, seed.wrapping_add(31 * i as u64 + 7)));
        }
        p["operations"] = Value::Array(ops);
        for (ptr, k) in [("/process_constraints/pledge_promises", 3u64), ("/process_constraints/unveil_paths", 5), ("/network_policy/outbound", 11)] {
            let a = p.pointer(ptr).unwrap().as_array().unwrap().clone();
            *p.pointer_mut(ptr).unwrap() = Value::Array(shuffle(&a, seed.wrapping_mul(k)));
        }
        prop_assert_eq!(digest_of(&p), digest_of(&base));
    }

    /// Changing any enforced value changes the digest.
    #[test]
    fn prop_semantic_change_changes_digest(port in 1u16..65535, which in 0usize..5) {
        let base = policy_template();
        let mut p = base.clone();
        match which {
            0 => p["network_policy"]["outbound"][0]["port"] = json!(if port == 7001 { 7003 } else { port }),
            1 => p["process_constraints"]["unveil_paths"][0]["permissions"] = json!("rw"),
            2 => p["operations"][1]["allowed_actors"] = json!(["clerk", "ops", format!("actor{port}")]),
            3 => p["version"] = json!(format!("1.0.{port}")),
            _ => p["data_constraints"]["maximum_message_bytes"] = json!(1024 + port as u64),
        }
        prop_assert_ne!(digest_of(&p), digest_of(&base));
    }
}
