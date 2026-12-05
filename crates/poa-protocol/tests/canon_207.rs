//! Task 207 W06.2 T-canon: can policy normalization map policies with different
//! enforced meaning to the same digest? Expected outcomes were frozen in
//! projects/pbea/evaluation/p207/selftest_spec.json before these tests ran.
//! Property tests use a fixed seed (207) and 512 cases.
use poa_protocol::{policy_digest, validate_value};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed};
use serde_json::{Value, json};

fn cfg() -> Config {
    Config {
        cases: 512,
        rng_seed: RngSeed::Fixed(207),
        failure_persistence: None,
        ..Config::default()
    }
}

fn schema() -> Value {
    serde_json::from_str(include_str!("../../../protocol/schema/poa-protocol-v1.schema.json")).unwrap()
}

fn template() -> Value {
    json!({
      "$schema":"https://schema.hete.io/poa/v1.json","protocol_id":"canon.policy","version":"1.0.0","mode":"production",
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

fn digest(v: &Value) -> Result<String, String> {
    let spec = validate_value(v, &schema()).map_err(|e| format!("{e:?}"))?;
    policy_digest(&spec).map_err(|e| e.to_string())
}

fn digest_text(text: &str) -> Result<String, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    digest(&v)
}

/// (iii) the only array whose order could matter is `operations`; entries are keyed by unique names.
#[test]
fn operations_order_does_not_change_digest() {
    let base = template();
    let mut p = base.clone();
    p["operations"].as_array_mut().unwrap().reverse();
    assert_eq!(digest(&p).unwrap(), digest(&base).unwrap());
}

/// (v) number spellings of an integer field: only the integer spelling is accepted.
#[test]
fn float_spellings_of_integer_fields_are_rejected() {
    let base = serde_json::to_string(&template()).unwrap();
    let ok = digest_text(&base).unwrap();
    for spelled in ["65536.0", "6.5536e4", "65536e0"] {
        let text = base.replace("\"maximum_message_bytes\":65536", &format!("\"maximum_message_bytes\":{spelled}"));
        assert_ne!(text, base, "replacement must apply");
        match digest_text(&text) {
            Err(_) => {}
            Ok(d) => panic!("float spelling {spelled} accepted with digest {d} (integer digest {ok})"),
        }
    }
}

/// (v) JSON string escapes denote the same string, hence the same policy and digest.
#[test]
fn string_escapes_give_same_digest() {
    let base = serde_json::to_string(&template()).unwrap();
    let escaped = base.replacen("\"agent\"", "\"\\u0061gent\"", 1);
    assert_ne!(escaped, base);
    assert_eq!(digest_text(&escaped).unwrap(), digest_text(&base).unwrap());
}

/// (v) NFC and NFD spellings of a path are different byte strings, i.e. different paths for the kernel;
/// they must not collide.
#[test]
fn unicode_nfc_and_nfd_paths_differ() {
    let mut nfc = template();
    let mut nfd = template();
    nfc["process_constraints"]["unveil_paths"][0]["path"] = json!("/srv/caf\u{00e9}");
    nfd["process_constraints"]["unveil_paths"][0]["path"] = json!("/srv/cafe\u{0301}");
    assert_ne!(digest(&nfc).unwrap(), digest(&nfd).unwrap());
}

/// (vi) duplicates whose meaning would depend on order are rejected by the validator.
#[test]
fn duplicate_operation_names_are_rejected() {
    let mut p = template();
    p["operations"].as_array_mut().unwrap().push(
        json!({"name":"reserve","allowed_actors":["agent"],"required_context":["expiry","request_id"]}));
    assert!(digest(&p).is_err());
}

#[test]
fn duplicate_unveil_paths_with_different_permissions_are_rejected() {
    let mut p = template();
    p["process_constraints"]["unveil_paths"].as_array_mut().unwrap().push(json!({"path":"/srv/a","permissions":"rw"}));
    assert!(digest(&p).is_err());
}

/// Exact duplicates in set-like arrays denote the same set: they must either be rejected (fail-closed)
/// or give the same digest. (Attempt 1 assumed the second; the schema rejects them: uniqueItems.)
#[test]
fn exact_duplicates_in_set_arrays_are_rejected_or_same_digest() {
    let base = template();
    let mut p = base.clone();
    p["operations"][0]["allowed_actors"] = json!(["agent", "agent", "clerk", "ops"]);
    match digest(&p) {
        Err(e) => assert!(e.contains("non-unique"), "unexpected error: {e}"),
        Ok(d) => assert_eq!(d, digest(&base).unwrap()),
    }
}

/// (vii) privilege_expansion is excluded from the digest; it is used only while resolving inheritance
/// and is cleared in the resolved policy, so the enforced fields are identical.
#[test]
fn privilege_expansion_does_not_change_enforced_fields_or_digest() {
    let base = template();
    let mut p = base.clone();
    p["privilege_expansion"] = json!({"approved": true, "approval_id": "CHG-1", "reason": "test"});
    let a = validate_value(&base, &schema()).unwrap();
    let b = validate_value(&p, &schema()).unwrap();
    let mut va = serde_json::to_value(&a).unwrap();
    let mut vb = serde_json::to_value(&b).unwrap();
    va.as_object_mut().unwrap().remove("privilege_expansion");
    vb.as_object_mut().unwrap().remove("privilege_expansion");
    assert_eq!(va, vb);
    assert_eq!(policy_digest(&a).unwrap(), policy_digest(&b).unwrap());
}

/// (ii) a change to any enforced field kind changes the digest.
fn mutate(p: &mut Value, which: usize, n: u64) {
    match which {
        0 => p["operations"][0]["allowed_actors"] = json!(["agent", "clerk", "ops", format!("a{n}")]),
        1 => p["operations"][2]["required_context"] = json!(["expiry", "request_id", "policy_digest"]),
        2 => p["operations"].as_array_mut().unwrap().push(json!({"name": format!("op{n}"), "allowed_actors":["agent"], "required_context":["request_id"]})),
        3 => p["process_constraints"]["pledge_promises"] = json!(["cpath", "inet", "rpath", "stdio", "wpath", "proc"]),
        4 => p["process_constraints"]["unveil_paths"][1]["permissions"] = json!("rw"),
        5 => p["process_constraints"]["unveil_paths"].as_array_mut().unwrap().push(json!({"path": format!("/srv/n{n}"), "permissions":"r"})),
        6 => p["process_constraints"]["unveil_paths"][0]["path"] = json!(format!("/srv/x{n}")),
        7 => p["process_constraints"]["os_backend"] = json!("openbsd"),
        8 => p["process_constraints"]["lock_after_initialization"] = json!(false),
        9 => p["data_constraints"]["maximum_message_bytes"] = json!(1024 + n % 60000),
        10 => p["data_constraints"]["maximum_nesting_depth"] = json!(2 + n % 20),
        11 => p["failure_policy"]["quarantine_threshold"] = json!(4 + n % 50),
        12 => { p["network_policy"]["outbound"].as_array_mut().unwrap().pop(); }
        13 => p["network_policy"]["outbound"][0]["port"] = json!(8000 + n % 1000),
        14 => p["network_policy"]["outbound"][1]["address"] = json!(format!("10.0.{}.2", n % 250)),
        15 => p["network_policy"]["inbound"].as_array_mut().unwrap().push(json!({"protocol":"tcp","address":"127.0.0.1","port": 9000 + n % 500})),
        16 => p["network_policy"]["dns_enabled"] = json!(true),
        17 => p["mode"] = json!("development"),
        _ => p["version"] = json!(format!("1.0.{}", 1 + n % 999)),
    }
}

proptest! {
    #![proptest_config(cfg())]

    #[test]
    fn enforced_field_change_changes_digest(which in 0usize..19, n in 0u64..1_000_000) {
        let base = template();
        let mut p = base.clone();
        mutate(&mut p, which, n);
        match digest(&p) {
            // a mutation the schema or validator refuses cannot collide; it only fails closed
            Err(_) => {}
            Ok(d) => prop_assert_ne!(d, digest(&base).unwrap(), "mutation {} kept the digest", which),
        }
    }

    #[test]
    fn mutation_after_permutation_still_changes_digest(which in 0usize..19, n in 0u64..1_000_000, seed in any::<u64>()) {
        let base = template();
        let mut p = base.clone();
        // mutate first (indices refer to the template order), then permute (attempt 1 permuted first,
        // so index-based mutations sometimes hit a different element with the same value)
        mutate(&mut p, which, n);
        if seed % 2 == 0 {
            p["operations"].as_array_mut().unwrap().reverse();
            p["process_constraints"]["unveil_paths"].as_array_mut().unwrap().rotate_left(1);
        }
        if let Ok(d) = digest(&p) {
            prop_assert_ne!(d, digest(&base).unwrap());
        }
    }
}

/// Every mutation kind used above is a valid policy and changes the digest (no kind passes by being rejected).
#[test]
fn each_mutation_kind_is_valid_and_changes_digest() {
    let base = digest(&template()).unwrap();
    for which in 0..19 {
        let mut p = template();
        mutate(&mut p, which, 1);
        let d = digest(&p).unwrap_or_else(|e| panic!("mutation {which} rejected: {e}"));
        assert_ne!(d, base, "mutation {which} kept the digest");
    }
}
