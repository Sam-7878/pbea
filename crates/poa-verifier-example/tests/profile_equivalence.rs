//! Task 205 W04: implementation profiles must not change observable behaviour.
//! The legacy profile reproduces the Task 204 request path (per-request schema
//! compilation, repeated parsing); optimized profiles only remove that cost.
use poa_protocol::validate_value;
use poa_verifier_example::{BoundIdentities, ImplProfile, Verifier};
use serde_json::{Value, json};

fn verifier(profile: ImplProfile) -> Verifier {
    let schema: Value = serde_json::from_str(include_str!(
        "../../../protocol/schema/poa-protocol-v1.schema.json"
    ))
    .unwrap();
    let policy = validate_value(
        &serde_json::from_str(include_str!(
            "../../../protocol/examples/hete.verifier.pbea-eval.json"
        ))
        .unwrap(),
        &schema,
    )
    .unwrap();
    let request_schema = serde_json::from_str(include_str!(
        "../../../protocol/schemas/pbea-eval-transition-request.json"
    ))
    .unwrap();
    Verifier::with_profile(policy, request_schema, profile).unwrap()
}

fn corpus(digest: &str) -> Vec<Vec<u8>> {
    let ok = |id: &str, actor: &str, amount: u64| json!({"actor":actor,"asset":format!("asset-{id}"),"context":{"request_id":id,"expiry":4102444800_i64,"policy_digest":digest},"operation":"verify_transition","payload":{"amount":amount,"currency":"USD"}});
    let mut items: Vec<Vec<u8>> = vec![
        serde_json::to_vec(&ok("r1", "ubuntu-ledger-gateway", 100)).unwrap(),
        serde_json::to_vec(&ok("r2", "ubuntu-ledger-gateway", 0)).unwrap(),
        serde_json::to_vec(&ok("r3", "intruder", 5)).unwrap(),
        b"{not json".to_vec(),
        b"[1,2,3]".to_vec(),
        serde_json::to_vec(
            &json!({"actor":"ubuntu-ledger-gateway","operation":"verify_transition"}),
        )
        .unwrap(),
    ];
    let mut wrong = ok("r4", "ubuntu-ledger-gateway", 7);
    wrong["context"]["policy_digest"] = json!(format!("sha256:{}", "0".repeat(64)));
    items.push(serde_json::to_vec(&wrong).unwrap());
    let mut fault = ok("r5", "ubuntu-ledger-gateway", 9);
    fault["payload"]["inject_internal_error"] = json!(true);
    items.push(serde_json::to_vec(&fault).unwrap());
    let mut op = ok("r6", "ubuntu-ledger-gateway", 9);
    op["operation"] = json!("drop_ledger");
    items.push(serde_json::to_vec(&op).unwrap());
    let mut deep = json!(1);
    for _ in 0..40 {
        deep = json!([deep]);
    }
    items.push(serde_json::to_vec(&json!({"actor":"deep","x":deep})).unwrap());
    let mut big = ok("r7", "ubuntu-ledger-gateway", 1);
    big["payload"]["currency"] = json!("U".repeat(70_000));
    items.push(serde_json::to_vec(&big).unwrap());
    // Repeated violations drive the quarantine counter.
    for _ in 0..3 {
        items.push(serde_json::to_vec(&ok("r8", "intruder", 5)).unwrap());
    }
    items
}

fn observe(profile: ImplProfile, bound: Option<BoundIdentities>) -> Vec<Value> {
    let mut v = verifier(profile);
    if let Some(b) = bound {
        v.bind(b);
    }
    let digest = v.policy_digest().to_owned();
    corpus(&digest)
        .iter()
        .map(|bytes| {
            let r = v.process_bytes(bytes);
            let has_request_id = !r.audit.transition_id.contains('-')
                || r.audit.transition_id.starts_with('r');
            json!({
                "outcome": r.outcome,
                "actor": r.audit.actor,
                "operation": r.audit.operation,
                "policy_digest": r.audit.policy_digest,
                "payload_hash": r.audit.payload_hash,
                "transition_id": if has_request_id { json!(r.audit.transition_id) } else { json!("<fallback-uuid>") },
                "state": format!("{:?}", v.domain_state),
                "trust": format!("{:?}", v.trust_state),
            })
        })
        .collect()
}

#[test]
fn prof_001_all_profiles_equivalent_unbound() {
    let legacy = observe(ImplProfile::LEGACY_204, None);
    assert_eq!(legacy, observe(ImplProfile::COMPILE_ONCE, None));
    assert_eq!(legacy, observe(ImplProfile::OPTIMIZED, None));
    let outcomes: Vec<_> = legacy
        .iter()
        .map(|o| o["outcome"]["kind"].clone())
        .collect();
    assert!(outcomes.contains(&json!("commit")));
    assert!(outcomes.contains(&json!("abort")));
    assert!(outcomes.contains(&json!("quarantine")));
}

#[test]
fn prof_002_bound_profiles_equivalent_and_aligned_binding_is_transparent() {
    let digest = verifier(ImplProfile::OPTIMIZED).policy_digest().to_owned();
    let aligned = BoundIdentities {
        runtime_policy_id: digest.clone(),
        evidence_policy_id: digest,
    };
    let unbound = observe(ImplProfile::OPTIMIZED, None);
    let bound = observe(ImplProfile::OPTIMIZED, Some(aligned.clone()));
    assert_eq!(
        unbound, bound,
        "aligned identities must not change outcomes"
    );
    assert_eq!(bound, observe(ImplProfile::LEGACY_204, Some(aligned)));
}

#[test]
fn prof_003_bound_skew_rejects_before_dispatch_and_names_component() {
    let mut v = verifier(ImplProfile::OPTIMIZED);
    let digest = v.policy_digest().to_owned();
    v.bind(BoundIdentities {
        runtime_policy_id: format!("sha256:{}", "1".repeat(64)),
        evidence_policy_id: digest.clone(),
    });
    let bytes = &corpus(&digest)[0];
    let r = v.process_bytes(bytes);
    assert_eq!(
        serde_json::to_value(&r.outcome).unwrap(),
        json!({"kind":"reject","reason":{"policy_identity_mismatch":"runtime"}})
    );
    assert!(v.domain_state.committed_assets.is_empty());
}

#[test]
fn prof_004_profiled_path_matches_and_reports_stages() {
    let mut a = verifier(ImplProfile::OPTIMIZED);
    let mut b = verifier(ImplProfile::OPTIMIZED);
    let digest = a.policy_digest().to_owned();
    for bytes in corpus(&digest) {
        let x = a.process_bytes(&bytes);
        let (y, t) = b.process_bytes_profiled(&bytes);
        assert_eq!(x.outcome, y.outcome);
        assert!(t.parse > 0 || t.audit > 0);
    }
    assert_eq!(a.domain_state, b.domain_state);
}
