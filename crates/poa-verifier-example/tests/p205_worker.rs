//! Task 205 W03: request-path identity contract on the layered worker.
//! Runtime installation is not performed here (kernel effects are covered by
//! the campaign and by poa-sandbox tests); these tests cover dispatch logic.
use std::path::{Path, PathBuf};

use poa_verifier_example::p205::{Mode, Worker, WorkerConfig};
use serde_json::{Value, json};

fn policy(id: &str, version: &str, extends: Option<&str>, cancel: &[&str], send: &[&str]) -> Value {
    let mut ops = vec![
        json!({"name":"reserve","allowed_actors":["agent","clerk"],"required_context":["expiry","policy_digest","request_id"]}),
        json!({"name":"cancel","allowed_actors":cancel,"required_context":["expiry","policy_digest","request_id"]}),
    ];
    if extends.is_none() {
        ops.push(json!({"name":"send_report","allowed_actors":send,"required_context":["expiry","policy_digest","request_id"]}));
    }
    let mut p = json!({
        "$schema":"https://schema.hete.io/poa/v1.json","protocol_id":id,"version":version,"mode":"production",
        "operations":ops,
        "process_constraints":{"os_backend":"linux","pledge_promises":["rpath","stdio"],"unveil_paths":[{"path":"/tmp","permissions":"r"}],"lock_after_initialization":true},
        "data_constraints":{"input_schema":"pbea205-request.json","maximum_message_bytes":65536,"canonical_encoding":"JCS","maximum_nesting_depth":24},
        "failure_policy":{"invalid_request":"reject","policy_violation":"reject","repeated_violation":"quarantine","internal_error":"abort","quarantine_threshold":3},
        "network_policy":{"inbound":[],"outbound":[],"dns_enabled":false}
    });
    if let Some(e) = extends {
        p["extends"] = json!(e);
    }
    p
}

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn write_plane(dir: &Path, base: &Value, active: &Value) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("base.json"), base.to_string()).unwrap();
    std::fs::write(dir.join("active.json"), active.to_string()).unwrap();
}

struct Fixture {
    dir: PathBuf,
}

impl Fixture {
    fn new(name: &str, runtime_child_version: &str, evidence_id: Option<&str>) -> Self {
        let dir = std::env::temp_dir().join(format!("p205-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(
            repo().join("protocol/schemas/pbea205-request.json"),
            dir.join("pbea205-request.json"),
        )
        .unwrap();
        let base = policy(
            "t.base",
            "1.0.0",
            None,
            &["agent", "clerk"],
            &["agent", "clerk"],
        );
        write_plane(
            &dir.join("transition"),
            &base,
            &policy("t.child", "1.0.0", Some("t.base"), &["agent", "clerk"], &[]),
        );
        write_plane(
            &dir.join("runtime"),
            &base,
            &policy(
                "t.child",
                runtime_child_version,
                Some("t.base"),
                &["agent", "clerk"],
                &[],
            ),
        );
        std::fs::create_dir_all(dir.join("evidence")).unwrap();
        std::fs::write(
            dir.join("evidence/active.json"),
            json!({"policy_id": evidence_id.unwrap_or("sha256:pending"), "policy_epoch":"1.0.0"})
                .to_string(),
        )
        .unwrap();
        Self { dir }
    }

    fn worker(&self, mode: Mode) -> Worker {
        Worker::load(&WorkerConfig {
            mode,
            deploy: self.dir.clone(),
            data_root: self.dir.clone(),
            schema_path: repo().join("protocol/schema/poa-protocol-v1.schema.json"),
            inventory_total: 10,
            fault_mapper_extra_read: None,
            shared_ledger: None,
            ledger_think_us: 0,
        })
        .unwrap()
    }

    /// Rewrite the evidence plane with the transition identity.
    fn align_evidence(&self) -> String {
        let id = self.worker(Mode::B1).identities()["transition_policy_id"]
            .as_str()
            .unwrap()
            .to_owned();
        std::fs::write(
            self.dir.join("evidence/active.json"),
            json!({"policy_id": id, "policy_epoch":"1.0.0"}).to_string(),
        )
        .unwrap();
        id
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn reserve(digest: &str, rid: &str) -> Vec<u8> {
    json!({"actor":"clerk","operation":"reserve","context":{"request_id":rid,"expiry":4102444800_i64,"policy_digest":digest},"args":{"reservation_id":rid,"quantity":1}}).to_string().into_bytes()
}

fn kind(e: &poa_verifier_example::p205::Evidence205) -> Value {
    serde_json::to_value(&e.outcome).unwrap()
}

#[test]
fn p205_001_aligned_b3_and_p_commit() {
    let f = Fixture::new("aligned", "1.0.0", None);
    let h = f.align_evidence();
    for mode in [Mode::B3, Mode::P] {
        let mut w = f.worker(mode);
        assert_eq!(w.identities()["identity_consistent"], true);
        assert_eq!(kind(&w.handle(&reserve(&h, "r1")))["kind"], "commit");
    }
}

#[test]
fn p205_002_runtime_skew_rejected_by_p_only_and_not_counted_as_actor_violation() {
    let f = Fixture::new("runtime-skew", "2.0.0", None);
    let h = f.align_evidence();
    let mut p = f.worker(Mode::P);
    for i in 0..5 {
        let e = p.handle(&reserve(&h, &format!("r{i}")));
        assert_eq!(
            kind(&e),
            json!({"kind":"reject","reason":{"policy_identity_mismatch":"runtime"}})
        );
        assert_eq!(
            e.binding.as_ref().unwrap()["mismatched"],
            json!(["runtime"])
        );
    }
    assert_eq!(p.state.available, 10, "no protected dispatch under skew");
    let mut b3 = f.worker(Mode::B3);
    assert_eq!(
        kind(&b3.handle(&reserve(&h, "r1")))["kind"],
        "commit",
        "B3 does not compare runtime identity"
    );
    assert!(b3.handle(&reserve(&h, "r2")).binding.is_none());
}

#[test]
fn p205_003_runtime_reload_refused_transition_reload_reresolves_inheritance() {
    let f = Fixture::new("reload", "1.0.0", None);
    let h = f.align_evidence();
    let mut w = f.worker(Mode::P);
    assert!(w.reload("runtime", &json!({})).is_err());
    // Parent change only (child file unchanged): inherited send_report loses agent.
    let new_base = policy("t.base", "1.1.0", None, &["agent", "clerk"], &["clerk"]);
    let child = policy("t.child", "1.0.0", Some("t.base"), &["agent", "clerk"], &[]);
    let ids = w
        .reload("transition", &json!({"base": new_base, "active": child}))
        .unwrap();
    let h_new = ids["transition_policy_id"].as_str().unwrap();
    assert_ne!(
        h_new, h,
        "parent change alters the effective transition identity"
    );
    assert_eq!(ids["identity_consistent"], false);
    let e = w.handle(&reserve(h_new, "r9"));
    assert_eq!(
        kind(&e)["reason"],
        json!({"policy_identity_mismatch":"runtime,evidence"})
    );
}

#[test]
fn p205_004_stale_client_rejected_by_digest_check_in_b3_and_p() {
    let f = Fixture::new("stale-client", "1.0.0", None);
    f.align_evidence();
    for mode in [Mode::B3, Mode::P] {
        let mut w = f.worker(mode);
        let e = w.handle(&reserve(&format!("sha256:{}", "a".repeat(64)), "r1"));
        assert_eq!(kind(&e)["reason"], "policy_digest_mismatch");
    }
}

#[test]
fn p205_005_evidence_chain_links_records() {
    use poa_verifier_example::p205::EvidenceChain;
    use sha2::{Digest, Sha256};
    let f = Fixture::new("chain", "1.0.0", None);
    let h = f.align_evidence();
    let mut w = f.worker(Mode::P);
    w.chain = Some(EvidenceChain::new("test"));
    let genesis = w.chain.as_ref().unwrap().genesis.clone();
    let a = w.handle(&reserve(&h, "r1"));
    let b = w.handle(&reserve(&h, "r2"));
    assert_eq!(a.seq, Some(1));
    assert_eq!(a.prev_hash.as_deref(), Some(genesis.as_str()));
    assert_eq!(b.prev_hash, a.record_hash);
    // Recompute b's hash independently.
    let mut v = serde_json::to_value(&b).unwrap();
    v.as_object_mut().unwrap().remove("record_hash");
    let mut hasher = Sha256::new();
    hasher.update(b.prev_hash.as_ref().unwrap().as_bytes());
    hasher.update(b"\n");
    hasher.update(serde_json::to_vec(&v).unwrap());
    assert_eq!(
        b.record_hash.as_deref().unwrap(),
        format!("sha256:{}", hex::encode(hasher.finalize()))
    );
    assert_eq!(
        w.chain.as_ref().unwrap().head,
        b.record_hash.clone().unwrap()
    );
}

// Task 206 W02: plan-granularity binding (P-plan).
#[test]
fn p206_001_pplan_accepts_identical_runtime_plan_that_p_rejects() {
    // Runtime child differs only in its version label: different policy
    // digest, byte-identical runtime plan.
    let f = Fixture::new("pplan-same-plan", "2.0.0", None);
    let h = f.align_evidence();
    let mut p = f.worker(Mode::P);
    let ids = p.identities();
    assert_ne!(ids["transition_policy_id"], ids["runtime_policy_id"]);
    assert_eq!(ids["expected_runtime_plan_id"], ids["runtime_plan_id"]);
    assert_eq!(
        kind(&p.handle(&reserve(&h, "r1")))["reason"],
        json!({"policy_identity_mismatch":"runtime"})
    );
    let mut pp = f.worker(Mode::PPlan);
    let e = pp.handle(&reserve(&h, "r1"));
    assert_eq!(kind(&e)["kind"], "commit");
    let b = e.binding.unwrap();
    assert_eq!(b["granularity"], "runtime-plan");
    assert_eq!(b["mismatched"], json!([]));
}

#[test]
fn p206_002_pplan_rejects_when_transition_maps_to_a_different_plan() {
    let f = Fixture::new("pplan-diff-plan", "1.0.0", None);
    let h = f.align_evidence();
    let mut pp = f.worker(Mode::PPlan);
    assert_eq!(kind(&pp.handle(&reserve(&h, "r1")))["kind"], "commit");
    // Transition reload that narrows the promises (drops rpath): the plan it
    // maps to no longer equals the installed plan.
    let base = policy(
        "t.base",
        "1.0.0",
        None,
        &["agent", "clerk"],
        &["agent", "clerk"],
    );
    let mut child = policy("t.child", "1.0.0", Some("t.base"), &["agent", "clerk"], &[]);
    child["process_constraints"]["pledge_promises"] = json!(["stdio"]);
    let ids = pp
        .reload("transition", &json!({"base": base, "active": child}))
        .unwrap();
    assert_ne!(ids["expected_runtime_plan_id"], ids["runtime_plan_id"]);
    let h_new = ids["transition_policy_id"].as_str().unwrap();
    let e = pp.handle(&reserve(h_new, "r2"));
    assert_eq!(
        kind(&e)["reason"],
        json!({"policy_identity_mismatch":"runtime_plan,evidence"})
    );
    assert_eq!(pp.state.available, 9, "only the aligned request dispatched");
}

// Task 208 W02.2: mode PNb (P-heal-nb worker). Existing modes are unchanged.
fn reserve_as(actor: &str, digest: &str, rid: &str) -> Vec<u8> {
    json!({"actor":actor,"operation":"reserve","context":{"request_id":rid,"expiry":4102444800_i64,"policy_digest":digest},"args":{"reservation_id":rid,"quantity":1}}).to_string().into_bytes()
}

fn reload_transition_to_new_version(w: &mut Worker) -> String {
    let base = policy("t.base", "1.0.0", None, &["agent", "clerk"], &["agent", "clerk"]);
    let child = policy("t.child", "2.0.0", Some("t.base"), &["agent", "clerk"], &[]);
    let ids = w
        .reload("transition", &json!({"base": base, "active": child}))
        .unwrap();
    ids["transition_policy_id"].as_str().unwrap().to_owned()
}

#[test]
fn p208_001_transition_only_drift_pnb_rejects_without_strike_and_names_transition() {
    let f = Fixture::new("pnb-transition-drift", "1.0.0", None);
    let declared = f.align_evidence();
    // P (unchanged): the up-to-date client is rejected by the digest check and,
    // after three strikes, quarantined.
    let mut p = f.worker(Mode::P);
    let h_new = reload_transition_to_new_version(&mut p);
    assert_ne!(h_new, declared);
    let outs: Vec<Value> = (0..4)
        .map(|i| kind(&p.handle(&reserve(&declared, &format!("p{i}")))))
        .collect();
    assert_eq!(outs[0]["reason"], "policy_digest_mismatch");
    assert_eq!(outs[3]["kind"], "quarantine", "P counts digest mismatches (205-207 behavior)");
    // PNb: same rejection, never a strike, and the record names h_i.
    let mut nb = f.worker(Mode::PNb);
    let h_nb = reload_transition_to_new_version(&mut nb);
    assert_eq!(h_nb, h_new);
    for i in 0..6 {
        let e = nb.handle(&reserve(&declared, &format!("n{i}")));
        assert_eq!(kind(&e), json!({"kind":"reject","reason":"policy_digest_mismatch"}));
        let b = e.binding.expect("PNb digest reject carries the transition identity");
        assert_eq!(b["transition"], json!(h_new));
        assert_eq!(b["request"], json!(declared));
        assert_eq!(b["mismatched"], json!(["request_digest"]));
    }
    assert_eq!(nb.state.available, 10, "no dispatch");
}

#[test]
fn p208_002_outdated_client_pnb_no_strike_transition_equals_declared() {
    let f = Fixture::new("pnb-outdated-client", "1.0.0", None);
    let declared = f.align_evidence();
    let old = format!("sha256:{}", "b".repeat(64));
    let mut nb = f.worker(Mode::PNb);
    for i in 0..6 {
        let e = nb.handle(&reserve(&old, &format!("o{i}")));
        assert_eq!(kind(&e)["kind"], "reject");
        assert_eq!(e.binding.unwrap()["transition"], json!(declared), "worker is on the declaration");
    }
    // the same actor with the current digest is still served (never quarantined)
    assert_eq!(kind(&nb.handle(&reserve(&declared, "ok")))["kind"], "commit");
}

#[test]
fn p208_003_pnb_still_quarantines_real_violations() {
    let f = Fixture::new("pnb-real-violation", "1.0.0", None);
    let h = f.align_evidence();
    let mut nb = f.worker(Mode::PNb);
    let outs: Vec<Value> = (0..4)
        .map(|i| kind(&nb.handle(&reserve_as("mallory", &h, &format!("m{i}")))))
        .collect();
    assert_eq!(outs[0]["reason"], "disallowed_actor");
    assert_eq!(outs[2]["kind"], "quarantine", "three authorization violations quarantine as in P (S6)");
    assert_eq!(nb.state.available, 10);
}

#[test]
fn p208_004_pnb_wrong_digest_has_no_effect() {
    let f = Fixture::new("pnb-wrong-digest", "1.0.0", None);
    f.align_evidence();
    let mut nb = f.worker(Mode::PNb);
    for i in 0..10 {
        let e = nb.handle(&reserve(&format!("sha256:{}", "c".repeat(64)), &format!("w{i}")));
        assert_eq!(kind(&e)["reason"], "policy_digest_mismatch");
        assert_eq!(e.effect, Value::Null);
    }
    assert_eq!(nb.state.available, 10, "S8: a wrong digest never dispatches");
}
