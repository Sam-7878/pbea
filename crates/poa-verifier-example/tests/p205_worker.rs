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
