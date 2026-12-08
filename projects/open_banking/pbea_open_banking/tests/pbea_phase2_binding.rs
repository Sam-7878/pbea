use std::path::{Path, PathBuf};

use poa_core::{QuarantineReason, RejectReason, TransitionOutcome};

use pbea_open_banking::{
    ActorType, BankingOperation, BankingPayload, BindingError, BindingMode, BlameMode,
    CompiledRequestValidator, ExecutionProfile, IdentityCredential, OpenBankingPbeaEngine,
    OpenBankingRequest, PlaneState, RequestContext, SchemaError, compute_gov_hash,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .map(Path::to_path_buf)
        .expect("repo root")
}

fn protocol_root(root: &Path) -> PathBuf {
    root.join("projects/open_banking/resources/protocol")
}

fn setup_query_actor_and_account(engine: &mut OpenBankingPbeaEngine, now: u64) -> String {
    let gov = compute_gov_hash("800101-1234567", "Seoul, South Korea");
    let cred = IdentityCredential::new_active(
        gov,
        "8fbc9234-789a-4123-bcde-56789abcdef0".into(),
        ActorType::User,
    );
    let did = cred.service_key.clone();
    engine.state.register_actor(cred).unwrap();
    engine
        .state
        .register_account("555-555-555", did.clone(), "홍길동", 10_000, None)
        .unwrap();
    engine.clock_now = now;
    did
}

fn inquiry_bytes(actor: &str, digest: &str, did: &str, now: u64, counter: u32) -> Vec<u8> {
    let req = OpenBankingRequest {
        actor: actor.into(),
        asset: "555-555-555".into(),
        operation: BankingOperation::BalanceInquiry,
        context: RequestContext {
            request_id: format!("req_{counter}"),
            expiry: now + 60,
            policy_digest: digest.to_owned(),
            api_scope: "inquiry".into(),
            request_timestamp: now,
            rate_limit_counter: counter,
        },
        payload: BankingPayload {
            bank_code_std: Some("097".into()),
            account_num: Some("555-555-555".into()),
            requester_did: Some(did.to_owned()),
            ..Default::default()
        },
    };
    serde_json::to_vec(&req).unwrap()
}

#[test]
fn p2_1_hot_reload_drift_unbound_vs_whole_policy() {
    let root = repo_root();
    let proto = protocol_root(&root);
    let v2_dir = proto.join("variants/v2_revoke_user_inquiry");
    let now = 1_719_662_000;

    // 1. Unbound (B3): hot-reloads transition & evidence to v2 while runtime stays v1.
    let planes_b3 = PlaneState::load(&root, &proto, "hete.open_banking.query_worker").unwrap();
    let mut b3 = OpenBankingPbeaEngine::from_planes(
        planes_b3,
        &root,
        now,
        BindingMode::Unbound,
        BlameMode::LegacyDigestCounted,
        ExecutionProfile::Optimized,
    )
    .unwrap();
    let did_b3 = setup_query_actor_and_account(&mut b3, now);
    b3.reload_transition_from(&v2_dir).unwrap();
    b3.reload_evidence_from(&v2_dir).unwrap();
    assert!(b3.reload_runtime().is_err());

    let req_v2 = inquiry_bytes("kftc-openapi-facade", &b3.policy_digest, &did_b3, now, 1);
    let (out_b3, _) = b3.process_json_bytes_bound(&req_v2);
    // Unbound ignores runtime mismatch -> Commit (Security Failure under stale v1 runtime).
    assert_eq!(out_b3, TransitionOutcome::Commit);

    // 2. WholePolicy (P): detects runtime mismatch and rejects before dispatch without blaming actor.
    let planes_p = PlaneState::load(&root, &proto, "hete.open_banking.query_worker").unwrap();
    let mut p = OpenBankingPbeaEngine::from_planes(
        planes_p,
        &root,
        now,
        BindingMode::WholePolicy,
        BlameMode::LegacyDigestCounted,
        ExecutionProfile::Optimized,
    )
    .unwrap();
    let did_p = setup_query_actor_and_account(&mut p, now);
    p.reload_transition_from(&v2_dir).unwrap();
    p.reload_evidence_from(&v2_dir).unwrap();

    let req_p = inquiry_bytes("kftc-openapi-facade", &p.policy_digest, &did_p, now, 1);
    let (out_p, audit_p) = p.process_json_bytes_bound(&req_p);
    assert_eq!(
        out_p,
        TransitionOutcome::Reject(RejectReason::PolicyIdentityMismatch("runtime".into()))
    );
    assert_eq!(audit_p.disagreeing_planes, vec!["runtime".to_string()]);
    assert!(!audit_p.blame_counted);
    assert!(p.violations.is_empty());
    assert!(p.quarantined_actors.is_empty());
}

#[test]
fn p2_2_plan_bound_d3a_allows_same_plan_policy_update() {
    let root = repo_root();
    let proto = protocol_root(&root);
    let v1p_dir = proto.join("variants/v1p_same_plan_ops_only");
    let now = 1_719_662_000;

    // WholePolicy (P) rejects when transition/evidence updated to v1p while runtime stays v1.
    let planes_p = PlaneState::load(&root, &proto, "hete.open_banking.query_worker").unwrap();
    let mut p = OpenBankingPbeaEngine::from_planes(
        planes_p,
        &root,
        now,
        BindingMode::WholePolicy,
        BlameMode::LegacyDigestCounted,
        ExecutionProfile::Optimized,
    )
    .unwrap();
    let did_p = setup_query_actor_and_account(&mut p, now);
    p.reload_transition_from(&v1p_dir).unwrap();
    p.reload_evidence_from(&v1p_dir).unwrap();
    assert_ne!(p.planes.transition_digest, p.planes.runtime_digest);
    assert_eq!(p.planes.transition_plan_id, p.planes.runtime_plan_id);

    let req_v1p = inquiry_bytes("kftc-openapi-facade", &p.policy_digest, &did_p, now, 1);
    let (out_p, _) = p.process_json_bytes_bound(&req_v1p);
    assert_eq!(
        out_p,
        TransitionOutcome::Reject(RejectReason::PolicyIdentityMismatch("runtime".into()))
    );

    // PlanBound (P-plan) commits because transition_plan_id == runtime_plan_id.
    let planes_pp = PlaneState::load(&root, &proto, "hete.open_banking.query_worker").unwrap();
    let mut pp = OpenBankingPbeaEngine::from_planes(
        planes_pp,
        &root,
        now,
        BindingMode::PlanBound,
        BlameMode::LegacyDigestCounted,
        ExecutionProfile::Optimized,
    )
    .unwrap();
    let did_pp = setup_query_actor_and_account(&mut pp, now);
    pp.reload_transition_from(&v1p_dir).unwrap();
    pp.reload_evidence_from(&v1p_dir).unwrap();

    let req_pp = inquiry_bytes("kftc-openapi-facade", &pp.policy_digest, &did_pp, now, 1);
    let (out_pp, audit_pp) = pp.process_json_bytes_bound(&req_pp);
    assert_eq!(out_pp, TransitionOutcome::Commit);
    let ids = audit_pp.identities.expect("identities recorded");
    assert_eq!(ids.transition_plan_id, ids.runtime_plan_id);
}

#[test]
fn p2_3_no_blame_d7_zero_false_quarantine() {
    let root = repo_root();
    let proto = protocol_root(&root);
    let v2_dir = proto.join("variants/v2_revoke_user_inquiry");
    let now = 1_719_662_000;

    // 1. LegacyDigestCounted: 5 requests with stale/client v1 digest quarantine legitimate customer at #3.
    let planes_legacy = PlaneState::load(&root, &proto, "hete.open_banking.query_worker").unwrap();
    let v1_digest = planes_legacy.transition_digest.clone();
    let mut legacy = OpenBankingPbeaEngine::from_planes(
        planes_legacy,
        &root,
        now,
        BindingMode::WholePolicy,
        BlameMode::LegacyDigestCounted,
        ExecutionProfile::Optimized,
    )
    .unwrap();
    let did_l = setup_query_actor_and_account(&mut legacy, now);
    legacy.reload_transition_from(&v2_dir).unwrap();
    let v2_digest = legacy.policy_digest.clone();

    let mut legacy_outcomes = Vec::new();
    for i in 1..=5 {
        let raw = inquiry_bytes("kftc-openapi-facade", &v1_digest, &did_l, now, i);
        legacy_outcomes.push(legacy.process_json_bytes_bound(&raw).0);
    }
    assert_eq!(
        legacy_outcomes[0],
        TransitionOutcome::Reject(RejectReason::PolicyDigestMismatch)
    );
    assert_eq!(
        legacy_outcomes[1],
        TransitionOutcome::Reject(RejectReason::PolicyDigestMismatch)
    );
    assert_eq!(
        legacy_outcomes[2],
        TransitionOutcome::Quarantine(QuarantineReason::RepeatedPolicyViolation)
    );
    assert!(legacy.quarantined_actors.contains("kftc-openapi-facade"));

    // 2. NoBlame (P-heal-nb): 0 false quarantines across 5 requests, every audit names worker_transition_digest.
    let planes_nb = PlaneState::load(&root, &proto, "hete.open_banking.query_worker").unwrap();
    let mut nb = OpenBankingPbeaEngine::from_planes(
        planes_nb,
        &root,
        now,
        BindingMode::WholePolicy,
        BlameMode::NoBlame,
        ExecutionProfile::Optimized,
    )
    .unwrap();
    let did_nb = setup_query_actor_and_account(&mut nb, now);
    nb.reload_transition_from(&v2_dir).unwrap();

    for i in 1..=5 {
        let raw = inquiry_bytes("kftc-openapi-facade", &v1_digest, &did_nb, now, i);
        let (out, audit) = nb.process_json_bytes_bound(&raw);
        assert_eq!(
            out,
            TransitionOutcome::Reject(RejectReason::PolicyDigestMismatch)
        );
        assert!(!audit.blame_counted);
        assert_eq!(
            audit.worker_transition_digest.as_deref(),
            Some(v2_digest.as_str())
        );
    }
    assert!(nb.violations.is_empty());
    assert!(nb.quarantined_actors.is_empty());
}

fn setup_full_ledger_engine(
    root: &Path,
    proto: &Path,
    profile: ExecutionProfile,
    now: u64,
) -> (OpenBankingPbeaEngine, String, String) {
    let planes = PlaneState::load(root, proto, "hete.open_banking.base").unwrap();
    let mut engine = OpenBankingPbeaEngine::from_planes(
        planes,
        root,
        now,
        BindingMode::WholePolicy,
        BlameMode::NoBlame,
        profile,
    )
    .unwrap();

    let inst_cred = IdentityCredential::new_active(
        compute_gov_hash("inst_gov_hash", "Seoul, South Korea"),
        "inst_wallet_uuid".into(),
        ActorType::Institution,
    );
    let inst_did = inst_cred.service_key.clone();
    engine.state.register_actor(inst_cred).unwrap();

    let user_cred = IdentityCredential::new_active(
        compute_gov_hash("800101-1234567", "Seoul, South Korea"),
        "8fbc9234-789a-4123-bcde-56789abcdef0".into(),
        ActorType::User,
    );
    let user_did = user_cred.service_key.clone();
    engine.state.register_actor(user_cred).unwrap();

    engine
        .state
        .register_account("user-acc", user_did.clone(), "홍길동", 50_000, None)
        .unwrap();
    engine
        .state
        .register_account("inst-acc", inst_did.clone(), "우리은행", 100_000, None)
        .unwrap();
    engine
        .state
        .register_account(
            "locked-acc",
            user_did.clone(),
            "정기예금",
            20_000,
            Some(now + 1000),
        )
        .unwrap();
    (engine, user_did, inst_did)
}

fn build_100_corpus(digest: &str, user_did: &str, inst_did: &str, now: u64) -> Vec<Vec<u8>> {
    let mut corpus = Vec::with_capacity(100);
    for i in 0..100usize {
        let bytes = match i % 10 {
            0 | 1 => inquiry_bytes("kftc-openapi-facade", digest, user_did, now, i as u32 + 1),
            2 => serde_json::to_vec(&OpenBankingRequest {
                actor: "kftc-institution-gw".into(),
                asset: "user-acc".into(),
                operation: BankingOperation::WithdrawTransfer,
                context: RequestContext {
                    request_id: format!("req_{i}"),
                    expiry: now + 60,
                    policy_digest: digest.to_owned(),
                    api_scope: "transfer".into(),
                    request_timestamp: now,
                    rate_limit_counter: 1,
                },
                payload: BankingPayload {
                    account_num: Some("user-acc".into()),
                    counterparty_account: Some("inst-acc".into()),
                    amount: Some(10),
                    currency: Some("KRW".into()),
                    requester_did: Some(inst_did.to_owned()),
                    ..Default::default()
                },
            })
            .unwrap(),
            3 => serde_json::to_vec(&OpenBankingRequest {
                actor: "kftc-institution-gw".into(),
                asset: "inst-acc".into(),
                operation: BankingOperation::DepositTransfer,
                context: RequestContext {
                    request_id: format!("req_{i}"),
                    expiry: now + 60,
                    policy_digest: digest.to_owned(),
                    api_scope: "transfer".into(),
                    request_timestamp: now,
                    rate_limit_counter: 1,
                },
                payload: BankingPayload {
                    account_num: Some("inst-acc".into()),
                    counterparty_account: Some("user-acc".into()),
                    amount: Some(5),
                    currency: Some("KRW".into()),
                    requester_did: Some(inst_did.to_owned()),
                    ..Default::default()
                },
            })
            .unwrap(),
            4 => serde_json::to_vec(&OpenBankingRequest {
                actor: "kftc-settlement-auditor".into(),
                asset: "daily".into(),
                operation: BankingOperation::SettlementReconcile,
                context: RequestContext {
                    request_id: format!("req_{i}"),
                    expiry: now + 60,
                    policy_digest: digest.to_owned(),
                    api_scope: "settlement".into(),
                    request_timestamp: now,
                    rate_limit_counter: 1,
                },
                payload: BankingPayload::default(),
            })
            .unwrap(),
            5 => serde_json::to_vec(&OpenBankingRequest {
                actor: "kftc-user-agent".into(),
                asset: "locked-acc".into(),
                operation: BankingOperation::WithdrawTransfer,
                context: RequestContext {
                    request_id: format!("req_{i}"),
                    expiry: now + 60,
                    policy_digest: digest.to_owned(),
                    api_scope: "transfer".into(),
                    request_timestamp: now,
                    rate_limit_counter: 1,
                },
                payload: BankingPayload {
                    account_num: Some("locked-acc".into()),
                    counterparty_account: Some("user-acc".into()),
                    amount: Some(100),
                    requester_did: Some(user_did.to_owned()),
                    ..Default::default()
                },
            })
            .unwrap(),
            6 => inquiry_bytes(
                "kftc-openapi-facade",
                &format!("sha256:{}", "0".repeat(64)),
                user_did,
                now,
                1,
            ),
            7 => serde_json::to_vec(&serde_json::json!({
                "actor": "kftc-openapi-facade",
                "asset": "user-acc",
                "operation": "balance_inquiry",
                "context": {
                    "request_id": format!("req_{i}"),
                    "expiry": now + 60,
                    "policy_digest": digest,
                    "api_scope": "inquiry",
                    "request_timestamp": now,
                    "rate_limit_counter": 1
                },
                "payload": {
                    "account_num": "user-acc",
                    "unknown_extra": 1
                }
            }))
            .unwrap(),
            8 => b"{\"actor\":\"kftc-openapi-facade\",\"actor\":\"dup\"}".to_vec(),
            _ => serde_json::to_vec(&OpenBankingRequest {
                actor: "kftc-openapi-facade".into(),
                asset: "user-acc".into(),
                operation: BankingOperation::BalanceInquiry,
                context: RequestContext {
                    request_id: format!("req_{i}"),
                    expiry: now + 60,
                    policy_digest: digest.to_owned(),
                    api_scope: "inquiry".into(),
                    request_timestamp: now,
                    rate_limit_counter: 31,
                },
                payload: BankingPayload {
                    account_num: Some("user-acc".into()),
                    requester_did: Some(user_did.to_owned()),
                    ..Default::default()
                },
            })
            .unwrap(),
        };
        corpus.push(bytes);
    }
    assert_eq!(corpus.len(), 100);
    corpus
}

#[test]
fn p2_4_legacy_vs_optimized_100_corpus_equivalence() {
    let root = repo_root();
    let proto = protocol_root(&root);
    let now = 1_719_662_000;

    let (mut legacy, user_did, inst_did) =
        setup_full_ledger_engine(&root, &proto, ExecutionProfile::Legacy, now);
    let (mut opt, _, _) = setup_full_ledger_engine(&root, &proto, ExecutionProfile::Optimized, now);
    let corpus = build_100_corpus(&legacy.policy_digest, &user_did, &inst_did, now);

    for (idx, raw) in corpus.iter().enumerate() {
        let (out_l, aud_l) = legacy.process_json_bytes_bound(raw);
        let (out_o, aud_o) = opt.process_json_bytes_bound(raw);
        assert_eq!(out_l, out_o, "outcome mismatch at corpus idx {idx}");
        assert_eq!(aud_l.core.outcome, aud_o.core.outcome);
        assert_eq!(aud_l.core.actor, aud_o.core.actor);
        assert_eq!(aud_l.core.operation, aud_o.core.operation);
        assert_eq!(aud_l.core.policy_digest, aud_o.core.policy_digest);
        assert_eq!(aud_l.core.payload_hash, aud_o.core.payload_hash);
        assert_eq!(aud_l.identities, aud_o.identities);
        assert_eq!(aud_l.disagreeing_planes, aud_o.disagreeing_planes);
        assert_eq!(
            aud_l.worker_transition_digest,
            aud_o.worker_transition_digest
        );
        assert_eq!(aud_l.blame_counted, aud_o.blame_counted);
    }
    assert_eq!(legacy.state.accounts, opt.state.accounts);
    assert_eq!(legacy.state.total_supply, opt.state.total_supply);
    assert_eq!(legacy.violations, opt.violations);
    assert_eq!(legacy.quarantined_actors, opt.quarantined_actors);
}

#[test]
fn p2_5_schema_depth_duplicates_and_multi_plane_mismatch_checks() {
    let root = repo_root();
    let schema_path =
        root.join("projects/open_banking/resources/schemas/open-banking-transition-request.json");
    let validator = CompiledRequestValidator::from_schema_path(&schema_path).unwrap();

    // Duplicate JSON keys fail closed.
    let dup = br#"{"actor":"a","actor":"b","asset":"x","operation":"balance_inquiry","context":{},"payload":{}}"#;
    assert!(matches!(
        validator.parse_and_validate(dup),
        Err(SchemaError::JsonParse(_))
    ));

    // Nesting depth > 16 fails closed.
    let mut nested = "{\"a\":".repeat(17);
    nested.push('1');
    nested.push_str(&"}".repeat(17));
    assert!(matches!(
        validator.parse_and_validate(nested.as_bytes()),
        Err(SchemaError::NestingDepthExceeded { .. })
    ));

    // PlaneState catches both evidence-only and dual runtime+evidence mismatches.
    let proto = protocol_root(&root);
    let mut planes = PlaneState::load(&root, &proto, "hete.open_banking.query_worker").unwrap();
    let v2_dir = proto.join("variants/v2_revoke_user_inquiry");
    let v1_digest = planes.transition_digest.clone();
    planes
        .reload_evidence_from(&v2_dir, "hete.open_banking.query_worker")
        .unwrap();
    let err_ev = planes
        .verify_binding_fast(&v1_digest, BindingMode::WholePolicy)
        .unwrap_err();
    assert!(matches!(
        err_ev,
        BindingError::PlaneMismatch { disagreeing_planes, .. } if disagreeing_planes == vec!["evidence".to_string()]
    ));

    planes
        .reload_transition_from(&v2_dir, "hete.open_banking.query_worker")
        .unwrap();
    let v2_digest = planes.transition_digest.clone();
    // Make evidence mismatch too by reloading evidence back to v1 dir.
    let ev_v1_dir = proto.join("evidence");
    planes
        .reload_evidence_from(&ev_v1_dir, "hete.open_banking.query_worker")
        .unwrap();
    let err_both = planes
        .verify_binding_fast(&v2_digest, BindingMode::WholePolicy)
        .unwrap_err();
    assert!(matches!(
        err_both,
        BindingError::PlaneMismatch { disagreeing_planes, .. }
            if disagreeing_planes == vec!["runtime".to_string(), "evidence".to_string()]
    ));
}
