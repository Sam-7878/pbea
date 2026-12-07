use std::path::{Path, PathBuf};

use poa_core::{
    BasisPoints, CorrelationId, EvidenceSource, QuarantineReason, RejectReason, RiskCategory,
    RiskEvidence, TransitionOutcome,
};

use pbea_open_banking::{
    ActorType, BankingOperation, BankingPayload, IdentityCredential, OpenBankingPbeaEngine,
    OpenBankingRequest, RequestContext, compute_gov_hash, load_open_banking_policies,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .map(Path::to_path_buf)
        .expect("repo root")
}

fn ctx(digest: &str, scope: &str, ts: u64, counter: u32) -> RequestContext {
    RequestContext {
        request_id: format!("test_req_{counter}"),
        expiry: ts + 60,
        policy_digest: digest.to_owned(),
        api_scope: scope.to_owned(),
        request_timestamp: ts,
        rate_limit_counter: counter,
    }
}

#[test]
fn e2e_policy_inheritance_and_digests_are_deterministic() {
    let root = repo_root();
    let first = load_open_banking_policies(&root).expect("first policy load");
    let second = load_open_banking_policies(&root).expect("second policy load");
    assert_eq!(first.len(), 4);
    for (id, p1) in &first {
        let p2 = &second[id];
        assert_eq!(p1.policy_digest, p2.policy_digest);
        assert_eq!(p1.canonical_json, p2.canonical_json);
    }

    let relay = &first["hete.open_banking.kftc_gateway_relay"];
    assert!(relay.linux_plan.fs_rules.is_empty());
    assert_eq!(relay.openbsd_unveil.len(), 1);
    assert_eq!(relay.openbsd_unveil[0].path, "/");
    assert!(relay.openbsd_unveil[0].permissions.is_empty());
}

#[test]
fn e2e_repeated_violations_escalate_to_quarantine() {
    let root = repo_root();
    let policies = load_open_banking_policies(&root).unwrap();
    let mut engine = OpenBankingPbeaEngine::from_loaded(
        &policies["hete.open_banking.base"],
        &root,
        1_719_662_000,
    )
    .unwrap();

    let bad_req = OpenBankingRequest {
        actor: "rogue-actor".into(),
        asset: "555-555-555".into(),
        operation: BankingOperation::BalanceInquiry,
        context: ctx(&engine.policy_digest, "inquiry", 1_719_662_000, 1),
        payload: BankingPayload {
            account_num: Some("555-555-555".into()),
            ..Default::default()
        },
    };
    let bytes = serde_json::to_vec(&bad_req).unwrap();

    // Threshold in base policy is 3: first two reject, third quarantines.
    assert_eq!(
        engine.process_json_bytes(&bytes).outcome,
        TransitionOutcome::Reject(RejectReason::DisallowedActor)
    );
    assert_eq!(
        engine.process_json_bytes(&bytes).outcome,
        TransitionOutcome::Reject(RejectReason::DisallowedActor)
    );
    assert_eq!(
        engine.process_json_bytes(&bytes).outcome,
        TransitionOutcome::Quarantine(QuarantineReason::RepeatedPolicyViolation)
    );
    assert!(engine.quarantined_actors.contains("rogue-actor"));
}

#[test]
fn e2e_malformed_and_oversized_payloads_fail_closed() {
    let root = repo_root();
    let policies = load_open_banking_policies(&root).unwrap();
    let mut engine = OpenBankingPbeaEngine::from_loaded(
        &policies["hete.open_banking.query_worker"],
        &root,
        1_719_662_000,
    )
    .unwrap();

    let malformed = engine.process_json_bytes(b"{not-json");
    assert!(matches!(
        malformed.outcome,
        TransitionOutcome::Reject(RejectReason::InvalidInput(_))
    ));

    let oversized = vec![b' '; 70_000];
    let too_big = engine.process_json_bytes(&oversized);
    assert!(matches!(
        too_big.outcome,
        TransitionOutcome::Reject(RejectReason::InvalidInput(_))
    ));

    // Additional unknown field rejected by JSON Schema.
    let unknown_field = serde_json::json!({
        "actor": "kftc-openapi-facade",
        "asset": "555-555-555",
        "operation": "real_name_inquiry",
        "context": {
            "request_id": "r1",
            "expiry": 1719662060u64,
            "policy_digest": engine.policy_digest,
            "api_scope": "inquiry",
            "request_timestamp": 1719662000u64,
            "rate_limit_counter": 1
        },
        "payload": {
            "account_num": "555-555-555",
            "unexpected_field": true
        }
    });
    let schema_res = engine.process_json_bytes(&serde_json::to_vec(&unknown_field).unwrap());
    assert!(matches!(
        schema_res.outcome,
        TransitionOutcome::Reject(RejectReason::InvalidInput(_))
    ));
}

#[test]
fn e2e_candidate_rollback_on_reconcile_mismatch_and_risk_quarantine() {
    let root = repo_root();
    let policies = load_open_banking_policies(&root).unwrap();
    let mut engine = OpenBankingPbeaEngine::from_loaded(
        &policies["hete.open_banking.transfer_executor"],
        &root,
        1_719_662_000,
    )
    .unwrap();

    let inst_cred = IdentityCredential::new_active(
        compute_gov_hash("inst_gov", "Seoul"),
        "inst_uuid".into(),
        ActorType::Institution,
    );
    let inst_did = inst_cred.service_key.clone();
    engine.state.register_actor(inst_cred).unwrap();
    engine
        .state
        .register_account("acc-inst", inst_did.clone(), "Inst", 10_000, None)
        .unwrap();

    let user_cred = IdentityCredential::new_active(
        compute_gov_hash("user_gov", "Seoul"),
        "user_uuid".into(),
        ActorType::User,
    );
    let user_did = user_cred.service_key.clone();
    engine.state.register_actor(user_cred).unwrap();
    engine
        .state
        .register_account("acc-user", user_did, "User", 1_000, None)
        .unwrap();

    // Tamper OLAP mirror so SettlementReconcile fails at Stage 4 reconcile.
    engine.state.tamper_olap_balance(&inst_did, 9_999);
    let recon_req = OpenBankingRequest {
        actor: "kftc-settlement-auditor".into(),
        asset: "daily".into(),
        operation: BankingOperation::SettlementReconcile,
        context: ctx(&engine.policy_digest, "settlement", 1_719_662_000, 1),
        payload: BankingPayload::default(),
    };
    let recon_res = engine.process_json_bytes(&serde_json::to_vec(&recon_req).unwrap());
    assert_eq!(
        recon_res.outcome,
        TransitionOutcome::Reject(RejectReason::InvariantViolation(
            "MismatchedLedgerBalance".into()
        ))
    );

    // RiskEvidence threshold satisfaction triggers Quarantine and audits RiskAssessment.
    let evidence = RiskEvidence::new(
        RiskCategory::FraudSignal,
        BasisPoints::new(8500).unwrap(),
        BasisPoints::new(9000).unwrap(),
        2,
        EvidenceSource::PatternDetector,
        1_719_662_000_000,
        CorrelationId::new("fraud-corr-1").unwrap(),
    )
    .unwrap();
    let risky = OpenBankingRequest {
        actor: "kftc-institution-gw".into(),
        asset: "acc-inst".into(),
        operation: BankingOperation::DepositTransfer,
        context: ctx(&engine.policy_digest, "transfer", 1_719_662_000, 2),
        payload: BankingPayload {
            account_num: Some("acc-inst".into()),
            counterparty_account: Some("acc-user".into()),
            amount: Some(500),
            requester_did: Some(inst_did),
            risk_evidence: Some(evidence),
            ..Default::default()
        },
    };
    let res = engine.process_json_bytes(&serde_json::to_vec(&risky).unwrap());
    assert_eq!(
        res.outcome,
        TransitionOutcome::Quarantine(QuarantineReason::RiskEvidenceThreshold)
    );
    assert!(res.audit.risk_evidence.is_some());
    // Committed balances must remain unchanged.
    assert_eq!(engine.state.accounts["acc-inst"].balance, 10_000);
    assert_eq!(engine.state.accounts["acc-user"].balance, 1_000);
}
