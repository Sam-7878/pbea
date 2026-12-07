//! PBEA Open Banking test application CLI.
//!
//! Exercises all migrated KFTC Open Banking scenarios through the PBEA
//! protocol loader, sandbox planner, and 5-stage AACO transition kernel.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::Context;
use poa_core::{QuarantineReason, RejectReason, TransitionOutcome};
use poa_protocol::{PolicyRepository, load_and_validate, load_schema};
use serde::{Deserialize, Serialize};
use serde_json::json;

use pbea_open_banking::{
    ActorType, BankingOperation, BankingPayload, IdentityCredential, LoadedWorkerPolicy,
    OpenBankingPbeaEngine, OpenBankingRequest, RequestContext, compute_gov_hash,
    load_open_banking_policies,
};

#[derive(Debug, Serialize)]
struct ScenarioReport {
    id: &'static str,
    title: &'static str,
    passed: bool,
    detail: String,
}

#[derive(Debug, Serialize)]
struct PolicySummary {
    protocol_id: String,
    policy_digest: String,
    openbsd_pledge: String,
    openbsd_unveil_count: usize,
    linux_backend: String,
    seccomp_denied: Vec<String>,
}

#[derive(Debug, Serialize)]
struct RunSummary {
    all_passed: bool,
    policies: Vec<PolicySummary>,
    scenarios: Vec<ScenarioReport>,
}

#[derive(Debug, Deserialize)]
struct FixtureRoot {
    base_clock_sec: u64,
    bank_code_std: String,
    currency: String,
    actors: FixtureActors,
    scenario_a_gcoin: FixtureScenarioA,
    scenario_b_savings_lockup: FixtureScenarioB,
    scenario_c_loan_risk: FixtureScenarioC,
    cqrs_bulk_test: FixtureCqrsBulk,
}

#[derive(Debug, Deserialize)]
struct FixtureActors {
    institution: FixtureActor,
    primary_user: FixtureActor,
    merchant: FixtureActor,
}

#[derive(Debug, Deserialize)]
struct FixtureActor {
    rrn: String,
    origin_address: String,
    wallet_uuid: String,
    account_num: Option<String>,
    owner_name: Option<String>,
    initial_balance: Option<u128>,
}

#[derive(Debug, Deserialize)]
struct FixtureScenarioA {
    municipality_account: String,
    initial_mint: u128,
    per_user_distribution: u128,
    user_count: usize,
    merchant_payment: u128,
    burn_amount: u128,
    expected_final_supply: u128,
}

#[derive(Debug, Deserialize)]
struct FixtureScenarioB {
    locked_account: String,
    liquid_account: String,
    initial_locked_balance: u128,
    unlock_timestamp: u64,
    premature_timestamp: u64,
    mature_timestamp: u64,
    withdraw_amount: u128,
}

#[derive(Debug, Deserialize)]
struct FixtureScenarioC {
    bank_pool_account: String,
    bank_pool_balance: u128,
    user_loan_account: String,
    user_debt_account: String,
    loan_amount: u128,
    risk_evidence: poa_core::RiskEvidence,
}

#[derive(Debug, Deserialize)]
struct FixtureCqrsBulk {
    total_transfers: usize,
    even_withdraw_amount: u128,
    odd_deposit_amount: u128,
    expected_user_balance: u128,
    expected_inst_balance: u128,
    expected_total_supply: u128,
    tampered_user_balance: u128,
}

fn default_repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .ancestors()
        .nth(3)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn parse_args() -> anyhow::Result<(PathBuf, Option<PathBuf>)> {
    let mut repo_root = default_repo_root();
    let mut report_out = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--repo-root" => {
                let val = args.next().context("--repo-root requires a value")?;
                repo_root = PathBuf::from(val);
            }
            "--report-out" => {
                let val = args.next().context("--report-out requires a value")?;
                report_out = Some(PathBuf::from(val));
            }
            other => anyhow::bail!("unknown argument: {other}"),
        }
    }
    Ok((repo_root, report_out))
}

fn make_ctx(policy_digest: &str, scope: &str, now: u64, counter: u32) -> RequestContext {
    RequestContext {
        request_id: format!("req_{}_{counter}", uuid::Uuid::new_v4()),
        expiry: now + 60,
        policy_digest: policy_digest.to_owned(),
        api_scope: scope.to_owned(),
        request_timestamp: now,
        rate_limit_counter: counter,
    }
}

fn send_req(engine: &mut OpenBankingPbeaEngine, req: &OpenBankingRequest) -> TransitionOutcome {
    let bytes = serde_json::to_vec(req).expect("serialize request");
    engine.process_json_bytes(&bytes).outcome
}

fn run_scenario_1(
    repo_root: &Path,
    policies: &BTreeMap<String, LoadedWorkerPolicy>,
) -> ScenarioReport {
    let expected_ids = [
        "hete.open_banking.base",
        "hete.open_banking.query_worker",
        "hete.open_banking.transfer_executor",
        "hete.open_banking.kftc_gateway_relay",
    ];
    let all_present = expected_ids.iter().all(|id| policies.contains_key(*id));

    // Also prove PolicyRepository fails closed on unapproved privilege expansion.
    let schema =
        load_schema(repo_root.join("protocol/schema/poa-protocol-v1.schema.json")).unwrap();
    let base = load_and_validate(
        repo_root.join("projects/open_banking/resources/protocol/hete.open_banking.base.json"),
        &schema,
    )
    .unwrap();
    let mut escalated = load_and_validate(
        repo_root
            .join("projects/open_banking/resources/protocol/hete.open_banking.query_worker.json"),
        &schema,
    )
    .unwrap();
    escalated
        .process_constraints
        .pledge_promises
        .push("exec".into());
    let repo = PolicyRepository::new([base, escalated]);
    let escalation_rejected = repo.resolve("hete.open_banking.query_worker").is_err();

    let passed = all_present && escalation_rejected;
    ScenarioReport {
        id: "S1_POLICY_AND_SANDBOX",
        title: "Policy Inheritance, Canonical Digest & Privilege Escalation Rejection",
        passed,
        detail: format!(
            "loaded={} policies, unapproved_exec_escalation_rejected={}",
            policies.len(),
            escalation_rejected
        ),
    }
}

fn run_scenario_2(
    repo_root: &Path,
    policies: &BTreeMap<String, LoadedWorkerPolicy>,
    fx: &FixtureRoot,
) -> ScenarioReport {
    let base = &policies["hete.open_banking.base"];
    let mut engine =
        OpenBankingPbeaEngine::from_loaded(base, repo_root, fx.base_clock_sec).unwrap();

    let user_gov = compute_gov_hash(
        &fx.actors.primary_user.rrn,
        &fx.actors.primary_user.origin_address,
    );
    let user_cred = IdentityCredential::new_active(
        user_gov,
        fx.actors.primary_user.wallet_uuid.clone(),
        ActorType::User,
    );
    let user_did = user_cred.service_key.clone();
    engine.state.register_actor(user_cred).unwrap();
    engine
        .state
        .register_account(
            fx.actors.primary_user.account_num.clone().unwrap(),
            user_did.clone(),
            fx.actors.primary_user.owner_name.clone().unwrap(),
            fx.actors.primary_user.initial_balance.unwrap(),
            None,
        )
        .unwrap();

    // Tampered 3-key DID must fail registration.
    let mut bad_cred =
        IdentityCredential::new_active("bad_gov".into(), "bad_wallet".into(), ActorType::User);
    bad_cred.service_key = "ff".repeat(32);
    let bad_did_rejected = engine.state.register_actor(bad_cred).is_err();

    // Valid real-name & balance inquiry succeeds.
    let ok_req = OpenBankingRequest {
        actor: "kftc-openapi-facade".into(),
        asset: "555-555-555".into(),
        operation: BankingOperation::BalanceInquiry,
        context: make_ctx(&engine.policy_digest, "inquiry", fx.base_clock_sec, 1),
        payload: BankingPayload {
            bank_code_std: Some(fx.bank_code_std.clone()),
            account_num: Some("555-555-555".into()),
            requester_did: Some(user_did.clone()),
            ..Default::default()
        },
    };
    let ok_res = send_req(&mut engine, &ok_req);

    // Policy digest mismatch must reject.
    let mut bad_digest_req = ok_req.clone();
    bad_digest_req.context.policy_digest = format!("sha256:{}", "0".repeat(64));
    let digest_res = send_req(&mut engine, &bad_digest_req);

    // Rate limit > 30 must reject.
    let mut rate_req = ok_req;
    rate_req.context.rate_limit_counter = 31;
    let rate_res = send_req(&mut engine, &rate_req);

    let passed = bad_did_rejected
        && ok_res == TransitionOutcome::Commit
        && digest_res == TransitionOutcome::Reject(RejectReason::PolicyDigestMismatch)
        && matches!(
            rate_res,
            TransitionOutcome::Reject(RejectReason::InvariantViolation(_))
        );
    ScenarioReport {
        id: "S2_ZTA_DID_AND_CONTEXT",
        title: "3-Key DID Integrity, Digest Binding & Context Window Enforcement",
        passed,
        detail: format!(
            "bad_did_rejected={bad_did_rejected}, valid={ok_res:?}, bad_digest={digest_res:?}, rate_limit={rate_res:?}"
        ),
    }
}

fn run_scenario_3_gcoin(
    repo_root: &Path,
    policies: &BTreeMap<String, LoadedWorkerPolicy>,
    fx: &FixtureRoot,
) -> ScenarioReport {
    let transfer_policy = &policies["hete.open_banking.transfer_executor"];
    let mut engine =
        OpenBankingPbeaEngine::from_loaded(transfer_policy, repo_root, fx.base_clock_sec).unwrap();

    let inst_gov = compute_gov_hash(
        &fx.actors.institution.rrn,
        &fx.actors.institution.origin_address,
    );
    let inst_cred = IdentityCredential::new_active(
        inst_gov,
        fx.actors.institution.wallet_uuid.clone(),
        ActorType::Institution,
    );
    let inst_did = inst_cred.service_key.clone();
    engine.state.register_actor(inst_cred).unwrap();
    engine
        .state
        .register_account(
            &fx.scenario_a_gcoin.municipality_account,
            inst_did.clone(),
            "지자체 지역화폐 계정",
            fx.scenario_a_gcoin.initial_mint,
            None,
        )
        .unwrap();

    let mut user_dids = Vec::new();
    let mut user_accs = Vec::new();
    for i in 1..=fx.scenario_a_gcoin.user_count {
        let gov = compute_gov_hash(&format!("user_gov_{i}"), "Yongin, South Korea");
        let cred = IdentityCredential::new_active(gov, format!("user_uuid_{i}"), ActorType::User);
        let did = cred.service_key.clone();
        engine.state.register_actor(cred).unwrap();
        let acc = format!("user-acc-num-{i}");
        engine
            .state
            .register_account(&acc, did.clone(), format!("청년 사용자 {i}"), 0, None)
            .unwrap();
        user_dids.push(did);
        user_accs.push(acc);
    }

    let merch_gov = compute_gov_hash(&fx.actors.merchant.rrn, &fx.actors.merchant.origin_address);
    let merch_cred = IdentityCredential::new_active(
        merch_gov,
        fx.actors.merchant.wallet_uuid.clone(),
        ActorType::User,
    );
    let merch_did = merch_cred.service_key.clone();
    engine.state.register_actor(merch_cred).unwrap();
    let merch_acc = fx.actors.merchant.account_num.clone().unwrap();
    engine
        .state
        .register_account(
            &merch_acc,
            merch_did,
            fx.actors.merchant.owner_name.clone().unwrap(),
            0,
            None,
        )
        .unwrap();

    let mut counter = 1u32;
    for acc in &user_accs {
        let req = OpenBankingRequest {
            actor: "kftc-institution-gw".into(),
            asset: fx.scenario_a_gcoin.municipality_account.clone(),
            operation: BankingOperation::DepositTransfer,
            context: make_ctx(
                &engine.policy_digest,
                "transfer",
                fx.base_clock_sec,
                counter,
            ),
            payload: BankingPayload {
                account_num: Some(fx.scenario_a_gcoin.municipality_account.clone()),
                counterparty_account: Some(acc.clone()),
                amount: Some(fx.scenario_a_gcoin.per_user_distribution),
                currency: Some(fx.currency.clone()),
                requester_did: Some(inst_did.clone()),
                ..Default::default()
            },
        };
        assert_eq!(send_req(&mut engine, &req), TransitionOutcome::Commit);
        counter += 1;
    }

    let pay_req = OpenBankingRequest {
        actor: "kftc-user-agent".into(),
        asset: user_accs[0].clone(),
        operation: BankingOperation::WithdrawTransfer,
        context: make_ctx(
            &engine.policy_digest,
            "transfer",
            fx.base_clock_sec,
            counter,
        ),
        payload: BankingPayload {
            account_num: Some(user_accs[0].clone()),
            counterparty_account: Some(merch_acc.clone()),
            amount: Some(fx.scenario_a_gcoin.merchant_payment),
            currency: Some(fx.currency.clone()),
            requester_did: Some(user_dids[0].clone()),
            ..Default::default()
        },
    };
    let pay_res = send_req(&mut engine, &pay_req);
    counter += 1;

    let burn_req = OpenBankingRequest {
        actor: "kftc-institution-gw".into(),
        asset: merch_acc.clone(),
        operation: BankingOperation::BurnStablecoin,
        context: make_ctx(
            &engine.policy_digest,
            "transfer",
            fx.base_clock_sec,
            counter,
        ),
        payload: BankingPayload {
            account_num: Some(merch_acc),
            amount: Some(fx.scenario_a_gcoin.burn_amount),
            currency: Some(fx.currency.clone()),
            requester_did: Some(inst_did),
            ..Default::default()
        },
    };
    let burn_res = send_req(&mut engine, &burn_req);

    let passed = pay_res == TransitionOutcome::Commit
        && burn_res == TransitionOutcome::Commit
        && engine.state.total_supply == fx.scenario_a_gcoin.expected_final_supply
        && engine.state.verify_olap_reconciliation().is_ok();
    ScenarioReport {
        id: "S3_GCOIN_CIRCULATION",
        title: "Scenario A: Local Currency (G-Coin) Issuance, Payment & Burn Invariant",
        passed,
        detail: format!(
            "final_total_supply={}, expected={}",
            engine.state.total_supply, fx.scenario_a_gcoin.expected_final_supply
        ),
    }
}

fn run_scenario_4_lockup(
    repo_root: &Path,
    policies: &BTreeMap<String, LoadedWorkerPolicy>,
    fx: &FixtureRoot,
) -> ScenarioReport {
    let transfer_policy = &policies["hete.open_banking.transfer_executor"];
    let mut engine = OpenBankingPbeaEngine::from_loaded(
        transfer_policy,
        repo_root,
        fx.scenario_b_savings_lockup.premature_timestamp,
    )
    .unwrap();

    let gov = compute_gov_hash("lockup_user_gov", "Seoul, South Korea");
    let cred = IdentityCredential::new_active(gov, "lockup_user_uuid".into(), ActorType::User);
    let did = cred.service_key.clone();
    engine.state.register_actor(cred).unwrap();
    engine
        .state
        .register_account(
            &fx.scenario_b_savings_lockup.locked_account,
            did.clone(),
            "정기예금 계좌",
            fx.scenario_b_savings_lockup.initial_locked_balance,
            Some(fx.scenario_b_savings_lockup.unlock_timestamp),
        )
        .unwrap();
    engine
        .state
        .register_account(
            &fx.scenario_b_savings_lockup.liquid_account,
            did.clone(),
            "자유입출금 계좌",
            0,
            None,
        )
        .unwrap();

    let premature_req = OpenBankingRequest {
        actor: "kftc-user-agent".into(),
        asset: fx.scenario_b_savings_lockup.locked_account.clone(),
        operation: BankingOperation::WithdrawTransfer,
        context: make_ctx(
            &engine.policy_digest,
            "transfer",
            fx.scenario_b_savings_lockup.premature_timestamp,
            1,
        ),
        payload: BankingPayload {
            account_num: Some(fx.scenario_b_savings_lockup.locked_account.clone()),
            counterparty_account: Some(fx.scenario_b_savings_lockup.liquid_account.clone()),
            amount: Some(fx.scenario_b_savings_lockup.withdraw_amount),
            currency: Some(fx.currency.clone()),
            requester_did: Some(did.clone()),
            ..Default::default()
        },
    };
    let premature_res = send_req(&mut engine, &premature_req);
    let balance_unchanged =
        engine.state.accounts[&fx.scenario_b_savings_lockup.liquid_account].balance == 0;

    engine.clock_now = fx.scenario_b_savings_lockup.mature_timestamp;
    let mature_req = OpenBankingRequest {
        context: make_ctx(
            &engine.policy_digest,
            "transfer",
            fx.scenario_b_savings_lockup.mature_timestamp,
            2,
        ),
        ..premature_req
    };
    let mature_res = send_req(&mut engine, &mature_req);
    let liquid_bal = engine.state.accounts[&fx.scenario_b_savings_lockup.liquid_account].balance;

    let passed = matches!(
        premature_res,
        TransitionOutcome::Reject(RejectReason::InvariantViolation(ref msg)) if msg.contains("AssetLocked")
    ) && balance_unchanged
        && mature_res == TransitionOutcome::Commit
        && liquid_bal == fx.scenario_b_savings_lockup.withdraw_amount;

    ScenarioReport {
        id: "S4_SAVINGS_LOCKUP",
        title: "Scenario B: Fixed-Deposit Temporal Lock-Up Enforcement",
        passed,
        detail: format!(
            "premature={premature_res:?}, mature={mature_res:?}, liquid_balance={liquid_bal}"
        ),
    }
}

fn run_scenario_5_loan_risk(
    repo_root: &Path,
    policies: &BTreeMap<String, LoadedWorkerPolicy>,
    fx: &FixtureRoot,
) -> ScenarioReport {
    let transfer_policy = &policies["hete.open_banking.transfer_executor"];
    let mut engine =
        OpenBankingPbeaEngine::from_loaded(transfer_policy, repo_root, fx.base_clock_sec).unwrap();

    let bank_gov = compute_gov_hash(
        &fx.actors.institution.rrn,
        &fx.actors.institution.origin_address,
    );
    let bank_cred = IdentityCredential::new_active(
        bank_gov,
        fx.actors.institution.wallet_uuid.clone(),
        ActorType::Institution,
    );
    let bank_did = bank_cred.service_key.clone();
    engine.state.register_actor(bank_cred).unwrap();

    let user_gov = compute_gov_hash("loan_user_gov", "Seoul, South Korea");
    let user_cred =
        IdentityCredential::new_active(user_gov, "loan_user_uuid".into(), ActorType::User);
    let user_did = user_cred.service_key.clone();
    engine.state.register_actor(user_cred).unwrap();

    engine
        .state
        .register_account(
            &fx.scenario_c_loan_risk.bank_pool_account,
            bank_did.clone(),
            "우리은행 여신풀",
            fx.scenario_c_loan_risk.bank_pool_balance,
            None,
        )
        .unwrap();
    engine
        .state
        .register_account(
            &fx.scenario_c_loan_risk.user_loan_account,
            user_did.clone(),
            "대출 이용 주체",
            0,
            None,
        )
        .unwrap();
    engine
        .state
        .register_account(
            &fx.scenario_c_loan_risk.user_debt_account,
            user_did.clone(),
            "대출 채권(부채)",
            0,
            None,
        )
        .unwrap();

    let loan_req = OpenBankingRequest {
        actor: "kftc-institution-gw".into(),
        asset: fx.scenario_c_loan_risk.bank_pool_account.clone(),
        operation: BankingOperation::DepositTransfer,
        context: make_ctx(&engine.policy_digest, "transfer", fx.base_clock_sec, 1),
        payload: BankingPayload {
            account_num: Some(fx.scenario_c_loan_risk.bank_pool_account.clone()),
            counterparty_account: Some(fx.scenario_c_loan_risk.user_loan_account.clone()),
            amount: Some(fx.scenario_c_loan_risk.loan_amount),
            currency: Some(fx.currency.clone()),
            requester_did: Some(bank_did.clone()),
            ..Default::default()
        },
    };
    let loan_res = send_req(&mut engine, &loan_req);

    // High-risk anomaly signal from pattern detector triggers PBEA Quarantine.
    let flagged_req = OpenBankingRequest {
        actor: "kftc-user-agent".into(),
        asset: fx.scenario_c_loan_risk.user_loan_account.clone(),
        operation: BankingOperation::WithdrawTransfer,
        context: make_ctx(&engine.policy_digest, "transfer", fx.base_clock_sec, 2),
        payload: BankingPayload {
            account_num: Some(fx.scenario_c_loan_risk.user_loan_account.clone()),
            counterparty_account: Some(fx.scenario_c_loan_risk.bank_pool_account.clone()),
            amount: Some(500),
            currency: Some(fx.currency.clone()),
            requester_did: Some(user_did),
            risk_evidence: Some(fx.scenario_c_loan_risk.risk_evidence.clone()),
            ..Default::default()
        },
    };
    let quarantine_res = send_req(&mut engine, &flagged_req);

    // Subsequent clean attempt by quarantined actor remains locked out.
    let followup_req = OpenBankingRequest {
        payload: BankingPayload {
            risk_evidence: None,
            ..flagged_req.payload
        },
        context: make_ctx(&engine.policy_digest, "transfer", fx.base_clock_sec, 3),
        ..flagged_req
    };
    let locked_out_res = send_req(&mut engine, &followup_req);
    let user_status_quarantined = engine
        .state
        .actors
        .values()
        .any(|a| a.status == pbea_open_banking::ActorStatus::Quarantined);

    let passed = loan_res == TransitionOutcome::Commit
        && quarantine_res == TransitionOutcome::Quarantine(QuarantineReason::RiskEvidenceThreshold)
        && matches!(
            locked_out_res,
            TransitionOutcome::Quarantine(QuarantineReason::RepeatedPolicyViolation)
        )
        && user_status_quarantined;

    ScenarioReport {
        id: "S5_LOAN_RISK_QUARANTINE",
        title: "Scenario C: Loan Provisioning & PBEA RiskEvidence Quarantine",
        passed,
        detail: format!(
            "loan={loan_res:?}, quarantine={quarantine_res:?}, followup={locked_out_res:?}"
        ),
    }
}

fn run_scenario_6_cqrs(
    repo_root: &Path,
    policies: &BTreeMap<String, LoadedWorkerPolicy>,
    fx: &FixtureRoot,
) -> ScenarioReport {
    let transfer_policy = &policies["hete.open_banking.transfer_executor"];
    let mut engine =
        OpenBankingPbeaEngine::from_loaded(transfer_policy, repo_root, fx.base_clock_sec).unwrap();

    let inst_gov = compute_gov_hash(
        &fx.actors.institution.rrn,
        &fx.actors.institution.origin_address,
    );
    let inst_cred = IdentityCredential::new_active(
        inst_gov,
        fx.actors.institution.wallet_uuid.clone(),
        ActorType::Institution,
    );
    let inst_did = inst_cred.service_key.clone();
    engine.state.register_actor(inst_cred).unwrap();

    let user_gov = compute_gov_hash(
        &fx.actors.primary_user.rrn,
        &fx.actors.primary_user.origin_address,
    );
    let user_cred = IdentityCredential::new_active(
        user_gov,
        fx.actors.primary_user.wallet_uuid.clone(),
        ActorType::User,
    );
    let user_did = user_cred.service_key.clone();
    engine.state.register_actor(user_cred).unwrap();

    let user_acc = fx.actors.primary_user.account_num.clone().unwrap();
    let inst_acc = "inst-acc-222".to_string();
    engine
        .state
        .register_account(&user_acc, user_did.clone(), "홍길동", 10000, None)
        .unwrap();
    engine
        .state
        .register_account(&inst_acc, inst_did.clone(), "우리은행", 50000, None)
        .unwrap();

    // Buffer 105 bulk transfers under simulated OLAP network delay.
    engine.state.set_queue_delay(true).unwrap();
    for i in 0..fx.cqrs_bulk_test.total_transfers {
        if i % 2 == 0 {
            let req = OpenBankingRequest {
                actor: "kftc-institution-gw".into(),
                asset: user_acc.clone(),
                operation: BankingOperation::WithdrawTransfer,
                context: make_ctx(&engine.policy_digest, "transfer", fx.base_clock_sec, 1),
                payload: BankingPayload {
                    account_num: Some(user_acc.clone()),
                    counterparty_account: Some(inst_acc.clone()),
                    amount: Some(fx.cqrs_bulk_test.even_withdraw_amount),
                    requester_did: Some(inst_did.clone()),
                    ..Default::default()
                },
            };
            assert_eq!(send_req(&mut engine, &req), TransitionOutcome::Commit);
        } else {
            let req = OpenBankingRequest {
                actor: "kftc-institution-gw".into(),
                asset: inst_acc.clone(),
                operation: BankingOperation::DepositTransfer,
                context: make_ctx(&engine.policy_digest, "transfer", fx.base_clock_sec, 1),
                payload: BankingPayload {
                    account_num: Some(inst_acc.clone()),
                    counterparty_account: Some(user_acc.clone()),
                    amount: Some(fx.cqrs_bulk_test.odd_deposit_amount),
                    requester_did: Some(inst_did.clone()),
                    ..Default::default()
                },
            };
            assert_eq!(send_req(&mut engine, &req), TransitionOutcome::Commit);
        }
    }

    let queued_during_delay = engine.state.cqrs_queue.len();
    let flushed = engine.state.set_queue_delay(false).unwrap();
    let user_bal = engine.state.accounts[&user_acc].balance;
    let inst_bal = engine.state.accounts[&inst_acc].balance;

    // Settlement reconciliation via AACO kernel must succeed.
    let recon_req = OpenBankingRequest {
        actor: "kftc-settlement-auditor".into(),
        asset: "daily-settlement".into(),
        operation: BankingOperation::SettlementReconcile,
        context: make_ctx(&engine.policy_digest, "settlement", fx.base_clock_sec, 1),
        payload: BankingPayload {
            settlement_date: Some("2026-06-29".into()),
            expected_total_supply: Some(fx.cqrs_bulk_test.expected_total_supply),
            ..Default::default()
        },
    };
    let recon_ok = send_req(&mut engine, &recon_req);

    // Tamper OLAP balance and verify reconciliation rejects with MismatchedLedgerBalance.
    engine
        .state
        .tamper_olap_balance(&user_did, fx.cqrs_bulk_test.tampered_user_balance);
    let recon_tampered = send_req(&mut engine, &recon_req);

    let passed = queued_during_delay == fx.cqrs_bulk_test.total_transfers
        && flushed == fx.cqrs_bulk_test.total_transfers
        && user_bal == fx.cqrs_bulk_test.expected_user_balance
        && inst_bal == fx.cqrs_bulk_test.expected_inst_balance
        && recon_ok == TransitionOutcome::Commit
        && matches!(
            recon_tampered,
            TransitionOutcome::Reject(RejectReason::InvariantViolation(ref m))
                if m == "MismatchedLedgerBalance"
        );

    ScenarioReport {
        id: "S6_CQRS_RECONCILIATION",
        title: "CQRS OLAP Queue Buffering (105 Tx) & Reconciliation Tamper Detection",
        passed,
        detail: format!(
            "queued={queued_during_delay}, flushed={flushed}, user={user_bal}, inst={inst_bal}, recon_ok={recon_ok:?}, tampered={recon_tampered:?}"
        ),
    }
}

fn run_scenario_7_compartmentalization(
    repo_root: &Path,
    policies: &BTreeMap<String, LoadedWorkerPolicy>,
    fx: &FixtureRoot,
) -> ScenarioReport {
    let query_policy = &policies["hete.open_banking.query_worker"];
    let transfer_policy = &policies["hete.open_banking.transfer_executor"];
    let relay_policy = &policies["hete.open_banking.kftc_gateway_relay"];

    let mut q_engine =
        OpenBankingPbeaEngine::from_loaded(query_policy, repo_root, fx.base_clock_sec).unwrap();
    let mut t_engine =
        OpenBankingPbeaEngine::from_loaded(transfer_policy, repo_root, fx.base_clock_sec).unwrap();
    let mut r_engine =
        OpenBankingPbeaEngine::from_loaded(relay_policy, repo_root, fx.base_clock_sec).unwrap();

    // 1. query_worker rejects withdraw_transfer.
    let q_res = send_req(
        &mut q_engine,
        &OpenBankingRequest {
            actor: "kftc-institution-gw".into(),
            asset: "555-555-555".into(),
            operation: BankingOperation::WithdrawTransfer,
            context: make_ctx(
                &query_policy.policy_digest,
                "transfer",
                fx.base_clock_sec,
                1,
            ),
            payload: BankingPayload {
                account_num: Some("555-555-555".into()),
                counterparty_account: Some("inst-acc-222".into()),
                amount: Some(100),
                ..Default::default()
            },
        },
    );

    // 2. transfer_executor rejects kftc_relay and denies inet via seccomp.
    let t_res = send_req(
        &mut t_engine,
        &OpenBankingRequest {
            actor: "kftc-openapi-facade".into(),
            asset: "kftc-channel".into(),
            operation: BankingOperation::KftcRelay,
            context: make_ctx(
                &transfer_policy.policy_digest,
                "relay",
                fx.base_clock_sec,
                1,
            ),
            payload: BankingPayload {
                kftc_payload: Some("PAYLOAD_mTLS_1.3".into()),
                ..Default::default()
            },
        },
    );
    let transfer_denies_inet = transfer_policy
        .linux_plan
        .seccomp_denied
        .contains(&"socket(AF_INET)");

    // 3. kftc_gateway_relay commits kftc_relay, rejects withdraw_transfer, and enforces Null Lock.
    let r_ok = send_req(
        &mut r_engine,
        &OpenBankingRequest {
            actor: "kftc-openapi-facade".into(),
            asset: "kftc-channel".into(),
            operation: BankingOperation::KftcRelay,
            context: make_ctx(&relay_policy.policy_digest, "relay", fx.base_clock_sec, 1),
            payload: BankingPayload {
                kftc_payload: Some("PAYLOAD_data_mTLS_1.3".into()),
                ..Default::default()
            },
        },
    );
    let r_denied = send_req(
        &mut r_engine,
        &OpenBankingRequest {
            actor: "kftc-institution-gw".into(),
            asset: "555-555-555".into(),
            operation: BankingOperation::WithdrawTransfer,
            context: make_ctx(
                &relay_policy.policy_digest,
                "transfer",
                fx.base_clock_sec,
                2,
            ),
            payload: BankingPayload {
                account_num: Some("555-555-555".into()),
                counterparty_account: Some("inst-acc-222".into()),
                amount: Some(100),
                ..Default::default()
            },
        },
    );
    let relay_null_lock = relay_policy.linux_plan.fs_rules.is_empty()
        && relay_policy.openbsd_unveil.len() == 1
        && relay_policy.openbsd_unveil[0].path == "/"
        && relay_policy.openbsd_unveil[0].permissions.is_empty();

    let passed = q_res == TransitionOutcome::Reject(RejectReason::DisallowedOperation)
        && t_res == TransitionOutcome::Reject(RejectReason::DisallowedOperation)
        && transfer_denies_inet
        && r_ok == TransitionOutcome::Commit
        && r_denied == TransitionOutcome::Reject(RejectReason::DisallowedOperation)
        && relay_null_lock;

    ScenarioReport {
        id: "S7_COMPARTMENTALIZATION",
        title: "Compartmentalized Worker Isolation & Null-Lock Sandbox Plans",
        passed,
        detail: format!(
            "query_blocks_withdraw={q_res:?}, transfer_blocks_relay={t_res:?}, transfer_denies_inet={transfer_denies_inet}, relay_ok={r_ok:?}, relay_blocks_withdraw={r_denied:?}, relay_null_lock={relay_null_lock}"
        ),
    }
}

fn main() -> anyhow::Result<()> {
    let (repo_root, report_out) = parse_args()?;
    let policies = load_open_banking_policies(&repo_root)?;

    let fixture_path =
        repo_root.join("projects/open_banking/resources/fixtures/sample_scenarios.json");
    let fixture_raw = std::fs::read_to_string(&fixture_path)
        .with_context(|| format!("failed to read fixture {}", fixture_path.display()))?;
    let fixture: FixtureRoot = serde_json::from_str(&fixture_raw)?;

    let scenarios = vec![
        run_scenario_1(&repo_root, &policies),
        run_scenario_2(&repo_root, &policies, &fixture),
        run_scenario_3_gcoin(&repo_root, &policies, &fixture),
        run_scenario_4_lockup(&repo_root, &policies, &fixture),
        run_scenario_5_loan_risk(&repo_root, &policies, &fixture),
        run_scenario_6_cqrs(&repo_root, &policies, &fixture),
        run_scenario_7_compartmentalization(&repo_root, &policies, &fixture),
    ];

    let policy_summaries: Vec<PolicySummary> = policies
        .values()
        .map(|p| PolicySummary {
            protocol_id: p.protocol_id.clone(),
            policy_digest: p.policy_digest.clone(),
            openbsd_pledge: p.openbsd_pledge.clone(),
            openbsd_unveil_count: p.policy.process_constraints.unveil_paths.len(),
            linux_backend: p.linux_plan.backend.to_owned(),
            seccomp_denied: p
                .linux_plan
                .seccomp_denied
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        })
        .collect();

    println!("=== PBEA Open Banking Test Application ===");
    for p in &policy_summaries {
        println!(
            "[POLICY] {} | digest={} | pledge=\"{}\" | unveil_paths={} | seccomp_denied={:?}",
            p.protocol_id,
            p.policy_digest,
            p.openbsd_pledge,
            p.openbsd_unveil_count,
            p.seccomp_denied
        );
    }
    println!();
    for s in &scenarios {
        println!(
            "[{}] {} ({}) - {}",
            if s.passed { "PASS" } else { "FAIL" },
            s.id,
            s.title,
            s.detail
        );
    }

    let all_passed = scenarios.iter().all(|s| s.passed);
    let summary = RunSummary {
        all_passed,
        policies: policy_summaries,
        scenarios,
    };

    if let Some(out_path) = report_out {
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let body = serde_json::to_string_pretty(&json!(summary))?;
        std::fs::write(&out_path, body)?;
        println!("\nWrote JSON report to {}", out_path.display());
    }

    anyhow::ensure!(all_passed, "one or more PBEA Open Banking scenarios failed");
    Ok(())
}
