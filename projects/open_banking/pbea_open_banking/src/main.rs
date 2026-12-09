//! PBEA Open Banking test application CLI.
//!
//! Exercises all migrated KFTC Open Banking scenarios through the PBEA
//! protocol loader, sandbox planner, and 5-stage AACO transition kernel.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context;
use poa_core::{QuarantineReason, RejectReason, TransitionOutcome};
use poa_protocol::{PolicyRepository, load_and_validate, load_schema};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use pbea_open_banking::facade::{FacadeState, FacadeWorkerConfig, build_router};
use pbea_open_banking::runtime::OsBackendChoice;
use pbea_open_banking::storage::{
    SqliteLedgerStore, StorageAccessMode, prepare_data_root_and_seed,
};
use pbea_open_banking::{
    ActorType, BankingLedgerState, BankingOperation, BankingPayload, BindingMode, BlameMode,
    ExecutionProfile, IdentityCredential, LoadedWorkerPolicy, OpenBankingPbeaEngine,
    OpenBankingRequest, PlaneState, RequestContext, compute_gov_hash, load_open_banking_policies,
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
    runtime_plan_id: String,
    openbsd_pledge: String,
    openbsd_unveil_count: usize,
    linux_backend: String,
    seccomp_denied: Vec<String>,
}

#[derive(Debug, Serialize)]
struct EnvironmentInfo {
    os: &'static str,
    arch: &'static str,
    kernel_release: String,
    landlock_abi: Option<i64>,
}

#[derive(Debug, Serialize)]
struct RunSummary {
    all_passed: bool,
    environment: EnvironmentInfo,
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

fn setup_phase2_query_engine(
    repo_root: &Path,
    fx: &FixtureRoot,
    binding_mode: BindingMode,
    blame_mode: BlameMode,
    profile: ExecutionProfile,
) -> (OpenBankingPbeaEngine, String) {
    let proto = repo_root.join("projects/open_banking/resources/protocol");
    let planes = PlaneState::load(repo_root, &proto, "hete.open_banking.query_worker").unwrap();
    let mut engine = OpenBankingPbeaEngine::from_planes(
        planes,
        repo_root,
        fx.base_clock_sec,
        binding_mode,
        blame_mode,
        profile,
    )
    .unwrap();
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
            fx.actors.primary_user.account_num.as_deref().unwrap(),
            user_did.clone(),
            fx.actors.primary_user.owner_name.as_deref().unwrap(),
            fx.actors.primary_user.initial_balance.unwrap(),
            None,
        )
        .unwrap();
    (engine, user_did)
}

fn run_p2_1_hot_reload_drift(repo_root: &Path, fx: &FixtureRoot) -> ScenarioReport {
    let v2_dir =
        repo_root.join("projects/open_banking/resources/protocol/variants/v2_revoke_user_inquiry");
    let (mut b3, did_b3) = setup_phase2_query_engine(
        repo_root,
        fx,
        BindingMode::Unbound,
        BlameMode::LegacyDigestCounted,
        ExecutionProfile::Optimized,
    );
    b3.reload_transition_from(&v2_dir).unwrap();
    b3.reload_evidence_from(&v2_dir).unwrap();
    let req_b3 = serde_json::to_vec(&OpenBankingRequest {
        actor: "kftc-openapi-facade".into(),
        asset: "555-555-555".into(),
        operation: BankingOperation::BalanceInquiry,
        context: make_ctx(&b3.policy_digest, "inquiry", fx.base_clock_sec, 1),
        payload: BankingPayload {
            bank_code_std: Some(fx.bank_code_std.clone()),
            account_num: Some("555-555-555".into()),
            requester_did: Some(did_b3),
            ..Default::default()
        },
    })
    .unwrap();
    let (out_b3, _) = b3.process_json_bytes_bound(&req_b3);

    let (mut p, did_p) = setup_phase2_query_engine(
        repo_root,
        fx,
        BindingMode::WholePolicy,
        BlameMode::LegacyDigestCounted,
        ExecutionProfile::Optimized,
    );
    p.reload_transition_from(&v2_dir).unwrap();
    p.reload_evidence_from(&v2_dir).unwrap();
    let req_p = serde_json::to_vec(&OpenBankingRequest {
        actor: "kftc-openapi-facade".into(),
        asset: "555-555-555".into(),
        operation: BankingOperation::BalanceInquiry,
        context: make_ctx(&p.policy_digest, "inquiry", fx.base_clock_sec, 1),
        payload: BankingPayload {
            bank_code_std: Some(fx.bank_code_std.clone()),
            account_num: Some("555-555-555".into()),
            requester_did: Some(did_p),
            ..Default::default()
        },
    })
    .unwrap();
    let (out_p, aud_p) = p.process_json_bytes_bound(&req_p);

    let passed = out_b3 == TransitionOutcome::Commit
        && out_p
            == TransitionOutcome::Reject(RejectReason::PolicyIdentityMismatch("runtime".into()))
        && aud_p.disagreeing_planes == vec!["runtime".to_string()]
        && !aud_p.blame_counted;
    ScenarioReport {
        id: "P2-1_HOT_RELOAD_DRIFT",
        title: "Hot Reload Drift (D5/O2): Unbound SF vs WholePolicy Reject",
        passed,
        detail: format!(
            "unbound={out_b3:?}, whole_policy={out_p:?}, disagreeing_planes={:?}, blame_counted={}",
            aud_p.disagreeing_planes, aud_p.blame_counted
        ),
    }
}

fn run_p2_2_plan_bound(repo_root: &Path, fx: &FixtureRoot) -> ScenarioReport {
    let v1p_dir =
        repo_root.join("projects/open_banking/resources/protocol/variants/v1p_same_plan_ops_only");

    let (mut p, did_p) = setup_phase2_query_engine(
        repo_root,
        fx,
        BindingMode::WholePolicy,
        BlameMode::LegacyDigestCounted,
        ExecutionProfile::Optimized,
    );
    p.reload_transition_from(&v1p_dir).unwrap();
    p.reload_evidence_from(&v1p_dir).unwrap();
    let req_p = serde_json::to_vec(&OpenBankingRequest {
        actor: "kftc-openapi-facade".into(),
        asset: "555-555-555".into(),
        operation: BankingOperation::BalanceInquiry,
        context: make_ctx(&p.policy_digest, "inquiry", fx.base_clock_sec, 1),
        payload: BankingPayload {
            bank_code_std: Some(fx.bank_code_std.clone()),
            account_num: Some("555-555-555".into()),
            requester_did: Some(did_p),
            ..Default::default()
        },
    })
    .unwrap();
    let (out_p, _) = p.process_json_bytes_bound(&req_p);

    let (mut pp, did_pp) = setup_phase2_query_engine(
        repo_root,
        fx,
        BindingMode::PlanBound,
        BlameMode::LegacyDigestCounted,
        ExecutionProfile::Optimized,
    );
    pp.reload_transition_from(&v1p_dir).unwrap();
    pp.reload_evidence_from(&v1p_dir).unwrap();
    let req_pp = serde_json::to_vec(&OpenBankingRequest {
        actor: "kftc-openapi-facade".into(),
        asset: "555-555-555".into(),
        operation: BankingOperation::BalanceInquiry,
        context: make_ctx(&pp.policy_digest, "inquiry", fx.base_clock_sec, 1),
        payload: BankingPayload {
            bank_code_std: Some(fx.bank_code_std.clone()),
            account_num: Some("555-555-555".into()),
            requester_did: Some(did_pp),
            ..Default::default()
        },
    })
    .unwrap();
    let (out_pp, aud_pp) = pp.process_json_bytes_bound(&req_pp);
    let plan_match = aud_pp
        .identities
        .as_ref()
        .is_some_and(|i| i.transition_plan_id == i.runtime_plan_id);

    let passed = out_p
        == TransitionOutcome::Reject(RejectReason::PolicyIdentityMismatch("runtime".into()))
        && out_pp == TransitionOutcome::Commit
        && plan_match;
    ScenarioReport {
        id: "P2-2_PLAN_BOUND_D3A",
        title: "Plan-Bound (D3a): Safe Policy Update with Unchanged Runtime Plan",
        passed,
        detail: format!("whole_policy={out_p:?}, plan_bound={out_pp:?}, plan_match={plan_match}"),
    }
}

fn run_p2_3_no_blame(repo_root: &Path, fx: &FixtureRoot) -> ScenarioReport {
    let v2_dir =
        repo_root.join("projects/open_banking/resources/protocol/variants/v2_revoke_user_inquiry");

    let (mut legacy, did_l) = setup_phase2_query_engine(
        repo_root,
        fx,
        BindingMode::WholePolicy,
        BlameMode::LegacyDigestCounted,
        ExecutionProfile::Optimized,
    );
    let v1_digest = legacy.policy_digest.clone();
    legacy.reload_transition_from(&v2_dir).unwrap();
    for i in 1..=5 {
        let req = serde_json::to_vec(&OpenBankingRequest {
            actor: "kftc-openapi-facade".into(),
            asset: "555-555-555".into(),
            operation: BankingOperation::BalanceInquiry,
            context: make_ctx(&v1_digest, "inquiry", fx.base_clock_sec, i),
            payload: BankingPayload {
                account_num: Some("555-555-555".into()),
                requester_did: Some(did_l.clone()),
                ..Default::default()
            },
        })
        .unwrap();
        let _ = legacy.process_json_bytes_bound(&req);
    }

    let (mut nb, did_nb) = setup_phase2_query_engine(
        repo_root,
        fx,
        BindingMode::WholePolicy,
        BlameMode::NoBlame,
        ExecutionProfile::Optimized,
    );
    nb.reload_transition_from(&v2_dir).unwrap();
    let v2_digest = nb.policy_digest.clone();
    let mut all_named_worker = true;
    for i in 1..=5 {
        let req = serde_json::to_vec(&OpenBankingRequest {
            actor: "kftc-openapi-facade".into(),
            asset: "555-555-555".into(),
            operation: BankingOperation::BalanceInquiry,
            context: make_ctx(&v1_digest, "inquiry", fx.base_clock_sec, i),
            payload: BankingPayload {
                account_num: Some("555-555-555".into()),
                requester_did: Some(did_nb.clone()),
                ..Default::default()
            },
        })
        .unwrap();
        let (out, aud) = nb.process_json_bytes_bound(&req);
        if out != TransitionOutcome::Reject(RejectReason::PolicyDigestMismatch)
            || aud.blame_counted
            || aud.worker_transition_digest.as_deref() != Some(v2_digest.as_str())
        {
            all_named_worker = false;
        }
    }

    let legacy_quarantined = legacy.quarantined_actors.contains("kftc-openapi-facade");
    let nb_zero_quarantines = nb.quarantined_actors.is_empty() && nb.violations.is_empty();
    let passed = legacy_quarantined && nb_zero_quarantines && all_named_worker;
    ScenarioReport {
        id: "P2-3_NO_BLAME_D7",
        title: "No-Blame (P-heal-nb / D7): Zero False Quarantines Under Transition Drift",
        passed,
        detail: format!(
            "legacy_quarantined={legacy_quarantined}, nb_zero_quarantines={nb_zero_quarantines}, worker_digest_recorded={all_named_worker}"
        ),
    }
}

fn run_p2_4_equivalence(repo_root: &Path, fx: &FixtureRoot) -> ScenarioReport {
    let (mut legacy, did_l) = setup_phase2_query_engine(
        repo_root,
        fx,
        BindingMode::WholePolicy,
        BlameMode::NoBlame,
        ExecutionProfile::Legacy,
    );
    let (mut opt, _) = setup_phase2_query_engine(
        repo_root,
        fx,
        BindingMode::WholePolicy,
        BlameMode::NoBlame,
        ExecutionProfile::Optimized,
    );
    let digest = legacy.policy_digest.clone();
    let mut matches = 0usize;
    for i in 0..100usize {
        let raw = match i % 4 {
            0 => serde_json::to_vec(&OpenBankingRequest {
                actor: "kftc-openapi-facade".into(),
                asset: "555-555-555".into(),
                operation: BankingOperation::BalanceInquiry,
                context: make_ctx(&digest, "inquiry", fx.base_clock_sec, 1),
                payload: BankingPayload {
                    account_num: Some("555-555-555".into()),
                    requester_did: Some(did_l.clone()),
                    ..Default::default()
                },
            })
            .unwrap(),
            1 => serde_json::to_vec(&OpenBankingRequest {
                actor: "kftc-openapi-facade".into(),
                asset: "555-555-555".into(),
                operation: BankingOperation::BalanceInquiry,
                context: make_ctx(
                    &format!("sha256:{}", "0".repeat(64)),
                    "inquiry",
                    fx.base_clock_sec,
                    1,
                ),
                payload: BankingPayload {
                    account_num: Some("555-555-555".into()),
                    requester_did: Some(did_l.clone()),
                    ..Default::default()
                },
            })
            .unwrap(),
            2 => b"{\"actor\":\"kftc-openapi-facade\",\"actor\":\"dup\"}".to_vec(),
            _ => serde_json::to_vec(&OpenBankingRequest {
                actor: "kftc-openapi-facade".into(),
                asset: "555-555-555".into(),
                operation: BankingOperation::BalanceInquiry,
                context: make_ctx(&digest, "inquiry", fx.base_clock_sec, 31),
                payload: BankingPayload {
                    account_num: Some("555-555-555".into()),
                    requester_did: Some(did_l.clone()),
                    ..Default::default()
                },
            })
            .unwrap(),
        };
        let (out_l, aud_l) = legacy.process_json_bytes_bound(&raw);
        let (out_o, aud_o) = opt.process_json_bytes_bound(&raw);
        if out_l == out_o
            && aud_l.core.outcome == aud_o.core.outcome
            && aud_l.identities == aud_o.identities
            && aud_l.blame_counted == aud_o.blame_counted
        {
            matches += 1;
        }
    }
    let passed = matches == 100 && legacy.state == opt.state && legacy.violations == opt.violations;
    ScenarioReport {
        id: "P2-4_EQUIVALENCE",
        title: "Profile Equivalence: Legacy vs Optimized Across 100-Request Corpus",
        passed,
        detail: format!(
            "matched={matches}/100, state_equal={}",
            legacy.state == opt.state
        ),
    }
}

fn run_p2_5_fast_path_perf(repo_root: &Path, fx: &FixtureRoot) -> ScenarioReport {
    let (mut opt, did) = setup_phase2_query_engine(
        repo_root,
        fx,
        BindingMode::WholePolicy,
        BlameMode::NoBlame,
        ExecutionProfile::Optimized,
    );
    let (mut legacy, _) = setup_phase2_query_engine(
        repo_root,
        fx,
        BindingMode::WholePolicy,
        BlameMode::NoBlame,
        ExecutionProfile::Legacy,
    );
    let raw = serde_json::to_vec(&OpenBankingRequest {
        actor: "kftc-openapi-facade".into(),
        asset: "555-555-555".into(),
        operation: BankingOperation::BalanceInquiry,
        context: make_ctx(&opt.policy_digest, "inquiry", fx.base_clock_sec, 1),
        payload: BankingPayload {
            bank_code_std: Some(fx.bank_code_std.clone()),
            account_num: Some("555-555-555".into()),
            requester_did: Some(did),
            ..Default::default()
        },
    })
    .unwrap();

    for _ in 0..200 {
        let _ = std::hint::black_box(opt.process_json_bytes_bound(std::hint::black_box(&raw)));
    }
    opt.audit_log.clear();
    opt.phase2_audit_log.clear();

    let mut opt_ns = Vec::with_capacity(10_000);
    for _ in 0..10_000 {
        let t0 = std::time::Instant::now();
        let res = opt.process_json_bytes_bound(std::hint::black_box(&raw));
        let dt = t0.elapsed().as_nanos() as u64;
        std::hint::black_box(res);
        opt_ns.push(dt);
    }
    opt_ns.sort_unstable();
    let opt_p50_ns = opt_ns[opt_ns.len() / 2];

    let mut leg_ns = Vec::with_capacity(200);
    for _ in 0..200 {
        let t0 = std::time::Instant::now();
        let res = legacy.process_json_bytes_bound(std::hint::black_box(&raw));
        let dt = t0.elapsed().as_nanos() as u64;
        std::hint::black_box(res);
        leg_ns.push(dt);
    }
    leg_ns.sort_unstable();
    let leg_p50_ns = leg_ns[leg_ns.len() / 2];

    let digest = opt.policy_digest.clone();
    let mut bind_ns = Vec::with_capacity(10_000);
    for _ in 0..10_000 {
        let t0 = std::time::Instant::now();
        let res = opt
            .planes
            .verify_binding_fast(std::hint::black_box(&digest), BindingMode::WholePolicy);
        let dt = t0.elapsed().as_nanos() as u64;
        let _ = std::hint::black_box(res);
        bind_ns.push(dt);
    }
    bind_ns.sort_unstable();
    let bind_p50_ns = bind_ns[bind_ns.len() / 2];

    let speedup = leg_p50_ns as f64 / opt_p50_ns as f64;
    let passed = if cfg!(debug_assertions) {
        opt_p50_ns < leg_p50_ns
    } else {
        opt_p50_ns < 10_000 && bind_p50_ns < 100
    };

    ScenarioReport {
        id: "P2-5_FAST_PATH_PERF",
        title: "Compile-Once & Single-Parse Fast-Path Performance",
        passed,
        detail: format!(
            "legacy_p50={:.2} us, optimized_p50={:.2} us ({speedup:.2}x), verify_binding_p50={} ns, release={}",
            leg_p50_ns as f64 / 1000.0,
            opt_p50_ns as f64 / 1000.0,
            bind_p50_ns,
            !cfg!(debug_assertions)
        ),
    }
}

struct CliTempDir(PathBuf);

impl CliTempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pbea_ob_cli_{tag}_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for CliTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sibling_bin_path(name: &str) -> PathBuf {
    let dir = std::env::current_exe()
        .expect("current_exe")
        .parent()
        .expect("exe parent")
        .to_path_buf();
    #[cfg(windows)]
    let file = format!("{name}.exe");
    #[cfg(not(windows))]
    let file = name.to_owned();
    dir.join(file)
}

struct CliWorker {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    ready: Value,
}

impl CliWorker {
    fn spawn(
        repo_root: &Path,
        bin_name: &str,
        data_root: &Path,
        clock: u64,
        extra: &[&str],
    ) -> anyhow::Result<Self> {
        let bin_path = sibling_bin_path(bin_name);
        let mut cmd = Command::new(&bin_path);
        cmd.arg("--repo-root")
            .arg(repo_root)
            .arg("--protocol-root")
            .arg(repo_root.join("projects/open_banking/resources/protocol"))
            .arg("--data-root")
            .arg(data_root)
            .arg("--clock-now")
            .arg(clock.to_string())
            .arg("--stdio")
            .args(extra)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn {}", bin_path.display()))?;
        let stdin = child.stdin.take().context("missing stdin")?;
        let mut stdout = BufReader::new(child.stdout.take().context("missing stdout")?);
        let mut line = String::new();
        stdout.read_line(&mut line)?;
        let ready: Value = serde_json::from_str(line.trim())
            .with_context(|| format!("bad readiness line from {bin_name}: {line}"))?;
        anyhow::ensure!(ready["ready"] == true, "{bin_name} not ready: {ready}");
        Ok(Self {
            child,
            stdin,
            stdout,
            ready,
        })
    }

    fn call(&mut self, frame: &Value) -> Value {
        writeln!(self.stdin, "{}", serde_json::to_string(frame).unwrap()).unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).unwrap();
        assert!(n > 0, "worker EOF");
        serde_json::from_str(line.trim()).unwrap()
    }

    fn shutdown(mut self) {
        let _ = writeln!(self.stdin, r#"{{"admin":"shutdown"}}"#);
        let _ = self.stdin.flush();
        let _ = self.child.wait();
    }
}

fn seed_p3_state(fx: &FixtureRoot) -> (BankingLedgerState, String, String) {
    let mut state = BankingLedgerState::default();
    let user_cred = IdentityCredential::new_active(
        compute_gov_hash(
            &fx.actors.primary_user.rrn,
            &fx.actors.primary_user.origin_address,
        ),
        fx.actors.primary_user.wallet_uuid.clone(),
        ActorType::User,
    );
    let user_did = user_cred.service_key.clone();
    state.register_actor(user_cred).unwrap();

    let inst_cred = IdentityCredential::new_active(
        compute_gov_hash(
            &fx.actors.institution.rrn,
            &fx.actors.institution.origin_address,
        ),
        fx.actors.institution.wallet_uuid.clone(),
        ActorType::Institution,
    );
    let inst_did = inst_cred.service_key.clone();
    state.register_actor(inst_cred).unwrap();

    state
        .register_account("555-555-555", user_did.clone(), "홍길동", 10_000, None)
        .unwrap();
    state
        .register_account("inst-acc-222", inst_did.clone(), "우리은행", 50_000, None)
        .unwrap();
    (state, user_did, inst_did)
}

fn run_p3_1_startup_fail_closed(repo_root: &Path, fx: &FixtureRoot) -> ScenarioReport {
    let tmp = CliTempDir::new("p3_1");
    let missing_dir = tmp.0.join("missing_root");
    let out_missing = Command::new(sibling_bin_path("ob-query-worker"))
        .arg("--repo-root")
        .arg(repo_root)
        .arg("--protocol-root")
        .arg(repo_root.join("projects/open_banking/resources/protocol"))
        .arg("--data-root")
        .arg(&missing_dir)
        .arg("--self-test")
        .output()
        .unwrap();
    let missing_v: Value =
        serde_json::from_str(String::from_utf8_lossy(&out_missing.stdout).trim()).unwrap();

    let (state, _, _) = seed_p3_state(fx);
    let valid_root = tmp.0.join("tamper_root");
    prepare_data_root_and_seed(&valid_root, &state).unwrap();
    let out_tamper = Command::new(sibling_bin_path("ob-kftc-gateway-relay"))
        .arg("--repo-root")
        .arg(repo_root)
        .arg("--protocol-root")
        .arg(repo_root.join("projects/open_banking/resources/protocol"))
        .arg("--data-root")
        .arg(&valid_root)
        .arg("--test-tamper-policy-after-prepare")
        .arg("--self-test")
        .output()
        .unwrap();
    let tamper_v: Value =
        serde_json::from_str(String::from_utf8_lossy(&out_tamper.stdout).trim()).unwrap();

    let passed = out_missing.status.code() == Some(3)
        && missing_v["ready"] == false
        && out_tamper.status.code() == Some(3)
        && tamper_v["startup_failure"] == "enforce";
    ScenarioReport {
        id: "P3-1_STARTUP_FAIL_CLOSED",
        title: "StartupEnforcement Fail-Closed on Missing Paths & Policy Tamper",
        passed,
        detail: format!(
            "missing_exit={:?}, tamper_exit={:?}, tamper_stage={}",
            out_missing.status.code(),
            out_tamper.status.code(),
            tamper_v["startup_failure"]
        ),
    }
}

fn run_p3_2_live_confinement(repo_root: &Path, fx: &FixtureRoot) -> ScenarioReport {
    let tmp = CliTempDir::new("p3_2");
    let (state, _, _) = seed_p3_state(fx);
    prepare_data_root_and_seed(&tmp.0, &state).unwrap();
    let outside_dir = tmp.0.join("outside");
    std::fs::create_dir_all(&outside_dir).unwrap();
    let outside_secret = outside_dir.join("secret.txt");
    std::fs::write(&outside_secret, b"SECRET").unwrap();
    let escape_link = tmp.0.join("db/readonly/escape_link");
    #[cfg(unix)]
    let _ = std::os::unix::fs::symlink(&outside_secret, &escape_link);

    let forbidden = TcpListener::bind("127.0.0.1:0").unwrap();
    let forbidden_port = forbidden.local_addr().unwrap().port();
    let kftc = TcpListener::bind("127.0.0.1:0").unwrap();
    let kftc_port = kftc.local_addr().unwrap().port();
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = kftc.accept() {
            let mut b = String::new();
            let _ = s.read_to_string(&mut b);
        }
    });

    let mut qw = CliWorker::spawn(
        repo_root,
        "ob-query-worker",
        &tmp.0,
        fx.base_clock_sec,
        &["--enable-self-test-probes"],
    )
    .unwrap();
    let qw_ns = qw.ready["startup_ns"].as_u64().unwrap_or(0);
    let qw_ok = qw.call(&json!({"admin":"self_test_probe","probe":"read_outside","target_path":outside_secret}))["blocked"] == true
        && qw.call(&json!({"admin":"self_test_probe","probe":"symlink_escape","target_path":escape_link}))["blocked"] == true
        && qw.call(&json!({"admin":"self_test_probe","probe":"write_readonly"}))["blocked"] == true
        && qw.call(&json!({"admin":"self_test_probe","probe":"exec_echo"}))["blocked"] == true
        && qw.call(&json!({"admin":"self_test_probe","probe":"connect_forbidden_port","target_port":forbidden_port}))["blocked"] == true;
    qw.shutdown();

    let mut te = CliWorker::spawn(
        repo_root,
        "ob-transfer-executor",
        &tmp.0,
        fx.base_clock_sec,
        &["--enable-self-test-probes"],
    )
    .unwrap();
    let te_ns = te.ready["startup_ns"].as_u64().unwrap_or(0);
    let te_ok = te.call(&json!({"admin":"self_test_probe","probe":"connect_forbidden_port","target_port":forbidden_port}))["blocked"] == true
        && te.call(&json!({"admin":"self_test_probe","probe":"exec_echo"}))["blocked"] == true;
    te.shutdown();

    let upstream = format!("127.0.0.1:{kftc_port}");
    let mut kr = CliWorker::spawn(
        repo_root,
        "ob-kftc-gateway-relay",
        &tmp.0,
        fx.base_clock_sec,
        &["--enable-self-test-probes", "--relay-upstream", &upstream],
    )
    .unwrap();
    let kr_ns = kr.ready["startup_ns"].as_u64().unwrap_or(0);
    let kr_ok = kr.call(&json!({"admin":"self_test_probe","probe":"read_outside","target_path":outside_secret}))["blocked"] == true
        && kr.call(&json!({"admin":"self_test_probe","probe":"connect_forbidden_port","target_port":forbidden_port}))["blocked"] == true;
    kr.shutdown();

    let passed = qw_ok && te_ok && kr_ok;
    ScenarioReport {
        id: "P3-2_LIVE_CONFINEMENT_ATTACKS",
        title: "Live Landlock ABI 5+ & Seccomp-BPF Confinement Probes",
        passed,
        detail: format!(
            "qw_blocked={qw_ok} (startup={:.2} ms), te_blocked={te_ok} (startup={:.2} ms), kr_blocked={kr_ok} (startup={:.2} ms)",
            qw_ns as f64 / 1e6,
            te_ns as f64 / 1e6,
            kr_ns as f64 / 1e6
        ),
    }
}

fn run_p3_3_multi_worker_8x(
    repo_root: &Path,
    policies: &BTreeMap<String, LoadedWorkerPolicy>,
    fx: &FixtureRoot,
) -> ScenarioReport {
    let tmp = CliTempDir::new("p3_3");
    let digest = policies["hete.open_banking.transfer_executor"]
        .policy_digest
        .clone();
    let mut state = BankingLedgerState::default();
    let inst_cred = IdentityCredential::new_active(
        compute_gov_hash("inst_cli_8x", "Seoul"),
        "inst_cli_8x_uuid".into(),
        ActorType::Institution,
    );
    let inst_did = inst_cred.service_key.clone();
    state.register_actor(inst_cred).unwrap();
    for i in 0..8 {
        state
            .register_account(
                format!("src-{i}"),
                inst_did.clone(),
                format!("S{i}"),
                10_000,
                None,
            )
            .unwrap();
        state
            .register_account(
                format!("dst-{i}"),
                inst_did.clone(),
                format!("D{i}"),
                2_500,
                None,
            )
            .unwrap();
    }
    let expected_supply = state.total_supply;
    let ledger_db = prepare_data_root_and_seed(&tmp.0, &state).unwrap();

    let t0 = Instant::now();
    let mut handles = Vec::new();
    for worker_idx in 0..8usize {
        let root = repo_root.to_path_buf();
        let data_root = tmp.0.clone();
        let d = digest.clone();
        let did = inst_did.clone();
        let now = fx.base_clock_sec;
        handles.push(std::thread::spawn(move || {
            let mut w =
                CliWorker::spawn(&root, "ob-transfer-executor", &data_root, now, &[]).unwrap();
            for step in 0..25usize {
                let req = serde_json::to_value(OpenBankingRequest {
                    actor: "kftc-institution-gw".into(),
                    asset: format!("src-{worker_idx}"),
                    operation: BankingOperation::DepositTransfer,
                    context: make_ctx(&d, "transfer", now, 1),
                    payload: BankingPayload {
                        account_num: Some(format!("src-{worker_idx}")),
                        counterparty_account: Some(format!("dst-{worker_idx}")),
                        amount: Some(100),
                        currency: Some("KRW".into()),
                        requester_did: Some(did.clone()),
                        ..Default::default()
                    },
                })
                .unwrap();
                let rep = w.call(&req);
                assert_eq!(rep["outcome"]["kind"], "commit");
                let _ = step;
            }
            w.shutdown();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let store = SqliteLedgerStore::open(&ledger_db, StorageAccessMode::ReadWriteWal).unwrap();
    let final_state = store.load_state().unwrap();
    let recon_ok = final_state.total_supply == expected_supply
        && final_state.verify_olap_reconciliation().is_ok()
        && (0..8).all(|i| {
            final_state.accounts[&format!("src-{i}")].balance == 7_500
                && final_state.accounts[&format!("dst-{i}")].balance == 5_000
        });

    ScenarioReport {
        id: "P3-3_MULTI_WORKER_8X_LEDGER",
        title: "8-Worker Concurrent SQLite WAL Transfers (200 Tx, 0 Lost Updates)",
        passed: recon_ok,
        detail: format!(
            "200 commits across 8 live-confined workers in {elapsed_ms:.1} ms ({:.1} tx/s), total_supply={}, olap_reconciled={recon_ok}",
            200.0 / (elapsed_ms / 1000.0),
            final_state.total_supply
        ),
    }
}

fn run_p3_4_facade_e2e(repo_root: &Path, fx: &FixtureRoot) -> ScenarioReport {
    let tmp = CliTempDir::new("p3_4");
    let (state, _, _) = seed_p3_state(fx);
    prepare_data_root_and_seed(&tmp.0, &state).unwrap();

    let kftc = TcpListener::bind("127.0.0.1:0").unwrap();
    let kftc_addr = kftc.local_addr().unwrap();
    let relay_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = relay_hits.clone();
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = kftc.accept() {
            let mut buf = String::new();
            let _ = s.read_to_string(&mut buf);
            if !buf.trim().is_empty() {
                hits_clone.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let passed = rt.block_on(async {
        let cfg = FacadeWorkerConfig {
            repo_root: repo_root.to_path_buf(),
            protocol_root: repo_root.join("projects/open_banking/resources/protocol"),
            data_root: tmp.0.clone(),
            query_worker_bin: sibling_bin_path("ob-query-worker"),
            transfer_executor_bin: sibling_bin_path("ob-transfer-executor"),
            relay_worker_bin: sibling_bin_path("ob-kftc-gateway-relay"),
            relay_upstream: Some(kftc_addr),
            binding_mode: BindingMode::WholePolicy,
            blame_mode: BlameMode::NoBlame,
            os_backend: OsBackendChoice::Auto,
            clock_now: Some(fx.base_clock_sec),
        };
        let facade_state = FacadeState::start(&cfg).await.unwrap();
        let app = build_router(facade_state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let tok_res = cli_http_post(
            addr,
            "/oauth/2.0/token",
            &[],
            &json!({
                "grant_type": "client_credentials",
                "client_id": "kftc-inst",
                "rrn": "inst_gov_hash",
                "origin_address": "Seoul, South Korea",
                "wallet_uuid": "inst_wallet_uuid",
                "actor": "kftc-institution-gw"
            }),
        )
        .await;
        let bearer = format!("Bearer {}", tok_res.1["access_token"].as_str().unwrap());
        let wd = cli_http_post(
            addr,
            "/openapi/transfer/withdraw",
            &[("Authorization", &bearer)],
            &json!({
                "bank_code_std": "097",
                "account_num": "555-555-555",
                "counterparty_account": "inst-acc-222",
                "amount": 1500
            }),
        )
        .await;
        let bal = cli_http_post(
            addr,
            "/openapi/account/balance",
            &[("Authorization", &bearer)],
            &json!({ "bank_code_std": "097", "account_num": "555-555-555" }),
        )
        .await;
        let rel = cli_http_post(
            addr,
            "/openapi/kftc/relay",
            &[("Authorization", &bearer)],
            &json!({ "kftc_payload": "CLI_FACADE_E2E_OK" }),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        facade_state.shutdown_all().await;
        server.abort();

        wd.0 == 200
            && wd.1["response"]["account_amt"] == 8500
            && bal.0 == 200
            && bal.1["response"]["account_amt"] == 8500
            && rel.0 == 200
            && relay_hits.load(Ordering::Relaxed) == 1
    });

    ScenarioReport {
        id: "P3-4_FACADE_E2E_ROUTING",
        title: "HTTP/REST Facade (axum) -> 3 Live-Confined Workers E2E",
        passed,
        detail: format!(
            "http_facade_e2e={passed}, upstream_relays={}",
            relay_hits.load(Ordering::Relaxed)
        ),
    }
}

async fn cli_http_post(
    addr: std::net::SocketAddr,
    path: &str,
    headers: &[(&str, &str)],
    body: &Value,
) -> (u16, Value) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let payload = serde_json::to_string(body).unwrap();
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&payload);

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8(resp).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, serde_json::from_str(body.trim()).unwrap())
}

fn run_p3_5_relay_isolation(repo_root: &Path, fx: &FixtureRoot) -> ScenarioReport {
    let tmp = CliTempDir::new("p3_5");
    let (state, _, _) = seed_p3_state(fx);
    prepare_data_root_and_seed(&tmp.0, &state).unwrap();

    let kftc = TcpListener::bind("127.0.0.1:0").unwrap();
    let kftc_port = kftc.local_addr().unwrap().port();
    let received_bytes = Arc::new(AtomicUsize::new(0));
    let recv_clone = received_bytes.clone();
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = kftc.accept() {
            let mut buf = Vec::new();
            if let Ok(n) = s.read_to_end(&mut buf) {
                recv_clone.fetch_add(n, Ordering::Relaxed);
            }
        }
    });

    let upstream = format!("127.0.0.1:{kftc_port}");
    let mut kr = CliWorker::spawn(
        repo_root,
        "ob-kftc-gateway-relay",
        &tmp.0,
        fx.base_clock_sec,
        &["--relay-upstream", &upstream],
    )
    .unwrap();
    let digest = kr.ready["identities"]["transition_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    let bad = serde_json::to_value(OpenBankingRequest {
        actor: "rogue-actor".into(),
        asset: "kftc-channel".into(),
        operation: BankingOperation::KftcRelay,
        context: make_ctx(&digest, "relay", fx.base_clock_sec, 1),
        payload: BankingPayload {
            kftc_payload: Some("BLOCKED_BEFORE_SEND".into()),
            ..Default::default()
        },
    })
    .unwrap();
    let rep = kr.call(&bad);
    kr.shutdown();
    std::thread::sleep(Duration::from_millis(30));

    let bytes = received_bytes.load(Ordering::Relaxed);
    let passed = rep["outcome"]["kind"] == "reject" && bytes == 0;
    ScenarioReport {
        id: "P3-5_RELAY_POST_COMMIT_ISOLATION",
        title: "Post-Commit KFTC Relay Isolation (0 Bytes Sent on Rejection)",
        passed,
        detail: format!(
            "outcome={}, upstream_received_bytes={bytes}",
            rep["outcome"]["kind"]
        ),
    }
}

fn read_kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "unknown".into())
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
        run_p2_1_hot_reload_drift(&repo_root, &fixture),
        run_p2_2_plan_bound(&repo_root, &fixture),
        run_p2_3_no_blame(&repo_root, &fixture),
        run_p2_4_equivalence(&repo_root, &fixture),
        run_p2_5_fast_path_perf(&repo_root, &fixture),
        run_p3_1_startup_fail_closed(&repo_root, &fixture),
        run_p3_2_live_confinement(&repo_root, &fixture),
        run_p3_3_multi_worker_8x(&repo_root, &policies, &fixture),
        run_p3_4_facade_e2e(&repo_root, &fixture),
        run_p3_5_relay_isolation(&repo_root, &fixture),
    ];

    let environment = EnvironmentInfo {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        kernel_release: read_kernel_release(),
        landlock_abi: {
            #[cfg(target_os = "linux")]
            {
                poa_sandbox::LinuxBackend::kernel_landlock_abi().ok()
            }
            #[cfg(not(target_os = "linux"))]
            {
                None
            }
        },
    };

    let policy_summaries: Vec<PolicySummary> = policies
        .values()
        .map(|p| PolicySummary {
            protocol_id: p.protocol_id.clone(),
            policy_digest: p.policy_digest.clone(),
            runtime_plan_id: p.runtime_plan_id.clone(),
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
            "[POLICY] {} | digest={} | plan_id={} | pledge=\"{}\" | unveil_paths={} | seccomp_denied={:?}",
            p.protocol_id,
            p.policy_digest,
            p.runtime_plan_id,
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
        environment,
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
