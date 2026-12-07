use cosmwasm_std::{Addr, Empty};
use cw_multi_test::{App, Contract, ContractWrapper, Executor};

use open_banking_monolith::contract;
use open_banking_monolith::msg::{
    AccountResponse, ExecuteMsg, InstantiateMsg, KycStatusResponse, LedgerStatsResponse, QueryMsg,
};
// LOC 계량 상수 불러오기 (논문 Table 4 자동화)
use open_banking_monolith::{
    CONTRACT_TOTAL_LOC, DOMAIN_ADAPTER_LOC, VALIDATION_DUPLICATED_LOC, VALIDATION_TOTAL_LOC,
};

fn contract_banking() -> Box<dyn Contract<Empty>> {
    let c = ContractWrapper::new(
        contract::execute,
        contract::instantiate,
        contract::query,
    );
    Box::new(c)
}

fn setup() -> (App, cosmwasm_std::Addr, Addr) {
    let mut app = App::default();
    let code_id = app.store_code(contract_banking());
    let admin = app.api().addr_make("admin");
    let addr = app
        .instantiate_contract(
            code_id,
            admin.clone(),
            &InstantiateMsg {
                admin: admin.to_string(),
                daily_transfer_limit: 1_000_000,
            },
            &[],
            "Open Banking Monolith",
            None,
        )
        .unwrap();
    (app, addr, admin)
}

// ─────────────────────────────────────────────────────────────────────────────
// [LOC 계량 테스트] 논문 Table 4 직접 근거 — 이 테스트는 수치 변경 시 컴파일 에러로 경고
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn test_loc_constants_baseline_b2_banking() {
    // Validation Duplication Ratio = DUPLICATED / TOTAL >= 70%
    let ratio = (VALIDATION_DUPLICATED_LOC * 100) / VALIDATION_TOTAL_LOC;
    assert!(
        ratio >= 70,
        "Validation duplication ratio must be >= 70% for baseline B2 (got {}%)",
        ratio
    );

    // 도메인 어댑터 LOC = 0 (POA 커널 없음)
    assert_eq!(DOMAIN_ADAPTER_LOC, 0,
        "Monolith has no domain adapter layer — must be 0");

    println!(
        "[Table 4] Banking Baseline B2: total_loc={}, validation_total={}, \
         validation_dup={}, dup_ratio={}%, adapter_loc={}",
        CONTRACT_TOTAL_LOC,
        VALIDATION_TOTAL_LOC,
        VALIDATION_DUPLICATED_LOC,
        ratio,
        DOMAIN_ADAPTER_LOC,
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 정상 계좌 개설 및 KYC 인증 흐름
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn test_open_account_and_kyc() {
    let (mut app, addr, admin) = setup();

    // 계좌 개설
    let res = app.execute_contract(
        admin.clone(),
        addr.clone(),
        &ExecuteMsg::OpenAccount {
            account_id: "ACC-001".to_string(),
            owner: "Alice".to_string(),
            initial_balance: 10_000,
        },
        &[],
    );
    assert!(res.is_ok(), "OpenAccount should succeed");

    // KYC 인증
    let kyc_res = app.execute_contract(
        admin.clone(),
        addr.clone(),
        &ExecuteMsg::VerifyKyc { account_id: "ACC-001".to_string() },
        &[],
    );
    assert!(kyc_res.is_ok(), "VerifyKyc should succeed");

    // KYC 상태 조회
    let kyc_status: KycStatusResponse = app
        .wrap()
        .query_wasm_smart(&addr, &QueryMsg::GetKycStatus { account_id: "ACC-001".to_string() })
        .unwrap();
    assert!(kyc_status.kyc_verified);
}

// ─────────────────────────────────────────────────────────────────────────────
// 정상 이체 흐름
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn test_transfer_success() {
    let (mut app, addr, admin) = setup();

    // 두 계좌 개설 및 KYC
    for (id, bal) in [("ACC-001", 50_000u64), ("ACC-002", 10_000u64)] {
        app.execute_contract(admin.clone(), addr.clone(),
            &ExecuteMsg::OpenAccount {
                account_id: id.to_string(), owner: "User".to_string(), initial_balance: bal,
            }, &[]).unwrap();
        app.execute_contract(admin.clone(), addr.clone(),
            &ExecuteMsg::VerifyKyc { account_id: id.to_string() }, &[]).unwrap();
    }

    // 이체
    let res = app.execute_contract(
        admin.clone(),
        addr.clone(),
        &ExecuteMsg::Transfer {
            from_account_id: "ACC-001".to_string(),
            to_account_id: "ACC-002".to_string(),
            amount: 5_000,
            memo: Some("test transfer".to_string()),
        },
        &[],
    );
    assert!(res.is_ok());

    let acc1: AccountResponse = app.wrap()
        .query_wasm_smart(&addr, &QueryMsg::GetAccount { account_id: "ACC-001".to_string() })
        .unwrap();
    let acc2: AccountResponse = app.wrap()
        .query_wasm_smart(&addr, &QueryMsg::GetAccount { account_id: "ACC-002".to_string() })
        .unwrap();
    assert_eq!(acc1.balance, 45_000);
    assert_eq!(acc2.balance, 15_000);
}

// ─────────────────────────────────────────────────────────────────────────────
// KYC 미인증 이체 차단
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn test_transfer_blocked_kyc_not_verified() {
    let (mut app, addr, admin) = setup();

    app.execute_contract(admin.clone(), addr.clone(),
        &ExecuteMsg::OpenAccount {
            account_id: "ACC-001".to_string(), owner: "Alice".to_string(), initial_balance: 50_000,
        }, &[]).unwrap();
    app.execute_contract(admin.clone(), addr.clone(),
        &ExecuteMsg::OpenAccount {
            account_id: "ACC-002".to_string(), owner: "Bob".to_string(), initial_balance: 0,
        }, &[]).unwrap();

    // KYC 없이 이체 시도
    let res = app.execute_contract(
        admin.clone(),
        addr.clone(),
        &ExecuteMsg::Transfer {
            from_account_id: "ACC-001".to_string(),
            to_account_id: "ACC-002".to_string(),
            amount: 1_000,
            memo: None,
        },
        &[],
    );
    assert!(res.is_err());
    let err_str = format!("{:?}", res.unwrap_err());
    assert!(err_str.contains("KycNotVerified") || err_str.contains("KYC"),
        "Expected KYC error, got: {}", err_str);
}

// ─────────────────────────────────────────────────────────────────────────────
// 동결 계좌 이체 차단
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn test_transfer_blocked_frozen_account() {
    let (mut app, addr, admin) = setup();

    for id in ["ACC-001", "ACC-002"] {
        app.execute_contract(admin.clone(), addr.clone(),
            &ExecuteMsg::OpenAccount {
                account_id: id.to_string(), owner: "User".to_string(), initial_balance: 20_000,
            }, &[]).unwrap();
        app.execute_contract(admin.clone(), addr.clone(),
            &ExecuteMsg::VerifyKyc { account_id: id.to_string() }, &[]).unwrap();
    }

    // ACC-001 동결
    app.execute_contract(admin.clone(), addr.clone(),
        &ExecuteMsg::FreezeAccount {
            account_id: "ACC-001".to_string(),
            reason: "Suspicious activity".to_string(),
        }, &[]).unwrap();

    // 동결 계좌에서 이체 시도
    let res = app.execute_contract(
        admin.clone(), addr.clone(),
        &ExecuteMsg::Transfer {
            from_account_id: "ACC-001".to_string(),
            to_account_id: "ACC-002".to_string(),
            amount: 1_000,
            memo: None,
        },
        &[],
    );
    assert!(res.is_err());
    let err_str = format!("{:?}", res.unwrap_err());
    assert!(err_str.contains("AccountFrozen") || err_str.contains("frozen"),
        "Expected frozen error, got: {}", err_str);
}

// ─────────────────────────────────────────────────────────────────────────────
// 잔고 부족 출금 차단
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn test_withdraw_insufficient_balance() {
    let (mut app, addr, admin) = setup();

    app.execute_contract(admin.clone(), addr.clone(),
        &ExecuteMsg::OpenAccount {
            account_id: "ACC-001".to_string(), owner: "Alice".to_string(), initial_balance: 100,
        }, &[]).unwrap();
    app.execute_contract(admin.clone(), addr.clone(),
        &ExecuteMsg::VerifyKyc { account_id: "ACC-001".to_string() }, &[]).unwrap();

    let res = app.execute_contract(
        admin.clone(), addr.clone(),
        &ExecuteMsg::Withdraw { account_id: "ACC-001".to_string(), amount: 9_999 },
        &[],
    );
    assert!(res.is_err());
    let err_str = format!("{:?}", res.unwrap_err());
    assert!(err_str.contains("InsufficientBalance") || err_str.contains("Insufficient"),
        "Expected insufficient balance, got: {}", err_str);
}

// ─────────────────────────────────────────────────────────────────────────────
// 일일 한도 초과 이체 차단
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn test_transfer_daily_limit_exceeded() {
    let mut app = App::default();
    let code_id = app.store_code(contract_banking());
    let admin = app.api().addr_make("admin");
    // 한도를 500으로 낮게 설정
    let addr = app.instantiate_contract(
        code_id, admin.clone(),
        &InstantiateMsg { admin: admin.to_string(), daily_transfer_limit: 500 },
        &[], "Banking Monolith Low Limit", None,
    ).unwrap();

    for id in ["ACC-001", "ACC-002"] {
        app.execute_contract(admin.clone(), addr.clone(),
            &ExecuteMsg::OpenAccount {
                account_id: id.to_string(), owner: "User".to_string(), initial_balance: 1_000_000,
            }, &[]).unwrap();
        app.execute_contract(admin.clone(), addr.clone(),
            &ExecuteMsg::VerifyKyc { account_id: id.to_string() }, &[]).unwrap();
    }

    let res = app.execute_contract(
        admin.clone(), addr.clone(),
        &ExecuteMsg::Transfer {
            from_account_id: "ACC-001".to_string(),
            to_account_id: "ACC-002".to_string(),
            amount: 10_000, // 한도 500 초과
            memo: None,
        },
        &[],
    );
    assert!(res.is_err());
    let err_str = format!("{:?}", res.unwrap_err());
    assert!(err_str.contains("DailyLimit") || err_str.contains("limit"),
        "Expected daily limit error, got: {}", err_str);
}

// ─────────────────────────────────────────────────────────────────────────────
// 원장 불변식 검증 (Total Balance 일관성)
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn test_ledger_invariant_total_balance() {
    let (mut app, addr, admin) = setup();

    // 두 계좌 개설: 합계 60,000
    app.execute_contract(admin.clone(), addr.clone(),
        &ExecuteMsg::OpenAccount {
            account_id: "ACC-001".to_string(), owner: "Alice".to_string(), initial_balance: 40_000,
        }, &[]).unwrap();
    app.execute_contract(admin.clone(), addr.clone(),
        &ExecuteMsg::OpenAccount {
            account_id: "ACC-002".to_string(), owner: "Bob".to_string(), initial_balance: 20_000,
        }, &[]).unwrap();

    let stats: LedgerStatsResponse = app.wrap()
        .query_wasm_smart(&addr, &QueryMsg::GetLedgerStats {}).unwrap();
    assert_eq!(stats.total_balance, 60_000, "Ledger total must equal sum of initial deposits");
    assert_eq!(stats.total_accounts, 2);
}
