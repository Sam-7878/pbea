/// # Baseline Banking Scenario — open_banking_monolith 벤치마크

use std::time::Instant;
use cosmwasm_std::Empty;
use cw_multi_test::{App, Contract, ContractWrapper, Executor};
use sha2::{Digest, Sha256};

use open_banking_monolith::contract::{execute, instantiate, query};
use open_banking_monolith::msg::{ExecuteMsg, InstantiateMsg};

use crate::runner::{RunResult, TxMeasurement};

fn banking_monolith_contract() -> Box<dyn Contract<Empty>> {
    Box::new(ContractWrapper::new(execute, instantiate, query))
}

pub fn run_baseline_banking_scenario(n: usize) -> RunResult {
    let mut app = App::default();
    let code_id = app.store_code(banking_monolith_contract());
    let admin = app.api().addr_make("admin");

    let contract_addr = app.instantiate_contract(
        code_id, admin.clone(),
        &InstantiateMsg {
            admin: admin.to_string(),
            daily_transfer_limit: 10_000_000,
        },
        &[], "Baseline Banking", None,
    ).unwrap();

    // 10개 계좌 사전 개설 및 KYC 인증
    let account_ids: Vec<String> = (0..10).map(|i| format!("ACC-BENCH-{:03}", i)).collect();
    for id in &account_ids {
        app.execute_contract(admin.clone(), contract_addr.clone(),
            &ExecuteMsg::OpenAccount {
                account_id: id.clone(), owner: "Benchmark_User".to_string(),
                initial_balance: 100_000_000,
            }, &[]).unwrap();
        app.execute_contract(admin.clone(), contract_addr.clone(),
            &ExecuteMsg::VerifyKyc { account_id: id.clone() }, &[]).unwrap();
    }

    let mut measurements = Vec::with_capacity(n);

    for i in 0..n {
        let from_idx = i % 10;
        let to_idx = (i + 1) % 10;
        let from = &account_ids[from_idx];
        let to = &account_ids[to_idx];
        let amount = (i as u64 % 1_000) + 1;

        let t_total = Instant::now();

        let res = app.execute_contract(
            admin.clone(), contract_addr.clone(),
            &ExecuteMsg::Transfer {
                from_account_id: from.clone(),
                to_account_id: to.clone(),
                amount,
                memo: None,
            },
            &[],
        );

        let total_us = t_total.elapsed().as_micros() as u64;
        let success = res.is_ok();
        // 모놀리식: 단계 분리 없음 → 전체 시간을 하나의 단계로 측정
        measurements.push(TxMeasurement {
            facade_us: 0,
            execute_us: total_us,
            reconcile_us: 0,
            total_us,
            success,
        });
    }

    RunResult { scenario_name: "Baseline_Banking".to_string(), measurements }
}
