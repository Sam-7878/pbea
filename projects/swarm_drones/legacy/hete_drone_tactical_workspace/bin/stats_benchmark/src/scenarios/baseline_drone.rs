/// # Baseline Drone Scenario — drone_swarm_monolith 벤치마크

use std::time::Instant;
use cosmwasm_std::Empty;
use cw_multi_test::{App, Contract, ContractWrapper, Executor};
use sha2::{Digest, Sha256};

use drone_swarm_monolith::contract::{execute, instantiate, query};
use drone_swarm_monolith::msg::{ExecuteMsg, InstantiateMsg};

use crate::runner::{RunResult, TxMeasurement};

fn drone_monolith_contract() -> Box<dyn Contract<Empty>> {
    Box::new(ContractWrapper::new(execute, instantiate, query))
}

fn compute_gov_hash(reg_num: &str, unit_code: &str) -> String {
    let mut h = Sha256::new();
    h.update(reg_num.as_bytes());
    h.update(unit_code.as_bytes());
    hex::encode(h.finalize())
}

fn derive_key(gov_hash: &str, hw_uuid: &str) -> String {
    let mut h = Sha256::new();
    h.update(gov_hash.as_bytes());
    h.update(hw_uuid.as_bytes());
    hex::encode(h.finalize())
}

pub fn run_baseline_drone_scenario(n: usize) -> RunResult {
    let mut app = App::default();
    let code_id = app.store_code(drone_monolith_contract());
    let admin = app.api().addr_make("admin");
    let gw = app.api().addr_make("gateway");

    let contract_addr = app.instantiate_contract(
        code_id, admin.clone(),
        &InstantiateMsg {
            admin: admin.to_string(),
            authorized_gateways: vec![gw.to_string()],
        },
        &[], "Baseline Drone Benchmark", None,
    ).unwrap();

    // 10대 드론 사전 등록
    let mut service_keys = Vec::new();
    for i in 0..10 {
        let reg = format!("ROK-MONO-{:03}", i);
        let unit = "MONO-UNIT";
        let hw = format!("hw-mono-{:03}", i);
        let gov_hash = compute_gov_hash(&reg, unit);
        let sk = derive_key(&gov_hash, &hw);
        app.execute_contract(gw.clone(), contract_addr.clone(),
            &ExecuteMsg::RegisterDrone {
                gov_hash, hardware_uuid: hw, service_key: sk.clone(), initial_ammo: 100_000,
            }, &[]).unwrap();
        service_keys.push(sk);
    }

    let secret = "MONO_SECRET";
    let payload = "MONO_MISSION_PAYLOAD";
    let mut measurements = Vec::with_capacity(n);

    for i in 0..n {
        let drone_idx = i % 10;
        let sk = &service_keys[drone_idx];
        let nonce = (i as u64) + 1 + (drone_idx as u64 * 100_000);
        let link_id = format!("MONO-LINK-{:02}", drone_idx + 1);

        let t_total = Instant::now();

        let res = app.execute_contract(
            gw.clone(), contract_addr.clone(),
            &ExecuteMsg::VerifyMission {
                service_key: sk.clone(),
                nonce,
                battery: 85,
                link_id,
                msg_payload: payload.to_string(),
                secret_key: secret.to_string(),
            },
            &[],
        );

        let total_us = t_total.elapsed().as_micros() as u64;
        let success = res.is_ok();
        measurements.push(TxMeasurement {
            facade_us: 0,
            execute_us: total_us,
            reconcile_us: 0,
            total_us,
            success,
        });
    }

    RunResult { scenario_name: "Baseline_Drone".to_string(), measurements }
}
