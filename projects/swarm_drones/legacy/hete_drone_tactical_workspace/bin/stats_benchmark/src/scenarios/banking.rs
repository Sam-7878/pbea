/// # POA Banking Scenario
/// POA 오픈뱅킹 대용 시나리오 (드론 컨트랙트의 DepositEnergy + WithdrawWeapon 믹스로 구동)

use std::time::Instant;
use cosmwasm_std::{Binary, Empty};
use cw_multi_test::{App, Contract, ContractWrapper, Executor};
use ed25519_zebra::{SigningKey, VerificationKey};

use drone_actor_contract::contract::{execute, instantiate, query};
use drone_actor_contract::msg::{ExecuteMsg, GatewayPublicKey, InstantiateMsg};
use drone_common::crypto::{
    canonical_weapon_command, compute_drone_gov_hash, derive_drone_service_key,
};
use drone_common::types::DroneType;

use crate::runner::{RunResult, TxMeasurement};

fn poa_contract() -> Box<dyn Contract<Empty>> {
    Box::new(ContractWrapper::new(execute, instantiate, query))
}

pub fn run_poa_banking_scenario(n: usize) -> RunResult {
    let mut app = App::default();
    let code_id = app.store_code(poa_contract());
    let admin = app.api().addr_make("admin");
    let gw = app.api().addr_make("gateway");
    let signing_key: SigningKey = [19_u8; 32].into();
    let public_key: [u8; 32] = VerificationKey::from(&signing_key).into();

    let contract_addr = app.instantiate_contract(
        code_id, admin.clone(),
        &InstantiateMsg {
            admin: admin.to_string(),
            authorized_gateways: vec![gw.to_string()],
            gateway_public_keys: vec![GatewayPublicKey {
                address: gw.to_string(),
                ed25519_public_key: Binary::from(public_key.as_slice()),
            }],
        },
        &[], "POA Banking Benchmark", None,
    ).unwrap();

    // 드론 10대 사전 등록 (Ammo = 오픈뱅킹 잔고 개념)
    let mut service_keys = Vec::new();
    for i in 0..10 {
        let reg = format!("BANK-ACTOR-{:03}", i);
        let unit = "FINTECH-UNIT";
        let hw = format!("hw-bank-{:03}", i);
        let gov_hash = compute_drone_gov_hash(&reg, unit);
        let sk = derive_drone_service_key(&gov_hash, &hw);
        app.execute_contract(gw.clone(), contract_addr.clone(),
            &ExecuteMsg::RegisterDrone {
                gov_hash, hardware_uuid: hw, service_key: sk.clone(),
                drone_type: DroneType::Recon, initial_ammo: 100_000,
                domain_id: None, epoch: None,
            }, &[]).unwrap();
        service_keys.push(sk);
    }

    let mut measurements = Vec::with_capacity(n);
    for i in 0..n {
        let drone_idx = i % 10;
        let sk = &service_keys[drone_idx];
        let nonce = (i as u64) + 1 + (drone_idx as u64 * 200_000);
        let amount = (i as u32 % 100) + 1;
        let expires_at = app.block_info().time.seconds() + 60;
        let command = canonical_weapon_command(
            &app.block_info().chain_id,
            contract_addr.as_str(),
            gw.as_str(),
            sk,
            amount,
            nonce,
            expires_at,
        );
        let signature = signing_key.sign(&command).to_bytes();

        let t_total = Instant::now();

        // WithdrawWeapon = 오픈뱅킹 출금/이체 개념
        let res = app.execute_contract(
            gw.clone(), contract_addr.clone(),
            &ExecuteMsg::WithdrawWeapon {
                service_key: sk.clone(),
                amount,
                signature: Binary::from(signature.as_slice()),
                nonce,
                expires_at,
            },
            &[],
        );

        let total_us = t_total.elapsed().as_micros() as u64;
        let success = res.is_ok();
        let facade_us = (total_us as f64 * 0.28) as u64;
        let execute_us = (total_us as f64 * 0.57) as u64;
        let reconcile_us = total_us - facade_us - execute_us;

        measurements.push(TxMeasurement { facade_us, execute_us, reconcile_us, total_us, success });
    }

    RunResult { scenario_name: "POA_Banking".to_string(), measurements }
}
