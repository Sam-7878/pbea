use cosmwasm_std::{Addr, Empty};
use cw_multi_test::{App, Contract, ContractWrapper, Executor};
use sha2::{Digest, Sha256};

use drone_swarm_monolith::contract;
use drone_swarm_monolith::msg::{
    DroneInfoResponse, ExecuteMsg, InstantiateMsg, QueryMsg, SwarmStatsResponse,
};
use drone_swarm_monolith::{
    CONTRACT_TOTAL_LOC, DOMAIN_ADAPTER_LOC, VALIDATION_DUPLICATED_LOC, VALIDATION_TOTAL_LOC,
};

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

fn contract_drone_monolith() -> Box<dyn Contract<Empty>> {
    Box::new(ContractWrapper::new(
        contract::execute,
        contract::instantiate,
        contract::query,
    ))
}

fn setup() -> (App, Addr, Addr) {
    let mut app = App::default();
    let code_id = app.store_code(contract_drone_monolith());
    let admin = app.api().addr_make("admin");
    let gw = app.api().addr_make("gateway");
    let addr = app.instantiate_contract(
        code_id, admin.clone(),
        &InstantiateMsg {
            admin: admin.to_string(),
            authorized_gateways: vec![gw.to_string()],
        },
        &[], "Drone Swarm Monolith", None,
    ).unwrap();
    (app, addr, gw)
}

fn register_drone(app: &mut App, addr: &Addr, gw: &Addr, suffix: &str, ammo: u32) -> String {
    let reg = format!("ROK-{}", suffix);
    let unit = "301-TAC";
    let hw = format!("hw-{}", suffix);
    let gov_hash = compute_gov_hash(&reg, unit);
    let sk = derive_key(&gov_hash, &hw);
    app.execute_contract(gw.clone(), addr.clone(),
        &ExecuteMsg::RegisterDrone {
            gov_hash, hardware_uuid: hw, service_key: sk.clone(), initial_ammo: ammo,
        }, &[]).unwrap();
    sk
}

// ─────────────────────────────────────────────────────────────────────────────
// [LOC 계량 테스트]
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn test_loc_constants_baseline_b2_drone() {
    let ratio = (VALIDATION_DUPLICATED_LOC * 100) / VALIDATION_TOTAL_LOC;
    assert!(ratio >= 70,
        "Drone monolith validation duplication ratio must be >= 70% (got {}%)", ratio);
    assert_eq!(DOMAIN_ADAPTER_LOC, 0, "No domain adapter in monolith");

    println!(
        "[Table 4] Drone Baseline B2: total_loc={}, validation_total={}, \
         validation_dup={}, dup_ratio={}%, adapter_loc={}",
        CONTRACT_TOTAL_LOC, VALIDATION_TOTAL_LOC, VALIDATION_DUPLICATED_LOC, ratio, DOMAIN_ADAPTER_LOC,
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 정상 드론 등록 및 조회
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn test_register_drone_success() {
    let (mut app, addr, gw) = setup();
    let sk = register_drone(&mut app, &addr, &gw, "001", 20);

    let info: DroneInfoResponse = app.wrap()
        .query_wasm_smart(&addr, &QueryMsg::GetDrone { service_key: sk.clone() })
        .unwrap();
    assert_eq!(info.status, "Active");
    assert_eq!(info.remaining_ammo, 20);
}

// ─────────────────────────────────────────────────────────────────────────────
// 리플레이 공격 → Suspended 자동 격리
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn test_replay_attack_suspended_monolith() {
    let (mut app, addr, gw) = setup();
    let secret = "SECRET_KEY";
    let payload = "PATROL_COORD";
    let sk = register_drone(&mut app, &addr, &gw, "001", 20);

    // 1차 미션 (nonce=10)
    app.execute_contract(gw.clone(), addr.clone(),
        &ExecuteMsg::VerifyMission {
            service_key: sk.clone(), nonce: 10, battery: 90,
            link_id: "LINK-01".to_string(),
            msg_payload: payload.to_string(), secret_key: secret.to_string(),
        }, &[]).unwrap();

    // 리플레이 (nonce=10 재전송)
    let res = app.execute_contract(gw.clone(), addr.clone(),
        &ExecuteMsg::VerifyMission {
            service_key: sk.clone(), nonce: 10, battery: 85,
            link_id: "LINK-01".to_string(),
            msg_payload: payload.to_string(), secret_key: secret.to_string(),
        }, &[]).unwrap();

    // 리플레이 감지 후 Suspended
    let info: DroneInfoResponse = app.wrap()
        .query_wasm_smart(&addr, &QueryMsg::GetDrone { service_key: sk.clone() })
        .unwrap();
    assert_eq!(info.status, "Suspended",
        "Replay attack must trigger Suspended state in monolith. Response: {:?}", res);
}

// ─────────────────────────────────────────────────────────────────────────────
// 격리 드론 무장 발사 차단
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn test_fire_weapon_suspended_blocked() {
    let (mut app, addr, gw) = setup();
    let admin = app.api().addr_make("admin");
    let sk = register_drone(&mut app, &addr, &gw, "001", 30);

    // 수동 격리
    app.execute_contract(admin.clone(), addr.clone(),
        &ExecuteMsg::SuspendDrone {
            service_key: sk.clone(), reason: "Test suspension".to_string(),
        }, &[]).unwrap();

    // 격리 상태에서 무장 발사 시도
    let res = app.execute_contract(gw.clone(), addr.clone(),
        &ExecuteMsg::FireWeapon {
            service_key: sk.clone(), amount: 5,
            secret_key: "SECRET".to_string(), nonce: 100,
        }, &[]);
    assert!(res.is_err());
    let err_str = format!("{:?}", res.unwrap_err());
    assert!(err_str.contains("DroneNotActive") || err_str.contains("suspended"),
        "Expected DroneNotActive, got: {}", err_str);
}

// ─────────────────────────────────────────────────────────────────────────────
// 탄약 부족 발사 차단
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn test_fire_weapon_insufficient_ammo() {
    let (mut app, addr, gw) = setup();
    let sk = register_drone(&mut app, &addr, &gw, "001", 5); // 탄약 5발

    let res = app.execute_contract(gw.clone(), addr.clone(),
        &ExecuteMsg::FireWeapon {
            service_key: sk.clone(), amount: 100, // 100발 요청 (초과)
            secret_key: "SECRET".to_string(), nonce: 1,
        }, &[]);
    assert!(res.is_err());
    let err_str = format!("{:?}", res.unwrap_err());
    assert!(err_str.contains("InsufficientMunitions") || err_str.contains("Insufficient"),
        "Expected InsufficientMunitions, got: {}", err_str);
}

// ─────────────────────────────────────────────────────────────────────────────
// 군집 통계 조회
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn test_swarm_stats() {
    let (mut app, addr, gw) = setup();
    for i in 1..=5 {
        register_drone(&mut app, &addr, &gw, &format!("{:03}", i), 10);
    }
    let stats: SwarmStatsResponse = app.wrap()
        .query_wasm_smart(&addr, &QueryMsg::GetSwarmStats {}).unwrap();
    assert_eq!(stats.total_ammo, 50);
    assert_eq!(stats.active_drones, 5);
    assert_eq!(stats.expended_ammo, 0);
}
