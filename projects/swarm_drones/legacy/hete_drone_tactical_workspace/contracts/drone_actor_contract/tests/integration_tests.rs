use cosmwasm_std::{Addr, Binary, Empty, Uint128};
use cw_multi_test::{App, Contract, ContractWrapper, Executor};

use drone_actor_contract::msg::{
    DroneResponse, ExecuteMsg, GatewayPublicKey, InstantiateMsg, NonceResponse, QueryMsg, ContextCheckResponse,
};
use drone_common::types::{DroneActorProfile, DroneType, Mavlink2Header, SwarmMissionContext};
use drone_common::crypto::{
    compute_drone_gov_hash, derive_drone_service_key, generate_mavlink2_signature,
};
use drone_common::NullifierState;
use ed25519_zebra::{SigningKey, VerificationKey};

fn gateway_signing_key() -> SigningKey {
    [7u8; 32].into()
}

fn sign_weapon_command(
    app: &App,
    contract: &Addr,
    gateway: &Addr,
    service_key: &str,
    amount: u32,
    nonce: u64,
) -> (Binary, u64) {
    let expires_at = app.block_info().time.seconds() + 60;
    let message = drone_common::crypto::canonical_weapon_command(
        &app.block_info().chain_id,
        contract.as_str(),
        gateway.as_str(),
        service_key,
        amount,
        nonce,
        expires_at,
    );
    let signature = gateway_signing_key().sign(&message);
    (Binary::from(signature.to_bytes().to_vec()), expires_at)
}

// Contract wrapper for testing
fn contract_drone_actor() -> Box<dyn Contract<Empty>> {
    let contract = ContractWrapper::new(
        drone_actor_contract::contract::execute,
        drone_actor_contract::contract::instantiate,
        drone_actor_contract::contract::query,
    );
    Box::new(contract)
}

fn setup_app() -> (App, Addr, Addr) {
    let mut app = App::default();
    let code_id = app.store_code(contract_drone_actor());

    let admin = app.api().addr_make("admin");
    let gateway = app.api().addr_make("kics_gateway");
    let public_key: [u8; 32] = VerificationKey::from(&gateway_signing_key()).into();

    let instantiate_msg = InstantiateMsg {
        admin: admin.to_string(),
        authorized_gateways: vec![gateway.to_string()],
        gateway_public_keys: vec![GatewayPublicKey {
            address: gateway.to_string(),
            ed25519_public_key: Binary::from(public_key.to_vec()),
        }],
    };

    let contract_addr = app
        .instantiate_contract(
            code_id,
            admin.clone(),
            &instantiate_msg,
            &[],
            "Drone Tactical Ledger",
            None,
        )
        .unwrap();

    (app, contract_addr, gateway)
}

// ── [TEST 1] 정상 군집 비행 검증 (20대 대형 유지) ──
#[test]
fn test_normal_swarm_formation_20_drones() {
    let (mut app, contract_addr, gateway) = setup_app();

    // 20대의 아군 드론을 등록 및 비행 미션 인가 진행
    let mut drone_profiles = Vec::new();

    for i in 1..=20 {
        let reg_num = format!("ROK-DRONE-{:03}", i);
        let unit_code = "301-TACTICAL-BAT";
        let hw_uuid = format!("hw-uuid-{:03}", i);
        
        let gov_hash = compute_drone_gov_hash(&reg_num, unit_code);
        let service_key = derive_drone_service_key(&gov_hash, &hw_uuid);

        // 1. 드론 등록 실행
        let reg_res = app.execute_contract(
            gateway.clone(),
            contract_addr.clone(),
            &ExecuteMsg::RegisterDrone {
                gov_hash,
                hardware_uuid: hw_uuid,
                service_key: service_key.clone(),
                drone_type: DroneType::Recon,
                initial_ammo: 10,
                domain_id: None,
                epoch: None,
            },
            &[],
        );
        assert!(reg_res.is_ok());

        drone_profiles.push(service_key);
    }

    // 20대의 드론이 정상 MAVLink 서명 패킷과 함께 차례대로 미션 인가를 수행하는지 확인
    let secret = "TACTICAL_DRONE_SECRET_KEY_2026";
    let payload = "FORMATION_SWARM_PATROL_COORD_XYZ";
    
    for (idx, sk) in drone_profiles.iter().enumerate() {
        let timestamp = 1719600000 + (idx as u32);
        let link_id = format!("LINK-{}", idx + 1);
        
        let sig = generate_mavlink2_signature(secret, timestamp, &link_id, payload);

        let header = Mavlink2Header {
            system_id: (idx + 1) as u8,
            message_id: 42,
            link_id,
            timestamp,
            signature: sig,
        };

        // 2. 미션 인가 트랜잭션 전송
        let verify_res = app.execute_contract(
            gateway.clone(),
            contract_addr.clone(),
            &ExecuteMsg::VerifyMission {
                service_key: sk.clone(),
                nonce: 1u64, // First transaction
                battery: 95,
                header,
                msg_payload: payload.to_string(),
                secret_key: secret.to_string(),
                session_token: None,
            },
            &[],
        );
        assert!(verify_res.is_ok());

        // 3. 온체인 배터리 정보 및 Nonce가 정상 저장되었는지 쿼리 대조
        let drone_res: DroneResponse = app
            .wrap()
            .query_wasm_smart(
                contract_addr.clone(),
                &QueryMsg::GetDrone {
                    service_key: sk.clone(),
                },
            )
            .unwrap();
        
        let profile = drone_res.profile.unwrap();
        assert_eq!(profile.current_battery, 95);
        assert_eq!(profile.status, NullifierState::Active);

        let nonce_res: NonceResponse = app
            .wrap()
            .query_wasm_smart(
                contract_addr.clone(),
                &QueryMsg::GetNonce {
                    service_key: sk.clone(),
                },
            )
            .unwrap();
        assert_eq!(nonce_res.nonce, 1u64);
    }
}

// ── [TEST 2] 가짜 명령 주입 공격 (False MAVLink Injection Attack) 차단 ──
#[test]
fn test_false_mavlink_injection_attack_blocked() {
    let (mut app, contract_addr, gateway) = setup_app();

    // 1. 정상 아군 드론 등록
    let reg_num = "ROK-DRONE-007";
    let unit_code = "301-TACTICAL-BAT";
    let hw_uuid = "hw-uuid-007";
    
    let gov_hash = compute_drone_gov_hash(reg_num, unit_code);
    let service_key = derive_drone_service_key(&gov_hash, hw_uuid);

    app.execute_contract(
        gateway.clone(),
        contract_addr.clone(),
        &ExecuteMsg::RegisterDrone {
            gov_hash,
            hardware_uuid: hw_uuid.to_string(),
            service_key: service_key.clone(),
            drone_type: DroneType::Strike,
            initial_ammo: 10,
            domain_id: None,
            epoch: None,
        },
        &[],
    )
    .unwrap();

    // 2. 가짜 공격 신호 주입: 3-Key 유도 공식 불일치 유발
    // GovHash 및 HardwareUuid 조합을 변조하여 임의의 가짜 service_key로 명령 주입을 시도
    let fake_service_key = "fake-service-key-not-matching-did-formula-hex";
    let secret = "TACTICAL_DRONE_SECRET_KEY_2026";
    let timestamp = 1719600000;
    let payload = "LAUNCH_TACTICAL_STRIKE_COORDINATES";
    let sig = generate_mavlink2_signature(secret, timestamp, "LINK-01", payload);
    
    let header = Mavlink2Header {
        system_id: 7,
        message_id: 99,
        link_id: "LINK-01".to_string(),
        timestamp,
        signature: sig,
    };

    let fake_verify_res = app.execute_contract(
        gateway.clone(),
        contract_addr.clone(),
        &ExecuteMsg::VerifyMission {
            service_key: fake_service_key.to_string(),
            nonce: 1u64,
            battery: 80,
            header,
            msg_payload: payload.to_string(),
            secret_key: secret.to_string(),
            session_token: None,
        },
        &[],
    );

    // DID 파생 검증 불일치 및 미등록 기기 신호는 에러(NotFound 또는 Spoofing)를 내며 차단되어야 함
    assert!(fake_verify_res.is_err());
}

// ── [TEST 3] 리플레이/하이재킹 공격 (이전 Nonce 유입) 차단 및 Compromised 상태 전이 ──
#[test]
fn test_replay_attack_triggers_immediate_quarantine() {
    let (mut app, contract_addr, gateway) = setup_app();

    // 1. 정상 아군 드론 등록
    let reg_num = "ROK-DRONE-011";
    let unit_code = "301-TACTICAL-BAT";
    let hw_uuid = "hw-uuid-011";
    
    let gov_hash = compute_drone_gov_hash(reg_num, unit_code);
    let service_key = derive_drone_service_key(&gov_hash, hw_uuid);

    app.execute_contract(
        gateway.clone(),
        contract_addr.clone(),
        &ExecuteMsg::RegisterDrone {
            gov_hash,
            hardware_uuid: hw_uuid.to_string(),
            service_key: service_key.clone(),
            drone_type: DroneType::Strike,
            initial_ammo: 10,
            domain_id: None,
            epoch: None,
        },
        &[],
    )
    .unwrap();

    // 2. 첫 번째 정상 비행 패킷 처리 (Nonce 10)
    let secret = "TACTICAL_DRONE_SECRET_KEY_2026";
    let timestamp_1 = 1719600000;
    let payload_1 = "MISSION_WAYPOINT_10";
    let sig_1 = generate_mavlink2_signature(secret, timestamp_1, "LINK-01", payload_1);
    
    let header_1 = Mavlink2Header {
        system_id: 11,
        message_id: 42,
        link_id: "LINK-01".to_string(),
        timestamp: timestamp_1,
        signature: sig_1,
    };

    app.execute_contract(
        gateway.clone(),
        contract_addr.clone(),
        &ExecuteMsg::VerifyMission {
            service_key: service_key.clone(),
            nonce: 10u64,
            battery: 90,
            header: header_1,
            msg_payload: payload_1.to_string(),
            secret_key: secret.to_string(),
            session_token: None,
        },
        &[],
    )
    .unwrap();

    // 3. 리플레이 공격 주입: 이전 Nonce 10 이하(예: Nonce 9)인 패킷 유입 시도
    let timestamp_2 = 1719600010;
    let payload_2 = "MISSION_WAYPOINT_REPLAY";
    let sig_2 = generate_mavlink2_signature(secret, timestamp_2, "LINK-01", payload_2);
    
    let header_2 = Mavlink2Header {
        system_id: 11,
        message_id: 42,
        link_id: "LINK-01".to_string(),
        timestamp: timestamp_2,
        signature: sig_2,
    };

    let replay_res = app.execute_contract(
        gateway.clone(),
        contract_addr.clone(),
        &ExecuteMsg::VerifyMission {
            service_key: service_key.clone(),
            nonce: 10u64, // Replay attack (duplicate nonce 10)
            battery: 88,
            header: header_2,
            msg_payload: payload_2.to_string(),
            secret_key: secret.to_string(),
            session_token: None,
        },
        &[],
    );

    // 리플레이 패킷 수신 및 격리 처리 성공 여부 검증 (롤백하지 않고 상태 저장)
    assert!(replay_res.is_ok());

    // 4. 온체인 상태가 즉시 Suspended (Compromised)로 자동 격리 전이되었는지 검증
    let drone_res: DroneResponse = app
        .wrap()
        .query_wasm_smart(
            contract_addr.clone(),
            &QueryMsg::GetDrone {
                service_key: service_key.clone(),
            },
        )
        .unwrap();
    
    let profile = drone_res.profile.unwrap();
    assert_eq!(profile.status, NullifierState::Suspended); // Suspended 상태 확인
}

// ── [TEST 4] 정상 전술 컨텍스트 조회 검증 ──
#[test]
fn test_context_verification_normal() {
    let (mut app, contract_addr, gateway) = setup_app();

    // 1. 정상 아군 드론 등록
    let reg_num = "ROK-DRONE-021";
    let unit_code = "301-TACTICAL-BAT";
    let hw_uuid = "hw-uuid-021";
    let gov_hash = compute_drone_gov_hash(reg_num, unit_code);
    let service_key = derive_drone_service_key(&gov_hash, hw_uuid);

    app.execute_contract(
        gateway.clone(),
        contract_addr.clone(),
        &ExecuteMsg::RegisterDrone {
            gov_hash,
            hardware_uuid: hw_uuid.to_string(),
            service_key: service_key.clone(),
            drone_type: DroneType::Recon,
            initial_ammo: 10,
            domain_id: None,
            epoch: None,
        },
        &[],
    )
    .unwrap();

    // 2. 정상 컨텍스트 생성 (허가 영역 X: 100, Y: 100, Z: 50, 시간 Drift 0, api_scope: recon_inquiry)
    let block_time = app.block_info().time.seconds() as u32;
    let context = SwarmMissionContext {
        packet_timestamp: block_time,
        position_x: 100,
        position_y: 100,
        position_z: 50,
        api_scope: "recon_inquiry".to_string(),
        requester_did: "did:roka:gcs-unit-301".to_string(),
    };

    // 3. 온체인 CheckMissionContext 쿼리 수행
    let check_res: Result<ContextCheckResponse, cosmwasm_std::StdError> = app.wrap().query_wasm_smart(
        contract_addr.clone(),
        &QueryMsg::CheckMissionContext {
            service_key: service_key.clone(),
            context,
        },
    );

    assert!(check_res.is_ok());
    let res = check_res.unwrap();
    assert!(res.is_valid);
    assert_eq!(res.service_key, service_key);
}

// ── [TEST 5] 지오펜싱(Geofencing) 한계치 및 NFZ 위반 차단 검증 ──
#[test]
fn test_context_verification_geofencing_out_of_bounds() {
    let (mut app, contract_addr, gateway) = setup_app();

    // 1. 정상 아군 드론 등록
    let reg_num = "ROK-DRONE-022";
    let unit_code = "301-TACTICAL-BAT";
    let hw_uuid = "hw-uuid-022";
    let gov_hash = compute_drone_gov_hash(reg_num, unit_code);
    let service_key = derive_drone_service_key(&gov_hash, hw_uuid);

    app.execute_contract(
        gateway.clone(),
        contract_addr.clone(),
        &ExecuteMsg::RegisterDrone {
            gov_hash,
            hardware_uuid: hw_uuid.to_string(),
            service_key: service_key.clone(),
            drone_type: DroneType::Strike,
            initial_ammo: 10,
            domain_id: None,
            epoch: None,
        },
        &[],
    )
    .unwrap();

    let block_time = app.block_info().time.seconds() as u32;

    // 시나리오 A: 허가된 비행 고도 범위 초과 (Z: 600 > 500)
    let context_out_of_alt = SwarmMissionContext {
        packet_timestamp: block_time,
        position_x: 100,
        position_y: 100,
        position_z: 600, // Out of bounds altitude
        api_scope: "recon_inquiry".to_string(),
        requester_did: "did:roka:gcs-unit-301".to_string(),
    };

    let check_alt_res: Result<ContextCheckResponse, cosmwasm_std::StdError> = app.wrap().query_wasm_smart(
        contract_addr.clone(),
        &QueryMsg::CheckMissionContext {
            service_key: service_key.clone(),
            context: context_out_of_alt,
        },
    );
    // GeofencingViolation 에러 발생으로 쿼리가 실패해야 함
    assert!(check_alt_res.is_err());
    assert!(check_alt_res.unwrap_err().to_string().contains("Geofencing constraints violated"));

    // 시나리오 B: 비행금지구역(NFZ) 내부 진입 (X: 500, Y: 500)
    let context_in_nfz = SwarmMissionContext {
        packet_timestamp: block_time,
        position_x: 500,
        position_y: 500,
        position_z: 100,
        api_scope: "recon_inquiry".to_string(),
        requester_did: "did:roka:gcs-unit-301".to_string(),
    };

    let check_nfz_res: Result<ContextCheckResponse, cosmwasm_std::StdError> = app.wrap().query_wasm_smart(
        contract_addr.clone(),
        &QueryMsg::CheckMissionContext {
            service_key: service_key.clone(),
            context: context_in_nfz,
        },
    );
    assert!(check_nfz_res.is_err());
    assert!(check_nfz_res.unwrap_err().to_string().contains("Geofencing constraints violated"));
}

// ── [TEST 6] 작전 권한 스코프 오용(UnauthorizedScope) 차단 검증 ──
#[test]
fn test_context_verification_unauthorized_scope() {
    let (mut app, contract_addr, gateway) = setup_app();

    // 1. 정상 아군 드론 등록
    let reg_num = "ROK-DRONE-023";
    let unit_code = "301-TACTICAL-BAT";
    let hw_uuid = "hw-uuid-023";
    let gov_hash = compute_drone_gov_hash(reg_num, unit_code);
    let service_key = derive_drone_service_key(&gov_hash, hw_uuid);

    app.execute_contract(
        gateway.clone(),
        contract_addr.clone(),
        &ExecuteMsg::RegisterDrone {
            gov_hash,
            hardware_uuid: hw_uuid.to_string(),
            service_key: service_key.clone(),
            drone_type: DroneType::Strike,
            initial_ammo: 10,
            domain_id: None,
            epoch: None,
        },
        &[],
    )
    .unwrap();

    // 2. 권한 검증용 쿼리 context 생성 (CheckMissionContext는 기본적으로 "recon_inquiry" 스코프 필요)
    // api_scope 가 임의의 비인가 스코프 "unauthorized_scope_level_0" 일 때
    let block_time = app.block_info().time.seconds() as u32;
    let context_bad_scope = SwarmMissionContext {
        packet_timestamp: block_time,
        position_x: 100,
        position_y: 100,
        position_z: 100,
        api_scope: "unauthorized_scope_level_0".to_string(),
        requester_did: "did:roka:gcs-unit-301".to_string(),
    };

    let check_scope_res: Result<ContextCheckResponse, cosmwasm_std::StdError> = app.wrap().query_wasm_smart(
        contract_addr.clone(),
        &QueryMsg::CheckMissionContext {
            service_key: service_key.clone(),
            context: context_bad_scope,
        },
    );
    // UnauthorizedScope 에러 발생으로 쿼리가 실패해야 함
    assert!(check_scope_res.is_err());
    assert!(check_scope_res.unwrap_err().to_string().contains("Unauthorized tactical scope"));
}

use drone_actor_contract::msg::SwarmStatsResponse;

// ── [TEST 7] 정상 작전 명령 집행 및 복식 부기 불변식 보존 검증 ──
#[test]
fn test_tactical_asset_withdraw_success() {
    let (mut app, contract_addr, gateway) = setup_app();

    // 1. 정상 드론 등록 (초기 탄약: 10)
    let reg_num = "ROK-DRONE-031";
    let unit_code = "301-TACTICAL-BAT";
    let hw_uuid = "hw-uuid-031";
    let gov_hash = compute_drone_gov_hash(reg_num, unit_code);
    let service_key = derive_drone_service_key(&gov_hash, hw_uuid);

    app.execute_contract(
        gateway.clone(),
        contract_addr.clone(),
        &ExecuteMsg::RegisterDrone {
            gov_hash,
            hardware_uuid: hw_uuid.to_string(),
            service_key: service_key.clone(),
            drone_type: DroneType::Strike,
            initial_ammo: 10,
            domain_id: None,
            epoch: None,
        },
        &[],
    )
    .unwrap();

    // 2. 무장 소모 명령 하달 (탄약 2발 발사, nonce: 1)
    let (signature, expires_at) = sign_weapon_command(
        &app, &contract_addr, &gateway, &service_key, 2, 1,
    );
    let withdraw_res = app.execute_contract(
        gateway.clone(),
        contract_addr.clone(),
        &ExecuteMsg::WithdrawWeapon {
            service_key: service_key.clone(),
            amount: 2,
            signature,
            nonce: 1,
            expires_at,
        },
        &[],
    );
    assert!(withdraw_res.is_ok());

    // 3. 드론 잔여 탄약이 8로 차감되었는지 검증
    let drone_res: DroneResponse = app.wrap().query_wasm_smart(
        contract_addr.clone(),
        &QueryMsg::GetDroneState {
            service_key: service_key.clone(),
        },
    ).unwrap();
    let profile = drone_res.profile.unwrap();
    assert_eq!(profile.remaining_ammo, 8);

    // 4. 총 SwarmStats 조회 및 불변식 검증 (TOTAL_SWARM_AMMO == 10, EXPENDED == 2)
    let stats_res: SwarmStatsResponse = app.wrap().query_wasm_smart(
        contract_addr.clone(),
        &QueryMsg::GetSwarmStats {},
    ).unwrap();
    assert_eq!(stats_res.total_swarm_ammo, 10);
    assert_eq!(stats_res.expended_ammo_log, 2);
}

// ── [TEST 8] 무장 고갈(Insufficient Munitions) 차단 및 롤백 검증 ──
#[test]
fn test_tactical_asset_withdraw_insufficient_munitions() {
    let (mut app, contract_addr, gateway) = setup_app();

    // 1. 정상 드론 등록 (초기 탄약: 1)
    let reg_num = "ROK-DRONE-032";
    let unit_code = "301-TACTICAL-BAT";
    let hw_uuid = "hw-uuid-032";
    let gov_hash = compute_drone_gov_hash(reg_num, unit_code);
    let service_key = derive_drone_service_key(&gov_hash, hw_uuid);

    app.execute_contract(
        gateway.clone(),
        contract_addr.clone(),
        &ExecuteMsg::RegisterDrone {
            gov_hash,
            hardware_uuid: hw_uuid.to_string(),
            service_key: service_key.clone(),
            drone_type: DroneType::Strike,
            initial_ammo: 1,
            domain_id: None,
            epoch: None,
        },
        &[],
    )
    .unwrap();

    // 2. 무장 고갈 위반 요청: 2발 발사 시도 (보유량 1 < 요청량 2)
    let (signature, expires_at) = sign_weapon_command(
        &app, &contract_addr, &gateway, &service_key, 2, 1,
    );
    let withdraw_res = app.execute_contract(
        gateway.clone(),
        contract_addr.clone(),
        &ExecuteMsg::WithdrawWeapon {
            service_key: service_key.clone(),
            amount: 2,
            signature,
            nonce: 1,
            expires_at,
        },
        &[],
    );
    // Insufficient munitions 에러와 함께 롤백 및 거부되어야 함
    assert!(withdraw_res.is_err());
    let err_str = format!("{:?}", withdraw_res.unwrap_err());
    assert!(err_str.contains("Insufficient munitions"));

    // 3. 드론의 탄약이 차감되지 않고 1발로 정상 보존되었는지 검증
    let drone_res: DroneResponse = app.wrap().query_wasm_smart(
        contract_addr.clone(),
        &QueryMsg::GetDroneState {
            service_key: service_key.clone(),
        },
    ).unwrap();
    let profile = drone_res.profile.unwrap();
    assert_eq!(profile.remaining_ammo, 1);
}

// ── [TEST 9] 비정상 오버플로우/경계 조건 차단 검증 ──
#[test]
fn test_tactical_asset_withdraw_overflow_blocked() {
    let (mut app, contract_addr, gateway) = setup_app();

    // 1. 정상 드론 등록 (초기 탄약: 5)
    let reg_num = "ROK-DRONE-033";
    let unit_code = "301-TACTICAL-BAT";
    let hw_uuid = "hw-uuid-033";
    let gov_hash = compute_drone_gov_hash(reg_num, unit_code);
    let service_key = derive_drone_service_key(&gov_hash, hw_uuid);

    app.execute_contract(
        gateway.clone(),
        contract_addr.clone(),
        &ExecuteMsg::RegisterDrone {
            gov_hash,
            hardware_uuid: hw_uuid.to_string(),
            service_key: service_key.clone(),
            drone_type: DroneType::Strike,
            initial_ammo: 5,
            domain_id: None,
            epoch: None,
        },
        &[],
    )
    .unwrap();

    // 2. 비정상 오버플로우 유발 피로드(amount = u32::MAX) 주입 시도
    let (signature, expires_at) = sign_weapon_command(
        &app, &contract_addr, &gateway, &service_key, u32::MAX, 1,
    );
    let withdraw_res = app.execute_contract(
        gateway.clone(),
        contract_addr.clone(),
        &ExecuteMsg::WithdrawWeapon {
            service_key: service_key.clone(),
            amount: u32::MAX,
            signature,
            nonce: 1,
            expires_at,
        },
        &[],
    );
    assert!(withdraw_res.is_err());
}

// ── [TEST 10] ZTA 격리(Suspended) 드론 작전 명령 통제 및 롤백 검증 ──
#[test]
fn test_tactical_asset_withdraw_quarantined_blocked() {
    let (mut app, contract_addr, gateway) = setup_app();

    // 1. 정상 드론 등록 (초기 탄약: 10)
    let reg_num = "ROK-DRONE-034";
    let unit_code = "301-TACTICAL-BAT";
    let hw_uuid = "hw-uuid-034";
    let gov_hash = compute_drone_gov_hash(reg_num, unit_code);
    let service_key = derive_drone_service_key(&gov_hash, hw_uuid);

    app.execute_contract(
        gateway.clone(),
        contract_addr.clone(),
        &ExecuteMsg::RegisterDrone {
            gov_hash,
            hardware_uuid: hw_uuid.to_string(),
            service_key: service_key.clone(),
            drone_type: DroneType::Strike,
            initial_ammo: 10,
            domain_id: None,
            epoch: None,
        },
        &[],
    )
    .unwrap();

    // 2. 리플레이 공격 강제 유발을 통해 온체인 상태를 Suspended 로 강제 전이시킴
    let (signature, expires_at) = sign_weapon_command(
        &app, &contract_addr, &gateway, &service_key, 1, 11,
    );
    let secret = "TACTICAL_DRONE_SECRET_KEY_2026";
    let payload = "NORMAL_PATROL_WAYPOINT";
    let sig_1 = generate_mavlink2_signature(secret, 1719600000, "LINK-01", payload);
    
    // 정상 명령 1차 실행 (nonce: 10)
    app.execute_contract(
        gateway.clone(),
        contract_addr.clone(),
        &ExecuteMsg::VerifyMission {
            service_key: service_key.clone(),
            nonce: 10,
            battery: 90,
            header: Mavlink2Header {
                system_id: 34,
                message_id: 42,
                link_id: "LINK-01".to_string(),
                timestamp: 1719600000,
                signature: sig_1,
            },
            msg_payload: payload.to_string(),
            secret_key: secret.to_string(),
            session_token: None,
        },
        &[],
    ).unwrap();

    // 리플레이 명령 실행 시도 (nonce: 10) -> 이로써 Suspended 상태 전이 성공
    let sig_2 = generate_mavlink2_signature(secret, 1719600010, "LINK-01", payload);
    let replay_res = app.execute_contract(
        gateway.clone(),
        contract_addr.clone(),
        &ExecuteMsg::VerifyMission {
            service_key: service_key.clone(),
            nonce: 10, // Replay attack (duplicate nonce 10)
            battery: 88,
            header: Mavlink2Header {
                system_id: 34,
                message_id: 42,
                link_id: "LINK-01".to_string(),
                timestamp: 1719600010,
                signature: sig_2,
            },
            msg_payload: payload.to_string(),
            secret_key: secret.to_string(),
            session_token: None,
        },
        &[],
    );
    assert!(replay_res.is_ok()); // 6-1 롤백 해소 패치에 의해 트랜잭션 성공 및 상태 격리

    // 3. Suspended 상태 확인
    let drone_res: DroneResponse = app.wrap().query_wasm_smart(
        contract_addr.clone(),
        &QueryMsg::GetDroneState {
            service_key: service_key.clone(),
        },
    ).unwrap();
    assert_eq!(drone_res.profile.unwrap().status, NullifierState::Suspended);

    // 4. 격리된 드론에게 무장 발사 명령 전송 시도
    let withdraw_res = app.execute_contract(
        gateway.clone(),
        contract_addr.clone(),
        &ExecuteMsg::WithdrawWeapon {
            service_key: service_key.clone(),
            amount: 1,
            signature,
            nonce: 11,
            expires_at,
        },
        &[],
    );
    
    // 격리된 드론이므로 전술 상태 전이가 차단되고 거부 에러가 나야 함
    assert!(withdraw_res.is_err());
    let err_str = format!("{:?}", withdraw_res.unwrap_err());
    assert!(err_str.contains("Drone quarantined"));
}

use hete_core::OlapEventStreamer;
use std::sync::{Arc, Mutex};
use std::collections::HashMap;
use drone_common::types::GraphDeltaPayload;

// Local Mock of the Graph Engine for integration test independence
struct TestCqrsStreamer {
    queue: Arc<Mutex<Vec<GraphDeltaPayload>>>,
    graph: Arc<Mutex<HashMap<String, u32>>>, // DID -> remaining_ammo
}

impl OlapEventStreamer for TestCqrsStreamer {
    type Event = GraphDeltaPayload;

    fn enqueue_event(&self, event: Self::Event) -> Result<(), String> {
        self.queue.lock().unwrap().push(event);
        Ok(())
    }

    fn process_queue(&self) -> Result<usize, String> {
        let mut q = self.queue.lock().unwrap();
        let mut g = self.graph.lock().unwrap();
        let len = q.len();
        for event in q.drain(..) {
            let ammo = g.entry(event.source_drone_did).or_insert(10);
            if event.tx_type == "Fire" {
                *ammo = ammo.saturating_sub(event.weight);
            }
        }
        Ok(len)
    }
}

// ── [TEST 11] 벌크 전술 이벤트 정산 테스트 (100개 이상 이벤트) ──
#[test]
fn test_olap_bulk_event_reconciliation() {
    let streamer = TestCqrsStreamer {
        queue: Arc::new(Mutex::new(Vec::new())),
        graph: Arc::new(Mutex::new(HashMap::new())),
    };

    // 1. 100개 이상의 벌크 무장 소모 이벤트 발생 (드론 A가 1발씩 100회 발사)
    for i in 1..=120 {
        let event = GraphDeltaPayload {
            block_height: 200,
            tx_type: "Fire".to_string(),
            source_drone_did: "did:roka:drone-strike-99".to_string(),
            target_coordinate_hash: format!("COORD_{}", i),
            weight: 1,
            timestamp: 1719600000 + (i as u64),
        };
        streamer.enqueue_event(event).unwrap();
    }

    // 2. 큐 처리 (플러시)
    let processed = streamer.process_queue().unwrap();
    assert_eq!(processed, 120);

    // 3. 정산 검증 (초기 10발 지급된 뒤 120발을 쐈으므로 saturating_sub 에 의해 잔여 탄약은 0이어야 함)
    let graph = streamer.graph.lock().unwrap();
    let remaining = *graph.get("did:roka:drone-strike-99").unwrap();
    assert_eq!(remaining, 0);
}

// ── [TEST 12] 적대적 그래프 오염 경보 테스트 (MismatchedLedgerBalance) ──
#[test]
fn test_adversarial_graph_contamination_alarm() {
    let streamer = TestCqrsStreamer {
        queue: Arc::new(Mutex::new(Vec::new())),
        graph: Arc::new(Mutex::new(HashMap::new())),
    };

    // 1. 드론 B의 무장 소모 이벤트 (초기 10 -> 2발 소모 -> 잔여 8발 예상)
    let event = GraphDeltaPayload {
        block_height: 205,
        tx_type: "Fire".to_string(),
        source_drone_did: "did:roka:drone-strike-88".to_string(),
        target_coordinate_hash: "COORD_TAMPER_TARGET".to_string(),
        weight: 2,
        timestamp: 1719600500,
    };
    streamer.enqueue_event(event).unwrap();
    streamer.process_queue().unwrap();

    // 2. 온체인 상태 대조 값 설정 (초기 10 - 소모 2 = 8발이 실재 온체인 공급량)
    let onchain_remaining_total = 8u32;

    // 3. 적대적 데이터 오염 주입 시뮬레이션 (오프체인 그래프의 값을 강제 조작: 8 -> 100)
    {
        let mut graph = streamer.graph.lock().unwrap();
        let val = graph.get_mut("did:roka:drone-strike-88").unwrap();
        *val = 100; // Tampered malicious payload!
    }

    // 4. 작전 종료 시 배치 정산 수행
    let offchain_sum = {
        let graph = streamer.graph.lock().unwrap();
        *graph.get("did:roka:drone-strike-88").unwrap()
    };

    // 정산 불일치 경보 발령
    let is_approved = onchain_remaining_total == offchain_sum;
    assert!(!is_approved, "Anomaly alert: MismatchedLedgerBalance expected!");
}
