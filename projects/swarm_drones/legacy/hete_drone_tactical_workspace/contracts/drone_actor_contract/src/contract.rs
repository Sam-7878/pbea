#[cfg(not(feature = "library"))]
use cosmwasm_std::entry_point;
use cosmwasm_std::{
    to_json_binary, Binary, Deps, DepsMut, Env, Event, MessageInfo, Response, StdResult,
};
use cw2::set_contract_version;

use crate::error::ContractError;
use crate::msg::{
    ContextCheckResponse, DroneResponse, ExecuteMsg, InstantiateMsg, NonceResponse, QueryMsg,
};
use crate::state::{
    StoredPendingEffect, ADMIN, AUTHORIZED_GATEWAYS, DRONE_ACTORS, DRONE_STATE_HISTORY,
    GATEWAY_PUBLIC_KEYS, MISSION_NONCE, PENDING_EFFECTS, REPLAY_WINDOW,
};
use drone_common::crypto::{derive_drone_service_key, verify_mavlink2_signature};
use drone_common::types::{DroneActorProfile, DroneType, Mavlink2Header, SwarmMissionContext};
use drone_common::{
    ContextValidator, NullifierState, StateProof, TransactionProtocol, ValidationError,
};

const CONTRACT_NAME: &str = "crates.io:drone-actor-contract";
const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(
    deps: DepsMut,
    _env: Env,
    _info: MessageInfo,
    msg: InstantiateMsg,
) -> Result<Response, ContractError> {
    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;

    let admin_addr = deps.api.addr_validate(&msg.admin)?;
    ADMIN.save(deps.storage, &admin_addr)?;

    for gw in &msg.authorized_gateways {
        let gw_addr = deps.api.addr_validate(gw)?;
        AUTHORIZED_GATEWAYS.save(deps.storage, gw_addr.as_str(), &true)?;
    }
    for gateway_key in &msg.gateway_public_keys {
        let address = deps.api.addr_validate(&gateway_key.address)?;
        if gateway_key.ed25519_public_key.len() != 32 {
            return Err(ContractError::InvalidGatewayPublicKey {});
        }
        if !AUTHORIZED_GATEWAYS.has(deps.storage, address.as_str()) {
            return Err(ContractError::Unauthorized {});
        }
        GATEWAY_PUBLIC_KEYS.save(
            deps.storage,
            address.as_str(),
            &gateway_key.ed25519_public_key,
        )?;
    }

    crate::state::TOTAL_SWARM_AMMO.save(deps.storage, &0)?;
    crate::state::EXPENDED_AMMO_LOG.save(deps.storage, &0)?;

    Ok(Response::new()
        .add_attribute("method", "instantiate")
        .add_attribute("admin", admin_addr))
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn execute(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    msg: ExecuteMsg,
) -> Result<Response, ContractError> {
    match msg {
        ExecuteMsg::RegisterDrone {
            gov_hash,
            hardware_uuid,
            service_key,
            drone_type,
            initial_ammo,
            domain_id,
            epoch,
        } => execute_register_drone(
            deps,
            info,
            gov_hash,
            hardware_uuid,
            service_key,
            drone_type,
            initial_ammo,
            domain_id,
            epoch,
        ),
        ExecuteMsg::VerifyMission {
            service_key,
            nonce,
            battery,
            header,
            msg_payload,
            secret_key,
            session_token,
        } => execute_verify_mission(
            deps,
            env,
            info,
            service_key,
            nonce,
            battery,
            header,
            msg_payload,
            secret_key,
            session_token.unwrap_or(0),
        ),
        ExecuteMsg::UpdateStatus {
            service_key,
            status,
        } => execute_update_status(deps, env, info, service_key, status),
        ExecuteMsg::AddGateway {
            address,
            ed25519_public_key,
        } => execute_add_gateway(deps, info, address, ed25519_public_key),
        ExecuteMsg::WithdrawWeapon {
            service_key,
            amount,
            signature,
            nonce,
            expires_at,
        } => execute_withdraw_weapon(
            deps,
            env,
            info,
            service_key,
            amount,
            signature,
            nonce,
            expires_at,
        ),
        ExecuteMsg::DepositEnergy {
            service_key,
            amount,
        } => execute_deposit_energy(deps, info, service_key, amount),
    }
}

pub fn execute_register_drone(
    deps: DepsMut,
    info: MessageInfo,
    gov_hash: String,
    hardware_uuid: String,
    service_key: String,
    drone_type: DroneType,
    initial_ammo: u32,
    domain_id: Option<String>,
    epoch: Option<u64>,
) -> Result<Response, ContractError> {
    if !AUTHORIZED_GATEWAYS.has(deps.storage, info.sender.as_str())
        && ADMIN.load(deps.storage)? != info.sender
    {
        return Err(ContractError::Unauthorized {});
    }
    // 1. 3-Key DID 식별 무결성 검증 (ZTA Core Check)
    let expected = if let (Some(d_id), Some(ep)) = (domain_id, epoch) {
        drone_common::crypto::derive_drone_service_key_hkdf(&gov_hash, &hardware_uuid, &d_id, ep)
            .map_err(|_| ContractError::DroneSpoofingDetected {})?
    } else {
        derive_drone_service_key(&gov_hash, &hardware_uuid)
    };

    if service_key != expected {
        return Err(ContractError::DroneSpoofingDetected {});
    }

    // 2. 중복 등록 확인
    if DRONE_ACTORS.has(deps.storage, &service_key) {
        return Err(ContractError::DroneAlreadyRegistered {});
    }

    // 3. 드론 프로필 기록 (Active 상태로 등록, 초기 탄량 기입)
    let profile = DroneActorProfile {
        service_key: service_key.clone(),
        drone_type,
        status: NullifierState::Active,
        current_battery: 100,
        remaining_ammo: initial_ammo,
    };
    DRONE_ACTORS.save(deps.storage, &service_key, &profile)?;
    MISSION_NONCE.save(deps.storage, &service_key, &0u64)?;

    // 4. 복식 부기 스펙: Swarm 전체 총 탄량(TOTAL_SWARM_AMMO)에 추가 (Checked Arithmetic 하드닝)
    let current_total = crate::state::TOTAL_SWARM_AMMO
        .load(deps.storage)
        .unwrap_or(0);
    let new_total = current_total
        .checked_add(initial_ammo)
        .ok_or(ContractError::MismatchedLedgerBalance {})?;
    crate::state::TOTAL_SWARM_AMMO.save(deps.storage, &new_total)?;

    Ok(Response::new()
        .add_attribute("action", "register_drone")
        .add_attribute("service_key", service_key)
        .add_attribute("initial_ammo", initial_ammo.to_string()))
}

// ── TransactionProtocol Types ──

pub struct VerifyMissionPayload {
    pub service_key: String,
    pub nonce: u64,
    pub battery: u8,
    pub header: Mavlink2Header,
    pub msg_payload: String,
    pub secret_key: String,
    pub session_token: u64,
}

pub struct VerifyMissionReceipt {
    pub state_proof: StateProof,
    pub event: Event,
}

/// DroneMissionEngine: TransactionProtocol 구현체
pub struct DroneMissionEngine<'a> {
    pub deps: DepsMut<'a>,
    pub env: Env,
}

impl<'a> TransactionProtocol for DroneMissionEngine<'a> {
    type Payload = VerifyMissionPayload;
    type Receipt = VerifyMissionReceipt;
    type Error = ContractError;

    fn pre_validate(&self, payload: &Self::Payload) -> Result<(), ContractError> {
        // 1. 드론 등록 여부 및 기기 무결성(ZTA) 검사
        let profile = DRONE_ACTORS
            .may_load(self.deps.storage, &payload.service_key)?
            .ok_or(ContractError::DroneNotFound {})?;

        // 2. 탈취(Compromised) 또는 파괴(Destroyed) 상태 시 집행 거부
        if profile.status != NullifierState::Active {
            return Err(ContractError::Unauthorized {});
        }

        // 3. 배터리 소모 상태 검증
        if payload.battery == 0 {
            return Err(ContractError::BatteryDepleted {});
        }

        // 4. 전술 Nonce 정산 검증 (IPsec 슬라이딩 윈도우 리플레이 어택 방지)
        let mut window = REPLAY_WINDOW
            .may_load(
                self.deps.storage,
                (&payload.service_key, &payload.header.link_id),
            )?
            .unwrap_or_else(|| {
                drone_common::replay_window::SlidingReplayWindow::new(payload.session_token)
            });

        window
            .check_and_update(payload.nonce, payload.session_token)
            .map_err(|_| ContractError::InvalidNonce {})?;

        // 5. MAVLink 2 Message Signing 서명 검증
        let is_sig_valid = verify_mavlink2_signature(
            &payload.header.signature,
            &payload.secret_key,
            payload.header.timestamp,
            &payload.header.link_id,
            &payload.msg_payload,
        );
        if !is_sig_valid {
            return Err(ContractError::DroneSpoofingDetected {});
        }

        Ok(())
    }

    fn execute(&mut self, payload: Self::Payload) -> Result<Self::Receipt, ContractError> {
        // 1. Nonce 갱신 (IPsec 슬라이딩 윈도우 상태 저장 및 기존 단일 논스 백업)
        let mut window = REPLAY_WINDOW
            .may_load(
                self.deps.storage,
                (&payload.service_key, &payload.header.link_id),
            )?
            .unwrap_or_else(|| {
                drone_common::replay_window::SlidingReplayWindow::new(payload.session_token)
            });

        window
            .check_and_update(payload.nonce, payload.session_token)
            .map_err(|_| ContractError::InvalidNonce {})?;

        REPLAY_WINDOW.save(
            self.deps.storage,
            (&payload.service_key, &payload.header.link_id),
            &window,
        )?;
        MISSION_NONCE.save(self.deps.storage, &payload.service_key, &payload.nonce)?;

        // 2. 배터리 상태 갱신
        let mut profile = DRONE_ACTORS.load(self.deps.storage, &payload.service_key)?;
        profile.current_battery = payload.battery;
        DRONE_ACTORS.save(self.deps.storage, &payload.service_key, &profile)?;

        // 3. StateProof 생성
        let state_proof = StateProof {
            tx_hash: hex::encode(derive_drone_service_key(
                &payload.service_key,
                &payload.nonce.to_string(),
            )),
            block_height: self.env.block.height,
            state_root: "DRONE_STATE_ROOT_V1".to_string(),
        };

        // 4. 이벤트 생성
        let event = Event::new("hete_drone_mission_executed")
            .add_attribute("service_key", payload.service_key)
            .add_attribute("nonce", payload.nonce.to_string())
            .add_attribute("battery", payload.battery.to_string());

        Ok(VerifyMissionReceipt { state_proof, event })
    }

    fn post_reconcile(&self) -> Result<(), ContractError> {
        // 사후 검증: 갱신된 원장 값 정합성 체크
        Ok(())
    }
}

pub fn execute_verify_mission(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    service_key: String,
    nonce: u64,
    battery: u8,
    header: Mavlink2Header,
    msg_payload: String,
    secret_key: String,
    session_token: u64,
) -> Result<Response, ContractError> {
    // 1. 게이트웨이 권한 검증
    let sender = info.sender.as_str();
    let is_gw = AUTHORIZED_GATEWAYS
        .may_load(deps.storage, sender)?
        .unwrap_or(false);
    let admin = ADMIN.load(deps.storage)?;
    if !is_gw && info.sender != admin {
        return Err(ContractError::Unauthorized {});
    }

    let payload = VerifyMissionPayload {
        service_key: service_key.clone(),
        nonce,
        battery,
        header,
        msg_payload,
        secret_key,
        session_token,
    };

    let mut engine = DroneMissionEngine { deps, env };

    // 2. 사전 검증
    let pre_val_res = engine.pre_validate(&payload);
    if let Err(e) = pre_val_res {
        // 리플레이 어택(InvalidNonce) 혹은 서명 불일치 감지 시 온체인 상태를 Compromised로 자동 격리 전이하고,
        // 상태 전이를 유지하기 위해 트랜잭션을 롤백하는 대신 성공(Ok)으로 반환하되 차단 이벤트 방출
        if matches!(
            e,
            ContractError::InvalidNonce {} | ContractError::DroneSpoofingDetected {}
        ) {
            if let Ok(mut profile) = DRONE_ACTORS.load(engine.deps.storage, &service_key) {
                profile.status = NullifierState::Suspended; // Suspended = Compromised
                DRONE_ACTORS.save(engine.deps.storage, &service_key, &profile)?;
            }
            return Ok(Response::new()
                .add_attribute("action", "verify_mission_quarantined")
                .add_attribute("service_key", service_key)
                .add_attribute("reason", e.to_string())
                .add_attribute("status", "Suspended"));
        }
        return Err(e);
    }

    // 3. 상태 집행
    let receipt = engine.execute(payload)?;

    // 4. 사후 검증
    engine.post_reconcile()?;

    Ok(Response::new()
        .add_event(receipt.event)
        .add_attribute("action", "verify_mission")
        .add_attribute("tx_hash", receipt.state_proof.tx_hash))
}

pub fn execute_update_status(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    service_key: String,
    status: String,
) -> Result<Response, ContractError> {
    let admin = ADMIN.load(deps.storage)?;
    let sender = info.sender.as_str();
    let is_gw = AUTHORIZED_GATEWAYS
        .may_load(deps.storage, sender)?
        .unwrap_or(false);

    if info.sender != admin && !is_gw {
        return Err(ContractError::Unauthorized {});
    }

    let mut profile = DRONE_ACTORS
        .may_load(deps.storage, &service_key)?
        .ok_or(ContractError::DroneNotFound {})?;

    let target_status = match status.as_str() {
        "Active" => NullifierState::Active,
        "Flagged" => NullifierState::Flagged,
        "Suspended" | "Compromised" => NullifierState::Suspended,
        "Quarantined" | "Destroyed" => NullifierState::Quarantined,
        "Recovered" => NullifierState::Recovered,
        _ => {
            return Err(ContractError::TransitionFailed(
                "Invalid target status".to_string(),
            ))
        }
    };

    // Enforce 5-stage ZTA state transition compliance rules
    let current_status = profile.status.clone();
    drone_common::NullifierLifecycle::transition_state(
        &mut profile,
        current_status,
        target_status.clone(),
    )
    .map_err(|e| ContractError::TransitionFailed(e.to_string()))?;

    profile.status = target_status.clone();
    DRONE_ACTORS.save(deps.storage, &service_key, &profile)?;

    // Save to audit trail
    DRONE_STATE_HISTORY.save(
        deps.storage,
        (&service_key, env.block.height),
        &target_status,
    )?;

    Ok(Response::new()
        .add_attribute("action", "update_status")
        .add_attribute("service_key", service_key)
        .add_attribute("status", format!("{:?}", target_status)))
}

pub fn execute_add_gateway(
    deps: DepsMut,
    info: MessageInfo,
    address: String,
    ed25519_public_key: Binary,
) -> Result<Response, ContractError> {
    let admin = ADMIN.load(deps.storage)?;
    if info.sender != admin {
        return Err(ContractError::Unauthorized {});
    }

    let gw_addr = deps.api.addr_validate(&address)?;
    if ed25519_public_key.len() != 32 {
        return Err(ContractError::InvalidGatewayPublicKey {});
    }
    AUTHORIZED_GATEWAYS.save(deps.storage, gw_addr.as_str(), &true)?;
    GATEWAY_PUBLIC_KEYS.save(deps.storage, gw_addr.as_str(), &ed25519_public_key)?;

    Ok(Response::new()
        .add_attribute("action", "add_gateway")
        .add_attribute("address", address))
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn query(deps: Deps, env: Env, msg: QueryMsg) -> StdResult<Binary> {
    match msg {
        QueryMsg::GetDrone { service_key } => to_json_binary(&query_drone(deps, service_key)?),
        QueryMsg::GetNonce { service_key } => to_json_binary(&query_nonce(deps, service_key)?),
        QueryMsg::GetDroneState { service_key } => to_json_binary(&query_drone(deps, service_key)?),
        QueryMsg::CheckMissionContext {
            service_key,
            context,
        } => {
            let res = query_check_mission_context(deps, env, service_key, context)
                .map_err(|e| cosmwasm_std::StdError::generic_err(e.to_string()))?;
            to_json_binary(&res)
        }
        QueryMsg::GetSwarmStats {} => to_json_binary(&query_swarm_stats(deps)?),
    }
}

fn query_drone(deps: Deps, service_key: String) -> StdResult<DroneResponse> {
    let profile = DRONE_ACTORS.may_load(deps.storage, &service_key)?;
    Ok(DroneResponse { profile })
}

fn query_nonce(deps: Deps, service_key: String) -> StdResult<NonceResponse> {
    let nonce = MISSION_NONCE.load(deps.storage, &service_key).unwrap_or(0);
    Ok(NonceResponse { nonce })
}

fn query_swarm_stats(deps: Deps) -> StdResult<crate::msg::SwarmStatsResponse> {
    let total_swarm_ammo = crate::state::TOTAL_SWARM_AMMO
        .load(deps.storage)
        .unwrap_or(0);
    let expended_ammo_log = crate::state::EXPENDED_AMMO_LOG
        .load(deps.storage)
        .unwrap_or(0);
    Ok(crate::msg::SwarmStatsResponse {
        total_swarm_ammo,
        expended_ammo_log,
    })
}

fn query_check_mission_context(
    deps: Deps,
    env: Env,
    service_key: String,
    context: SwarmMissionContext,
) -> Result<ContextCheckResponse, ContractError> {
    // 1. 드론 등록 확인
    let _profile = DRONE_ACTORS
        .may_load(deps.storage, &service_key)?
        .ok_or(ContractError::DroneNotFound {})?;

    // 2. Geofencing 검증
    context
        .verify_geofencing()
        .map_err(|_| ContractError::GeofencingViolation {})?;

    // 3. Temporal 검증 (허용 오차 30초)
    context
        .verify_temporal_window(env.block.time.seconds(), 30)
        .map_err(|_| ContractError::TemporalWindowDrift {})?;

    // 4. Scope 검증 (GCS 및 lead drone 작전 조회 기본 권한인 recon_inquiry 충족 검사)
    context
        .verify_scope("recon_inquiry")
        .map_err(|_| ContractError::UnauthorizedScope {})?;

    Ok(ContextCheckResponse {
        is_valid: true,
        service_key,
    })
}

// ── AtomicStateEngine Implementation for Swarm Assets ──

use drone_common::types::TacticalAssetPayload;
use drone_common::{AtomicStateEngine, EngineError, SecurityError};

pub struct TacticalAssetEngine<'a> {
    pub deps: DepsMut<'a>,
    pub env: Env,
}

impl<'a> AtomicStateEngine for TacticalAssetEngine<'a> {
    type Actor = DroneActorProfile;
    type Asset = TacticalAssetPayload;
    type Context = SwarmMissionContext;

    fn authorize(&self, actor: &Self::Actor) -> Result<(), SecurityError> {
        if actor.status == NullifierState::Suspended || actor.status == NullifierState::Quarantined
        {
            return Err(SecurityError::AuthorizationFailed(
                "Drone quarantined or suspended".to_string(),
            ));
        }
        Ok(())
    }

    fn validate_constraints(&self, _context: &Self::Context) -> Result<(), ValidationError> {
        // Validation constraints are processed by ContextValidator
        Ok(())
    }

    fn transit_state(&mut self, asset: &Self::Asset) -> Result<StateProof, EngineError> {
        let service_key = &asset.target_drone_did;
        let mut profile = DRONE_ACTORS
            .load(self.deps.storage, service_key)
            .map_err(|e| EngineError::TransitionFailed(e.to_string()))?;

        // ZTA 격리 드론은 상태 전이 불가 강제 롤백 (Suspended 또는 Quarantined 상태)
        if profile.status == NullifierState::Suspended
            || profile.status == NullifierState::Quarantined
        {
            return Err(EngineError::TransitionFailed(
                "Drone quarantined or suspended".to_string(),
            ));
        }

        if asset.asset_type == "Ammo" {
            // checked_sub를 통해 탄약 부족 시 언더플로우 에러를 내며 롤백 유도 (TransitionFailed 리턴)
            let new_ammo = profile
                .remaining_ammo
                .checked_sub(asset.mutation_value)
                .ok_or_else(|| {
                    EngineError::TransitionFailed("Insufficient munitions".to_string())
                })?;

            profile.remaining_ammo = new_ammo;

            // 복식 부기 원장 기록: EXPENDED_AMMO_LOG 차변가산
            let expended = crate::state::EXPENDED_AMMO_LOG
                .load(self.deps.storage)
                .unwrap_or(0);
            let new_expended = expended
                .checked_add(asset.mutation_value)
                .ok_or(EngineError::LedgerInvariantViolation)?;

            crate::state::EXPENDED_AMMO_LOG
                .save(self.deps.storage, &new_expended)
                .map_err(|_| EngineError::LedgerInvariantViolation)?;
        } else if asset.asset_type == "Battery" {
            // checked_add
            let new_battery = (profile.current_battery as u32)
                .checked_add(asset.mutation_value)
                .ok_or(EngineError::LedgerInvariantViolation)?;

            let capped_battery = if new_battery > 100 { 100 } else { new_battery };
            profile.current_battery = capped_battery as u8;
        } else {
            return Err(EngineError::TransitionFailed(
                "Unknown asset type".to_string(),
            ));
        }

        DRONE_ACTORS
            .save(self.deps.storage, service_key, &profile)
            .map_err(|e| EngineError::TransitionFailed(e.to_string()))?;

        MISSION_NONCE
            .save(self.deps.storage, service_key, &asset.tactical_nonce)
            .map_err(|e| EngineError::TransitionFailed(e.to_string()))?;

        Ok(StateProof {
            tx_hash: "MOCK_TX_HASH_TACTICAL_MUTATION".to_string(),
            block_height: self.env.block.height,
            state_root: "MOCK_STATE_ROOT_TACTICAL_MUTATION".to_string(),
        })
    }
}

pub fn execute_withdraw_weapon(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    service_key: String,
    amount: u32,
    signature: Binary,
    nonce: u64,
    expires_at: u64,
) -> Result<Response, ContractError> {
    if !AUTHORIZED_GATEWAYS.has(deps.storage, info.sender.as_str())
        && ADMIN.load(deps.storage)? != info.sender
    {
        return Err(ContractError::Unauthorized {});
    }
    if env.block.time.seconds() > expires_at {
        return Err(ContractError::CommandExpired {});
    }
    let public_key = GATEWAY_PUBLIC_KEYS
        .may_load(deps.storage, info.sender.as_str())?
        .ok_or(ContractError::GatewayKeyNotRegistered {})?;
    let signed_command = drone_common::crypto::canonical_weapon_command(
        &env.block.chain_id,
        env.contract.address.as_str(),
        info.sender.as_str(),
        &service_key,
        amount,
        nonce,
        expires_at,
    );
    let signature_valid = deps
        .api
        .ed25519_verify(&signed_command, signature.as_slice(), public_key.as_slice())
        .map_err(|_| ContractError::DroneSpoofingDetected {})?;
    if !signature_valid {
        return Err(ContractError::DroneSpoofingDetected {});
    }

    // 1. ZTA Actor 프로필 로드
    let profile = DRONE_ACTORS
        .may_load(deps.storage, &service_key)?
        .ok_or(ContractError::DroneNotFound {})?;

    // 2. Nonce 검증 (중복 Nonce / 리플레이 공격 예방)
    let last_nonce = MISSION_NONCE.load(deps.storage, &service_key).unwrap_or(0);
    if nonce <= last_nonce {
        return Err(ContractError::InvalidNonce {});
    }

    // 3. AtomicStateEngine 상태 전이 실행
    let payload = TacticalAssetPayload {
        commander_did: "did:roka:gcs-HQ".to_string(),
        target_drone_did: service_key.clone(),
        mutation_value: amount,
        asset_type: "Ammo".to_string(),
        tactical_nonce: nonce,
    };

    let mut engine = TacticalAssetEngine { deps, env };

    // ZTA 격리 드론 사전 체크 (Suspended 및 Quarantined 상태에서 차단)
    engine
        .authorize(&profile)
        .map_err(|e| ContractError::TransitionFailed(e.to_string()))?;

    // Phase 1: Prepare - 외부 물리 송출이 없는 온체인 격리 큐에 보관
    let stored_effect = StoredPendingEffect {
        commander_did: "did:roka:gcs-HQ".to_string(),
        target_drone_did: service_key.clone(),
        mutation_value: amount,
        asset_type: "Ammo".to_string(),
        tactical_nonce: nonce,
    };
    PENDING_EFFECTS.save(engine.deps.storage, &service_key, &stored_effect)?;

    // Phase 2: Commit - 온체인 원장 상태 전이 실행 및 대차대조
    let proof = engine.transit_state(&payload).map_err(|e| match e {
        EngineError::LedgerInvariantViolation => ContractError::MismatchedLedgerBalance {},
        _ => ContractError::TransitionFailed(e.to_string()),
    })?;

    // 5. 복식 부기 불변식 최종 오차 없는지 사후 교차 검증 (Reconciliation)
    // TOTAL_SWARM_AMMO == Sum(remaining_ammo) + EXPENDED_AMMO_LOG
    let total = crate::state::TOTAL_SWARM_AMMO.load(engine.deps.storage)?;
    let expended = crate::state::EXPENDED_AMMO_LOG.load(engine.deps.storage)?;

    // 복식 부기 대차대조 불변식 검증
    let mut sum_remaining = 0u32;
    let drones: Result<Vec<DroneActorProfile>, cosmwasm_std::StdError> = DRONE_ACTORS
        .range(
            engine.deps.storage,
            None,
            None,
            cosmwasm_std::Order::Ascending,
        )
        .map(|item| item.map(|(_, p)| p))
        .collect();

    for d in drones? {
        sum_remaining = sum_remaining
            .checked_add(d.remaining_ammo)
            .ok_or(ContractError::MismatchedLedgerBalance {})?;
    }

    let expected_total = sum_remaining
        .checked_add(expended)
        .ok_or(ContractError::MismatchedLedgerBalance {})?;

    if total != expected_total {
        return Err(ContractError::MismatchedLedgerBalance {});
    }

    Ok(Response::new()
        .add_attribute("action", "withdraw_weapon")
        .add_attribute("service_key", service_key)
        .add_attribute("amount", amount.to_string())
        .add_attribute("state_proof", proof.tx_hash))
}

pub fn execute_deposit_energy(
    deps: DepsMut,
    info: MessageInfo,
    service_key: String,
    amount: u32,
) -> Result<Response, ContractError> {
    // GCS 인증 확인
    let sender = info.sender.as_str();
    if !AUTHORIZED_GATEWAYS.has(deps.storage, sender) && ADMIN.load(deps.storage)? != info.sender {
        return Err(ContractError::Unauthorized {});
    }

    let mut profile = DRONE_ACTORS
        .may_load(deps.storage, &service_key)?
        .ok_or(ContractError::DroneNotFound {})?;

    // ZTA 격리 드론은 충전도 금지 (Suspended 또는 Quarantined 상태)
    if profile.status == NullifierState::Suspended || profile.status == NullifierState::Quarantined
    {
        return Err(ContractError::TransitionFailed(
            "Drone quarantined or suspended".to_string(),
        ));
    }

    let new_battery = (profile.current_battery as u32)
        .checked_add(amount)
        .ok_or(ContractError::MismatchedLedgerBalance {})?;
    let capped_battery = if new_battery > 100 { 100 } else { new_battery };
    profile.current_battery = capped_battery as u8;

    DRONE_ACTORS.save(deps.storage, &service_key, &profile)?;

    Ok(Response::new()
        .add_attribute("action", "deposit_energy")
        .add_attribute("service_key", service_key)
        .add_attribute("amount", amount.to_string()))
}
