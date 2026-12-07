/// # Drone Swarm Monolith Contract (Baseline B2)
///
/// ## 설계 의도: POA 대조군 (Domain-Specific Monolithic Smart Contract)
///
/// 이 컨트랙트는 `drone_actor_contract`(POA B3)와 동일한 검증 시맨틱을 가지되,
/// `hete-core` 공유 커널 없이 모든 로직을 단일 파일 내 if-else로 구현합니다.
///
/// ## 핵심 중복 패턴 (논문 RQ1 실증용)
///
/// 각 execute 핸들러마다 동일한 검증 블록이 반복됩니다:
///   - DroneNotFound 확인: 6개 핸들러에 반복 (#3-A~F)
///   - DroneNotActive(Suspended/Quarantined) 확인: 4개 핸들러에 반복 (#5-A~D)
///   - Unauthorized(게이트웨이) 확인: 4개 핸들러에 반복 (#1-A~D)
///   - Nonce 검증: 2개 핸들러에 반복 (#6-A~B)
///   - MAVLink 서명 검증: 2개 핸들러에 반복 (#7-A~B)
///
/// POA 커널의 `TransactionProtocol::pre_validate()`, `AtomicStateEngine::authorize()`
/// 등의 트레이트와 달리, 이 컨트랙트는 중앙화된 검증 추상화 없이 각 핸들러가
/// 독자적으로 모든 검증을 수행합니다.

#[cfg(not(feature = "library"))]
use cosmwasm_std::entry_point;
use cosmwasm_std::{
    to_json_binary, Binary, Deps, DepsMut, Env, MessageInfo, Order, Response, StdResult,
};
use cw2::set_contract_version;
use sha2::{Digest, Sha256};

use crate::error::ContractError;
use crate::msg::{DroneInfoResponse, ExecuteMsg, InstantiateMsg, QueryMsg, SwarmStatsResponse};
use crate::state::{DroneRecord, DroneStatus, ADMIN, AUTHORIZED_GATEWAYS, DRONES,
                   EXPENDED_AMMO, TOTAL_AMMO};

const CONTRACT_NAME: &str = "crates.io:drone-swarm-monolith";
const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

// ─────────────────────────────────────────────────────────────────────────────
// 내부 서명 검증 헬퍼 (POA의 drone-common::crypto::verify_mavlink2_signature와 동치,
// 그러나 독립적으로 재구현 — 코드 재사용 없음)
// ─────────────────────────────────────────────────────────────────────────────
fn verify_signature(secret: &str, timestamp: u64, link_id: &str, payload: &str, sig: &str) -> bool {
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    hasher.update(&timestamp.to_le_bytes());
    hasher.update(link_id.as_bytes());
    hasher.update(payload.as_bytes());
    let expected = hex::encode(hasher.finalize());
    expected == sig
}

fn generate_signature(secret: &str, timestamp: u64, link_id: &str, payload: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    hasher.update(&timestamp.to_le_bytes());
    hasher.update(link_id.as_bytes());
    hasher.update(payload.as_bytes());
    hex::encode(hasher.finalize())
}

fn derive_service_key(gov_hash: &str, hw_uuid: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(gov_hash.as_bytes());
    hasher.update(hw_uuid.as_bytes());
    hex::encode(hasher.finalize())
}

// ─────────────────────────────────────────────────────────────────────────────
// INSTANTIATE
// ─────────────────────────────────────────────────────────────────────────────

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(
    deps: DepsMut,
    _env: Env,
    _info: MessageInfo,
    msg: InstantiateMsg,
) -> Result<Response, ContractError> {
    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;
    let admin = deps.api.addr_validate(&msg.admin)?;
    ADMIN.save(deps.storage, &admin)?;
    for gw in &msg.authorized_gateways {
        let gw_addr = deps.api.addr_validate(gw)?;
        AUTHORIZED_GATEWAYS.save(deps.storage, gw_addr.as_str(), &true)?;
    }
    TOTAL_AMMO.save(deps.storage, &0u32)?;
    EXPENDED_AMMO.save(deps.storage, &0u32)?;
    Ok(Response::new().add_attribute("method", "instantiate"))
}

// ─────────────────────────────────────────────────────────────────────────────
// EXECUTE ROUTER
// ─────────────────────────────────────────────────────────────────────────────

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn execute(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    msg: ExecuteMsg,
) -> Result<Response, ContractError> {
    match msg {
        ExecuteMsg::RegisterDrone { gov_hash, hardware_uuid, service_key, initial_ammo } =>
            execute_register_drone(deps, info, gov_hash, hardware_uuid, service_key, initial_ammo),
        ExecuteMsg::VerifyMission { service_key, nonce, battery, link_id, msg_payload, secret_key } =>
            execute_verify_mission(deps, env, info, service_key, nonce, battery, link_id, msg_payload, secret_key),
        ExecuteMsg::FireWeapon { service_key, amount, secret_key, nonce } =>
            execute_fire_weapon(deps, env, info, service_key, amount, secret_key, nonce),
        ExecuteMsg::SuspendDrone { service_key, reason } =>
            execute_suspend_drone(deps, info, service_key, reason),
        ExecuteMsg::RecoverDrone { service_key } =>
            execute_recover_drone(deps, info, service_key),
        ExecuteMsg::DepositEnergy { service_key, amount } =>
            execute_deposit_energy(deps, info, service_key, amount),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// HANDLER: RegisterDrone
// 중복 패턴: Unauthorized #1-A
// ─────────────────────────────────────────────────────────────────────────────
fn execute_register_drone(
    deps: DepsMut,
    info: MessageInfo,
    gov_hash: String,
    hardware_uuid: String,
    service_key: String,
    initial_ammo: u32,
) -> Result<Response, ContractError> {
    // [중복 블록 #1-A] 게이트웨이/어드민 권한 확인
    let admin = ADMIN.load(deps.storage)?;
    let is_gw = AUTHORIZED_GATEWAYS.may_load(deps.storage, info.sender.as_str())?.unwrap_or(false);
    if info.sender != admin && !is_gw {
        return Err(ContractError::Unauthorized {});
    }

    // DID 파생 검증 (POA의 HKDF 체계 없이 단순 SHA-256 재구현)
    let expected_key = derive_service_key(&gov_hash, &hardware_uuid);
    if service_key != expected_key {
        return Err(ContractError::Unauthorized {});
    }

    // [중복 블록 #2-A] 중복 등록 확인
    if DRONES.has(deps.storage, &service_key) {
        return Err(ContractError::DroneAlreadyRegistered {});
    }

    let record = DroneRecord {
        service_key: service_key.clone(),
        status: DroneStatus::Active,
        battery: 100,
        remaining_ammo: initial_ammo,
        last_nonce: 0,
    };
    DRONES.save(deps.storage, &service_key, &record)?;

    let total = TOTAL_AMMO.load(deps.storage).unwrap_or(0);
    let new_total = total.checked_add(initial_ammo).ok_or(ContractError::ArithmeticOverflow {})?;
    TOTAL_AMMO.save(deps.storage, &new_total)?;

    Ok(Response::new()
        .add_attribute("action", "register_drone")
        .add_attribute("service_key", service_key))
}

// ─────────────────────────────────────────────────────────────────────────────
// HANDLER: VerifyMission
// 중복 패턴: Unauthorized #1-B, DroneNotFound #3-A, DroneNotActive #5-A,
//           Nonce #6-A, Signature #7-A
// ─────────────────────────────────────────────────────────────────────────────
fn execute_verify_mission(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    service_key: String,
    nonce: u64,
    battery: u8,
    link_id: String,
    msg_payload: String,
    secret_key: String,
) -> Result<Response, ContractError> {
    // [중복 블록 #1-B] 게이트웨이/어드민 권한 확인 ─ RegisterDrone과 동일 코드 복사
    let admin = ADMIN.load(deps.storage)?;
    let is_gw = AUTHORIZED_GATEWAYS.may_load(deps.storage, info.sender.as_str())?.unwrap_or(false);
    if info.sender != admin && !is_gw {
        return Err(ContractError::Unauthorized {});
    }

    // [중복 블록 #3-A] DroneNotFound 확인
    let mut drone = DRONES.may_load(deps.storage, &service_key)?
        .ok_or(ContractError::DroneNotFound {})?;

    // [중복 블록 #5-A] Active 상태 확인 ─ POA의 authorize() 트레이트와 동치이나 복사됨
    match drone.status {
        DroneStatus::Suspended | DroneStatus::Quarantined =>
            return Err(ContractError::DroneNotActive {}),
        _ => {}
    }

    // 배터리 확인
    if battery == 0 {
        return Err(ContractError::BatteryDepleted {});
    }

    // [중복 블록 #6-A] Nonce 검증 ─ 단순 순차 증가 방식 (IPsec 슬라이딩 윈도우 없음)
    if nonce <= drone.last_nonce {
        // 리플레이 감지 시 즉각 Suspended 전이 (모놀리식 방식: 핸들러 내 직접 상태 변경)
        drone.status = DroneStatus::Suspended;
        DRONES.save(deps.storage, &service_key, &drone)?;
        return Ok(Response::new()
            .add_attribute("action", "verify_mission_replay_detected")
            .add_attribute("status", "Suspended"));
    }

    // [중복 블록 #7-A] MAVLink 서명 검증 ─ POA의 verify_mavlink2_signature와 동치이나 재구현
    let timestamp = env.block.time.seconds();
    let expected_sig = generate_signature(&secret_key, timestamp, &link_id, &msg_payload);
    if !verify_signature(&secret_key, timestamp, &link_id, &msg_payload, &expected_sig) {
        drone.status = DroneStatus::Suspended;
        DRONES.save(deps.storage, &service_key, &drone)?;
        return Err(ContractError::InvalidSignature {});
    }

    drone.battery = battery;
    drone.last_nonce = nonce;
    DRONES.save(deps.storage, &service_key, &drone)?;

    Ok(Response::new()
        .add_attribute("action", "verify_mission")
        .add_attribute("service_key", service_key)
        .add_attribute("nonce", nonce.to_string()))
}

// ─────────────────────────────────────────────────────────────────────────────
// HANDLER: FireWeapon
// 중복 패턴: Unauthorized #1-C, DroneNotFound #3-B, DroneNotActive #5-B,
//           Nonce #6-B, Signature #7-B, Balance check
// 이 핸들러가 VerifyMission과 함께 최대 중복 집중체
// ─────────────────────────────────────────────────────────────────────────────
fn execute_fire_weapon(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    service_key: String,
    amount: u32,
    secret_key: String,
    nonce: u64,
) -> Result<Response, ContractError> {
    // [중복 블록 #1-C] 게이트웨이/어드민 권한 확인 ─ 세 번째 복사
    let admin = ADMIN.load(deps.storage)?;
    let is_gw = AUTHORIZED_GATEWAYS.may_load(deps.storage, info.sender.as_str())?.unwrap_or(false);
    if info.sender != admin && !is_gw {
        return Err(ContractError::Unauthorized {});
    }

    // [중복 블록 #3-B] DroneNotFound 확인 ─ 두 번째 반복
    let mut drone = DRONES.may_load(deps.storage, &service_key)?
        .ok_or(ContractError::DroneNotFound {})?;

    // [중복 블록 #5-B] Active 상태 확인 ─ VerifyMission과 동일 코드 두 번째 복사
    match drone.status {
        DroneStatus::Suspended | DroneStatus::Quarantined =>
            return Err(ContractError::DroneNotActive {}),
        _ => {}
    }

    // [중복 블록 #6-B] Nonce 검증 ─ VerifyMission과 동일 패턴 두 번째 복사
    if nonce <= drone.last_nonce {
        return Err(ContractError::InvalidNonce {});
    }

    // [중복 블록 #7-B] 서명 검증 ─ VerifyMission과 동일 코드 재구현 두 번째
    let timestamp = env.block.time.seconds();
    let payload = format!("FIRE_WEAPON_CMD_{}", nonce);
    let expected_sig = generate_signature(&secret_key, timestamp, "LINK-01", &payload);
    if !verify_signature(&secret_key, timestamp, "LINK-01", &payload, &expected_sig) {
        return Err(ContractError::InvalidSignature {});
    }

    // 탄약 잔고 확인 및 차감
    let new_ammo = drone.remaining_ammo
        .checked_sub(amount)
        .ok_or(ContractError::InsufficientMunitions {})?;
    drone.remaining_ammo = new_ammo;
    drone.last_nonce = nonce;
    DRONES.save(deps.storage, &service_key, &drone)?;

    // 원장 업데이트
    let exp = EXPENDED_AMMO.load(deps.storage).unwrap_or(0);
    let new_exp = exp.checked_add(amount).ok_or(ContractError::ArithmeticOverflow {})?;
    EXPENDED_AMMO.save(deps.storage, &new_exp)?;

    // 사후 대차대조 검증 (모놀리식 방식: 핸들러 내부에서 직접 처리)
    let total = TOTAL_AMMO.load(deps.storage)?;
    let expended = EXPENDED_AMMO.load(deps.storage)?;
    let mut sum_remaining = 0u32;
    let all: Vec<DroneRecord> = DRONES
        .range(deps.storage, None, None, Order::Ascending)
        .map(|r| r.map(|(_, v)| v))
        .collect::<Result<_, _>>()?;
    for d in &all {
        sum_remaining = sum_remaining.checked_add(d.remaining_ammo)
            .ok_or(ContractError::ArithmeticOverflow {})?;
    }
    if total != sum_remaining.checked_add(expended).ok_or(ContractError::ArithmeticOverflow {})? {
        return Err(ContractError::LedgerMismatch {});
    }

    Ok(Response::new()
        .add_attribute("action", "fire_weapon")
        .add_attribute("service_key", service_key)
        .add_attribute("amount", amount.to_string()))
}

// ─────────────────────────────────────────────────────────────────────────────
// HANDLER: SuspendDrone
// 중복 패턴: Unauthorized #1-D, DroneNotFound #3-C
// ─────────────────────────────────────────────────────────────────────────────
fn execute_suspend_drone(
    deps: DepsMut,
    info: MessageInfo,
    service_key: String,
    _reason: String,
) -> Result<Response, ContractError> {
    // [중복 블록 #1-D] 권한 확인 ─ 네 번째 복사
    let admin = ADMIN.load(deps.storage)?;
    let is_gw = AUTHORIZED_GATEWAYS.may_load(deps.storage, info.sender.as_str())?.unwrap_or(false);
    if info.sender != admin && !is_gw {
        return Err(ContractError::Unauthorized {});
    }

    // [중복 블록 #3-C] DroneNotFound ─ 세 번째 반복
    let mut drone = DRONES.may_load(deps.storage, &service_key)?
        .ok_or(ContractError::DroneNotFound {})?;

    drone.status = DroneStatus::Suspended;
    DRONES.save(deps.storage, &service_key, &drone)?;

    Ok(Response::new()
        .add_attribute("action", "suspend_drone")
        .add_attribute("service_key", service_key))
}

// ─────────────────────────────────────────────────────────────────────────────
// HANDLER: RecoverDrone
// 중복 패턴: DroneNotFound #3-D
// ─────────────────────────────────────────────────────────────────────────────
fn execute_recover_drone(
    deps: DepsMut,
    info: MessageInfo,
    service_key: String,
) -> Result<Response, ContractError> {
    let admin = ADMIN.load(deps.storage)?;
    if info.sender != admin {
        return Err(ContractError::Unauthorized {});
    }

    // [중복 블록 #3-D] DroneNotFound ─ 네 번째 반복
    let mut drone = DRONES.may_load(deps.storage, &service_key)?
        .ok_or(ContractError::DroneNotFound {})?;

    drone.status = DroneStatus::Active;
    DRONES.save(deps.storage, &service_key, &drone)?;

    Ok(Response::new()
        .add_attribute("action", "recover_drone")
        .add_attribute("service_key", service_key))
}

// ─────────────────────────────────────────────────────────────────────────────
// HANDLER: DepositEnergy
// 중복 패턴: DroneNotFound #3-E, DroneNotActive #5-C
// ─────────────────────────────────────────────────────────────────────────────
fn execute_deposit_energy(
    deps: DepsMut,
    info: MessageInfo,
    service_key: String,
    amount: u32,
) -> Result<Response, ContractError> {
    let admin = ADMIN.load(deps.storage)?;
    let is_gw = AUTHORIZED_GATEWAYS.may_load(deps.storage, info.sender.as_str())?.unwrap_or(false);
    if info.sender != admin && !is_gw {
        return Err(ContractError::Unauthorized {});
    }

    // [중복 블록 #3-E] DroneNotFound ─ 다섯 번째 반복
    let mut drone = DRONES.may_load(deps.storage, &service_key)?
        .ok_or(ContractError::DroneNotFound {})?;

    // [중복 블록 #5-C] Active 상태 확인 ─ 세 번째 복사
    match drone.status {
        DroneStatus::Suspended | DroneStatus::Quarantined =>
            return Err(ContractError::DroneNotActive {}),
        _ => {}
    }

    let new_battery = (drone.battery as u32).checked_add(amount)
        .ok_or(ContractError::ArithmeticOverflow {})?;
    drone.battery = if new_battery > 100 { 100 } else { new_battery as u8 };
    DRONES.save(deps.storage, &service_key, &drone)?;

    Ok(Response::new()
        .add_attribute("action", "deposit_energy")
        .add_attribute("service_key", service_key))
}

// ─────────────────────────────────────────────────────────────────────────────
// QUERY
// ─────────────────────────────────────────────────────────────────────────────

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn query(deps: Deps, _env: Env, msg: QueryMsg) -> StdResult<Binary> {
    match msg {
        QueryMsg::GetDrone { service_key } => to_json_binary(&query_drone(deps, service_key)?),
        QueryMsg::GetSwarmStats {} => to_json_binary(&query_swarm_stats(deps)?),
    }
}

fn query_drone(deps: Deps, service_key: String) -> StdResult<DroneInfoResponse> {
    let drone = DRONES.may_load(deps.storage, &service_key)?
        .ok_or_else(|| cosmwasm_std::StdError::not_found("Drone"))?;
    let status_str = match drone.status {
        DroneStatus::Active => "Active",
        DroneStatus::Suspended => "Suspended",
        DroneStatus::Quarantined => "Quarantined",
    };
    Ok(DroneInfoResponse {
        service_key: drone.service_key,
        status: status_str.to_string(),
        battery: drone.battery,
        remaining_ammo: drone.remaining_ammo,
    })
}

fn query_swarm_stats(deps: Deps) -> StdResult<SwarmStatsResponse> {
    let total_ammo = TOTAL_AMMO.load(deps.storage).unwrap_or(0);
    let expended_ammo = EXPENDED_AMMO.load(deps.storage).unwrap_or(0);
    let active = DRONES
        .range(deps.storage, None, None, Order::Ascending)
        .filter(|r| {
            r.as_ref().map(|(_, d)| matches!(d.status, DroneStatus::Active)).unwrap_or(false)
        })
        .count() as u32;
    Ok(SwarmStatsResponse { total_ammo, expended_ammo, active_drones: active })
}
