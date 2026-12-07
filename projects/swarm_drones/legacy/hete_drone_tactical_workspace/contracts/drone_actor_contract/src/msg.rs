use cosmwasm_schema::{cw_serde, QueryResponses};
use cosmwasm_std::Binary;
use drone_common::types::{DroneActorProfile, DroneType, Mavlink2Header, SwarmMissionContext};

#[cw_serde]
pub struct InstantiateMsg {
    pub admin: String,
    pub authorized_gateways: Vec<String>,
    pub gateway_public_keys: Vec<GatewayPublicKey>,
}

#[cw_serde]
pub struct GatewayPublicKey {
    pub address: String,
    pub ed25519_public_key: Binary,
}

#[cw_serde]
pub enum ExecuteMsg {
    /// 3-Key DID 식별 무결성을 최초 검증하고 온체인 드론 신원을 등록
    RegisterDrone {
        gov_hash: String,
        hardware_uuid: String,
        service_key: String,
        drone_type: DroneType,
        initial_ammo: u32,
        domain_id: Option<String>,
        epoch: Option<u64>,
    },
    /// 미션 패킷 무결성 검증 및 전술 Nonce 정산
    VerifyMission {
        service_key: String,
        nonce: u64,
        battery: u8,
        header: Mavlink2Header,
        msg_payload: String,
        secret_key: String, // Simulating TEE/HSM stored channel secret key verification
        session_token: Option<u64>,
    },
    /// 드론이 탈취되거나 격추되었을 때 상태 강제 전이 (Active -> Compromised / Destroyed)
    UpdateStatus {
        service_key: String,
        status: String, // "Compromised" or "Destroyed" (will map to NullifierState)
    },
    /// 게이트웨이 권한 관리 (관리자 전용)
    AddGateway {
        address: String,
        ed25519_public_key: Binary,
    },
    /// 무장 발사 명령 (출금 이체에 대응)
    WithdrawWeapon {
        service_key: String,
        amount: u32,
        signature: Binary,
        nonce: u64,
        expires_at: u64,
    },
    /// 에너지 충전 명령 (입금 이체에 대응)
    DepositEnergy { service_key: String, amount: u32 },
}

#[cw_serde]
#[derive(QueryResponses)]
pub enum QueryMsg {
    #[returns(DroneResponse)]
    GetDrone { service_key: String },

    #[returns(NonceResponse)]
    GetNonce { service_key: String },

    #[returns(DroneResponse)]
    GetDroneState { service_key: String },

    #[returns(ContextCheckResponse)]
    CheckMissionContext {
        service_key: String,
        context: SwarmMissionContext,
    },

    #[returns(SwarmStatsResponse)]
    GetSwarmStats {},
}

#[cw_serde]
pub struct DroneResponse {
    pub profile: Option<DroneActorProfile>,
}

#[cw_serde]
pub struct NonceResponse {
    pub nonce: u64,
}

#[cw_serde]
pub struct ContextCheckResponse {
    pub is_valid: bool,
    pub service_key: String,
}

#[cw_serde]
pub struct SwarmStatsResponse {
    pub total_swarm_ammo: u32,
    pub expended_ammo_log: u32,
}
