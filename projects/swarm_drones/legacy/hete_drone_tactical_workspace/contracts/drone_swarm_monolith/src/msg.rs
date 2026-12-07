use cosmwasm_schema::{cw_serde, QueryResponses};

#[cw_serde]
pub struct InstantiateMsg {
    pub admin: String,
    pub authorized_gateways: Vec<String>,
}

#[cw_serde]
pub enum DroneStatus {
    Active,
    Suspended,
    Quarantined,
}

#[cw_serde]
pub enum ExecuteMsg {
    RegisterDrone {
        gov_hash: String,
        hardware_uuid: String,
        service_key: String,
        initial_ammo: u32,
    },
    VerifyMission {
        service_key: String,
        nonce: u64,
        battery: u8,
        link_id: String,
        msg_payload: String,
        secret_key: String,
    },
    FireWeapon {
        service_key: String,
        amount: u32,
        secret_key: String,
        nonce: u64,
    },
    SuspendDrone {
        service_key: String,
        reason: String,
    },
    RecoverDrone {
        service_key: String,
    },
    DepositEnergy {
        service_key: String,
        amount: u32,
    },
}

#[cw_serde]
#[derive(QueryResponses)]
pub enum QueryMsg {
    #[returns(DroneInfoResponse)]
    GetDrone { service_key: String },
    #[returns(SwarmStatsResponse)]
    GetSwarmStats {},
}

#[cw_serde]
pub struct DroneInfoResponse {
    pub service_key: String,
    pub status: String,
    pub battery: u8,
    pub remaining_ammo: u32,
}

#[cw_serde]
pub struct SwarmStatsResponse {
    pub total_ammo: u32,
    pub expended_ammo: u32,
    pub active_drones: u32,
}
