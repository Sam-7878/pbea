use cosmwasm_schema::{cw_serde, QueryResponses};

#[cw_serde]
pub struct InstantiateMsg {
    pub admin: String,
}

#[cw_serde]
pub enum ExecuteMsg {
    RegisterActor {
        gov_hash: String,
        wallet_uuid: String,
        service_key: String,
        actor_type: String,
    },
    SuspendActor {
        service_key: String,
    },
    RegisterAccount {
        account_number: String,
        owner_did: String,
        owner_name: String,
        balance: u128,
        lock_until: Option<u64>,
    },
    WithdrawTransfer {
        sender_account: String,
        recipient_account: String,
        requester_did: String,
        amount: u128,
    },
    DepositTransfer {
        sender_account: String,
        recipient_account: String,
        requester_did: String,
        amount: u128,
    },
    BurnStablecoin {
        account_number: String,
        amount: u128,
    },
}

#[cw_serde]
#[derive(QueryResponses)]
pub enum QueryMsg {
    #[returns(ActorResponse)]
    GetActor { service_key: String },
    #[returns(VerifyResponse)]
    VerifyActor { service_key: String },
    #[returns(RealNameResponse)]
    CheckRealName { account_number: String },
    #[returns(BalanceResponse)]
    GetBalance { account_number: String, requester_did: String },
}

#[cw_serde]
pub struct ActorResponse {
    pub gov_hash: String,
    pub wallet_uuid: String,
    pub service_key: String,
    pub actor_type: String,
    pub status: String,
}

#[cw_serde]
pub struct VerifyResponse {
    pub is_valid: bool,
    pub status: String,
}

#[cw_serde]
pub struct RealNameResponse {
    pub account_holder_name: String,
    pub status: String,
}

#[cw_serde]
pub struct BalanceResponse {
    pub balance: u128,
    pub available_balance: u128,
}
