use cosmwasm_schema::cw_serde;
use cosmwasm_std::Addr;
use cw_storage_plus::{Item, Map};

#[cw_serde]
pub struct ActorInfo {
    pub gov_hash: String,
    pub wallet_uuid: String,
    pub service_key: String,
    pub actor_type: String,
    pub status: String, // "Active", "Suspended"
}

#[cw_serde]
pub struct AccountDetail {
    pub owner_did: String,
    pub owner_name: String,
    pub balance: u128,
    pub lock_until: Option<u64>,
}

pub const ADMIN: Item<Addr> = Item::new("admin");
pub const ACTORS: Map<&str, ActorInfo> = Map::new("actors");
pub const ACCOUNTS: Map<&str, AccountDetail> = Map::new("accounts");
pub const TOTAL_SUPPLY: Item<u128> = Item::new("total_supply");
