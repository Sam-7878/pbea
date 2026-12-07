use cosmwasm_schema::cw_serde;
use cw_storage_plus::{Item, Map};

#[cw_serde]
pub enum DroneStatus {
    Active,
    Suspended,
    Quarantined,
}

#[cw_serde]
pub struct DroneRecord {
    pub service_key: String,
    pub status: DroneStatus,
    pub battery: u8,
    pub remaining_ammo: u32,
    pub last_nonce: u64,
}

pub const ADMIN: Item<cosmwasm_std::Addr> = Item::new("admin");
pub const AUTHORIZED_GATEWAYS: Map<&str, bool> = Map::new("gateways");
pub const DRONES: Map<&str, DroneRecord> = Map::new("drones");
pub const TOTAL_AMMO: Item<u32> = Item::new("total_ammo");
pub const EXPENDED_AMMO: Item<u32> = Item::new("expended_ammo");
