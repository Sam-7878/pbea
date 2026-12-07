use cosmwasm_std::{Addr, Binary};
use cw_storage_plus::{Item, Map};
use drone_common::types::DroneActorProfile;

/// Contract administrator
pub const ADMIN: Item<Addr> = Item::new("admin");

/// Authorized GCS/Gateway addresses allowed to submit missions
pub const AUTHORIZED_GATEWAYS: Map<&str, bool> = Map::new("gateways");

/// Ed25519 public key bound to each authorized command gateway.
pub const GATEWAY_PUBLIC_KEYS: Map<&str, Binary> = Map::new("gateway_public_keys");

/// Drone Actor Profiles database: ServiceKey -> DroneActorProfile
pub const DRONE_ACTORS: Map<&str, DroneActorProfile> = Map::new("drone_actors");

/// Monotonic transaction nonce mapping: ServiceKey -> Last seen Nonce
pub const MISSION_NONCE: Map<&str, u64> = Map::new("mission_nonce");

/// Total ammunition assigned to the swarm fleet (double-entry asset source invariant)
pub const TOTAL_SWARM_AMMO: Item<u32> = Item::new("total_swarm_ammo");

/// Total log of expended ammunition (double-entry asset destination invariant)
pub const EXPENDED_AMMO_LOG: Item<u32> = Item::new("expended_ammo_log");

/// Sliding replay window storage per drone-link pair: (ServiceKey, LinkId) -> SlidingReplayWindow
pub const REPLAY_WINDOW: Map<(&str, &str), drone_common::replay_window::SlidingReplayWindow> =
    Map::new("replay_window");

/// Audit trail for drone lifecycle phase changes: (ServiceKey, BlockHeight) -> NullifierState
pub const DRONE_STATE_HISTORY: Map<(&str, u64), drone_common::NullifierState> =
    Map::new("drone_state_history");

/// Storage format for prepared but uncommitted tactical mutations (e.g. WithdrawWeapon details)
#[cosmwasm_schema::cw_serde]
pub struct StoredPendingEffect {
    pub commander_did: String,
    pub target_drone_did: String,
    pub mutation_value: u32,
    pub asset_type: String,
    pub tactical_nonce: u64,
}

/// Queue for pending physical command effects during the Prepare phase: ServiceKey -> StoredPendingEffect
pub const PENDING_EFFECTS: Map<&str, StoredPendingEffect> = Map::new("pending_effects");
