use cosmwasm_schema::cw_serde;
use hete_core::{NullifierState, ContextValidator, ValidationError};

/// MAVLink 2 Message Signing Header specification
/// Maps directly to global drone communication standard fields.
#[cw_serde]
pub struct Mavlink2Header {
    /// System ID identifying the sending drone/GCS (1 byte)
    pub system_id: u8,
    /// Message ID defining packet command type (e.g. MAVLINK_MSG_ID_MISSION_ITEM)
    pub message_id: u32,
    /// 6-byte Link Identifier to distinguish channels
    pub link_id: String,
    /// 4-byte monotonic signature timestamp token
    pub timestamp: u32,
    /// 6-byte SHA-256 derived signature (represented as hex string)
    pub signature: String,
}

/// Drone mission classification type
#[cw_serde]
pub enum DroneType {
    /// Reconnaissance drone (정찰)
    Recon,
    /// Tactical Strike drone (타격)
    Strike,
    /// Ground Control Station (지상 통제소)
    Gcs,
}

/// Operational state profile of registered drones mapped onto the ledger.
/// Uses hete-core's domain-agnostic NullifierState for zero-trust lifecycle tracking.
#[cw_serde]
pub struct DroneActorProfile {
    /// Key 3: Deterministic derived Service Key DID
    pub service_key: String,
    /// Mission type category
    pub drone_type: DroneType,
    /// Lifecycle state: Active, Suspended (Compromised), Voided, PermanentBlacklist (Destroyed)
    pub status: NullifierState,
    /// Battery level percentage (0 to 100)
    pub current_battery: u8,
    /// Remaining ammunition on board
    pub remaining_ammo: u32,
}

/// SwarmMissionContext: Spatial (Geofencing), Temporal, and Scope validation context
#[cw_serde]
pub struct SwarmMissionContext {
    /// Packet creation timestamp (temporal check)
    pub packet_timestamp: u32,
    /// 3D Coordinates X
    pub position_x: i32,
    /// 3D Coordinates Y
    pub position_y: i32,
    /// 3D Coordinates Z (Altitude)
    pub position_z: i32,
    /// Tactical operation scope (e.g., recon_inquiry, strike_control)
    pub api_scope: String,
    /// DID of the requesting entity (GCS or lead drone)
    pub requester_did: String,
}

impl ContextValidator for SwarmMissionContext {
    fn verify_temporal_window(&self, current_time: u64, allowed_drift: u64) -> Result<(), ValidationError> {
        let diff = if self.packet_timestamp as u64 > current_time {
            self.packet_timestamp as u64 - current_time
        } else {
            current_time - self.packet_timestamp as u64
        };
        if diff > allowed_drift {
            return Err(ValidationError::ConstraintViolated("Request timestamp outside of allowed drift window".to_string()));
        }
        Ok(())
    }

    fn verify_rate_limit(&self, _max_allowed: u32) -> Result<(), ValidationError> {
        Ok(())
    }

    fn verify_scope(&self, required_scope: &str) -> Result<(), ValidationError> {
        if required_scope == "strike_control" && self.api_scope != "strike_control" {
            return Err(ValidationError::ConstraintViolated("Insufficient tactical scope".to_string()));
        }
        if required_scope == "recon_inquiry" && self.api_scope != "recon_inquiry" && self.api_scope != "strike_control" {
            return Err(ValidationError::ConstraintViolated("Insufficient tactical scope".to_string()));
        }
        Ok(())
    }
}

impl SwarmMissionContext {
    pub fn verify_geofencing(&self) -> Result<(), ValidationError> {
        // Operational Area: X (0~1000), Y (0~1000), Z (0~500)
        if self.position_x < 0 || self.position_x > 1000
            || self.position_y < 0 || self.position_y > 1000
            || self.position_z < 0 || self.position_z > 500 
        {
            return Err(ValidationError::ConstraintViolated("Position out of bounds".to_string()));
        }

        // NFZ: X (400~600), Y (400~600)
        if self.position_x >= 400 && self.position_x <= 600
            && self.position_y >= 400 && self.position_y <= 600 
        {
            return Err(ValidationError::ConstraintViolated("Inside No-Fly Zone (NFZ)".to_string()));
        }

        Ok(())
    }
}

/// TacticalAssetPayload represents tactical mutation parameters (e.g. Ammo fire or Battery charge)
#[cw_serde]
pub struct TacticalAssetPayload {
    pub commander_did: String,
    pub target_drone_did: String,
    pub mutation_value: u32,
    pub asset_type: String, // "Ammo" or "Battery"
    pub tactical_nonce: u64,
}

/// GraphDeltaPayload represents OLAP graph delta streaming format
#[cw_serde]
pub struct GraphDeltaPayload {
    pub block_height: u64,
    pub tx_type: String, // "Fire", "Recharge", "Deploy"
    pub source_drone_did: String,
    pub target_coordinate_hash: String,
    pub weight: u32,
    pub timestamp: u64,
}

/// OpenAPI Wrap-Up batch settlement request
#[cw_serde]
pub struct TacticalMissionWrapUpRequest {
    pub mission_id: String,
    pub total_expended_ammo: u32,
    pub end_timestamp: u64,
}

/// OpenAPI Wrap-Up batch settlement response
#[cw_serde]
pub struct TacticalMissionWrapUpResponse {
    pub status: String, // "Approved", "MismatchedLedgerBalance"
    pub onchain_total_supply: u32,
    pub offchain_graph_sum: u32,
    pub reconciliation_error: Option<String>,
}

/// OpenAPI Tx History request
#[cw_serde]
pub struct TacticalCommandHistoryRequest {
    pub service_key: String,
}

/// OpenAPI Tx History response
#[cw_serde]
pub struct TacticalCommandHistoryResponse {
    pub service_key: String,
    pub history: Vec<GraphDeltaPayload>,
}

/// TASK 3: 대칭 정수 스케일링 (Round-to-Nearest)
/// Converts a float coordinate (e.g., latitude/longitude) to a scaled integer representation.
/// Uses standard rounding to prevent directional bias in negative coordinates.
pub fn scale_coordinate(value: f64, scale: i32) -> Result<i32, ValidationError> {
    if !value.is_finite() {
        return Err(ValidationError::ConstraintViolated("Coordinate value must be finite".to_string()));
    }
    let scaled = value * (scale as f64);
    // round() rounds half away from zero, which is symmetric for both positive and negative values
    let rounded = scaled.round();
    
    if rounded > (i32::MAX as f64) || rounded < (i32::MIN as f64) {
        return Err(ValidationError::ConstraintViolated("Scaled coordinate overflows i32 bounds".to_string()));
    }
    
    Ok(rounded as i32)
}

/// Converts a scaled integer coordinate back to float
pub fn unscale_coordinate(scaled: i32, scale: i32) -> f64 {
    (scaled as f64) / (scale as f64)
}

/// Implement NullifierLifecycle for DroneActorProfile to support ZTA state transitions
impl hete_core::NullifierLifecycle for DroneActorProfile {
    fn derive_nullifier(&self, key_material: &str, session_id: &str) -> String {
        hete_core::derive_nullifier_hash(key_material, session_id)
    }
}
