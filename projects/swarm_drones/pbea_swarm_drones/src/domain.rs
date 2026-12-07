//! Swarm Drones domain types, AACO operations, spatial/kinematics validators,
//! and request/response structures.

use poa_core::RiskEvidence;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DroneType {
    Recon,
    Strike,
    Gcs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DroneStatus {
    Active,
    Flagged,
    Suspended,
    Quarantined,
    Recovered,
}

impl DroneStatus {
    /// Strict ZTA 5-stage lifecycle transition rules.
    pub fn can_transition_to(self, target: Self) -> bool {
        match self {
            Self::Active => matches!(target, Self::Flagged | Self::Suspended | Self::Quarantined),
            Self::Flagged => matches!(
                target,
                Self::Active | Self::Suspended | Self::Quarantined | Self::Recovered
            ),
            Self::Suspended => matches!(target, Self::Quarantined | Self::Recovered),
            Self::Quarantined => false,
            Self::Recovered => matches!(target, Self::Active | Self::Suspended | Self::Quarantined),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DroneActorProfile {
    pub service_key: String,
    pub gov_hash: String,
    pub hardware_uuid: String,
    pub drone_type: DroneType,
    pub status: DroneStatus,
    pub current_battery: u8,
    pub remaining_ammo: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mavlink2Header {
    pub system_id: u8,
    pub message_id: u32,
    pub link_id: String,
    pub timestamp: u32,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmMissionContext {
    pub packet_timestamp: u32,
    pub position_x: i32,
    pub position_y: i32,
    pub position_z: i32,
    pub api_scope: String,
    pub requester_did: String,
}

impl SwarmMissionContext {
    /// Verifies operational bounds `X:[0,1000], Y:[0,1000], Z:[0,500]` and
    /// excludes No-Fly Zone `X:[400,600] x Y:[400,600]`.
    pub fn verify_geofencing(&self) -> Result<(), String> {
        if self.position_x < 0
            || self.position_x > 1000
            || self.position_y < 0
            || self.position_y > 1000
            || self.position_z < 0
            || self.position_z > 500
        {
            return Err("Position out of bounds".to_owned());
        }
        if self.position_x >= 400
            && self.position_x <= 600
            && self.position_y >= 400
            && self.position_y <= 600
        {
            return Err("Inside No-Fly Zone (NFZ)".to_owned());
        }
        Ok(())
    }
}

/// Symmetric round-to-nearest coordinate scaling to eliminate negative-axis truncation bias.
pub fn scale_coordinate(value: f64, scale: i32) -> Result<i32, String> {
    if !value.is_finite() {
        return Err("Coordinate value must be finite".to_owned());
    }
    if scale <= 0 {
        return Err("Coordinate scale must be > 0".to_owned());
    }
    let scaled = (value * f64::from(scale)).round();
    if scaled > f64::from(i32::MAX) || scaled < f64::from(i32::MIN) {
        return Err("Scaled coordinate overflows i32 bounds".to_owned());
    }
    Ok(scaled as i32)
}

pub fn unscale_coordinate(scaled: i32, scale: i32) -> f64 {
    f64::from(scaled) / f64::from(scale)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KinematicsTelemetry {
    pub pitch: f64,
    pub roll: f64,
    pub yaw: f64,
    pub acceleration: f64,
}

impl KinematicsTelemetry {
    pub fn verify_limits(&self) -> Result<(), String> {
        let pitch_ok = self.pitch.is_finite() && self.pitch.abs() <= 45.0;
        let roll_ok = self.roll.is_finite() && self.roll.abs() <= 45.0;
        let yaw_ok = self.yaw.is_finite() && (0.0..=360.0).contains(&self.yaw);
        let acc_ok =
            self.acceleration.is_finite() && self.acceleration >= 0.0 && self.acceleration <= 20.0;
        if pitch_ok && roll_ok && yaw_ok && acc_ok {
            Ok(())
        } else {
            Err(format!(
                "KINEMATICS VIOLATION: pitch_ok={pitch_ok}, roll_ok={roll_ok}, yaw_ok={yaw_ok}, acc_ok={acc_ok}"
            ))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwarmOperation {
    RegisterDrone,
    VerifyMission,
    CheckSpatial,
    VerifyKinematics,
    VerifyConsensus,
    WithdrawWeapon,
    DepositEnergy,
    MissionWrapUp,
}

impl SwarmOperation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RegisterDrone => "register_drone",
            Self::VerifyMission => "verify_mission",
            Self::CheckSpatial => "check_spatial",
            Self::VerifyKinematics => "verify_kinematics",
            Self::VerifyConsensus => "verify_consensus",
            Self::WithdrawWeapon => "withdraw_weapon",
            Self::DepositEnergy => "deposit_energy",
            Self::MissionWrapUp => "mission_wrap_up",
        }
    }

    pub fn required_scope(self) -> &'static str {
        match self {
            Self::RegisterDrone => "registry_admin",
            Self::VerifyMission => "mission_control",
            Self::CheckSpatial => "recon_inquiry",
            Self::VerifyKinematics => "kinematics_verify",
            Self::VerifyConsensus => "consensus_verify",
            Self::WithdrawWeapon => "strike_control",
            Self::DepositEnergy => "energy_control",
            Self::MissionWrapUp => "settlement",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestContext {
    pub request_id: String,
    pub expiry: u64,
    pub policy_digest: String,
    pub api_scope: String,
    pub request_timestamp: u64,
    pub rate_limit_counter: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SwarmPayload {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gov_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware_uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drone_type: Option<DroneType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initial_ammo: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pop_challenge_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pop_response_hex: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_token: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub battery: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mavlink_header: Option<Mavlink2Header>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub msg_payload: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_key: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub position_x: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub position_y: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub position_z: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requester_did: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub pitch: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roll: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub yaw: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acceleration: Option<f64>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub leader_did: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consensus_signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_read_path: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weapon_signature_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command_expires_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effect_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_height: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finality_depth: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finality_signature_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actuator_receipt: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub mission_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_total_ammo: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_remaining_ammo: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_timestamp: Option<u64>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk_evidence: Option<RiskEvidence>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SwarmRequest {
    pub actor: String,
    pub asset: String,
    pub operation: SwarmOperation,
    pub context: RequestContext,
    pub payload: SwarmPayload,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmResponse {
    pub status_code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_ammo: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_swarm_ammo: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expended_ammo_log: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub battery: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effect_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_proof: Option<String>,
}
