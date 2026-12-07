//! PBEA-refactored Swarm Drones tactical control domain crate.
//!
//! Binds Swarm Drones operations (`register_drone`, `verify_mission`,
//! `check_spatial`, `verify_kinematics`, `verify_consensus`, `withdraw_weapon`,
//! `deposit_energy`, `mission_wrap_up`) to the shared `poa-core` AACO 5-stage
//! kernel, `poa-protocol` canonical policy inheritance, and `poa-sandbox`
//! process/network compartmentalization plans.

pub mod crypto;
pub mod domain;
pub mod effect_guard;
pub mod engine;
pub mod ledger;
pub mod policy;
pub mod replay;

pub use crypto::{
    DroneCredential, canonical_weapon_command, compute_drone_gov_hash,
    derive_drone_service_key_hkdf, derive_drone_service_key_legacy, generate_mavlink2_signature,
    sign_weapon_command_hmac, verify_mavlink2_signature, verify_weapon_command_hmac,
};
pub use domain::{
    DroneActorProfile, DroneStatus, DroneType, KinematicsTelemetry, Mavlink2Header, RequestContext,
    SwarmMissionContext, SwarmOperation, SwarmPayload, SwarmRequest, SwarmResponse,
    scale_coordinate, unscale_coordinate,
};
pub use effect_guard::{
    CommittedProof, EffectError, EffectRecord, EffectStatus, FinalityVerifier, PreparedEffect,
    RecoveryAction,
};
pub use engine::{SwarmDronesExecutionResult, SwarmDronesPbeaEngine};
pub use ledger::{GraphDeltaEvent, LedgerError, OlapDroneNode, SwarmLedgerState};
pub use policy::{LoadedWorkerPolicy, load_swarm_drones_policies};
pub use replay::{ReplayWindowError, SlidingReplayWindow};
