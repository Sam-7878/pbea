//! PBEA-refactored Swarm Drones tactical control domain crate.
//!
//! Binds Swarm Drones operations (`register_drone`, `verify_mission`,
//! `check_spatial`, `verify_kinematics`, `verify_consensus`, `withdraw_weapon`,
//! `deposit_energy`, `mission_wrap_up`) to the shared `poa-core` AACO 5-stage
//! kernel, `poa-protocol` canonical policy inheritance, `poa-sandbox`
//! process/network compartmentalization plans, and Phase 2 Task 208 4-way
//! bound composition (`planes`, `schema`, `audit`).

pub mod audit;
pub mod crypto;
pub mod domain;
pub mod effect_guard;
pub mod engine;
pub mod ledger;
pub mod planes;
pub mod policy;
pub mod replay;
pub mod schema;

pub use audit::{
    BlameClass, ChainVerifyError, EvidenceSigner, ExternalHmacSigner, O2ForensicSummary,
    SwarmForensicRecord, query_o2_forensics, query_o2_forensics_multi,
};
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
pub use planes::{
    BindingMode, BindingVerdict, BoundIdentities, FastBindingStatus, PlaneName, SwarmPlaneSet,
};
pub use policy::{
    LoadedWorkerPolicy, derive_plan_id, load_policies_from_dir, load_single_policy_from_dir,
    load_swarm_drones_policies,
};
pub use replay::{ReplayWindowError, SlidingReplayWindow};
pub use schema::{CompiledSwarmSchema, RequestPathProfile, SchemaError, SwarmTransitionRequest};
