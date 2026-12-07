use thiserror::Error;
use cosmwasm_std::StdError;

#[derive(Error, Debug, PartialEq)]
pub enum ContractError {
    #[error("{0}")]
    Std(#[from] StdError),

    #[error("Unauthorized")]
    Unauthorized {},

    #[error("Drone not found")]
    DroneNotFound {},

    #[error("Drone already registered")]
    DroneAlreadyRegistered {},

    #[error("Drone is not active (quarantined or suspended)")]
    DroneNotActive {},

    #[error("Invalid nonce: replay attack detected or nonce too old")]
    InvalidNonce {},

    #[error("Invalid MAVLink signature: packet integrity check failed")]
    InvalidSignature {},

    #[error("Insufficient munitions: not enough ammo to execute")]
    InsufficientMunitions {},

    #[error("Battery depleted: drone battery is at zero")]
    BatteryDepleted {},

    #[error("Geofencing violation: coordinate out of allowed bounds")]
    GeofencingViolation {},

    #[error("Arithmetic overflow in ledger computation")]
    ArithmeticOverflow {},

    #[error("Ledger invariant violated: double-entry mismatch")]
    LedgerMismatch {},

    #[error("Transition failed: {0}")]
    TransitionFailed(String),
}
