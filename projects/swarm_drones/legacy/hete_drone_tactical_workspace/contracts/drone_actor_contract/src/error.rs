use cosmwasm_std::StdError;
use thiserror::Error;

#[derive(Error, Debug, PartialEq)]
pub enum ContractError {
    #[error("{0}")]
    Std(#[from] StdError),

    #[error("Unauthorized: sender is not the authorized admin or gateway")]
    Unauthorized {},

    #[error("Drone identity spoofing detected: 3-Key ServiceKey verification failed")]
    DroneSpoofingDetected {},

    #[error("Gateway Ed25519 public key must be exactly 32 bytes")]
    InvalidGatewayPublicKey {},

    #[error("Authorized gateway has no registered Ed25519 public key")]
    GatewayKeyNotRegistered {},

    #[error("Safety-critical command has expired")]
    CommandExpired {},

    #[error("Drone identity already registered on the ledger")]
    DroneAlreadyRegistered {},

    #[error("Drone identity not found on the ledger")]
    DroneNotFound {},

    #[error("Invalid 전술 Nonce: replay attack or out-of-order packet detected")]
    InvalidNonce {},

    #[error("Temporal window validation failed: timestamp drift too large")]
    TemporalWindowDrift {},

    #[error("Temporal constraints violated: drone battery depleted or flight limit exceeded")]
    BatteryDepleted {},

    #[error("State transition failed: {0}")]
    TransitionFailed(String),

    #[error("Geofencing constraints violated: position out of bounds or inside NFZ")]
    GeofencingViolation {},

    #[error("Unauthorized tactical scope: insufficient privileges for action")]
    UnauthorizedScope {},

    #[error("Arithmetic overflow/underflow detected — ledger invariant unsafe")]
    MismatchedLedgerBalance {},

    #[error("Coordinate scaling error: {0}")]
    CoordinateScalingError(String),
}
