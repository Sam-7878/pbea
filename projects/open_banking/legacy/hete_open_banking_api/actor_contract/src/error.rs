use cosmwasm_std::StdError;
use thiserror::Error;

#[derive(Error, Debug, PartialEq)]
pub enum ContractError {
    #[error("{0}")]
    Std(#[from] StdError),

    #[error("Unauthorized")]
    Unauthorized {},

    #[error("Actor already exists")]
    ActorAlreadyExists {},

    #[error("Actor not found")]
    ActorNotFound {},

    #[error("Invalid service key derivation")]
    InvalidDerivation {},
}
