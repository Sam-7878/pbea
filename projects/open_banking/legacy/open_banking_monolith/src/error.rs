use thiserror::Error;
use cosmwasm_std::StdError;

#[derive(Error, Debug, PartialEq)]
pub enum ContractError {
    #[error("{0}")]
    Std(#[from] StdError),

    #[error("Unauthorized: caller is not admin or authorized operator")]
    Unauthorized {},

    #[error("Account not found: the specified account ID does not exist")]
    AccountNotFound {},

    #[error("Account already exists: duplicate registration attempt")]
    AccountAlreadyExists {},

    #[error("Insufficient balance: requested amount exceeds available funds")]
    InsufficientBalance {},

    #[error("Account frozen: this account has been frozen by compliance")]
    AccountFrozen {},

    #[error("KYC not verified: account must pass KYC before transactions")]
    KycNotVerified {},

    #[error("KYC already verified: duplicate KYC submission")]
    KycAlreadyVerified {},

    #[error("Transfer amount zero: cannot process zero-value transfer")]
    ZeroTransferAmount {},

    #[error("Recipient not found: destination account does not exist")]
    RecipientNotFound {},

    #[error("Daily limit exceeded: transfer exceeds daily transaction limit")]
    DailyLimitExceeded {},

    #[error("Arithmetic overflow: ledger balance computation overflowed")]
    ArithmeticOverflow {},

    #[error("Invalid account status: {0}")]
    InvalidStatus(String),
}
