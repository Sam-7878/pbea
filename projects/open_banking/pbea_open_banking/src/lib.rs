//! PBEA-refactored KFTC Open Banking domain crate.
//!
//! Binds KFTC Open Banking operations (`real_name_inquiry`, `balance_inquiry`,
//! `withdraw_transfer`, `deposit_transfer`, `burn_stablecoin`,
//! `settlement_reconcile`, `kftc_relay`) to the shared `poa-core` AACO
//! 5-stage kernel, `poa-protocol` canonical policy inheritance, and
//! `poa-sandbox` process/network compartmentalization plans.

pub mod engine;
pub mod identity;
pub mod kftc;
pub mod ledger;
pub mod policy;

pub use engine::{OpenBankingExecutionResult, OpenBankingPbeaEngine};
pub use identity::{
    ActorStatus, ActorType, IdentityCredential, compute_gov_hash, derive_service_key,
};
pub use kftc::{
    BankingOperation, BankingPayload, KftcResponse, OpenBankingRequest, RequestContext,
};
pub use ledger::{BankAccount, BankingLedgerState, GraphDeltaEvent};
pub use policy::{LoadedWorkerPolicy, load_open_banking_policies};
