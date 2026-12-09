//! PBEA-refactored KFTC Open Banking domain crate.
//!
//! Binds KFTC Open Banking operations (`real_name_inquiry`, `balance_inquiry`,
//! `withdraw_transfer`, `deposit_transfer`, `burn_stablecoin`,
//! `settlement_reconcile`, `kftc_relay`) to the shared `poa-core` AACO
//! 5-stage kernel, `poa-protocol` canonical policy inheritance, and
//! `poa-sandbox` process/network compartmentalization plans.

pub mod audit;
pub mod engine;
pub mod facade;
pub mod identity;
pub mod kftc;
pub mod ledger;
pub mod planes;
pub mod policy;
pub mod runtime;
pub mod schema;
pub mod storage;

pub use audit::OpenBankingAuditRecord;
pub use engine::{OpenBankingExecutionResult, OpenBankingPbeaEngine};
pub use identity::{
    ActorStatus, ActorType, IdentityCredential, compute_gov_hash, derive_service_key,
};
pub use kftc::{
    BankingOperation, BankingPayload, KftcResponse, OpenBankingRequest, RequestContext,
};
pub use ledger::{BankAccount, BankingLedgerState, GraphDeltaEvent};
pub use planes::{BindingError, BindingMode, BlameMode, BoundIdentities, PlaneState};
pub use policy::{
    LoadedWorkerPolicy, derive_runtime_plan_id, load_open_banking_policies, load_policies_from_dir,
    load_worker_policy_from_dir,
};
pub use schema::{
    CompiledRequestValidator, ExecutionProfile, MAX_JSON_DEPTH, MAX_MESSAGE_BYTES, ParsedHints,
    SchemaError, check_nesting_depth,
};
