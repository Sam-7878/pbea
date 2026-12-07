pub mod types;
pub mod crypto;
pub mod replay_window;
pub mod effect_guard;
pub use types::*;
pub use replay_window::*;
pub use effect_guard::*;

// Re-export domain-agnostic ZTA/POA components from hete-core
pub use hete_core::{
    // Triplet & descriptors
    ActorDescriptor, AtomicTriplet, IdentityCredential,
    // Errors
    SecurityError, ValidationError, EngineError,
    // Engine & validator traits
    AtomicStateEngine, AssetStateEngine, ContextValidator,
    // Event streaming
    OlapEventStreamer,
    // POA core traits
    TransactionProtocol, ReconciliationEngine, FraudWriteOffProtocol,
    // State machines
    NullifierState, NullifierLifecycle, StateProof,
    // Basic cryptographic bindings
    compute_gov_hash, derive_service_key,
};
