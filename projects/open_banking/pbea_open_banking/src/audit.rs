//! Extended Phase 2 audit record capturing 4-way policy binding and No-Blame metadata.

use poa_core::AuditRecord;
use serde::{Deserialize, Serialize};

use crate::planes::{BindingMode, BlameMode, BoundIdentities};

/// Open Banking audit record extending `poa_core::AuditRecord` with PBEA Task 208
/// bound-composition and `P-heal-nb` blame attribution fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenBankingAuditRecord {
    pub core: AuditRecord,
    pub binding_mode: BindingMode,
    pub blame_mode: BlameMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identities: Option<BoundIdentities>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disagreeing_planes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_transition_digest: Option<String>,
    pub blame_counted: bool,
}
