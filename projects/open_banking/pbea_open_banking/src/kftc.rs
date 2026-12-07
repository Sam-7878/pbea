//! KFTC Open Banking AACO request/response types and operation definitions.

use poa_core::RiskEvidence;
use serde::{Deserialize, Serialize};

/// Supported KFTC Open Banking operations bound to PBEA policy operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BankingOperation {
    RealNameInquiry,
    BalanceInquiry,
    WithdrawTransfer,
    DepositTransfer,
    BurnStablecoin,
    SettlementReconcile,
    KftcRelay,
}

impl BankingOperation {
    /// Canonical operation identifier used in `poa-protocol` policy specifications.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RealNameInquiry => "real_name_inquiry",
            Self::BalanceInquiry => "balance_inquiry",
            Self::WithdrawTransfer => "withdraw_transfer",
            Self::DepositTransfer => "deposit_transfer",
            Self::BurnStablecoin => "burn_stablecoin",
            Self::SettlementReconcile => "settlement_reconcile",
            Self::KftcRelay => "kftc_relay",
        }
    }

    /// Required OAuth/KFTC scope for this operation.
    pub const fn required_scope(self) -> &'static str {
        match self {
            Self::RealNameInquiry | Self::BalanceInquiry => "inquiry",
            Self::WithdrawTransfer | Self::DepositTransfer | Self::BurnStablecoin => "transfer",
            Self::SettlementReconcile => "settlement",
            Self::KftcRelay => "relay",
        }
    }
}

/// Request context validated by the PBEA authorize/validate stages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestContext {
    pub request_id: String,
    pub expiry: u64,
    pub policy_digest: String,
    pub api_scope: String,
    pub request_timestamp: u64,
    pub rate_limit_counter: u32,
}

/// Domain payload carried by an Open Banking AACO transition request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BankingPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bank_code_std: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_num: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterparty_account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<u128>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_did: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gov_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tran_dtime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settlement_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_total_supply: Option<u128>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kftc_payload: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_evidence: Option<RiskEvidence>,
}

/// Incoming KFTC Open Banking transition request matching
/// `projects/open_banking/resources/schemas/open-banking-transition-request.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenBankingRequest {
    pub actor: String,
    pub asset: String,
    pub operation: BankingOperation,
    pub context: RequestContext,
    pub payload: BankingPayload,
}

/// Standardized KFTC-style execution response produced alongside the PBEA outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KftcResponse {
    pub rsp_code: String,
    pub rsp_msg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_num: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_holder_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_amt: Option<u128>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_supply: Option<u128>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settlement_status: Option<String>,
}
