use serde::{Serialize, Deserialize};

// Re-export domain-independent atomic ZTA/POA definitions from the shared hete-core package
pub use hete_core::{
    ActorDescriptor, AtomicTriplet, SecurityError, ValidationError, EngineError, StateProof,
    AtomicStateEngine, IdentityCredential, compute_gov_hash, derive_service_key,
    QueryContext, ContextValidator, AssetStateEngine, OlapEventStreamer
};

/// KFTC standard OAuth 2.0 Token request payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KftcTokenRequest {
    pub grant_type: String,
    pub client_id: String,
    pub client_secret: String,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
}

/// KFTC standard OAuth 2.0 Token response payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KftcTokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub scope: String,
    pub client_use_code: String,
}

/// JWT Custom Claims structure for KFTC Token mimicking.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KftcClaims {
    pub sub: String,          // Client ID or User ID
    pub gov_hash: String,     // Embedded Key 1 for ZTA verification
    pub wallet_uuid: String,  // Embedded Key 2 for ZTA verification
    pub exp: usize,
    pub nonce: String,
}

/// KFTC standard Real Name query request payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KftcRealNameQueryRequest {
    pub bank_code_std: String,
    pub account_num: String,
    pub account_holder_info_type: String, // "R" for resident registration number
    pub account_holder_info: String,      // Hash or RRN
    pub tran_dtime: String,
}

/// KFTC standard Real Name query response payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KftcRealNameQueryResponse {
    pub rsp_code: String,
    pub rsp_msg: String,
    pub bank_code_std: String,
    pub account_num: String,
    pub account_holder_name: String,
}

/// KFTC standard Balance query request payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KftcBalanceQueryRequest {
    pub bank_code_std: String,
    pub account_num: String,
    pub tran_dtime: String,
}

/// KFTC standard Balance query response payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KftcBalanceQueryResponse {
    pub rsp_code: String,
    pub rsp_msg: String,
    pub bank_code_std: String,
    pub account_num: String,
    pub account_amt: u128,
    pub available_amt: u128,
}

/// KFTC standard Withdraw Transfer request payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KftcWithdrawTransferRequest {
    pub bank_code_std: String,
    pub account_num: String,
    pub rrn_hash: String,
    pub amount: u128,
    pub tran_dtime: String,
    pub req_client_num: String, // Recipient client/institution account
}

/// KFTC standard Withdraw Transfer response payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KftcWithdrawTransferResponse {
    pub rsp_code: String,
    pub rsp_msg: String,
    pub bank_code_std: String,
    pub account_num: String,
    pub amount: u128,
    pub tx_id: String,
}

/// KFTC standard Deposit Transfer request payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KftcDepositTransferRequest {
    pub bank_code_std: String,
    pub account_num: String, // Target user account to deposit into
    pub amount: u128,
    pub tran_dtime: String,
    pub req_client_num: String, // Sending institution account
}

/// KFTC standard Deposit Transfer response payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KftcDepositTransferResponse {
    pub rsp_code: String,
    pub rsp_msg: String,
    pub bank_code_std: String,
    pub account_num: String,
    pub amount: u128,
    pub tx_id: String,
}

/// Internal Asset Mutation Payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetTransferPayload {
    pub sender_did: String,
    pub recipient_did: String,
    pub amount: u128,
    pub denom: String,
    pub transaction_nonce: String,
}

/// KFTC standard Settlement notice request payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KftcSettlementNoticeRequest {
    pub settlement_date: String,
    pub total_withdraw_count: u64,
    pub total_withdraw_amount: u128,
    pub total_deposit_count: u64,
    pub total_deposit_amount: u128,
}

/// KFTC standard Settlement notice response payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KftcSettlementNoticeResponse {
    pub rsp_code: String,
    pub rsp_msg: String,
    pub settlement_status: String, // "Approved" or "MismatchedLedgerBalance"
}

/// KFTC standard transaction history request payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KftcTxHistoryRequest {
    pub account_num: String,
    pub from_date: String,
    pub to_date: String,
}

/// KFTC standard transaction history response payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KftcTxHistoryResponse {
    pub rsp_code: String,
    pub rsp_msg: String,
    pub account_num: String,
    pub tx_list: Vec<GraphDeltaPayload>,
}

/// Internal OLAP Graph Delta Payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphDeltaPayload {
    pub block_height: u64,
    pub tx_type: String,      // "Register" or "Transfer"
    pub source_node: String,  // DID
    pub target_node: String,  // DID
    pub weight: u128,         // Amount
    pub timestamp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationRequest {
    pub credential: IdentityCredential,
    pub context: Option<QueryContext>,
    pub current_time: Option<u64>,
    pub required_scope: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationResponse {
    pub valid: bool,
    pub message: String,
}
