use cosmwasm_schema::{cw_serde, QueryResponses};

// ── Instantiate ──

#[cw_serde]
pub struct InstantiateMsg {
    pub admin: String,
    pub daily_transfer_limit: u64,
}

// ── Execute ──

#[cw_serde]
pub enum ExecuteMsg {
    /// 계좌 개설 (B2 모놀리식: KYC 사전 확인 없이 등록 후 별도 VerifyKyc 호출 필요)
    OpenAccount {
        account_id: String,
        owner: String,
        initial_balance: u64,
    },
    /// KYC 인증 (모놀리식: 각 거래 핸들러마다 KYC 확인 코드 중복 배치됨)
    VerifyKyc {
        account_id: String,
    },
    /// 계좌간 이체 (모놀리식: 조건 검증 완전 중복 — AccountNotFound, KYC, Frozen, Balance 각각 재확인)
    Transfer {
        from_account_id: String,
        to_account_id: String,
        amount: u64,
        memo: Option<String>,
    },
    /// 계좌 동결 (모놀리식: 어드민 확인 + AccountNotFound 확인 중복)
    FreezeAccount {
        account_id: String,
        reason: String,
    },
    /// 계좌 동결 해제 (모놀리식: 어드민 확인 + AccountNotFound 확인 또 중복)
    UnfreezeAccount {
        account_id: String,
    },
    /// 잔고 입금 (모놀리식: AccountNotFound, Frozen 확인 또 중복)
    Deposit {
        account_id: String,
        amount: u64,
    },
    /// 출금 (모놀리식: AccountNotFound, KYC, Frozen, Balance 전체 또 중복)
    Withdraw {
        account_id: String,
        amount: u64,
    },
}

// ── Query ──

#[cw_serde]
#[derive(QueryResponses)]
pub enum QueryMsg {
    #[returns(AccountResponse)]
    GetAccount { account_id: String },
    #[returns(LedgerStatsResponse)]
    GetLedgerStats {},
    #[returns(KycStatusResponse)]
    GetKycStatus { account_id: String },
}

// ── Responses ──

#[cw_serde]
pub struct AccountResponse {
    pub account_id: String,
    pub owner: String,
    pub balance: u64,
    pub is_frozen: bool,
    pub kyc_verified: bool,
}

#[cw_serde]
pub struct LedgerStatsResponse {
    pub total_accounts: u64,
    pub total_balance: u64,
    pub total_transfers: u64,
}

#[cw_serde]
pub struct KycStatusResponse {
    pub account_id: String,
    pub kyc_verified: bool,
}
