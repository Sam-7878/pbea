use cosmwasm_schema::cw_serde;
use cw_storage_plus::{Item, Map};

/// 계좌 데이터 모델 (PSD2/ISO 20022 단순화 스키마)
#[cw_serde]
pub struct BankAccount {
    pub account_id: String,
    pub owner: String,
    pub balance: u64,
    pub is_frozen: bool,
    pub kyc_verified: bool,
}

/// 어드민 주소
pub const ADMIN: Item<cosmwasm_std::Addr> = Item::new("admin");

/// 일일 이체 한도
pub const DAILY_TRANSFER_LIMIT: Item<u64> = Item::new("daily_limit");

/// 계좌 맵 (account_id → BankAccount)
pub const ACCOUNTS: Map<&str, BankAccount> = Map::new("accounts");

/// KYC 맵 (account_id → bool) — 의도적 중복: ACCOUNTS에도 kyc_verified가 있으나
/// 모놀리식 특성상 별도 KYC 저장소도 유지 (검증 중복 패턴 강화)
pub const KYC_STATUS: Map<&str, bool> = Map::new("kyc_status");

/// 전체 계좌 수 카운터
pub const TOTAL_ACCOUNTS: Item<u64> = Item::new("total_accounts");

/// 전체 원장 잔고 합계
pub const TOTAL_BALANCE: Item<u64> = Item::new("total_balance");

/// 총 이체 횟수
pub const TOTAL_TRANSFERS: Item<u64> = Item::new("total_transfers");
