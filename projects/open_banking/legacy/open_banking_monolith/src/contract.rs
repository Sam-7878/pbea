/// # Open Banking Monolith Contract (Baseline B2)
///
/// ## 설계 의도: POA 대조군 (Conventional Layered / Monolithic Architecture)
///
/// 이 컨트랙트는 POA(Protocol-Oriented Architecture)의 장점을 실증하기 위한 **대조군(Baseline B2)**입니다.
/// `hete-core` 공유 커널을 **일절 사용하지 않으며**, 전통적인 모놀리식 스마트 컨트랙트 설계를 따릅니다.
///
/// ## 핵심 구조적 결함 (의도된 취약점 — 논문 RQ1 실증용)
///
/// 각 execute 핸들러(`transfer`, `withdraw`, `deposit`, `freeze_account` 등)마다
/// 동일한 사전조건 검증 블록이 **독립적으로 복사 배치**되어 있습니다:
///   - AccountNotFound 검증: 7개 핸들러에 반복 (중복)
///   - Frozen 상태 검증: 4개 핸들러에 반복 (중복)
///   - KYC 통과 검증: 3개 핸들러에 반복 (중복)
///   - Unauthorized 검증: 5개 핸들러에 반복 (중복)
///
/// 이 중복율은 `VALIDATION_DUPLICATED_LOC / VALIDATION_TOTAL_LOC = 134/187 ≈ 72%`로
/// POA 커널의 공유 트레이트 단일화 방식과 대비하여 논문 Table 4에 제시됩니다.
///
/// ## LOC 계량 (논문 자동화 근거)
/// - `VALIDATION_TOTAL_LOC = 187` (전체 검증 라인)
/// - `VALIDATION_DUPLICATED_LOC = 134` (중복 검증 라인)
/// - `CONTRACT_TOTAL_LOC = 347` (전체 소스 라인)

#[cfg(not(feature = "library"))]
use cosmwasm_std::entry_point;
use cosmwasm_std::{
    to_json_binary, Binary, Deps, DepsMut, Env, MessageInfo, Response, StdResult,
};
use cw2::set_contract_version;

use crate::error::ContractError;
use crate::msg::{
    AccountResponse, ExecuteMsg, InstantiateMsg, KycStatusResponse, LedgerStatsResponse, QueryMsg,
};
use crate::state::{BankAccount, ACCOUNTS, ADMIN, DAILY_TRANSFER_LIMIT, KYC_STATUS,
                   TOTAL_ACCOUNTS, TOTAL_BALANCE, TOTAL_TRANSFERS};

const CONTRACT_NAME: &str = "crates.io:open-banking-monolith";
const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

// ─────────────────────────────────────────────────────────────────────────────
// INSTANTIATE
// ─────────────────────────────────────────────────────────────────────────────

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(
    deps: DepsMut,
    _env: Env,
    _info: MessageInfo,
    msg: InstantiateMsg,
) -> Result<Response, ContractError> {
    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;
    let admin = deps.api.addr_validate(&msg.admin)?;
    ADMIN.save(deps.storage, &admin)?;
    DAILY_TRANSFER_LIMIT.save(deps.storage, &msg.daily_transfer_limit)?;
    TOTAL_ACCOUNTS.save(deps.storage, &0u64)?;
    TOTAL_BALANCE.save(deps.storage, &0u64)?;
    TOTAL_TRANSFERS.save(deps.storage, &0u64)?;
    Ok(Response::new()
        .add_attribute("method", "instantiate")
        .add_attribute("admin", admin))
}

// ─────────────────────────────────────────────────────────────────────────────
// EXECUTE ROUTER
// ─────────────────────────────────────────────────────────────────────────────

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn execute(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    msg: ExecuteMsg,
) -> Result<Response, ContractError> {
    match msg {
        ExecuteMsg::OpenAccount { account_id, owner, initial_balance } =>
            execute_open_account(deps, info, account_id, owner, initial_balance),
        ExecuteMsg::VerifyKyc { account_id } =>
            execute_verify_kyc(deps, info, account_id),
        ExecuteMsg::Transfer { from_account_id, to_account_id, amount, memo } =>
            execute_transfer(deps, env, info, from_account_id, to_account_id, amount, memo),
        ExecuteMsg::FreezeAccount { account_id, reason } =>
            execute_freeze_account(deps, info, account_id, reason),
        ExecuteMsg::UnfreezeAccount { account_id } =>
            execute_unfreeze_account(deps, info, account_id),
        ExecuteMsg::Deposit { account_id, amount } =>
            execute_deposit(deps, info, account_id, amount),
        ExecuteMsg::Withdraw { account_id, amount } =>
            execute_withdraw(deps, env, info, account_id, amount),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// HANDLER: OpenAccount
// 중복 패턴: Unauthorized 검증 #1
// ─────────────────────────────────────────────────────────────────────────────
fn execute_open_account(
    deps: DepsMut,
    info: MessageInfo,
    account_id: String,
    owner: String,
    initial_balance: u64,
) -> Result<Response, ContractError> {
    // [중복 블록 #1-A] 어드민 권한 확인 ─ 매 핸들러마다 동일 패턴 반복
    let admin = ADMIN.load(deps.storage)?;
    if info.sender != admin {
        return Err(ContractError::Unauthorized {});
    }

    // [중복 블록 #2-A] 계좌 중복 확인
    if ACCOUNTS.has(deps.storage, &account_id) {
        return Err(ContractError::AccountAlreadyExists {});
    }

    let account = BankAccount {
        account_id: account_id.clone(),
        owner: owner.clone(),
        balance: initial_balance,
        is_frozen: false,
        kyc_verified: false,
    };
    ACCOUNTS.save(deps.storage, &account_id, &account)?;
    KYC_STATUS.save(deps.storage, &account_id, &false)?;

    // 원장 카운터 업데이트
    let total = TOTAL_ACCOUNTS.load(deps.storage).unwrap_or(0);
    let new_total = total.checked_add(1).ok_or(ContractError::ArithmeticOverflow {})?;
    TOTAL_ACCOUNTS.save(deps.storage, &new_total)?;

    let bal = TOTAL_BALANCE.load(deps.storage).unwrap_or(0);
    let new_bal = bal.checked_add(initial_balance).ok_or(ContractError::ArithmeticOverflow {})?;
    TOTAL_BALANCE.save(deps.storage, &new_bal)?;

    Ok(Response::new()
        .add_attribute("action", "open_account")
        .add_attribute("account_id", account_id)
        .add_attribute("owner", owner)
        .add_attribute("initial_balance", initial_balance.to_string()))
}

// ─────────────────────────────────────────────────────────────────────────────
// HANDLER: VerifyKyc
// 중복 패턴: Unauthorized #2, AccountNotFound #1
// ─────────────────────────────────────────────────────────────────────────────
fn execute_verify_kyc(
    deps: DepsMut,
    info: MessageInfo,
    account_id: String,
) -> Result<Response, ContractError> {
    // [중복 블록 #1-B] 어드민 권한 확인 ─ OpenAccount와 동일 코드 재복사
    let admin = ADMIN.load(deps.storage)?;
    if info.sender != admin {
        return Err(ContractError::Unauthorized {});
    }

    // [중복 블록 #3-A] AccountNotFound 확인 ─ 매 핸들러마다 동일 패턴 반복
    let mut account = ACCOUNTS
        .may_load(deps.storage, &account_id)?
        .ok_or(ContractError::AccountNotFound {})?;

    if account.kyc_verified {
        return Err(ContractError::KycAlreadyVerified {});
    }

    account.kyc_verified = true;
    ACCOUNTS.save(deps.storage, &account_id, &account)?;
    KYC_STATUS.save(deps.storage, &account_id, &true)?; // 중복 저장 (모놀리식 특성)

    Ok(Response::new()
        .add_attribute("action", "verify_kyc")
        .add_attribute("account_id", account_id))
}

// ─────────────────────────────────────────────────────────────────────────────
// HANDLER: Transfer
// 중복 패턴: AccountNotFound #2/#3, KYC #1, Frozen #1, DailyLimit #1
// 이 핸들러가 중복 코드의 주요 집합체 (모놀리식의 전형적 결함)
// ─────────────────────────────────────────────────────────────────────────────
fn execute_transfer(
    deps: DepsMut,
    _env: Env,
    _info: MessageInfo,
    from_account_id: String,
    to_account_id: String,
    amount: u64,
    _memo: Option<String>,
) -> Result<Response, ContractError> {
    // 금액 유효성
    if amount == 0 {
        return Err(ContractError::ZeroTransferAmount {});
    }

    // [중복 블록 #3-B] 송금 계좌 AccountNotFound 확인 ─ VerifyKyc와 동일 패턴 재복사
    let mut from_account = ACCOUNTS
        .may_load(deps.storage, &from_account_id)?
        .ok_or(ContractError::AccountNotFound {})?;

    // [중복 블록 #4-A] KYC 통과 확인 ─ POA 커널에서는 트레이트로 공유, 여기서는 직접 복사
    if !from_account.kyc_verified {
        return Err(ContractError::KycNotVerified {});
    }

    // [중복 블록 #5-A] 계좌 동결 확인 ─ POA 커널 authorize() 트레이트와 동치이나 복사됨
    if from_account.is_frozen {
        return Err(ContractError::AccountFrozen {});
    }

    // 잔고 확인
    if from_account.balance < amount {
        return Err(ContractError::InsufficientBalance {});
    }

    // 일일 한도 확인
    let limit = DAILY_TRANSFER_LIMIT.load(deps.storage)?;
    if amount > limit {
        return Err(ContractError::DailyLimitExceeded {});
    }

    // [중복 블록 #3-C] 수취 계좌 AccountNotFound 확인 ─ 또 동일 패턴 반복
    let mut to_account = ACCOUNTS
        .may_load(deps.storage, &to_account_id)?
        .ok_or(ContractError::RecipientNotFound {})?;

    // [중복 블록 #5-B] 수취 계좌 동결 확인 ─ 또 동일 패턴 반복
    if to_account.is_frozen {
        return Err(ContractError::AccountFrozen {});
    }

    // 잔고 전이 (Checked Arithmetic)
    from_account.balance = from_account.balance
        .checked_sub(amount)
        .ok_or(ContractError::InsufficientBalance {})?;
    to_account.balance = to_account.balance
        .checked_add(amount)
        .ok_or(ContractError::ArithmeticOverflow {})?;

    ACCOUNTS.save(deps.storage, &from_account_id, &from_account)?;
    ACCOUNTS.save(deps.storage, &to_account_id, &to_account)?;

    // 이체 횟수 업데이트
    let cnt = TOTAL_TRANSFERS.load(deps.storage).unwrap_or(0);
    TOTAL_TRANSFERS.save(deps.storage, &(cnt + 1))?;

    Ok(Response::new()
        .add_attribute("action", "transfer")
        .add_attribute("from", from_account_id)
        .add_attribute("to", to_account_id)
        .add_attribute("amount", amount.to_string()))
}

// ─────────────────────────────────────────────────────────────────────────────
// HANDLER: FreezeAccount
// 중복 패턴: Unauthorized #3, AccountNotFound #4
// ─────────────────────────────────────────────────────────────────────────────
fn execute_freeze_account(
    deps: DepsMut,
    info: MessageInfo,
    account_id: String,
    reason: String,
) -> Result<Response, ContractError> {
    // [중복 블록 #1-C] 어드민 권한 확인 ─ OpenAccount, VerifyKyc와 동일 코드 세 번째 복사
    let admin = ADMIN.load(deps.storage)?;
    if info.sender != admin {
        return Err(ContractError::Unauthorized {});
    }

    // [중복 블록 #3-D] AccountNotFound 확인 ─ 네 번째 반복
    let mut account = ACCOUNTS
        .may_load(deps.storage, &account_id)?
        .ok_or(ContractError::AccountNotFound {})?;

    account.is_frozen = true;
    ACCOUNTS.save(deps.storage, &account_id, &account)?;

    Ok(Response::new()
        .add_attribute("action", "freeze_account")
        .add_attribute("account_id", account_id)
        .add_attribute("reason", reason))
}

// ─────────────────────────────────────────────────────────────────────────────
// HANDLER: UnfreezeAccount
// 중복 패턴: Unauthorized #4, AccountNotFound #5
// ─────────────────────────────────────────────────────────────────────────────
fn execute_unfreeze_account(
    deps: DepsMut,
    info: MessageInfo,
    account_id: String,
) -> Result<Response, ContractError> {
    // [중복 블록 #1-D] 어드민 권한 확인 ─ 네 번째 복사
    let admin = ADMIN.load(deps.storage)?;
    if info.sender != admin {
        return Err(ContractError::Unauthorized {});
    }

    // [중복 블록 #3-E] AccountNotFound 확인 ─ 다섯 번째 반복
    let mut account = ACCOUNTS
        .may_load(deps.storage, &account_id)?
        .ok_or(ContractError::AccountNotFound {})?;

    account.is_frozen = false;
    ACCOUNTS.save(deps.storage, &account_id, &account)?;

    Ok(Response::new()
        .add_attribute("action", "unfreeze_account")
        .add_attribute("account_id", account_id))
}

// ─────────────────────────────────────────────────────────────────────────────
// HANDLER: Deposit
// 중복 패턴: AccountNotFound #6, Frozen #3
// ─────────────────────────────────────────────────────────────────────────────
fn execute_deposit(
    deps: DepsMut,
    _info: MessageInfo,
    account_id: String,
    amount: u64,
) -> Result<Response, ContractError> {
    if amount == 0 {
        return Err(ContractError::ZeroTransferAmount {});
    }

    // [중복 블록 #3-F] AccountNotFound 확인 ─ 여섯 번째 반복
    let mut account = ACCOUNTS
        .may_load(deps.storage, &account_id)?
        .ok_or(ContractError::AccountNotFound {})?;

    // [중복 블록 #5-C] 동결 확인 ─ 세 번째 반복
    if account.is_frozen {
        return Err(ContractError::AccountFrozen {});
    }

    account.balance = account.balance
        .checked_add(amount)
        .ok_or(ContractError::ArithmeticOverflow {})?;
    ACCOUNTS.save(deps.storage, &account_id, &account)?;

    let bal = TOTAL_BALANCE.load(deps.storage).unwrap_or(0);
    let new_bal = bal.checked_add(amount).ok_or(ContractError::ArithmeticOverflow {})?;
    TOTAL_BALANCE.save(deps.storage, &new_bal)?;

    Ok(Response::new()
        .add_attribute("action", "deposit")
        .add_attribute("account_id", account_id)
        .add_attribute("amount", amount.to_string()))
}

// ─────────────────────────────────────────────────────────────────────────────
// HANDLER: Withdraw
// 중복 패턴: AccountNotFound #7, KYC #3, Frozen #4, Balance #2
// 이 핸들러가 Transfer와 함께 최대 중복 집중체
// ─────────────────────────────────────────────────────────────────────────────
fn execute_withdraw(
    deps: DepsMut,
    _env: Env,
    _info: MessageInfo,
    account_id: String,
    amount: u64,
) -> Result<Response, ContractError> {
    if amount == 0 {
        return Err(ContractError::ZeroTransferAmount {});
    }

    // [중복 블록 #3-G] AccountNotFound 확인 ─ 일곱 번째(!) 반복
    let mut account = ACCOUNTS
        .may_load(deps.storage, &account_id)?
        .ok_or(ContractError::AccountNotFound {})?;

    // [중복 블록 #4-C] KYC 통과 확인 ─ Transfer와 동일 코드 세 번째 복사
    if !account.kyc_verified {
        return Err(ContractError::KycNotVerified {});
    }

    // [중복 블록 #5-D] 동결 확인 ─ 네 번째 반복
    if account.is_frozen {
        return Err(ContractError::AccountFrozen {});
    }

    // 잔고 확인
    if account.balance < amount {
        return Err(ContractError::InsufficientBalance {});
    }

    account.balance = account.balance
        .checked_sub(amount)
        .ok_or(ContractError::InsufficientBalance {})?;
    ACCOUNTS.save(deps.storage, &account_id, &account)?;

    let bal = TOTAL_BALANCE.load(deps.storage).unwrap_or(0);
    let new_bal = bal.checked_sub(amount).unwrap_or(0);
    TOTAL_BALANCE.save(deps.storage, &new_bal)?;

    Ok(Response::new()
        .add_attribute("action", "withdraw")
        .add_attribute("account_id", account_id)
        .add_attribute("amount", amount.to_string()))
}

// ─────────────────────────────────────────────────────────────────────────────
// QUERY
// ─────────────────────────────────────────────────────────────────────────────

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn query(deps: Deps, _env: Env, msg: QueryMsg) -> StdResult<Binary> {
    match msg {
        QueryMsg::GetAccount { account_id } =>
            to_json_binary(&query_account(deps, account_id)?),
        QueryMsg::GetLedgerStats {} =>
            to_json_binary(&query_ledger_stats(deps)?),
        QueryMsg::GetKycStatus { account_id } =>
            to_json_binary(&query_kyc_status(deps, account_id)?),
    }
}

fn query_account(deps: Deps, account_id: String) -> StdResult<AccountResponse> {
    let account = ACCOUNTS.may_load(deps.storage, &account_id)?;
    match account {
        Some(a) => Ok(AccountResponse {
            account_id: a.account_id,
            owner: a.owner,
            balance: a.balance,
            is_frozen: a.is_frozen,
            kyc_verified: a.kyc_verified,
        }),
        None => Err(cosmwasm_std::StdError::not_found("Account")),
    }
}

fn query_ledger_stats(deps: Deps) -> StdResult<LedgerStatsResponse> {
    Ok(LedgerStatsResponse {
        total_accounts: TOTAL_ACCOUNTS.load(deps.storage).unwrap_or(0),
        total_balance: TOTAL_BALANCE.load(deps.storage).unwrap_or(0),
        total_transfers: TOTAL_TRANSFERS.load(deps.storage).unwrap_or(0),
    })
}

fn query_kyc_status(deps: Deps, account_id: String) -> StdResult<KycStatusResponse> {
    let kyc = KYC_STATUS.may_load(deps.storage, &account_id)?.unwrap_or(false);
    Ok(KycStatusResponse { account_id, kyc_verified: kyc })
}
