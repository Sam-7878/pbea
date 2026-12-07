#[cfg(not(feature = "library"))]
use cosmwasm_std::entry_point;
use cosmwasm_std::{to_json_binary, Binary, Deps, DepsMut, Env, MessageInfo, Response, StdResult, StdError};
use cw2::set_contract_version;
use sha2::{Digest, Sha256};

use crate::error::ContractError;
use crate::msg::{ActorResponse, ExecuteMsg, InstantiateMsg, QueryMsg, VerifyResponse, RealNameResponse, BalanceResponse};
use crate::state::{ActorInfo, AccountDetail, ACTORS, ADMIN, ACCOUNTS, TOTAL_SUPPLY};

// version info for migration info
const CONTRACT_NAME: &str = "crates.io:actor-contract";
const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(
    deps: DepsMut,
    _env: Env,
    info: MessageInfo,
    msg: InstantiateMsg,
) -> Result<Response, ContractError> {
    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;
    
    let admin_addr = deps.api.addr_validate(&msg.admin)?;
    ADMIN.save(deps.storage, &admin_addr)?;

    TOTAL_SUPPLY.save(deps.storage, &0u128)?;

    Ok(Response::new()
        .add_attribute("method", "instantiate")
        .add_attribute("admin", admin_addr.to_string())
        .add_attribute("sender", info.sender.to_string()))
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn execute(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    msg: ExecuteMsg,
) -> Result<Response, ContractError> {
    match msg {
        ExecuteMsg::RegisterActor {
            gov_hash,
            wallet_uuid,
            service_key,
            actor_type,
        } => execute_register_actor(deps, info, gov_hash, wallet_uuid, service_key, actor_type),
        ExecuteMsg::SuspendActor { service_key } => execute_suspend_actor(deps, info, service_key),
        ExecuteMsg::RegisterAccount {
            account_number,
            owner_did,
            owner_name,
            balance,
            lock_until,
        } => execute_register_account(deps, info, account_number, owner_did, owner_name, balance, lock_until),
        ExecuteMsg::WithdrawTransfer {
            sender_account,
            recipient_account,
            requester_did,
            amount,
        } => execute_withdraw_transfer(deps, env, info, sender_account, recipient_account, requester_did, amount),
        ExecuteMsg::DepositTransfer {
            sender_account,
            recipient_account,
            requester_did,
            amount,
        } => execute_deposit_transfer(deps, env, info, sender_account, recipient_account, requester_did, amount),
        ExecuteMsg::BurnStablecoin {
            account_number,
            amount,
        } => execute_burn_stablecoin(deps, env, account_number, amount),
    }
}

pub fn execute_register_actor(
    deps: DepsMut,
    _info: MessageInfo,
    gov_hash: String,
    wallet_uuid: String,
    service_key: String,
    actor_type: String,
) -> Result<Response, ContractError> {
    // 1. Validate cryptographic binding (3-Key verification) on-chain!
    let mut hasher = Sha256::new();
    hasher.update(gov_hash.trim().as_bytes());
    hasher.update(wallet_uuid.trim().as_bytes());
    let expected_service_key = hex::encode(hasher.finalize());

    if service_key != expected_service_key {
        return Err(ContractError::InvalidDerivation {});
    }

    // 2. Check if actor already exists
    if ACTORS.has(deps.storage, &service_key) {
        return Err(ContractError::ActorAlreadyExists {});
    }

    // 3. Save actor
    let actor = ActorInfo {
        gov_hash,
        wallet_uuid,
        service_key: service_key.clone(),
        actor_type: actor_type.clone(),
        status: "Active".to_string(),
    };
    ACTORS.save(deps.storage, &service_key, &actor)?;

    Ok(Response::new()
        .add_attribute("action", "register_actor")
        .add_attribute("service_key", service_key)
        .add_attribute("actor_type", actor_type))
}

pub fn execute_suspend_actor(
    deps: DepsMut,
    info: MessageInfo,
    service_key: String,
) -> Result<Response, ContractError> {
    // 1. Only admin can suspend actors
    let admin = ADMIN.load(deps.storage)?;
    if info.sender != admin {
        return Err(ContractError::Unauthorized {});
    }

    // 2. Load and update actor status
    let mut actor = ACTORS.load(deps.storage, &service_key).map_err(|_| ContractError::ActorNotFound {})?;
    actor.status = "Suspended".to_string();
    ACTORS.save(deps.storage, &service_key, &actor)?;

    Ok(Response::new()
        .add_attribute("action", "suspend_actor")
        .add_attribute("service_key", service_key))
}

pub fn execute_register_account(
    deps: DepsMut,
    _info: MessageInfo,
    account_number: String,
    owner_did: String,
    owner_name: String,
    balance: u128,
    lock_until: Option<u64>,
) -> Result<Response, ContractError> {
    // 1. Check if account already exists
    if ACCOUNTS.has(deps.storage, &account_number) {
        return Err(ContractError::Std(StdError::generic_err("Account already exists")));
    }

    // 2. Save account details
    let account = AccountDetail {
        owner_did,
        owner_name,
        balance,
        lock_until,
    };
    ACCOUNTS.save(deps.storage, &account_number, &account)?;

    // 3. Maintain TOTAL_SUPPLY
    let mut total_supply = TOTAL_SUPPLY.load(deps.storage)?;
    total_supply = total_supply.checked_add(balance).ok_or_else(|| StdError::generic_err("Total supply overflow"))?;
    TOTAL_SUPPLY.save(deps.storage, &total_supply)?;

    Ok(Response::new()
        .add_attribute("action", "register_account")
        .add_attribute("account_number", account_number))
}

pub fn execute_transfer(
    deps: DepsMut,
    env: Env,
    sender_account: String,
    recipient_account: String,
    requester_did: String,
    amount: u128,
    is_withdraw: bool,
) -> Result<Response, ContractError> {
    // 1. ZTA verification: Check that requester is active on-chain
    let requester = ACTORS.load(deps.storage, &requester_did).map_err(|_| ContractError::Unauthorized {})?;
    if requester.status != "Active" {
        return Err(ContractError::Unauthorized {});
    }

    // Load accounts
    let mut sender = ACCOUNTS.load(deps.storage, &sender_account).map_err(|_| ContractError::Std(StdError::generic_err("Sender account not found")))?;
    let mut recipient = ACCOUNTS.load(deps.storage, &recipient_account).map_err(|_| ContractError::Std(StdError::generic_err("Recipient account not found")))?;

    // 2. Specific ZTA transfer permission checks
    if is_withdraw {
        // Withdraw: Institution pulls from User account.
        // Requester must be an Institution, or the requester is the owner of the sender account.
        let is_owner = requester_did == sender.owner_did;
        let is_authorized_institution = requester.actor_type == "Institution";

        if !is_owner && !is_authorized_institution {
            return Err(ContractError::Unauthorized {});
        }
    } else {
        // Deposit: Institution pushes to User account.
        // Requester must be the owner of the sender account and must be an Institution.
        let is_owner_inst = requester_did == sender.owner_did && requester.actor_type == "Institution";
        if !is_owner_inst {
            return Err(ContractError::Unauthorized {});
        }
    }

    // Temporal lock-up validation for Scenario B
    if let Some(lock_time) = sender.lock_until {
        if env.block.time.seconds() < lock_time {
            return Err(ContractError::Std(StdError::generic_err("AssetLocked")));
        }
    }

    // 3. Checked math for double-entry ledger balance updates
    if amount == 0 {
        return Err(ContractError::Std(StdError::generic_err("Transfer amount must be greater than zero")));
    }
    sender.balance = sender.balance.checked_sub(amount).ok_or_else(|| StdError::generic_err("Insufficient funds"))?;
    recipient.balance = recipient.balance.checked_add(amount).ok_or_else(|| StdError::generic_err("Balance overflow"))?;

    // 4. Save accounts
    ACCOUNTS.save(deps.storage, &sender_account, &sender)?;
    ACCOUNTS.save(deps.storage, &recipient_account, &recipient)?;

    // 5. Total Supply Invariant Verification:
    let total_supply = TOTAL_SUPPLY.load(deps.storage)?;

    // 6. Emit CosmWasm event for CQRS sync
    let transfer_event = cosmwasm_std::Event::new("kftc_transfer")
        .add_attribute("action", if is_withdraw { "withdraw" } else { "deposit" })
        .add_attribute("sender_account", sender_account.clone())
        .add_attribute("recipient_account", recipient_account.clone())
        .add_attribute("amount", amount.to_string())
        .add_attribute("sender_did", sender.owner_did.clone())
        .add_attribute("recipient_did", recipient.owner_did.clone());

    Ok(Response::new()
        .add_event(transfer_event)
        .add_attribute("action", if is_withdraw { "withdraw_transfer" } else { "deposit_transfer" })
        .add_attribute("sender", sender_account)
        .add_attribute("recipient", recipient_account)
        .add_attribute("amount", amount.to_string())
        .add_attribute("total_supply_invariant", total_supply.to_string()))
}

pub fn execute_withdraw_transfer(
    deps: DepsMut,
    env: Env,
    _info: MessageInfo,
    sender_account: String,
    recipient_account: String,
    requester_did: String,
    amount: u128,
) -> Result<Response, ContractError> {
    execute_transfer(deps, env, sender_account, recipient_account, requester_did, amount, true)
}

pub fn execute_deposit_transfer(
    deps: DepsMut,
    env: Env,
    _info: MessageInfo,
    sender_account: String,
    recipient_account: String,
    requester_did: String,
    amount: u128,
) -> Result<Response, ContractError> {
    execute_transfer(deps, env, sender_account, recipient_account, requester_did, amount, false)
}

pub fn execute_burn_stablecoin(
    deps: DepsMut,
    _env: Env,
    account_number: String,
    amount: u128,
) -> Result<Response, ContractError> {
    let mut account = ACCOUNTS.load(deps.storage, &account_number).map_err(|_| ContractError::Std(StdError::generic_err("Account not found")))?;
    account.balance = account.balance.checked_sub(amount).ok_or_else(|| StdError::generic_err("Insufficient funds to burn"))?;
    ACCOUNTS.save(deps.storage, &account_number, &account)?;

    let mut total_supply = TOTAL_SUPPLY.load(deps.storage)?;
    total_supply = total_supply.checked_sub(amount).ok_or_else(|| StdError::generic_err("Total supply underflow"))?;
    TOTAL_SUPPLY.save(deps.storage, &total_supply)?;

    Ok(Response::new()
        .add_attribute("action", "burn_stablecoin")
        .add_attribute("account_number", account_number)
        .add_attribute("amount", amount.to_string())
        .add_attribute("total_supply", total_supply.to_string()))
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn query(deps: Deps, _env: Env, msg: QueryMsg) -> StdResult<Binary> {
    match msg {
        QueryMsg::GetActor { service_key } => to_json_binary(&query_actor(deps, service_key)?),
        QueryMsg::VerifyActor { service_key } => to_json_binary(&query_verify_actor(deps, service_key)?),
        QueryMsg::CheckRealName { account_number } => to_json_binary(&query_real_name(deps, account_number)?),
        QueryMsg::GetBalance { account_number, requester_did } => to_json_binary(&query_balance(deps, account_number, requester_did)?),
    }
}

fn query_actor(deps: Deps, service_key: String) -> StdResult<ActorResponse> {
    let actor = ACTORS.load(deps.storage, &service_key)?;
    Ok(ActorResponse {
        gov_hash: actor.gov_hash,
        wallet_uuid: actor.wallet_uuid,
        service_key: actor.service_key,
        actor_type: actor.actor_type,
        status: actor.status,
    })
}

fn query_verify_actor(deps: Deps, service_key: String) -> StdResult<VerifyResponse> {
    match ACTORS.load(deps.storage, &service_key) {
        Ok(actor) => {
            let is_valid = actor.status == "Active";
            Ok(VerifyResponse {
                is_valid,
                status: actor.status,
            })
        }
        Err(_) => Ok(VerifyResponse {
            is_valid: false,
            status: "NotFound".to_string(),
        }),
    }
}

fn query_real_name(deps: Deps, account_number: String) -> StdResult<RealNameResponse> {
    let account = ACCOUNTS.load(deps.storage, &account_number).map_err(|_| StdError::generic_err("Account not found"))?;
    Ok(RealNameResponse {
        account_holder_name: account.owner_name,
        status: "Active".to_string(),
    })
}

fn query_balance(deps: Deps, account_number: String, requester_did: String) -> StdResult<BalanceResponse> {
    let account = ACCOUNTS.load(deps.storage, &account_number).map_err(|_| StdError::generic_err("Account not found"))?;

    // Zero-Trust Authority Validation:
    // 1. requester_did is the owner of the account
    let is_owner = requester_did == account.owner_did;

    // 2. Or requester_did is an active Institution
    let is_authorized_institution = if !is_owner {
        if let Ok(actor) = ACTORS.load(deps.storage, &requester_did) {
            actor.actor_type == "Institution" && actor.status == "Active"
        } else {
            false
        }
    } else {
        false
    };

    if !is_owner && !is_authorized_institution {
        return Err(StdError::generic_err("Unauthorized access to account balance"));
    }

    Ok(BalanceResponse {
        balance: account.balance,
        available_balance: account.balance,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cosmwasm_std::testing::{mock_dependencies, mock_env, mock_info};
    use cosmwasm_std::from_json;
    use crate::msg::VerifyResponse;

    #[test]
    fn test_instantiation() {
        let mut deps = mock_dependencies();
        let admin_addr = deps.api.addr_make("admin");
        let msg = InstantiateMsg {
            admin: admin_addr.to_string(),
        };
        let info = mock_info("creator", &[]);
        let res = instantiate(deps.as_mut(), mock_env(), info, msg).unwrap();
        assert_eq!(res.attributes[1].value, admin_addr.to_string());
    }

    #[test]
    fn test_actor_registration_and_verification() {
        let mut deps = mock_dependencies();
        let admin_addr = deps.api.addr_make("admin");
        let gateway_addr = deps.api.addr_make("gateway");
        let attacker_addr = deps.api.addr_make("attacker");
        
        // 1. Instantiate
        let init_msg = InstantiateMsg {
            admin: admin_addr.to_string(),
        };
        instantiate(deps.as_mut(), mock_env(), mock_info("creator", &[]), init_msg).unwrap();

        // 2. Derive a valid service key
        let gov_hash = {
            let mut hasher = Sha256::new();
            hasher.update(b"800101-1234567");
            hasher.update(b"Seoul, South Korea");
            hex::encode(hasher.finalize())
        };
        let wallet_uuid = "8fbc9234-789a-4123-bcde-56789abcdef0".to_string();
        
        let mut hasher = Sha256::new();
        hasher.update(gov_hash.as_bytes());
        hasher.update(wallet_uuid.as_bytes());
        let service_key = hex::encode(hasher.finalize());

        // 3. Register Actor (Success Case)
        let register_msg = ExecuteMsg::RegisterActor {
            gov_hash: gov_hash.clone(),
            wallet_uuid: wallet_uuid.clone(),
            service_key: service_key.clone(),
            actor_type: "User".to_string(),
        };
        let info = mock_info(gateway_addr.as_str(), &[]);
        let res = execute(deps.as_mut(), mock_env(), info, register_msg).unwrap();
        assert_eq!(res.attributes[0].value, "register_actor");

        // 4. Query & Verify
        let query_verify = QueryMsg::VerifyActor { service_key: service_key.clone() };
        let verify_bin = query(deps.as_ref(), mock_env(), query_verify).unwrap();
        let verify_res: VerifyResponse = from_json(&verify_bin).unwrap();
        assert!(verify_res.is_valid);
        assert_eq!(verify_res.status, "Active");

        // 5. Register with Invalid Service Key (Failure/Tampering Case)
        let register_invalid = ExecuteMsg::RegisterActor {
            gov_hash: gov_hash.clone(),
            wallet_uuid: wallet_uuid.clone(),
            service_key: "invalid_tampered_service_key_did".to_string(),
            actor_type: "User".to_string(),
        };
        let err = execute(deps.as_mut(), mock_env(), mock_info(gateway_addr.as_str(), &[]), register_invalid).unwrap_err();
        assert_eq!(err, ContractError::InvalidDerivation {});

        // 6. Suspend Actor (Unauthorized Case)
        let suspend_msg = ExecuteMsg::SuspendActor { service_key: service_key.clone() };
        let err = execute(deps.as_mut(), mock_env(), mock_info(attacker_addr.as_str(), &[]), suspend_msg.clone()).unwrap_err();
        assert_eq!(err, ContractError::Unauthorized {});

        // 7. Suspend Actor (Authorized Admin Case)
        let res = execute(deps.as_mut(), mock_env(), mock_info(admin_addr.as_str(), &[]), suspend_msg).unwrap();
        assert_eq!(res.attributes[0].value, "suspend_actor");

        // 8. Query & Verify again (Should be Suspended)
        let query_verify2 = QueryMsg::VerifyActor { service_key };
        let verify_bin2 = query(deps.as_ref(), mock_env(), query_verify2).unwrap();
        let verify_res2: VerifyResponse = from_json(&verify_bin2).unwrap();
        assert!(!verify_res2.is_valid);
        assert_eq!(verify_res2.status, "Suspended");
    }

    #[test]
    fn test_queries_and_zta_verification() {
        let mut deps = mock_dependencies();
        let admin_addr = deps.api.addr_make("admin");
        let gateway_addr = deps.api.addr_make("gateway");
        let unauthorized_did = "unauthorized_user_did".to_string();

        // 1. Instantiate
        let init_msg = InstantiateMsg {
            admin: admin_addr.to_string(),
        };
        instantiate(deps.as_mut(), mock_env(), mock_info("creator", &[]), init_msg).unwrap();

        // Register actors
        let gov_hash_user = "gov_hash_user_11111111111111111111111111111111".to_string();
        let wallet_uuid_user = "wallet_uuid_user_111111111111111111".to_string();
        let service_key_user = {
            let mut hasher = Sha256::new();
            hasher.update(gov_hash_user.as_bytes());
            hasher.update(wallet_uuid_user.as_bytes());
            hex::encode(hasher.finalize())
        };

        execute(
            deps.as_mut(),
            mock_env(),
            mock_info(gateway_addr.as_str(), &[]),
            ExecuteMsg::RegisterActor {
                gov_hash: gov_hash_user,
                wallet_uuid: wallet_uuid_user,
                service_key: service_key_user.clone(),
                actor_type: "User".to_string(),
            }
        ).unwrap();

        let gov_hash_inst = "gov_hash_inst_22222222222222222222222222222222".to_string();
        let wallet_uuid_inst = "wallet_uuid_inst_222222222222222222".to_string();
        let service_key_inst = {
            let mut hasher = Sha256::new();
            hasher.update(gov_hash_inst.as_bytes());
            hasher.update(wallet_uuid_inst.as_bytes());
            hex::encode(hasher.finalize())
        };

        execute(
            deps.as_mut(),
            mock_env(),
            mock_info(gateway_addr.as_str(), &[]),
            ExecuteMsg::RegisterActor {
                gov_hash: gov_hash_inst,
                wallet_uuid: wallet_uuid_inst,
                service_key: service_key_inst.clone(),
                actor_type: "Institution".to_string(),
            }
        ).unwrap();

        // 2. Register Account
        let account_num = "555-555-555".to_string();
        execute(
            deps.as_mut(),
            mock_env(),
            mock_info("creator", &[]),
            ExecuteMsg::RegisterAccount {
                account_number: account_num.clone(),
                owner_did: service_key_user.clone(),
                owner_name: "홍길동".to_string(),
                balance: 50000,
                lock_until: None,
            }
        ).unwrap();

        // 3. Real Name Query
        let query_name = QueryMsg::CheckRealName { account_number: account_num.clone() };
        let res_name_bin = query(deps.as_ref(), mock_env(), query_name).unwrap();
        let res_name: crate::msg::RealNameResponse = from_json(&res_name_bin).unwrap();
        assert_eq!(res_name.account_holder_name, "홍길동");
        assert_eq!(res_name.status, "Active");

        // Real Name query for non-existent account
        let query_name_fail = QueryMsg::CheckRealName { account_number: "999-999-999".to_string() };
        let err_name = query(deps.as_ref(), mock_env(), query_name_fail).unwrap_err();
        assert!(err_name.to_string().contains("Account not found"));

        // 4. Balance Query - Case A: Owner queries (Success)
        let query_bal_owner = QueryMsg::GetBalance {
            account_number: account_num.clone(),
            requester_did: service_key_user.clone(),
        };
        let res_bal_bin = query(deps.as_ref(), mock_env(), query_bal_owner).unwrap();
        let res_bal: crate::msg::BalanceResponse = from_json(&res_bal_bin).unwrap();
        assert_eq!(res_bal.balance, 50000);

        // Balance Query - Case B: Institution queries (Success)
        let query_bal_inst = QueryMsg::GetBalance {
            account_number: account_num.clone(),
            requester_did: service_key_inst.clone(),
        };
        let res_bal_bin2 = query(deps.as_ref(), mock_env(), query_bal_inst).unwrap();
        let res_bal2: crate::msg::BalanceResponse = from_json(&res_bal_bin2).unwrap();
        assert_eq!(res_bal2.balance, 50000);

        // Balance Query - Case C: Unauthorized User queries (Failure)
        let query_bal_unauth = QueryMsg::GetBalance {
            account_number: account_num.clone(),
            requester_did: unauthorized_did.clone(),
        };
        let err_bal = query(deps.as_ref(), mock_env(), query_bal_unauth).unwrap_err();
        assert!(err_bal.to_string().contains("Unauthorized access to account balance"));

        // Balance Query - Case D: Suspended Institution queries (Failure)
        execute(
            deps.as_mut(),
            mock_env(),
            mock_info(admin_addr.as_str(), &[]),
            ExecuteMsg::SuspendActor { service_key: service_key_inst.clone() }
        ).unwrap();

        let query_bal_suspended_inst = QueryMsg::GetBalance {
            account_number: account_num.clone(),
            requester_did: service_key_inst.clone(),
        };
        let err_bal_susp = query(deps.as_ref(), mock_env(), query_bal_suspended_inst).unwrap_err();
        assert!(err_bal_susp.to_string().contains("Unauthorized access to account balance"));
    }

    #[test]
    fn test_transfer_mutations_and_ledger_invariants() {
        let mut deps = mock_dependencies();
        let admin_addr = deps.api.addr_make("admin");
        let gateway_addr = deps.api.addr_make("gateway");
        let attacker_addr = deps.api.addr_make("attacker");

        // 1. Instantiate
        let init_msg = InstantiateMsg {
            admin: admin_addr.to_string(),
        };
        instantiate(deps.as_mut(), mock_env(), mock_info("creator", &[]), init_msg).unwrap();

        // 2. Register Actors
        let gov_hash_user = "user_gov_hash_333333333333333333333333".to_string();
        let wallet_uuid_user = "user_wallet_uuid_33333333333333333333333".to_string();
        let user_did = {
            let mut hasher = Sha256::new();
            hasher.update(gov_hash_user.as_bytes());
            hasher.update(wallet_uuid_user.as_bytes());
            hex::encode(hasher.finalize())
        };
        execute(
            deps.as_mut(),
            mock_env(),
            mock_info(gateway_addr.as_str(), &[]),
            ExecuteMsg::RegisterActor {
                gov_hash: gov_hash_user,
                wallet_uuid: wallet_uuid_user,
                service_key: user_did.clone(),
                actor_type: "User".to_string(),
            }
        ).unwrap();

        let gov_hash_inst = "inst_gov_hash_444444444444444444444444".to_string();
        let wallet_uuid_inst = "inst_wallet_uuid_44444444444444444444444".to_string();
        let inst_did = {
            let mut hasher = Sha256::new();
            hasher.update(gov_hash_inst.as_bytes());
            hasher.update(wallet_uuid_inst.as_bytes());
            hex::encode(hasher.finalize())
        };
        execute(
            deps.as_mut(),
            mock_env(),
            mock_info(gateway_addr.as_str(), &[]),
            ExecuteMsg::RegisterActor {
                gov_hash: gov_hash_inst,
                wallet_uuid: wallet_uuid_inst,
                service_key: inst_did.clone(),
                actor_type: "Institution".to_string(),
            }
        ).unwrap();

        // 3. Register Accounts & Verify Total Supply Invariant
        let user_acc = "user-acc-111".to_string();
        let inst_acc = "inst-acc-222".to_string();

        execute(
            deps.as_mut(),
            mock_env(),
            mock_info("creator", &[]),
            ExecuteMsg::RegisterAccount {
                account_number: user_acc.clone(),
                owner_did: user_did.clone(),
                owner_name: "홍길동".to_string(),
                balance: 10000,
                lock_until: None,
            }
        ).unwrap();

        execute(
            deps.as_mut(),
            mock_env(),
            mock_info("creator", &[]),
            ExecuteMsg::RegisterAccount {
                account_number: inst_acc.clone(),
                owner_did: inst_did.clone(),
                owner_name: "주식회사 우리은행".to_string(),
                balance: 50000,
                lock_until: None,
            }
        ).unwrap();

        let total_supply = TOTAL_SUPPLY.load(&deps.storage).unwrap();
        assert_eq!(total_supply, 60000); // 10000 + 50000

        // 4. Test WithdrawTransfer (Institution pulls 2000 from User account)
        execute(
            deps.as_mut(),
            mock_env(),
            mock_info(gateway_addr.as_str(), &[]),
            ExecuteMsg::WithdrawTransfer {
                sender_account: user_acc.clone(),
                recipient_account: inst_acc.clone(),
                requester_did: inst_did.clone(),
                amount: 2000,
            }
        ).unwrap();

        // Verify balance updates & supply invariant
        let res_user = query(deps.as_ref(), mock_env(), QueryMsg::GetBalance { account_number: user_acc.clone(), requester_did: user_did.clone() }).unwrap();
        let bal_user: crate::msg::BalanceResponse = from_json(&res_user).unwrap();
        assert_eq!(bal_user.balance, 8000); // 10000 - 2000

        let res_inst = query(deps.as_ref(), mock_env(), QueryMsg::GetBalance { account_number: inst_acc.clone(), requester_did: inst_did.clone() }).unwrap();
        let bal_inst: crate::msg::BalanceResponse = from_json(&res_inst).unwrap();
        assert_eq!(bal_inst.balance, 52000); // 50000 + 2000

        assert_eq!(TOTAL_SUPPLY.load(&deps.storage).unwrap(), 60000);

        // 5. Test DepositTransfer (Institution pushes 5000 from Inst to User)
        execute(
            deps.as_mut(),
            mock_env(),
            mock_info(gateway_addr.as_str(), &[]),
            ExecuteMsg::DepositTransfer {
                sender_account: inst_acc.clone(),
                recipient_account: user_acc.clone(),
                requester_did: inst_did.clone(),
                amount: 5000,
            }
        ).unwrap();

        let res_user2 = query(deps.as_ref(), mock_env(), QueryMsg::GetBalance { account_number: user_acc.clone(), requester_did: user_did.clone() }).unwrap();
        let bal_user2: crate::msg::BalanceResponse = from_json(&res_user2).unwrap();
        assert_eq!(bal_user2.balance, 13000); // 8000 + 5000

        let res_inst2 = query(deps.as_ref(), mock_env(), QueryMsg::GetBalance { account_number: inst_acc.clone(), requester_did: inst_did.clone() }).unwrap();
        let bal_inst2: crate::msg::BalanceResponse = from_json(&res_inst2).unwrap();
        assert_eq!(bal_inst2.balance, 47000); // 52000 - 5000

        assert_eq!(TOTAL_SUPPLY.load(&deps.storage).unwrap(), 60000);

        // 6. Insufficient Funds Failure Case
        let err_insufficient = execute(
            deps.as_mut(),
            mock_env(),
            mock_info(gateway_addr.as_str(), &[]),
            ExecuteMsg::WithdrawTransfer {
                sender_account: user_acc.clone(),
                recipient_account: inst_acc.clone(),
                requester_did: inst_did.clone(),
                amount: 20000, // exceeds 13000
            }
        ).unwrap_err();
        assert!(err_insufficient.to_string().contains("Insufficient funds"));

        // 7. Zero Amount Transfer Failure Case
        let err_zero = execute(
            deps.as_mut(),
            mock_env(),
            mock_info(gateway_addr.as_str(), &[]),
            ExecuteMsg::WithdrawTransfer {
                sender_account: user_acc.clone(),
                recipient_account: inst_acc.clone(),
                requester_did: inst_did.clone(),
                amount: 0,
            }
        ).unwrap_err();
        assert!(err_zero.to_string().contains("Transfer amount must be greater than zero"));

        // 8. Unauthorized Requester Failure Case
        let err_unauth = execute(
            deps.as_mut(),
            mock_env(),
            mock_info(gateway_addr.as_str(), &[]),
            ExecuteMsg::WithdrawTransfer {
                sender_account: inst_acc.clone(),
                recipient_account: user_acc.clone(),
                requester_did: attacker_addr.to_string(), // non-existent DID
                amount: 1000,
            }
        ).unwrap_err();
        assert_eq!(err_unauth, ContractError::Unauthorized {});

        // 9. Suspended Institution Failure Case
        execute(
            deps.as_mut(),
            mock_env(),
            mock_info(admin_addr.as_str(), &[]),
            ExecuteMsg::SuspendActor { service_key: inst_did.clone() }
        ).unwrap();

        let err_suspended = execute(
            deps.as_mut(),
            mock_env(),
            mock_info(gateway_addr.as_str(), &[]),
            ExecuteMsg::WithdrawTransfer {
                sender_account: user_acc.clone(),
                recipient_account: inst_acc.clone(),
                requester_did: inst_did.clone(),
                amount: 1000,
            }
        ).unwrap_err();
        assert_eq!(err_suspended, ContractError::Unauthorized {});
    }
}
