use cosmwasm_std::testing::{mock_dependencies, mock_env, mock_info};
use cosmwasm_std::{from_json};

use actor_contract::contract::{instantiate, execute, query};
use actor_contract::msg::{InstantiateMsg, ExecuteMsg, QueryMsg, BalanceResponse};

#[test]
fn test_scenario_a_gcoin_circulation() {
    let mut deps = mock_dependencies();
    let admin_addr = deps.api.addr_make("admin");
    let gateway_addr = deps.api.addr_make("gateway");

    // Instantiate
    let init_msg = InstantiateMsg {
        admin: admin_addr.to_string(),
    };
    instantiate(deps.as_mut(), mock_env(), mock_info("creator", &[]), init_msg).unwrap();

    // 1. Municipality (Institution) Mints 10,000 unit stablecoin
    let gov_hash_inst = "inst_gov_hash_scenario_a_55555555555".to_string();
    let wallet_uuid_inst = "inst_wallet_uuid_scenario_a_555555".to_string();
    let inst_did = crypto_utils::derive_service_key(&gov_hash_inst, &wallet_uuid_inst);
    
    // Register Institution actor
    execute(
        deps.as_mut(),
        mock_env(),
        mock_info(gateway_addr.as_str(), &[]),
        ExecuteMsg::RegisterActor {
            gov_hash: gov_hash_inst.clone(),
            wallet_uuid: wallet_uuid_inst.clone(),
            service_key: inst_did.clone(),
            actor_type: "Institution".to_string(),
        }
    ).unwrap();

    // Register User actors
    let mut user_dids = Vec::new();
    for i in 1..=3 {
        let gov_hash = format!("user_gov_hash_scenario_a_user_{}", i);
        let wallet_uuid = format!("user_wallet_uuid_user_{}", i);
        let did = crypto_utils::derive_service_key(&gov_hash, &wallet_uuid);
        user_dids.push(did.clone());

        execute(
            deps.as_mut(),
            mock_env(),
            mock_info(gateway_addr.as_str(), &[]),
            ExecuteMsg::RegisterActor {
                gov_hash,
                wallet_uuid,
                service_key: did.clone(),
                actor_type: "User".to_string(),
            }
        ).unwrap();
    }

    // Register Merchant actor
    let merchant_gov = "merchant_gov_hash".to_string();
    let merchant_uuid = "merchant_wallet_uuid".to_string();
    let merchant_did = crypto_utils::derive_service_key(&merchant_gov, &merchant_uuid);

    execute(
        deps.as_mut(),
        mock_env(),
        mock_info(gateway_addr.as_str(), &[]),
        ExecuteMsg::RegisterActor {
            gov_hash: merchant_gov,
            wallet_uuid: merchant_uuid,
            service_key: merchant_did.clone(),
            actor_type: "User".to_string(),
        }
    ).unwrap();

    // Register Accounts (Initial minting)
    let inst_acc = "municipality-account-999".to_string();
    execute(
        deps.as_mut(),
        mock_env(),
        mock_info("creator", &[]),
        ExecuteMsg::RegisterAccount {
            account_number: inst_acc.clone(),
            owner_did: inst_did.clone(),
            owner_name: "지자체 지역화폐 계정".to_string(),
            balance: 10000,
            lock_until: None,
        }
    ).unwrap();

    // Register User Accounts starting at 0
    let mut user_accs = Vec::new();
    for (i, did) in user_dids.iter().enumerate() {
        let acc_num = format!("user-acc-num-{}", i + 1);
        user_accs.push(acc_num.clone());
        execute(
            deps.as_mut(),
            mock_env(),
            mock_info("creator", &[]),
            ExecuteMsg::RegisterAccount {
                account_number: acc_num,
                owner_did: did.clone(),
                owner_name: format!("청년 사용자 {}", i + 1),
                balance: 0,
                lock_until: None,
            }
        ).unwrap();
    }

    // Register Merchant Account starting at 0
    let merchant_acc = "merchant-account-888".to_string();
    execute(
        deps.as_mut(),
        mock_env(),
        mock_info("creator", &[]),
        ExecuteMsg::RegisterAccount {
            account_number: merchant_acc.clone(),
            owner_did: merchant_did.clone(),
            owner_name: "가맹점 계정".to_string(),
            balance: 0,
            lock_until: None,
        }
    ).unwrap();

    // Assert initial TOTAL_SUPPLY is 10000
    let total_supply = actor_contract::state::TOTAL_SUPPLY.load(&deps.storage).unwrap();
    assert_eq!(total_supply, 10000);

    // 2. Municipality distributes 2,000 units each to 3 users
    for user_acc in &user_accs {
        execute(
            deps.as_mut(),
            mock_env(),
            mock_info(gateway_addr.as_str(), &[]),
            ExecuteMsg::DepositTransfer {
                sender_account: inst_acc.clone(),
                recipient_account: user_acc.clone(),
                requester_did: inst_did.clone(),
                amount: 2000,
            }
        ).unwrap();
    }

    // Verify balances
    let res_inst = query(deps.as_ref(), mock_env(), QueryMsg::GetBalance { account_number: inst_acc.clone(), requester_did: inst_did.clone() }).unwrap();
    let bal_inst: BalanceResponse = from_json(&res_inst).unwrap();
    assert_eq!(bal_inst.balance, 4000); // 10000 - 3 * 2000 = 4000

    // 3. User 결제 이체: transfers 1,500 units to merchant
    execute(
        deps.as_mut(),
        mock_env(),
        mock_info(gateway_addr.as_str(), &[]),
        ExecuteMsg::WithdrawTransfer {
            sender_account: user_accs[0].clone(),
            recipient_account: merchant_acc.clone(),
            requester_did: user_dids[0].clone(),
            amount: 1500,
        }
    ).unwrap();

    // Verify merchant balance is 1500
    let res_merchant = query(deps.as_ref(), mock_env(), QueryMsg::GetBalance { account_number: merchant_acc.clone(), requester_did: merchant_did.clone() }).unwrap();
    let bal_merchant: BalanceResponse = from_json(&res_merchant).unwrap();
    assert_eq!(bal_merchant.balance, 1500);

    // 4. Merchant burns 500 units by calling BurnStablecoin
    execute(
        deps.as_mut(),
        mock_env(),
        mock_info(gateway_addr.as_str(), &[]),
        ExecuteMsg::BurnStablecoin {
            account_number: merchant_acc.clone(),
            amount: 500,
        }
    ).unwrap();

    // Verify final TOTAL_SUPPLY is 9500
    let final_supply = actor_contract::state::TOTAL_SUPPLY.load(&deps.storage).unwrap();
    assert_eq!(final_supply, 9500);
}

#[test]
fn test_scenario_b_savings_lockup() {
    let mut deps = mock_dependencies();
    let admin_addr = deps.api.addr_make("admin");
    let gateway_addr = deps.api.addr_make("gateway");

    // Instantiate
    let init_msg = InstantiateMsg {
        admin: admin_addr.to_string(),
    };
    instantiate(deps.as_mut(), mock_env(), mock_info("creator", &[]), init_msg).unwrap();

    // Register User actors
    let gov_1 = "user1_gov".to_string();
    let uuid_1 = "user1_uuid".to_string();
    let did_1 = crypto_utils::derive_service_key(&gov_1, &uuid_1);

    execute(
        deps.as_mut(),
        mock_env(),
        mock_info(gateway_addr.as_str(), &[]),
        ExecuteMsg::RegisterActor {
            gov_hash: gov_1,
            wallet_uuid: uuid_1,
            service_key: did_1.clone(),
            actor_type: "User".to_string(),
        }
    ).unwrap();

    // 1. Provision account with a lock_until timestamp
    let locked_acc = "locked-deposit-acc-123".to_string();
    let unlock_timestamp = 1719665000;

    execute(
        deps.as_mut(),
        mock_env(),
        mock_info("creator", &[]),
        ExecuteMsg::RegisterAccount {
            account_number: locked_acc.clone(),
            owner_did: did_1.clone(),
            owner_name: "정기예금 계좌".to_string(),
            balance: 5000,
            lock_until: Some(unlock_timestamp),
        }
    ).unwrap();

    // Provision a target liquid account
    let liquid_acc = "liquid-target-acc-456".to_string();
    execute(
        deps.as_mut(),
        mock_env(),
        mock_info("creator", &[]),
        ExecuteMsg::RegisterAccount {
            account_number: liquid_acc.clone(),
            owner_did: did_1.clone(),
            owner_name: "자유입출금 계좌".to_string(),
            balance: 0,
            lock_until: None,
        }
    ).unwrap();

    // 2. Try to withdraw premature (env timestamp < lock_until) -> Must fail with AssetLocked
    let mut env_premature = mock_env();
    env_premature.block.time = cosmwasm_std::Timestamp::from_seconds(unlock_timestamp - 100);

    let err_premature = execute(
        deps.as_mut(),
        env_premature,
        mock_info(gateway_addr.as_str(), &[]),
        ExecuteMsg::WithdrawTransfer {
            sender_account: locked_acc.clone(),
            recipient_account: liquid_acc.clone(),
            requester_did: did_1.clone(),
            amount: 1000,
        }
    ).unwrap_err();
    assert!(err_premature.to_string().contains("AssetLocked"));

    // 3. Try to withdraw mature (env timestamp >= lock_until) -> Success
    let mut env_mature = mock_env();
    env_mature.block.time = cosmwasm_std::Timestamp::from_seconds(unlock_timestamp + 100);

    execute(
        deps.as_mut(),
        env_mature,
        mock_info(gateway_addr.as_str(), &[]),
        ExecuteMsg::WithdrawTransfer {
            sender_account: locked_acc.clone(),
            recipient_account: liquid_acc.clone(),
            requester_did: did_1.clone(),
            amount: 1000,
        }
    ).unwrap();

    // Verify balance transfer
    let res = query(deps.as_ref(), mock_env(), QueryMsg::GetBalance { account_number: liquid_acc, requester_did: did_1 }).unwrap();
    let bal: BalanceResponse = from_json(&res).unwrap();
    assert_eq!(bal.balance, 1000);
}

#[test]
fn test_scenario_c_loan_risk_analysis() {
    let mut deps = mock_dependencies();
    let admin_addr = deps.api.addr_make("admin");
    let gateway_addr = deps.api.addr_make("gateway");

    // Instantiate
    let init_msg = InstantiateMsg {
        admin: admin_addr.to_string(),
    };
    instantiate(deps.as_mut(), mock_env(), mock_info("creator", &[]), init_msg).unwrap();

    // Register Bank (Institution) & User actors
    let bank_gov = "bank_gov".to_string();
    let bank_uuid = "bank_uuid".to_string();
    let bank_did = crypto_utils::derive_service_key(&bank_gov, &bank_uuid);
    execute(
        deps.as_mut(),
        mock_env(),
        mock_info(gateway_addr.as_str(), &[]),
        ExecuteMsg::RegisterActor {
            gov_hash: bank_gov,
            wallet_uuid: bank_uuid,
            service_key: bank_did.clone(),
            actor_type: "Institution".to_string(),
        }
    ).unwrap();

    let user_gov = "user_gov".to_string();
    let user_uuid = "user_uuid".to_string();
    let user_did = crypto_utils::derive_service_key(&user_gov, &user_uuid);
    execute(
        deps.as_mut(),
        mock_env(),
        mock_info(gateway_addr.as_str(), &[]),
        ExecuteMsg::RegisterActor {
            gov_hash: user_gov,
            wallet_uuid: user_uuid,
            service_key: user_did.clone(),
            actor_type: "User".to_string(),
        }
    ).unwrap();

    // Provision Bank Pool Account and User account
    let bank_acc = "bank-pool-acc-000".to_string();
    execute(
        deps.as_mut(),
        mock_env(),
        mock_info("creator", &[]),
        ExecuteMsg::RegisterAccount {
            account_number: bank_acc.clone(),
            owner_did: bank_did.clone(),
            owner_name: "우리은행 여신풀".to_string(),
            balance: 100000,
            lock_until: None,
        }
    ).unwrap();

    let user_acc = "user-loan-acc-111".to_string();
    execute(
        deps.as_mut(),
        mock_env(),
        mock_info("creator", &[]),
        ExecuteMsg::RegisterAccount {
            account_number: user_acc.clone(),
            owner_did: user_did.clone(),
            owner_name: "대출 이용 주체".to_string(),
            balance: 0,
            lock_until: None,
        }
    ).unwrap();

    // Provision Loan Debt (liability) Account
    let debt_acc = "user-debt-acc-999".to_string();
    execute(
        deps.as_mut(),
        mock_env(),
        mock_info("creator", &[]),
        ExecuteMsg::RegisterAccount {
            account_number: debt_acc.clone(),
            owner_did: user_did.clone(),
            owner_name: "대출 채권(부채)".to_string(),
            balance: 0,
            lock_until: None,
        }
    ).unwrap();

    // 1. Bank executes DepositTransfer to user account (Provisioning 3,000 units of loan cash)
    let res = execute(
        deps.as_mut(),
        mock_env(),
        mock_info(gateway_addr.as_str(), &[]),
        ExecuteMsg::DepositTransfer {
            sender_account: bank_acc.clone(),
            recipient_account: user_acc.clone(),
            requester_did: bank_did.clone(),
            amount: 3000,
        }
    ).unwrap();

    // 2. Simultaneously write debt of 3,000 units in the liability account
    execute(
        deps.as_mut(),
        mock_env(),
        mock_info("creator", &[]),
        ExecuteMsg::DepositTransfer {
            sender_account: bank_acc,
            recipient_account: debt_acc.clone(),
            requester_did: bank_did,
            amount: 3000,
        }
    ).unwrap();

    // Verify events are emitted
    let mut transfer_events = res.events.iter().filter(|e| e.ty == "kftc_transfer");
    let ev = transfer_events.next().unwrap();
    assert_eq!(ev.attributes[0].value, "deposit");
    assert_eq!(ev.attributes[3].value, "3000");

    // Anomaly score risk calculator mock
    let debt_res = query(deps.as_ref(), mock_env(), QueryMsg::GetBalance { account_number: debt_acc, requester_did: user_did }).unwrap();
    let debt_bal: BalanceResponse = from_json(&debt_res).unwrap();
    
    let anomaly_score = if debt_bal.balance > 2000 { 95.0 } else { 12.5 };
    assert!(anomaly_score > 90.0);
}
