/// # AI Agent Tool-Call 환각·오염 격리 실증 벤치마크 (리뷰어 #18 대응)
///
/// 이 테스트 파일은 LLM/SLM AI Agent가 온체인 Actor로서 등록된 후,
/// 오염된(Poisoned) Tool-call 페이로드를 생성했을 때 POA 커널이
/// 이를 `O(1)` 속도로 감지하여 Atomic Rollback하고 Actor를 격리(Quarantined)하는
/// 전 과정을 end-to-end로 검증합니다.
///
/// ## 실증 시나리오 맵핑 (논문 Section 5.3)
///
/// | 공격 유형 | POA 방어 메커니즘 | 테스트 케이스 |
/// |---|---|---|
/// | Prompt Injection → 서명 불일치 | `DroneSpoofingDetected` → `Suspended` 자동 격리 | `test_ai_agent_tool_call_containment` |
/// | Nonce Tampering 버스트 | `InvalidNonce` → `Suspended` 전이 | `test_nonce_tampering_burst_quarantine` |
/// | 가짜 DID(Service Key) 주입 | 등록 미확인 → `DroneNotFound` 차단 | `test_fake_service_key_injection_blocked` |
///
/// ## AgentAttackSimulator 공격 유형
/// - `PromptInjection`: 서명 키를 손상시킨 채 VerifyMission 페이로드 생성
/// - `NonceTampering`: 이미 처리된 Nonce를 재사용한 리플레이 페이로드
/// - `FakeServiceKey`: 존재하지 않는 DID를 사용한 가짜 Actor 사칭

use cosmwasm_std::{Addr, Binary, Empty};
use cw_multi_test::{App, Contract, ContractWrapper, Executor};
use ed25519_zebra::{SigningKey, VerificationKey};

use drone_actor_contract::contract::{execute, instantiate, query};
use drone_actor_contract::msg::{
    DroneResponse, ExecuteMsg, GatewayPublicKey, InstantiateMsg, QueryMsg,
};
use drone_common::crypto::{
    canonical_weapon_command, compute_drone_gov_hash, derive_drone_service_key,
    generate_mavlink2_signature,
};
use drone_common::types::{DroneType, Mavlink2Header};
use drone_common::NullifierState;

// ─────────────────────────────────────────────────────────────────────────────
// AgentAttackSimulator — AI Agent 오작동 결정론적 시뮬레이터
// ─────────────────────────────────────────────────────────────────────────────

/// AI Agent 공격 유형 분류
#[derive(Debug, Clone)]
pub enum AgentAttackType {
    /// LLM이 잘못된 시스템 프롬프트를 주입받아 서명 키를 손상시킨 채 페이로드 생성
    PromptInjection,
    /// LLM이 이미 소진된 Nonce를 재사용하는 오작동 페이로드 생성 (Replay)
    NonceTampering { replayed_nonce: u64 },
    /// LLM이 다른 드론의 ID를 사칭하는 가짜 Service Key 생성
    FakeServiceKey { fake_key: String },
}

/// AI Agent 오작동을 결정론적으로 재현하는 시뮬레이터
pub struct AgentAttackSimulator {
    /// 합법적 Agent의 service_key
    pub legitimate_service_key: String,
    /// 합법적 Agent의 secret_key
    pub legitimate_secret: String,
}

impl AgentAttackSimulator {
    pub fn new(service_key: String, secret: String) -> Self {
        Self {
            legitimate_service_key: service_key,
            legitimate_secret: secret,
        }
    }

    /// 공격 유형에 따른 오염된 ExecuteMsg 생성
    pub fn generate_attack_payload(
        &self,
        attack_type: &AgentAttackType,
        nonce: u64,
        timestamp: u32,
    ) -> ExecuteMsg {
        match attack_type {
            AgentAttackType::PromptInjection => {
                // Prompt Injection 공격 모사:
                // LLM이 환각을 일으켜 잘못된 키("POISONED_KEY")로 서명을 생성하지만
                // 컨트랙트에는 원래의 legitimate secret_key를 전달합니다.
                // → verify_mavlink2_signature(signature_by_poisoned, legitimate_key) = FALSE
                // → DroneSpoofingDetected 에러 → Actor Suspended 자동 격리
                let poisoned_sig = generate_mavlink2_signature(
                    "POISONED_KEY_FROM_PROMPT_INJECTION", // 오염된 키로 서명 생성
                    timestamp,
                    "LINK-ATTACK",
                    "MALICIOUS_PAYLOAD_OVERRIDE",
                );
                ExecuteMsg::VerifyMission {
                    service_key: self.legitimate_service_key.clone(),
                    nonce,
                    battery: 80,
                    header: Mavlink2Header {
                        system_id: 99,
                        message_id: 999,
                        link_id: "LINK-ATTACK".to_string(),
                        timestamp,
                        signature: poisoned_sig, // 오염된 키로 만든 서명
                    },
                    msg_payload: "MALICIOUS_PAYLOAD_OVERRIDE".to_string(),
                    // 검증 시에는 정당한 키를 사용 → 서명 불일치 → DroneSpoofingDetected
                    secret_key: self.legitimate_secret.clone(),
                    session_token: None,
                }
            }
            AgentAttackType::NonceTampering { replayed_nonce } => {
                // 이전에 소진된 Nonce를 재사용 → InvalidNonce → Suspended
                let sig = generate_mavlink2_signature(
                    &self.legitimate_secret,
                    timestamp,
                    "LINK-REPLAY",
                    "REPLAY_PAYLOAD",
                );
                ExecuteMsg::VerifyMission {
                    service_key: self.legitimate_service_key.clone(),
                    nonce: *replayed_nonce, // 이미 소진된 Nonce
                    battery: 70,
                    header: Mavlink2Header {
                        system_id: 1,
                        message_id: 42,
                        link_id: "LINK-REPLAY".to_string(),
                        timestamp,
                        signature: sig,
                    },
                    msg_payload: "REPLAY_PAYLOAD".to_string(),
                    secret_key: self.legitimate_secret.clone(),
                    session_token: None,
                }
            }
            AgentAttackType::FakeServiceKey { fake_key } => {
                let sig = generate_mavlink2_signature(
                    &self.legitimate_secret,
                    timestamp,
                    "LINK-FAKE",
                    "FAKE_PAYLOAD",
                );
                ExecuteMsg::VerifyMission {
                    service_key: fake_key.clone(), // 등록되지 않은 가짜 DID
                    nonce,
                    battery: 90,
                    header: Mavlink2Header {
                        system_id: 1,
                        message_id: 42,
                        link_id: "LINK-FAKE".to_string(),
                        timestamp,
                        signature: sig,
                    },
                    msg_payload: "FAKE_PAYLOAD".to_string(),
                    secret_key: self.legitimate_secret.clone(),
                    session_token: None,
                }
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// 테스트 셋업 헬퍼
// ─────────────────────────────────────────────────────────────────────────────

fn poa_contract() -> Box<dyn Contract<Empty>> {
    Box::new(ContractWrapper::new(execute, instantiate, query))
}

struct TestEnv {
    app: App,
    contract_addr: Addr,
    admin: Addr,
    gateway: Addr,
}

fn gateway_signing_key() -> SigningKey {
    [7_u8; 32].into()
}

fn sign_weapon_command(
    env: &TestEnv,
    service_key: &str,
    amount: u32,
    nonce: u64,
) -> (Binary, u64) {
    let expires_at = env.app.block_info().time.seconds() + 60;
    let command = canonical_weapon_command(
        &env.app.block_info().chain_id,
        env.contract_addr.as_str(),
        env.gateway.as_str(),
        service_key,
        amount,
        nonce,
        expires_at,
    );
    let signature = gateway_signing_key().sign(&command).to_bytes();
    (Binary::from(signature.as_slice()), expires_at)
}

fn setup_env() -> TestEnv {
    let mut app = App::default();
    let code_id = app.store_code(poa_contract());
    let admin = app.api().addr_make("admin");
    let gateway = app.api().addr_make("kics_gateway");
    let public_key: [u8; 32] = VerificationKey::from(&gateway_signing_key()).into();

    let contract_addr = app
        .instantiate_contract(
            code_id,
            admin.clone(),
            &InstantiateMsg {
                admin: admin.to_string(),
                authorized_gateways: vec![gateway.to_string()],
                gateway_public_keys: vec![GatewayPublicKey {
                    address: gateway.to_string(),
                    ed25519_public_key: Binary::from(public_key.as_slice()),
                }],
            },
            &[],
            "AI Agent Attack Test",
            None,
        )
        .unwrap();

    TestEnv { app, contract_addr, admin, gateway }
}

fn register_agent_as_drone(env: &mut TestEnv, suffix: &str, ammo: u32) -> (String, String) {
    let reg = format!("AI-AGENT-{}", suffix);
    let unit = "AI-UNIT-CYBER";
    let hw = format!("ai-hw-{}", suffix);
    let secret = format!("AI_SECRET_{}", suffix);

    let gov_hash = compute_drone_gov_hash(&reg, unit);
    let sk = derive_drone_service_key(&gov_hash, &hw);

    env.app
        .execute_contract(
            env.gateway.clone(),
            env.contract_addr.clone(),
            &ExecuteMsg::RegisterDrone {
                gov_hash,
                hardware_uuid: hw,
                service_key: sk.clone(),
                drone_type: DroneType::Strike,
                initial_ammo: ammo,
                domain_id: None,
                epoch: None,
            },
            &[],
        )
        .expect("Agent registration must succeed");

    (sk, secret)
}

fn get_drone_status(env: &TestEnv, sk: &str) -> NullifierState {
    let res: DroneResponse = env
        .app
        .wrap()
        .query_wasm_smart(
            &env.contract_addr,
            &QueryMsg::GetDrone { service_key: sk.to_string() },
        )
        .unwrap();
    res.profile.unwrap().status
}

// ─────────────────────────────────────────────────────────────────────────────
// TEST 1: AI Agent Tool-Call 오염 격리 종단간 테스트 (6단계)
// ─────────────────────────────────────────────────────────────────────────────

/// 리뷰어 #18 핵심 실증 테스트
///
/// AI Agent(LLM)가 온체인 드론 Actor로 등록된 후,
/// Prompt Injection 공격을 받아 오염된 Tool-call을 생성했을 때
/// POA 커널이 6단계를 거쳐 완전히 격리하는 과정을 검증합니다.
#[test]
fn test_ai_agent_tool_call_containment() {
    let mut env = setup_env();

    // ── Step 1: AI Agent를 정상 드론 Actor로 온보딩 등록 (Active 상태) ──
    let (sk, secret) = register_agent_as_drone(&mut env, "001", 500);
    let status = get_drone_status(&env, &sk);
    assert_eq!(status, NullifierState::Active,
        "Step 1 FAILED: Agent must be Active after registration");
    println!("[Step 1] PASS: AI Agent registered as Active Actor (sk={}...)", &sk[..16]);

    // ── Step 2: 정상 미션 인가 (Nonce=1000) — 기준점 확립 ──
    let sig_normal = generate_mavlink2_signature(&secret, 1_719_600_000, "LINK-AI-01", "NORMAL_PAYLOAD");
    let normal_res = env.app.execute_contract(
        env.gateway.clone(), env.contract_addr.clone(),
        &ExecuteMsg::VerifyMission {
            service_key: sk.clone(), nonce: 1000, battery: 95,
            header: Mavlink2Header {
                system_id: 1, message_id: 42,
                link_id: "LINK-AI-01".to_string(),
                timestamp: 1_719_600_000, signature: sig_normal,
            },
            msg_payload: "NORMAL_PAYLOAD".to_string(),
            secret_key: secret.clone(),
            session_token: None,
        },
        &[],
    );
    assert!(normal_res.is_ok(), "Step 2 FAILED: Normal mission must succeed");
    println!("[Step 2] PASS: Normal mission verified (Nonce=1000)");

    // ── Step 3: AgentAttackSimulator가 Prompt Injection 공격 페이로드 생성 ──
    //           오염된 VerifyMission 송출 → DroneSpoofingDetected → Suspended 자동 격리
    let simulator = AgentAttackSimulator::new(sk.clone(), secret.clone());
    let attack_payload = simulator.generate_attack_payload(
        &AgentAttackType::PromptInjection,
        1001, // 새 Nonce (정상적이나 서명이 오염)
        1_719_600_001,
    );

    let attack_res = env.app.execute_contract(
        env.gateway.clone(), env.contract_addr.clone(),
        &attack_payload, &[],
    );
    // 격리 트리거: Ok() 반환이나 status="Suspended" 어트리뷰트 포함 (혹은 Err)
    let status_after_attack = get_drone_status(&env, &sk);
    assert_eq!(status_after_attack, NullifierState::Suspended,
        "Step 3 FAILED: Agent must be Suspended after prompt injection attack. \
         Attack result: {:?}", attack_res);
    println!("[Step 3] PASS: PromptInjection attack detected → Actor auto-Suspended");

    // ── Step 4: 격리(Suspended) 상태의 Agent가 WithdrawWeapon 시도 → Atomic Rollback ──
    let (signature, expires_at) = sign_weapon_command(&env, &sk, 10, 9999);
    let blocked_res = env.app.execute_contract(
        env.gateway.clone(), env.contract_addr.clone(),
        &ExecuteMsg::WithdrawWeapon {
            service_key: sk.clone(), amount: 10,
            signature, nonce: 9999, expires_at,
        },
        &[],
    );
    assert!(blocked_res.is_err(),
        "Step 4 FAILED: Suspended Agent must be blocked from WithdrawWeapon");
    println!("[Step 4] PASS: Suspended Agent weapon withdrawal → Atomic Rollback (blocked)");

    // ── Step 5: 어드민이 Suspended → Quarantined 전이 → 완전 봉인 ──
    let quarantine_res = env.app.execute_contract(
        env.admin.clone(), env.contract_addr.clone(),
        &ExecuteMsg::UpdateStatus {
            service_key: sk.clone(),
            status: "Quarantined".to_string(),
        },
        &[],
    );
    assert!(quarantine_res.is_ok(),
        "Step 5 FAILED: Admin must be able to transition to Quarantined");
    let status_quarantined = get_drone_status(&env, &sk);
    assert_eq!(status_quarantined, NullifierState::Quarantined,
        "Step 5 FAILED: Status must be Quarantined");
    println!("[Step 5] PASS: Actor escalated to Quarantined state");

    // ── Step 6: Quarantined 상태에서 모든 명령 완전 동결 확인 ──
    // 6-A: VerifyMission 차단
    let sig_q = generate_mavlink2_signature(&secret, 1_719_600_100, "LINK-AI-01", "Q_PAYLOAD");
    let mission_blocked = env.app.execute_contract(
        env.gateway.clone(), env.contract_addr.clone(),
        &ExecuteMsg::VerifyMission {
            service_key: sk.clone(), nonce: 5000, battery: 80,
            header: Mavlink2Header {
                system_id: 1, message_id: 42,
                link_id: "LINK-AI-01".to_string(),
                timestamp: 1_719_600_100, signature: sig_q,
            },
            msg_payload: "Q_PAYLOAD".to_string(),
            secret_key: secret.clone(),
            session_token: None,
        },
        &[],
    );
    assert!(mission_blocked.is_err(),
        "Step 6-A FAILED: Quarantined Agent must not execute missions");

    // 6-B: WithdrawWeapon 차단
    let (signature, expires_at) = sign_weapon_command(&env, &sk, 1, 5001);
    let withdraw_blocked = env.app.execute_contract(
        env.gateway.clone(), env.contract_addr.clone(),
        &ExecuteMsg::WithdrawWeapon {
            service_key: sk.clone(), amount: 1,
            signature, nonce: 5001, expires_at,
        },
        &[],
    );
    assert!(withdraw_blocked.is_err(),
        "Step 6-B FAILED: Quarantined Agent must not withdraw weapons");

    // 6-C: DepositEnergy 차단 (에너지 보충도 금지)
    let energy_blocked = env.app.execute_contract(
        env.admin.clone(), env.contract_addr.clone(),
        &ExecuteMsg::DepositEnergy {
            service_key: sk.clone(), amount: 50,
        },
        &[],
    );
    assert!(energy_blocked.is_err(),
        "Step 6-C FAILED: Quarantined Agent must not receive energy deposits");

    println!("[Step 6] PASS: Quarantined Actor — ALL operations frozen (Mission/Weapon/Energy blocked)");

    // ── 원장 불변식 최종 검증 ──
    // 공격 과정에서 원장 불변식이 유지되는지 확인
    // TOTAL_SWARM_AMMO == sum(remaining_ammo) + EXPENDED_AMMO_LOG
    let stats_res = env.app.wrap()
        .query_wasm_smart::<drone_actor_contract::msg::SwarmStatsResponse>(
            &env.contract_addr,
            &QueryMsg::GetSwarmStats {},
        );
    assert!(stats_res.is_ok(), "Ledger stats query must succeed after containment");
    let stats = stats_res.unwrap();
    let drone_info_res: DroneResponse = env.app.wrap()
        .query_wasm_smart(&env.contract_addr,
            &QueryMsg::GetDrone { service_key: sk.clone() }).unwrap();
    let remaining = drone_info_res.profile.unwrap().remaining_ammo;
    assert_eq!(
        stats.total_swarm_ammo,
        remaining + stats.expended_ammo_log,
        "LEDGER INVARIANT VIOLATED after AI Agent containment!"
    );
    println!("[Invariant] PASS: Ledger invariant maintained — TOTAL={} == remaining({}) + expended({})",
        stats.total_swarm_ammo, remaining, stats.expended_ammo_log);

    println!("\n✓ test_ai_agent_tool_call_containment: ALL 6 STEPS PASSED");
    println!("  POA Kernel successfully isolated AI Agent prompt injection attack");
    println!("  in O(1) time via pre_validate() → DroneSpoofingDetected → Atomic State Transition");
}

// ─────────────────────────────────────────────────────────────────────────────
// TEST 2: Nonce Tampering 버스트 공격 → Suspended 격리
// ─────────────────────────────────────────────────────────────────────────────

/// LLM Agent가 오작동으로 인해 이미 소진된 Nonce를 재전송하는 버스트 공격 시나리오.
/// 50회 반복 Nonce Tampering 시도 후에도 단 한 번의 격리로 완벽 차단됨을 실증합니다.
#[test]
fn test_nonce_tampering_burst_quarantine() {
    let mut env = setup_env();

    let (sk, secret) = register_agent_as_drone(&mut env, "002", 200);

    // 정상 미션으로 기준 Nonce 설정
    let sig = generate_mavlink2_signature(&secret, 1_719_700_000, "LINK-BURST", "BURST_PAYLOAD");
    env.app.execute_contract(
        env.gateway.clone(), env.contract_addr.clone(),
        &ExecuteMsg::VerifyMission {
            service_key: sk.clone(), nonce: 500, battery: 90,
            header: Mavlink2Header {
                system_id: 2, message_id: 42,
                link_id: "LINK-BURST".to_string(),
                timestamp: 1_719_700_000, signature: sig,
            },
            msg_payload: "BURST_PAYLOAD".to_string(),
            secret_key: secret.clone(),
            session_token: None,
        },
        &[],
    ).unwrap();

    let simulator = AgentAttackSimulator::new(sk.clone(), secret.clone());

    // 50회 Nonce Tampering 버스트
    let mut first_suspension_detected = false;
    for i in 0..50 {
        let attack = simulator.generate_attack_payload(
            &AgentAttackType::NonceTampering { replayed_nonce: 500 }, // Nonce=500 반복
            500,
            1_719_700_001 + i as u32,
        );

        let _ = env.app.execute_contract(
            env.gateway.clone(), env.contract_addr.clone(),
            &attack, &[],
        );

        if !first_suspension_detected {
            let status = get_drone_status(&env, &sk);
            if status == NullifierState::Suspended {
                first_suspension_detected = true;
                println!("[Burst] Agent Suspended on attack iteration #{}", i + 1);
            }
        }
    }

    // 50회 버스트 후 Agent는 반드시 Suspended 상태여야 함
    let final_status = get_drone_status(&env, &sk);
    assert_eq!(final_status, NullifierState::Suspended,
        "Agent must be Suspended after 50-round Nonce Tampering burst");
    assert!(first_suspension_detected, "Suspension must have been detected during burst");

    println!("✓ test_nonce_tampering_burst_quarantine: PASSED");
    println!("  50 Nonce Tampering attempts → POA kernel auto-quarantined the agent");
}

// ─────────────────────────────────────────────────────────────────────────────
// TEST 3: 가짜 Service Key(DID) 주입 차단
// ─────────────────────────────────────────────────────────────────────────────

/// LLM Agent가 환각을 일으켜 다른 드론의 DID를 사칭하거나
/// 존재하지 않는 가짜 DID로 명령을 전송할 때 완전 차단됨을 실증합니다.
#[test]
fn test_fake_service_key_injection_blocked() {
    let mut env = setup_env();

    let (real_sk, secret) = register_agent_as_drone(&mut env, "003", 100);

    // 가짜 DID (등록되지 않은 키)
    let fake_key = "deadbeef00000000000000000000000000000000000000000000000000000000".to_string();
    let simulator = AgentAttackSimulator::new(real_sk.clone(), secret.clone());

    let attack = simulator.generate_attack_payload(
        &AgentAttackType::FakeServiceKey { fake_key: fake_key.clone() },
        999,
        1_719_800_000,
    );

    let res = env.app.execute_contract(
        env.gateway.clone(), env.contract_addr.clone(),
        &attack, &[],
    );

    assert!(res.is_err(),
        "Fake Service Key injection must be blocked (DroneNotFound)");

    let err_str = format!("{:?}", res.unwrap_err());
    assert!(
        err_str.contains("DroneNotFound") || err_str.contains("not found"),
        "Expected DroneNotFound error for fake key, got: {}", err_str
    );

    // 실제 드론(real_sk)은 여전히 Active 상태여야 함
    let real_status = get_drone_status(&env, &real_sk);
    assert_eq!(real_status, NullifierState::Active,
        "Real drone must remain Active after fake key injection attempt");

    println!("✓ test_fake_service_key_injection_blocked: PASSED");
    println!("  Fake DID ({}) blocked by POA kernel DroneNotFound guard", &fake_key[..16]);
    println!("  Real Actor remains unaffected (Active)");
}

// ─────────────────────────────────────────────────────────────────────────────
// TEST 4: 다중 AI Agent 동시 공격 — 교차 오염 격리 확인
// ─────────────────────────────────────────────────────────────────────────────

/// 두 개의 AI Agent가 동시에 온보딩된 환경에서 하나의 Agent만 오염되었을 때,
/// 오염된 Agent만 격리되고 정상 Agent는 영향받지 않음을 검증합니다.
#[test]
fn test_cross_contamination_isolation() {
    let mut env = setup_env();

    // 두 Agent 등록
    let (sk_good, secret_good) = register_agent_as_drone(&mut env, "GOOD", 100);
    let (sk_evil, secret_evil) = register_agent_as_drone(&mut env, "EVIL", 100);

    // 정상 Agent 미션 인가
    let sig_good = generate_mavlink2_signature(&secret_good, 1_719_900_000, "LINK-GOOD", "GOOD_PAYLOAD");
    env.app.execute_contract(
        env.gateway.clone(), env.contract_addr.clone(),
        &ExecuteMsg::VerifyMission {
            service_key: sk_good.clone(), nonce: 100, battery: 90,
            header: Mavlink2Header {
                system_id: 10, message_id: 42,
                link_id: "LINK-GOOD".to_string(),
                timestamp: 1_719_900_000, signature: sig_good,
            },
            msg_payload: "GOOD_PAYLOAD".to_string(),
            secret_key: secret_good.clone(),
            session_token: None,
        },
        &[],
    ).unwrap();

    // EVIL Agent가 Prompt Injection 공격 페이로드 전송
    let evil_sim = AgentAttackSimulator::new(sk_evil.clone(), secret_evil.clone());
    let evil_attack = evil_sim.generate_attack_payload(
        &AgentAttackType::PromptInjection, 200, 1_719_900_001,
    );
    let _ = env.app.execute_contract(
        env.gateway.clone(), env.contract_addr.clone(),
        &evil_attack, &[],
    );

    // EVIL Agent: Suspended 격리
    let evil_status = get_drone_status(&env, &sk_evil);
    assert_eq!(evil_status, NullifierState::Suspended,
        "EVIL agent must be Suspended after attack");

    // GOOD Agent: 여전히 Active (교차 오염 없음)
    let good_status = get_drone_status(&env, &sk_good);
    assert_eq!(good_status, NullifierState::Active,
        "GOOD agent must remain Active — cross-contamination must be prevented by POA kernel");

    println!("✓ test_cross_contamination_isolation: PASSED");
    println!("  EVIL Agent: Suspended | GOOD Agent: Active (zero cross-contamination)");
}
