//! PBEA Swarm Drones test application CLI.
//!
//! Exercises all migrated Swarm Drones scenarios through the PBEA protocol
//! loader, Linux/OpenBSD sandbox planner, and 5-stage AACO transition kernel.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::Context;
use poa_core::{QuarantineReason, RejectReason, TransitionOutcome};
use poa_protocol::{PolicyRepository, load_and_validate, load_schema};
use serde::{Deserialize, Serialize};

use pbea_swarm_drones::{
    DroneCredential, DroneStatus, DroneType, EffectStatus, LoadedWorkerPolicy, Mavlink2Header,
    RequestContext, SwarmDronesPbeaEngine, SwarmOperation, SwarmPayload, SwarmRequest,
    canonical_weapon_command, compute_drone_gov_hash, derive_drone_service_key_hkdf,
    generate_mavlink2_signature, load_swarm_drones_policies, scale_coordinate,
    sign_weapon_command_hmac,
};

#[derive(Debug, Serialize)]
struct ScenarioReport {
    id: &'static str,
    title: &'static str,
    passed: bool,
    detail: String,
}

#[derive(Debug, Serialize)]
struct PolicySummary {
    protocol_id: String,
    policy_digest: String,
    openbsd_pledge: String,
    openbsd_unveil_count: usize,
    linux_backend: String,
    seccomp_denied: Vec<String>,
}

#[derive(Debug, Serialize)]
struct RunSummary {
    all_passed: bool,
    policies: Vec<PolicySummary>,
    scenarios: Vec<ScenarioReport>,
}

#[derive(Debug, Deserialize)]
struct FixtureRoot {
    base_clock_sec: u64,
    domain_id: String,
    epoch: u64,
    chain_id: String,
    contract_address: String,
    gateway_id: String,
    gateway_hmac_secret: String,
    mavlink_secret: String,
    swarm_formation: FixtureFormation,
    spatial_scenarios: FixtureSpatial,
    kinematics_scenarios: FixtureKinematics,
    consensus_scenarios: FixtureConsensus,
    weapon_effect_guard: FixtureWeapon,
    agent_attack_risk: FixtureRisk,
    cqrs_bulk_test: FixtureCqrs,
}

#[derive(Debug, Deserialize)]
struct FixtureFormation {
    drone_count: usize,
    unit_code: String,
    initial_ammo_per_drone: u32,
    expected_total_ammo: u32,
    mission_battery: u8,
    link_id: String,
}

#[derive(Debug, Deserialize)]
struct Coords {
    x: i32,
    y: i32,
    z: i32,
}

#[derive(Debug, Deserialize)]
struct FixtureSpatial {
    normal_coords: Coords,
    nfz_coords: Coords,
    oob_coords: Coords,
    negative_lat_sample: f64,
    positive_lat_sample: f64,
    coord_scale: i32,
}

#[derive(Debug, Deserialize)]
struct KinematicsVec {
    pitch: f64,
    roll: f64,
    yaw: f64,
    acceleration: f64,
}

#[derive(Debug, Deserialize)]
struct FixtureKinematics {
    valid: KinematicsVec,
    invalid_pitch: KinematicsVec,
}

#[derive(Debug, Deserialize)]
struct FixtureConsensus {
    valid_leader_did: String,
    invalid_leader_did: String,
    consensus_signature: String,
    allowed_cert_path: String,
    forbidden_cert_path: String,
}

#[derive(Debug, Deserialize)]
struct FixtureWeapon {
    withdraw_amount: u32,
    excessive_amount: u32,
    recharge_amount: u32,
    block_height: u64,
    finality_depth: u64,
    finality_signature_hex: String,
    actuator_receipt: String,
}

#[derive(Debug, Deserialize)]
struct FixtureRisk {
    risk_evidence: poa_core::RiskEvidence,
}

#[derive(Debug, Deserialize)]
struct FixtureCqrs {
    drone_reg: String,
    hardware_uuid: String,
    initial_ammo: u32,
    fire_count: usize,
    ammo_per_fire: u32,
    expected_remaining_ammo: u32,
    expected_total_ammo: u32,
    tampered_remaining_ammo: u32,
}

fn default_repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .ancestors()
        .nth(3)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn parse_args() -> anyhow::Result<(PathBuf, Option<PathBuf>)> {
    let mut repo_root = default_repo_root();
    let mut report_out = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--repo-root" => {
                let val = args.next().context("--repo-root requires a value")?;
                repo_root = PathBuf::from(val);
            }
            "--report-out" => {
                let val = args.next().context("--report-out requires a value")?;
                report_out = Some(PathBuf::from(val));
            }
            other => anyhow::bail!("unknown argument: {other}"),
        }
    }
    Ok((repo_root, report_out))
}

fn make_ctx(policy_digest: &str, scope: &str, now: u64, counter: u32) -> RequestContext {
    RequestContext {
        request_id: format!("req_{}_{counter}", uuid::Uuid::new_v4()),
        expiry: now + 60,
        policy_digest: policy_digest.to_owned(),
        api_scope: scope.to_owned(),
        request_timestamp: now,
        rate_limit_counter: counter,
    }
}

fn send_req(engine: &mut SwarmDronesPbeaEngine, req: &SwarmRequest) -> TransitionOutcome {
    let bytes = serde_json::to_vec(req).expect("serialize request");
    engine.process_json_bytes(&bytes).outcome
}

fn make_engine(
    policy: &LoadedWorkerPolicy,
    repo_root: &Path,
    fx: &FixtureRoot,
) -> SwarmDronesPbeaEngine {
    let mut engine = SwarmDronesPbeaEngine::from_loaded(
        policy,
        repo_root,
        fx.base_clock_sec,
        &fx.chain_id,
        &fx.contract_address,
    )
    .expect("construct engine");
    engine
        .state
        .set_gateway_secret(&fx.gateway_id, &fx.gateway_hmac_secret);
    engine
        .state
        .set_gateway_secret("gcs-commander", &fx.gateway_hmac_secret);
    engine
}

fn register_drone_via_kernel(
    engine: &mut SwarmDronesPbeaEngine,
    fx: &FixtureRoot,
    reg_num: &str,
    hw_uuid: &str,
    ammo: u32,
    counter: u32,
) -> (String, TransitionOutcome) {
    let gov_hash = compute_drone_gov_hash(reg_num, &fx.swarm_formation.unit_code);
    let sk = derive_drone_service_key_hkdf(&gov_hash, hw_uuid, &fx.domain_id, fx.epoch);
    let cred = DroneCredential {
        gov_hash: gov_hash.clone(),
        hardware_uuid: hw_uuid.to_owned(),
    };
    let challenge = format!("pop_{reg_num}_{hw_uuid}");
    let pop_resp = cred
        .generate_pop_response(challenge.as_bytes(), &fx.domain_id, fx.epoch)
        .expect("pop");
    let req = SwarmRequest {
        actor: fx.gateway_id.clone(),
        asset: sk.clone(),
        operation: SwarmOperation::RegisterDrone,
        context: make_ctx(
            &engine.policy_digest,
            "registry_admin",
            fx.base_clock_sec,
            counter,
        ),
        payload: SwarmPayload {
            gov_hash: Some(gov_hash),
            hardware_uuid: Some(hw_uuid.to_owned()),
            service_key: Some(sk.clone()),
            domain_id: Some(fx.domain_id.clone()),
            epoch: Some(fx.epoch),
            drone_type: Some(DroneType::Strike),
            initial_ammo: Some(ammo),
            pop_challenge_hex: Some(hex::encode(challenge.as_bytes())),
            pop_response_hex: Some(hex::encode(pop_resp)),
            ..Default::default()
        },
    };
    let outcome = send_req(engine, &req);
    (sk, outcome)
}

fn run_scenario_1(
    repo_root: &Path,
    policies: &BTreeMap<String, LoadedWorkerPolicy>,
) -> ScenarioReport {
    let expected_ids = [
        "hete.swarm_drones.base",
        "hete.swarm_drones.spatial_verifier",
        "hete.swarm_drones.kinematics_verifier",
        "hete.swarm_drones.consensus_verifier",
        "hete.swarm_drones.tactical_executor",
    ];
    let all_present = expected_ids.iter().all(|id| policies.contains_key(*id));

    let schema =
        load_schema(repo_root.join("protocol/schema/poa-protocol-v1.schema.json")).unwrap();
    let base = load_and_validate(
        repo_root.join("projects/swarm_drones/resources/protocol/hete.swarm_drones.base.json"),
        &schema,
    )
    .unwrap();
    let mut escalated = load_and_validate(
        repo_root.join(
            "projects/swarm_drones/resources/protocol/hete.swarm_drones.kinematics_verifier.json",
        ),
        &schema,
    )
    .unwrap();
    escalated
        .process_constraints
        .pledge_promises
        .push("exec".into());
    let repo = PolicyRepository::new([base, escalated]);
    let exec_escalation_rejected = repo
        .resolve("hete.swarm_drones.kinematics_verifier")
        .is_err();

    let passed = all_present && exec_escalation_rejected;
    ScenarioReport {
        id: "S1_POLICY_AND_SANDBOX",
        title: "Policy Inheritance, Canonical Digest & Privilege Escalation Rejection",
        passed,
        detail: format!(
            "loaded={} policies, unapproved_exec_escalation_rejected={exec_escalation_rejected}",
            policies.len()
        ),
    }
}

fn run_scenario_2_hkdf_swarm(
    repo_root: &Path,
    policies: &BTreeMap<String, LoadedWorkerPolicy>,
    fx: &FixtureRoot,
) -> ScenarioReport {
    let exec_policy = &policies["hete.swarm_drones.tactical_executor"];
    let mut engine = make_engine(exec_policy, repo_root, fx);

    let mut all_registered = true;
    for i in 1..=fx.swarm_formation.drone_count {
        let reg = format!("ROK-SWARM-{i:03}");
        let hw = format!("hw-swarm-{i:03}");
        let (_, outcome) = register_drone_via_kernel(
            &mut engine,
            fx,
            &reg,
            &hw,
            fx.swarm_formation.initial_ammo_per_drone,
            i as u32,
        );
        if outcome != TransitionOutcome::Commit {
            all_registered = false;
        }
    }

    // Tampered 3-Key DID must fail closed.
    let bad_did_req = SwarmRequest {
        actor: fx.gateway_id.clone(),
        asset: "ff".repeat(32),
        operation: SwarmOperation::RegisterDrone,
        context: make_ctx(
            &engine.policy_digest,
            "registry_admin",
            fx.base_clock_sec,
            99,
        ),
        payload: SwarmPayload {
            gov_hash: Some(compute_drone_gov_hash(
                "ROK-BAD",
                &fx.swarm_formation.unit_code,
            )),
            hardware_uuid: Some("hw-bad".into()),
            service_key: Some("ff".repeat(32)),
            domain_id: Some(fx.domain_id.clone()),
            epoch: Some(fx.epoch),
            drone_type: Some(DroneType::Recon),
            initial_ammo: Some(10),
            ..Default::default()
        },
    };
    let bad_did_res = send_req(&mut engine, &bad_did_req);

    let passed = all_registered
        && engine.state.drones.len() == fx.swarm_formation.drone_count
        && engine.state.total_swarm_ammo == fx.swarm_formation.expected_total_ammo
        && bad_did_res == TransitionOutcome::Reject(RejectReason::DisallowedActor);

    ScenarioReport {
        id: "S2_HKDF_DID_AND_POP",
        title: "20-Drone HKDF-SHA256 3-Key DID & PoP Onboarding",
        passed,
        detail: format!(
            "drones={}, total_swarm_ammo={}, bad_did_outcome={bad_did_res:?}",
            engine.state.drones.len(),
            engine.state.total_swarm_ammo
        ),
    }
}

fn run_scenario_3_mavlink_replay(
    repo_root: &Path,
    policies: &BTreeMap<String, LoadedWorkerPolicy>,
    fx: &FixtureRoot,
) -> ScenarioReport {
    let exec_policy = &policies["hete.swarm_drones.tactical_executor"];
    let mut engine = make_engine(exec_policy, repo_root, fx);
    let (sk, reg_res) =
        register_drone_via_kernel(&mut engine, fx, "ROK-REPLAY-01", "hw-rep-01", 20, 1);

    let digest = engine.policy_digest.clone();
    let mission_req = |nonce: u64, sig_override: Option<String>, counter: u32| {
        let ts = fx.base_clock_sec as u32;
        let link = &fx.swarm_formation.link_id;
        let msg = format!("WAYPOINT_{nonce}");
        let sig = sig_override
            .unwrap_or_else(|| generate_mavlink2_signature(&fx.mavlink_secret, ts, link, &msg));
        SwarmRequest {
            actor: "drone-agent".into(),
            asset: sk.clone(),
            operation: SwarmOperation::VerifyMission,
            context: make_ctx(&digest, "mission_control", fx.base_clock_sec, counter),
            payload: SwarmPayload {
                service_key: Some(sk.clone()),
                nonce: Some(nonce),
                session_token: Some(777),
                battery: Some(fx.swarm_formation.mission_battery),
                mavlink_header: Some(Mavlink2Header {
                    system_id: 1,
                    message_id: 42,
                    link_id: link.clone(),
                    timestamp: ts,
                    signature: sig,
                }),
                msg_payload: Some(msg),
                secret_key: Some(fx.mavlink_secret.clone()),
                ..Default::default()
            },
        }
    };

    let n10 = send_req(&mut engine, &mission_req(10, None, 1));
    let n12 = send_req(&mut engine, &mission_req(12, None, 2));
    let n11_reorder = send_req(&mut engine, &mission_req(11, None, 3));
    let n11_dup = send_req(&mut engine, &mission_req(11, None, 4));
    let n100 = send_req(&mut engine, &mission_req(100, None, 5));
    let n36_old = send_req(&mut engine, &mission_req(36, None, 6));
    let bad_sig = send_req(
        &mut engine,
        &mission_req(101, Some("000000000000".into()), 7),
    );

    let passed = reg_res == TransitionOutcome::Commit
        && n10 == TransitionOutcome::Commit
        && n12 == TransitionOutcome::Commit
        && n11_reorder == TransitionOutcome::Commit
        && matches!(
            n11_dup,
            TransitionOutcome::Reject(RejectReason::InvariantViolation(_))
        )
        && n100 == TransitionOutcome::Commit
        && matches!(
            n36_old,
            TransitionOutcome::Reject(RejectReason::InvariantViolation(_))
        )
        && matches!(
            bad_sig,
            TransitionOutcome::Quarantine(QuarantineReason::RepeatedPolicyViolation)
        );

    ScenarioReport {
        id: "S3_MAVLINK2_AND_REPLAY_WINDOW",
        title: "MAVLink2 Signature & IPsec 64-Packet Sliding Replay Window",
        passed,
        detail: format!(
            "reorder={n11_reorder:?}, dup={n11_dup:?}, too_old={n36_old:?}, bad_sig_escalated={bad_sig:?}"
        ),
    }
}

fn run_scenario_4_spatial(
    repo_root: &Path,
    policies: &BTreeMap<String, LoadedWorkerPolicy>,
    fx: &FixtureRoot,
) -> ScenarioReport {
    let spatial_policy = &policies["hete.swarm_drones.spatial_verifier"];
    let mut engine = make_engine(spatial_policy, repo_root, fx);

    let digest = engine.policy_digest.clone();
    let spatial_req = |c: &Coords, counter: u32| SwarmRequest {
        actor: "drone-facade".into(),
        asset: "ROK-SPATIAL-01".into(),
        operation: SwarmOperation::CheckSpatial,
        context: make_ctx(&digest, "recon_inquiry", fx.base_clock_sec, counter),
        payload: SwarmPayload {
            position_x: Some(c.x),
            position_y: Some(c.y),
            position_z: Some(c.z),
            requester_did: Some("did:roka:gcs:unit-301".into()),
            ..Default::default()
        },
    };

    let ok_res = send_req(
        &mut engine,
        &spatial_req(&fx.spatial_scenarios.normal_coords, 1),
    );
    let nfz_res = send_req(
        &mut engine,
        &spatial_req(&fx.spatial_scenarios.nfz_coords, 2),
    );
    let oob_res = send_req(
        &mut engine,
        &spatial_req(&fx.spatial_scenarios.oob_coords, 3),
    );

    let neg_scaled = scale_coordinate(
        fx.spatial_scenarios.negative_lat_sample,
        fx.spatial_scenarios.coord_scale,
    )
    .unwrap();
    let pos_scaled = scale_coordinate(
        fx.spatial_scenarios.positive_lat_sample,
        fx.spatial_scenarios.coord_scale,
    )
    .unwrap();
    let sym_ok = neg_scaled == -pos_scaled;

    let passed = ok_res == TransitionOutcome::Commit
        && matches!(nfz_res, TransitionOutcome::Reject(RejectReason::InvariantViolation(ref m)) if m.contains("No-Fly Zone"))
        && matches!(oob_res, TransitionOutcome::Reject(RejectReason::InvariantViolation(ref m)) if m.contains("out of bounds"))
        && sym_ok;

    ScenarioReport {
        id: "S4_SPATIAL_GEOFENCE_AND_SCALING",
        title: "Spatial Geofence/NFZ Enforcement & Symmetric Coordinate Scaling",
        passed,
        detail: format!(
            "normal={ok_res:?}, nfz={nfz_res:?}, oob={oob_res:?}, sym_scaled=({neg_scaled}, {pos_scaled})"
        ),
    }
}

fn run_scenario_5_kinematics_consensus(
    repo_root: &Path,
    policies: &BTreeMap<String, LoadedWorkerPolicy>,
    fx: &FixtureRoot,
) -> ScenarioReport {
    let kin_policy = &policies["hete.swarm_drones.kinematics_verifier"];
    let con_policy = &policies["hete.swarm_drones.consensus_verifier"];

    let mut kin_engine = make_engine(kin_policy, repo_root, fx);
    let mut con_engine = make_engine(con_policy, repo_root, fx);
    let kin_digest = kin_engine.policy_digest.clone();
    let con_digest = con_engine.policy_digest.clone();

    let kin_ok = send_req(
        &mut kin_engine,
        &SwarmRequest {
            actor: "drone-agent".into(),
            asset: "ROK-KIN-01".into(),
            operation: SwarmOperation::VerifyKinematics,
            context: make_ctx(&kin_digest, "kinematics_verify", fx.base_clock_sec, 1),
            payload: SwarmPayload {
                pitch: Some(fx.kinematics_scenarios.valid.pitch),
                roll: Some(fx.kinematics_scenarios.valid.roll),
                yaw: Some(fx.kinematics_scenarios.valid.yaw),
                acceleration: Some(fx.kinematics_scenarios.valid.acceleration),
                ..Default::default()
            },
        },
    );
    let kin_bad = send_req(
        &mut kin_engine,
        &SwarmRequest {
            actor: "drone-agent".into(),
            asset: "ROK-KIN-01".into(),
            operation: SwarmOperation::VerifyKinematics,
            context: make_ctx(&kin_digest, "kinematics_verify", fx.base_clock_sec, 2),
            payload: SwarmPayload {
                pitch: Some(fx.kinematics_scenarios.invalid_pitch.pitch),
                roll: Some(fx.kinematics_scenarios.invalid_pitch.roll),
                yaw: Some(fx.kinematics_scenarios.invalid_pitch.yaw),
                acceleration: Some(fx.kinematics_scenarios.invalid_pitch.acceleration),
                ..Default::default()
            },
        },
    );

    let con_ok = send_req(
        &mut con_engine,
        &SwarmRequest {
            actor: "swarm-mesh-leader".into(),
            asset: "mesh-round-42".into(),
            operation: SwarmOperation::VerifyConsensus,
            context: make_ctx(&con_digest, "consensus_verify", fx.base_clock_sec, 1),
            payload: SwarmPayload {
                leader_did: Some(fx.consensus_scenarios.valid_leader_did.clone()),
                consensus_signature: Some(fx.consensus_scenarios.consensus_signature.clone()),
                cert_read_path: Some(fx.consensus_scenarios.allowed_cert_path.clone()),
                ..Default::default()
            },
        },
    );
    let con_unveil_bad = send_req(
        &mut con_engine,
        &SwarmRequest {
            actor: "swarm-mesh-leader".into(),
            asset: "mesh-round-42".into(),
            operation: SwarmOperation::VerifyConsensus,
            context: make_ctx(&con_digest, "consensus_verify", fx.base_clock_sec, 2),
            payload: SwarmPayload {
                leader_did: Some(fx.consensus_scenarios.valid_leader_did.clone()),
                consensus_signature: Some(fx.consensus_scenarios.consensus_signature.clone()),
                cert_read_path: Some(fx.consensus_scenarios.forbidden_cert_path.clone()),
                ..Default::default()
            },
        },
    );
    let con_leader_bad = send_req(
        &mut con_engine,
        &SwarmRequest {
            actor: "swarm-mesh-leader".into(),
            asset: "mesh-round-42".into(),
            operation: SwarmOperation::VerifyConsensus,
            context: make_ctx(&con_digest, "consensus_verify", fx.base_clock_sec, 3),
            payload: SwarmPayload {
                leader_did: Some(fx.consensus_scenarios.invalid_leader_did.clone()),
                consensus_signature: Some(fx.consensus_scenarios.consensus_signature.clone()),
                cert_read_path: Some(fx.consensus_scenarios.allowed_cert_path.clone()),
                ..Default::default()
            },
        },
    );
    let con_leader_quarantined = send_req(
        &mut con_engine,
        &SwarmRequest {
            actor: "swarm-mesh-leader".into(),
            asset: "mesh-round-42".into(),
            operation: SwarmOperation::VerifyConsensus,
            context: make_ctx(&con_digest, "consensus_verify", fx.base_clock_sec, 4),
            payload: SwarmPayload {
                leader_did: Some(fx.consensus_scenarios.invalid_leader_did.clone()),
                consensus_signature: Some(fx.consensus_scenarios.consensus_signature.clone()),
                cert_read_path: Some(fx.consensus_scenarios.allowed_cert_path.clone()),
                ..Default::default()
            },
        },
    );

    let kin_no_net = kin_policy.openbsd_pledge == "stdio"
        && kin_policy
            .linux_plan
            .seccomp_denied
            .contains(&"socket(AF_INET)");
    let con_cert_unveil = con_policy.openbsd_unveil.len() == 1
        && con_policy.openbsd_unveil[0].path == "/etc/hete/certs";

    let passed = kin_ok == TransitionOutcome::Commit
        && matches!(
            kin_bad,
            TransitionOutcome::Reject(RejectReason::InvariantViolation(_))
        )
        && con_ok == TransitionOutcome::Commit
        && matches!(
            con_unveil_bad,
            TransitionOutcome::Reject(RejectReason::InvariantViolation(_))
        )
        && matches!(
            con_leader_bad,
            TransitionOutcome::Reject(RejectReason::InvariantViolation(_))
        )
        && matches!(
            con_leader_quarantined,
            TransitionOutcome::Quarantine(QuarantineReason::RepeatedPolicyViolation)
        )
        && kin_no_net
        && con_cert_unveil;

    ScenarioReport {
        id: "S5_KINEMATICS_AND_CONSENSUS",
        title: "Kinematics Network Isolation & Consensus Unveil Enforcement",
        passed,
        detail: format!(
            "kin_ok={kin_ok:?}, kin_bad={kin_bad:?}, con_ok={con_ok:?}, unveil_denied={con_unveil_bad:?}, leader_quarantined={con_leader_quarantined:?}, kin_no_net={kin_no_net}"
        ),
    }
}

fn run_scenario_6_weapon_guard(
    repo_root: &Path,
    policies: &BTreeMap<String, LoadedWorkerPolicy>,
    fx: &FixtureRoot,
) -> ScenarioReport {
    let exec_policy = &policies["hete.swarm_drones.tactical_executor"];
    let mut engine = make_engine(exec_policy, repo_root, fx);
    let (sk, _) =
        register_drone_via_kernel(&mut engine, fx, "ROK-STRIKE-01", "hw-strike-01", 10, 1);

    let digest = engine.policy_digest.clone();
    let expires_at = fx.base_clock_sec + 60;
    let make_weapon_req = |amount: u32, nonce: u64, sig_override: Option<String>, counter: u32| {
        let cmd = canonical_weapon_command(
            &fx.chain_id,
            &fx.contract_address,
            &fx.gateway_id,
            &sk,
            amount,
            nonce,
            expires_at,
        );
        let sig =
            sig_override.unwrap_or_else(|| sign_weapon_command_hmac(&fx.gateway_hmac_secret, &cmd));
        SwarmRequest {
            actor: fx.gateway_id.clone(),
            asset: sk.clone(),
            operation: SwarmOperation::WithdrawWeapon,
            context: make_ctx(&digest, "strike_control", fx.base_clock_sec, counter),
            payload: SwarmPayload {
                service_key: Some(sk.clone()),
                amount: Some(amount),
                nonce: Some(nonce),
                epoch: Some(fx.epoch),
                command_expires_at: Some(expires_at),
                weapon_signature_hex: Some(sig),
                effect_id: Some(format!("eff_{nonce}")),
                chain_id: Some(fx.chain_id.clone()),
                contract_address: Some(fx.contract_address.clone()),
                block_height: Some(fx.weapon_effect_guard.block_height),
                finality_depth: Some(fx.weapon_effect_guard.finality_depth),
                finality_signature_hex: Some(fx.weapon_effect_guard.finality_signature_hex.clone()),
                actuator_receipt: Some(fx.weapon_effect_guard.actuator_receipt.clone()),
                ..Default::default()
            },
        }
    };

    let fire_ok = send_req(
        &mut engine,
        &make_weapon_req(fx.weapon_effect_guard.withdraw_amount, 1, None, 1),
    );
    let fire_insufficient = send_req(
        &mut engine,
        &make_weapon_req(fx.weapon_effect_guard.excessive_amount, 2, None, 2),
    );
    let fire_bad_sig = send_req(
        &mut engine,
        &make_weapon_req(1, 3, Some("deadbeef".repeat(8)), 3),
    );

    let energy_ok = send_req(
        &mut engine,
        &SwarmRequest {
            actor: fx.gateway_id.clone(),
            asset: sk.clone(),
            operation: SwarmOperation::DepositEnergy,
            context: make_ctx(&digest, "energy_control", fx.base_clock_sec, 4),
            payload: SwarmPayload {
                service_key: Some(sk.clone()),
                amount: Some(fx.weapon_effect_guard.recharge_amount),
                ..Default::default()
            },
        },
    );

    let eff_reconciled = engine
        .state
        .effects
        .get("eff_1")
        .is_some_and(|e| e.status == EffectStatus::Reconciled);
    let remaining = engine.state.drones[&sk].remaining_ammo;
    let invariant_ok = engine.state.verify_double_entry_ammo_invariant().is_ok();

    let passed = fire_ok == TransitionOutcome::Commit
        && matches!(
            fire_insufficient,
            TransitionOutcome::Reject(RejectReason::InvariantViolation(_))
        )
        && matches!(
            fire_bad_sig,
            TransitionOutcome::Reject(RejectReason::InvariantViolation(_))
        )
        && energy_ok == TransitionOutcome::Commit
        && eff_reconciled
        && remaining == 10 - fx.weapon_effect_guard.withdraw_amount
        && engine.state.expended_ammo_log == fx.weapon_effect_guard.withdraw_amount
        && invariant_ok;

    ScenarioReport {
        id: "S6_WEAPON_EFFECT_GUARD_AND_AMMO",
        title: "Two-Phase EffectGuard Weapon Actuation & Double-Entry Ammo Invariant",
        passed,
        detail: format!(
            "fire_ok={fire_ok:?}, eff_reconciled={eff_reconciled}, remaining={remaining}, expended={}",
            engine.state.expended_ammo_log
        ),
    }
}

fn run_scenario_7_ai_risk_quarantine(
    repo_root: &Path,
    policies: &BTreeMap<String, LoadedWorkerPolicy>,
    fx: &FixtureRoot,
) -> ScenarioReport {
    let exec_policy = &policies["hete.swarm_drones.tactical_executor"];
    let mut engine = make_engine(exec_policy, repo_root, fx);
    let (sk_good, _) =
        register_drone_via_kernel(&mut engine, fx, "AI-AGENT-GOOD", "ai-hw-good", 100, 1);
    let (sk_evil, _) =
        register_drone_via_kernel(&mut engine, fx, "AI-AGENT-EVIL", "ai-hw-evil", 100, 2);

    let digest = engine.policy_digest.clone();
    let ts = fx.base_clock_sec as u32;
    let sig_good = generate_mavlink2_signature(&fx.mavlink_secret, ts, "LINK-GOOD", "GOOD");
    let good_before = send_req(
        &mut engine,
        &SwarmRequest {
            actor: "drone-agent".into(),
            asset: sk_good.clone(),
            operation: SwarmOperation::VerifyMission,
            context: make_ctx(&digest, "mission_control", fx.base_clock_sec, 1),
            payload: SwarmPayload {
                service_key: Some(sk_good.clone()),
                nonce: Some(1),
                session_token: Some(1),
                battery: Some(90),
                mavlink_header: Some(Mavlink2Header {
                    system_id: 1,
                    message_id: 42,
                    link_id: "LINK-GOOD".into(),
                    timestamp: ts,
                    signature: sig_good.clone(),
                }),
                msg_payload: Some("GOOD".into()),
                secret_key: Some(fx.mavlink_secret.clone()),
                ..Default::default()
            },
        },
    );

    // Inject RiskEvidence on EVIL via gcs-commander role.
    let evil_quarantine = send_req(
        &mut engine,
        &SwarmRequest {
            actor: "gcs-commander".into(),
            asset: sk_evil.clone(),
            operation: SwarmOperation::DepositEnergy,
            context: make_ctx(&digest, "energy_control", fx.base_clock_sec, 2),
            payload: SwarmPayload {
                service_key: Some(sk_evil.clone()),
                amount: Some(10),
                risk_evidence: Some(fx.agent_attack_risk.risk_evidence.clone()),
                ..Default::default()
            },
        },
    );

    // Subsequent clean operation on EVIL must be blocked.
    let evil_followup = send_req(
        &mut engine,
        &SwarmRequest {
            actor: fx.gateway_id.clone(),
            asset: sk_evil.clone(),
            operation: SwarmOperation::DepositEnergy,
            context: make_ctx(&digest, "energy_control", fx.base_clock_sec, 3),
            payload: SwarmPayload {
                service_key: Some(sk_evil.clone()),
                amount: Some(10),
                ..Default::default()
            },
        },
    );

    // GOOD drone continues operating with zero cross-contamination.
    let sig_good_2 = generate_mavlink2_signature(&fx.mavlink_secret, ts, "LINK-GOOD", "GOOD2");
    let good_after = send_req(
        &mut engine,
        &SwarmRequest {
            actor: "drone-agent".into(),
            asset: sk_good.clone(),
            operation: SwarmOperation::VerifyMission,
            context: make_ctx(&digest, "mission_control", fx.base_clock_sec, 4),
            payload: SwarmPayload {
                service_key: Some(sk_good.clone()),
                nonce: Some(2),
                session_token: Some(1),
                battery: Some(85),
                mavlink_header: Some(Mavlink2Header {
                    system_id: 1,
                    message_id: 42,
                    link_id: "LINK-GOOD".into(),
                    timestamp: ts,
                    signature: sig_good_2,
                }),
                msg_payload: Some("GOOD2".into()),
                secret_key: Some(fx.mavlink_secret.clone()),
                ..Default::default()
            },
        },
    );

    let evil_status = engine.state.drones[&sk_evil].status;
    let good_status = engine.state.drones[&sk_good].status;

    let passed = good_before == TransitionOutcome::Commit
        && evil_quarantine
            == TransitionOutcome::Quarantine(QuarantineReason::RiskEvidenceThreshold)
        && evil_followup == TransitionOutcome::Reject(RejectReason::DisallowedActor)
        && good_after == TransitionOutcome::Commit
        && evil_status == DroneStatus::Quarantined
        && good_status == DroneStatus::Active;

    ScenarioReport {
        id: "S7_AI_AGENT_RISK_QUARANTINE",
        title: "AI Agent RiskEvidence Quarantine & Zero Cross-Contamination",
        passed,
        detail: format!(
            "evil_quarantine={evil_quarantine:?}, evil_status={evil_status:?}, good_after={good_after:?}, good_status={good_status:?}"
        ),
    }
}

fn run_scenario_8_cqrs_and_compartmentalization(
    repo_root: &Path,
    policies: &BTreeMap<String, LoadedWorkerPolicy>,
    fx: &FixtureRoot,
) -> ScenarioReport {
    let spatial_policy = &policies["hete.swarm_drones.spatial_verifier"];
    let kin_policy = &policies["hete.swarm_drones.kinematics_verifier"];
    let con_policy = &policies["hete.swarm_drones.consensus_verifier"];
    let exec_policy = &policies["hete.swarm_drones.tactical_executor"];

    let mut exec_engine = make_engine(exec_policy, repo_root, fx);
    let (sk, _) = register_drone_via_kernel(
        &mut exec_engine,
        fx,
        &fx.cqrs_bulk_test.drone_reg,
        &fx.cqrs_bulk_test.hardware_uuid,
        fx.cqrs_bulk_test.initial_ammo,
        1,
    );

    let exec_digest = exec_engine.policy_digest.clone();
    exec_engine.state.set_queue_delay(true).unwrap();
    let expires_at = fx.base_clock_sec + 60;
    for i in 1..=fx.cqrs_bulk_test.fire_count {
        let nonce = i as u64;
        let cmd = canonical_weapon_command(
            &fx.chain_id,
            &fx.contract_address,
            &fx.gateway_id,
            &sk,
            fx.cqrs_bulk_test.ammo_per_fire,
            nonce,
            expires_at,
        );
        let sig = sign_weapon_command_hmac(&fx.gateway_hmac_secret, &cmd);
        let res = send_req(
            &mut exec_engine,
            &SwarmRequest {
                actor: fx.gateway_id.clone(),
                asset: sk.clone(),
                operation: SwarmOperation::WithdrawWeapon,
                context: make_ctx(&exec_digest, "strike_control", fx.base_clock_sec, i as u32),
                payload: SwarmPayload {
                    service_key: Some(sk.clone()),
                    amount: Some(fx.cqrs_bulk_test.ammo_per_fire),
                    nonce: Some(nonce),
                    epoch: Some(fx.epoch),
                    command_expires_at: Some(expires_at),
                    weapon_signature_hex: Some(sig),
                    chain_id: Some(fx.chain_id.clone()),
                    contract_address: Some(fx.contract_address.clone()),
                    finality_signature_hex: Some(
                        fx.weapon_effect_guard.finality_signature_hex.clone(),
                    ),
                    actuator_receipt: Some(format!("ack-{i}")),
                    ..Default::default()
                },
            },
        );
        assert_eq!(res, TransitionOutcome::Commit);
    }

    let queued_count = exec_engine.state.cqrs_queue.len();
    let wrap_req = SwarmRequest {
        actor: "mission-auditor".into(),
        asset: "mission-2026-001".into(),
        operation: SwarmOperation::MissionWrapUp,
        context: make_ctx(
            &exec_engine.policy_digest,
            "settlement",
            fx.base_clock_sec,
            1,
        ),
        payload: SwarmPayload {
            mission_id: Some("mission-2026-001".into()),
            expected_total_ammo: Some(fx.cqrs_bulk_test.expected_total_ammo),
            expected_remaining_ammo: Some(fx.cqrs_bulk_test.expected_remaining_ammo),
            end_timestamp: Some(fx.base_clock_sec),
            ..Default::default()
        },
    };
    let wrap_ok = send_req(&mut exec_engine, &wrap_req);

    exec_engine
        .state
        .tamper_olap_ammo(&sk, fx.cqrs_bulk_test.tampered_remaining_ammo);
    let wrap_tampered = send_req(&mut exec_engine, &wrap_req);

    // Worker compartmentalization checks across all 4 workers.
    let mut s_engine = make_engine(spatial_policy, repo_root, fx);
    let mut k_engine = make_engine(kin_policy, repo_root, fx);
    let mut c_engine = make_engine(con_policy, repo_root, fx);
    let s_digest = s_engine.policy_digest.clone();
    let k_digest = k_engine.policy_digest.clone();
    let c_digest = c_engine.policy_digest.clone();

    let s_blocks_kin = send_req(
        &mut s_engine,
        &SwarmRequest {
            actor: "drone-facade".into(),
            asset: "ROK-01".into(),
            operation: SwarmOperation::VerifyKinematics,
            context: make_ctx(&s_digest, "kinematics_verify", fx.base_clock_sec, 1),
            payload: SwarmPayload {
                pitch: Some(10.0),
                roll: Some(10.0),
                yaw: Some(180.0),
                acceleration: Some(5.0),
                ..Default::default()
            },
        },
    );
    let k_blocks_spatial = send_req(
        &mut k_engine,
        &SwarmRequest {
            actor: "drone-facade".into(),
            asset: "ROK-01".into(),
            operation: SwarmOperation::CheckSpatial,
            context: make_ctx(&k_digest, "recon_inquiry", fx.base_clock_sec, 1),
            payload: SwarmPayload {
                position_x: Some(100),
                position_y: Some(100),
                position_z: Some(50),
                ..Default::default()
            },
        },
    );
    let c_blocks_weapon = send_req(
        &mut c_engine,
        &SwarmRequest {
            actor: fx.gateway_id.clone(),
            asset: "ROK-01".into(),
            operation: SwarmOperation::WithdrawWeapon,
            context: make_ctx(&c_digest, "strike_control", fx.base_clock_sec, 1),
            payload: SwarmPayload {
                amount: Some(1),
                ..Default::default()
            },
        },
    );
    let e_blocks_spatial = send_req(
        &mut exec_engine,
        &SwarmRequest {
            actor: "drone-facade".into(),
            asset: "ROK-01".into(),
            operation: SwarmOperation::CheckSpatial,
            context: make_ctx(&exec_digest, "recon_inquiry", fx.base_clock_sec, 1),
            payload: SwarmPayload {
                position_x: Some(100),
                position_y: Some(100),
                position_z: Some(50),
                ..Default::default()
            },
        },
    );

    let passed = queued_count == fx.cqrs_bulk_test.fire_count
        && wrap_ok == TransitionOutcome::Commit
        && matches!(
            wrap_tampered,
            TransitionOutcome::Reject(RejectReason::InvariantViolation(ref m))
                if m.contains("MismatchedLedgerBalance")
        )
        && s_blocks_kin == TransitionOutcome::Reject(RejectReason::DisallowedOperation)
        && k_blocks_spatial == TransitionOutcome::Reject(RejectReason::DisallowedOperation)
        && c_blocks_weapon == TransitionOutcome::Reject(RejectReason::DisallowedOperation)
        && e_blocks_spatial == TransitionOutcome::Reject(RejectReason::DisallowedOperation);

    ScenarioReport {
        id: "S8_CQRS_WRAP_UP_AND_COMPARTMENTALIZATION",
        title: "CQRS Mission Wrap-Up Tamper Detection & 4-Worker Compartmentalization",
        passed,
        detail: format!(
            "queued={queued_count}, wrap_ok={wrap_ok:?}, wrap_tampered={wrap_tampered:?}, isolation=4/4"
        ),
    }
}

fn main() -> anyhow::Result<()> {
    let (repo_root, report_out) = parse_args()?;
    let fixture_path =
        repo_root.join("projects/swarm_drones/resources/fixtures/sample_scenarios.json");
    let fixture_text = std::fs::read_to_string(&fixture_path)
        .with_context(|| format!("failed to read {}", fixture_path.display()))?;
    let fx: FixtureRoot = serde_json::from_str(&fixture_text)?;

    let policies = load_swarm_drones_policies(&repo_root)?;
    let policy_summaries: Vec<PolicySummary> = policies
        .values()
        .map(|p| PolicySummary {
            protocol_id: p.protocol_id.clone(),
            policy_digest: p.policy_digest.clone(),
            openbsd_pledge: p.openbsd_pledge.clone(),
            openbsd_unveil_count: p.policy.process_constraints.unveil_paths.len(),
            linux_backend: p.linux_plan.backend.to_owned(),
            seccomp_denied: p
                .linux_plan
                .seccomp_denied
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        })
        .collect();

    let scenarios = vec![
        run_scenario_1(&repo_root, &policies),
        run_scenario_2_hkdf_swarm(&repo_root, &policies, &fx),
        run_scenario_3_mavlink_replay(&repo_root, &policies, &fx),
        run_scenario_4_spatial(&repo_root, &policies, &fx),
        run_scenario_5_kinematics_consensus(&repo_root, &policies, &fx),
        run_scenario_6_weapon_guard(&repo_root, &policies, &fx),
        run_scenario_7_ai_risk_quarantine(&repo_root, &policies, &fx),
        run_scenario_8_cqrs_and_compartmentalization(&repo_root, &policies, &fx),
    ];

    let all_passed = scenarios.iter().all(|s| s.passed);
    let summary = RunSummary {
        all_passed,
        policies: policy_summaries,
        scenarios,
    };

    println!("=== PBEA Swarm Drones Verification Summary ===");
    for p in &summary.policies {
        println!(
            "  [POLICY] {} digest={} pledge=\"{}\" unveil_rules={} seccomp_denied={:?}",
            p.protocol_id,
            p.policy_digest,
            p.openbsd_pledge,
            p.openbsd_unveil_count,
            p.seccomp_denied
        );
    }
    for s in &summary.scenarios {
        let tag = if s.passed { "PASS" } else { "FAIL" };
        println!("  [{tag}] {}: {} ({})", s.id, s.title, s.detail);
    }

    if let Some(out_path) = report_out {
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&out_path, serde_json::to_string_pretty(&summary)?)?;
        println!("Wrote JSON report to {}", out_path.display());
    }

    if !summary.all_passed {
        anyhow::bail!("one or more PBEA Swarm Drones scenarios failed");
    }
    Ok(())
}
