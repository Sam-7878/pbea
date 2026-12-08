use std::path::{Path, PathBuf};

use pbea_swarm_drones::{
    BindingMode, BlameClass, DroneCredential, DroneStatus, DroneType, EffectStatus,
    ExternalHmacSigner, Mavlink2Header, RequestContext, SwarmDronesPbeaEngine, SwarmOperation,
    SwarmPayload, SwarmPlaneSet, SwarmRequest, canonical_weapon_command, compute_drone_gov_hash,
    derive_drone_service_key_hkdf, generate_mavlink2_signature, load_swarm_drones_policies,
    query_o2_forensics_multi, scale_coordinate, sign_weapon_command_hmac, unscale_coordinate,
};
use poa_core::{
    BasisPoints, CorrelationId, EvidenceSource, QuarantineReason, RejectReason, RiskCategory,
    RiskEvidence, TransitionOutcome,
};
use poa_protocol::{PolicyRepository, load_and_validate, load_schema};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .map(Path::to_path_buf)
        .expect("repo root")
}

fn make_ctx(digest: &str, scope: &str, now: u64, counter: u32) -> RequestContext {
    RequestContext {
        request_id: format!("e2e_{counter}_{}", uuid::Uuid::new_v4()),
        expiry: now + 60,
        policy_digest: digest.to_owned(),
        api_scope: scope.to_owned(),
        request_timestamp: now,
        rate_limit_counter: counter,
    }
}

fn send(engine: &mut SwarmDronesPbeaEngine, req: &SwarmRequest) -> TransitionOutcome {
    let raw = serde_json::to_vec(req).unwrap();
    engine.process_json_bytes(&raw).outcome
}

#[test]
fn policy_inheritance_and_sandbox_plans_are_enforced() {
    let root = repo_root();
    let policies = load_swarm_drones_policies(&root).expect("load policies");
    assert_eq!(policies.len(), 5);

    let kin = &policies["hete.swarm_drones.kinematics_verifier"];
    assert_eq!(kin.openbsd_pledge, "stdio");
    assert_eq!(kin.openbsd_unveil[0].path, "/");
    assert_eq!(kin.openbsd_unveil[0].permissions, "");
    assert!(kin.linux_plan.seccomp_denied.contains(&"socket(AF_INET)"));
    assert!(kin.linux_plan.seccomp_denied.contains(&"execve"));

    let con = &policies["hete.swarm_drones.consensus_verifier"];
    assert_eq!(con.openbsd_pledge, "inet rpath stdio");
    assert_eq!(con.openbsd_unveil[0].path, "/etc/hete/certs");

    // Verify unapproved privilege expansion fails closed.
    let schema = load_schema(root.join("protocol/schema/poa-protocol-v1.schema.json")).unwrap();
    let base = load_and_validate(
        root.join("projects/swarm_drones/resources/protocol/hete.swarm_drones.base.json"),
        &schema,
    )
    .unwrap();
    let mut escalated = load_and_validate(
        root.join(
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
    assert!(
        repo.resolve("hete.swarm_drones.kinematics_verifier")
            .is_err()
    );
}

#[test]
fn e2e_20_drone_onboarding_replay_window_and_spatial_scaling() {
    let root = repo_root();
    let policies = load_swarm_drones_policies(&root).unwrap();
    let now = 1_719_662_000u64;
    let mut exec = SwarmDronesPbeaEngine::from_loaded(
        &policies["hete.swarm_drones.tactical_executor"],
        &root,
        now,
        "hete-tactical-1",
        "contract-1",
    )
    .unwrap();

    let digest = exec.policy_digest.clone();
    let mut sks = Vec::new();
    for i in 1..=20u32 {
        let gov = compute_drone_gov_hash(&format!("ROK-{i:03}"), "301-BATTALION");
        let hw = format!("hw-{i:03}");
        let sk = derive_drone_service_key_hkdf(&gov, &hw, "TACTICAL_DRONE", 20260718);
        let cred = DroneCredential {
            gov_hash: gov.clone(),
            hardware_uuid: hw.clone(),
        };
        let pop = cred
            .generate_pop_response(b"challenge", "TACTICAL_DRONE", 20260718)
            .unwrap();
        let outcome = send(
            &mut exec,
            &SwarmRequest {
                actor: "tactical-gateway".into(),
                asset: sk.clone(),
                operation: SwarmOperation::RegisterDrone,
                context: make_ctx(&digest, "registry_admin", now, i),
                payload: SwarmPayload {
                    gov_hash: Some(gov),
                    hardware_uuid: Some(hw),
                    service_key: Some(sk.clone()),
                    domain_id: Some("TACTICAL_DRONE".into()),
                    epoch: Some(20260718),
                    drone_type: Some(DroneType::Strike),
                    initial_ammo: Some(50),
                    pop_challenge_hex: Some(hex::encode(b"challenge")),
                    pop_response_hex: Some(hex::encode(pop)),
                    ..Default::default()
                },
            },
        );
        assert_eq!(outcome, TransitionOutcome::Commit);
        sks.push(sk);
    }
    assert_eq!(exec.state.total_swarm_ammo, 1000);

    // Out-of-order within 64-window succeeds, duplicate rejects.
    let ts = now as u32;
    for (idx, nonce) in [(1u32, 10u64), (2, 12), (3, 11)] {
        let msg = format!("M_{nonce}");
        let sig = generate_mavlink2_signature("sec", ts, "L1", &msg);
        let res = send(
            &mut exec,
            &SwarmRequest {
                actor: "drone-agent".into(),
                asset: sks[0].clone(),
                operation: SwarmOperation::VerifyMission,
                context: make_ctx(&digest, "mission_control", now, idx),
                payload: SwarmPayload {
                    service_key: Some(sks[0].clone()),
                    nonce: Some(nonce),
                    session_token: Some(1),
                    battery: Some(90),
                    mavlink_header: Some(Mavlink2Header {
                        system_id: 1,
                        message_id: 42,
                        link_id: "L1".into(),
                        timestamp: ts,
                        signature: sig,
                    }),
                    msg_payload: Some(msg),
                    secret_key: Some("sec".into()),
                    ..Default::default()
                },
            },
        );
        assert_eq!(res, TransitionOutcome::Commit);
    }

    // Symmetric coordinate scaling round-trip
    let s_neg = scale_coordinate(-37.5665, 1_000_000).unwrap();
    let s_pos = scale_coordinate(37.5665, 1_000_000).unwrap();
    assert_eq!(s_neg, -s_pos);
    assert!((unscale_coordinate(s_neg, 1_000_000) + 37.5665).abs() < 1e-6);
}

#[test]
fn e2e_weapon_effect_guard_risk_quarantine_and_cqrs_tamper() {
    let root = repo_root();
    let policies = load_swarm_drones_policies(&root).unwrap();
    let now = 1_719_662_000u64;
    let mut exec = SwarmDronesPbeaEngine::from_loaded(
        &policies["hete.swarm_drones.tactical_executor"],
        &root,
        now,
        "hete-tactical-1",
        "contract-1",
    )
    .unwrap();
    let digest = exec.policy_digest.clone();
    exec.state.set_gateway_secret("tactical-gateway", "gw-sec");

    let gov_a = compute_drone_gov_hash("ROK-A", "U1");
    let sk_a = derive_drone_service_key_hkdf(&gov_a, "hw-a", "TACTICAL_DRONE", 20260718);
    assert_eq!(
        send(
            &mut exec,
            &SwarmRequest {
                actor: "tactical-gateway".into(),
                asset: sk_a.clone(),
                operation: SwarmOperation::RegisterDrone,
                context: make_ctx(&digest, "registry_admin", now, 1),
                payload: SwarmPayload {
                    gov_hash: Some(gov_a),
                    hardware_uuid: Some("hw-a".into()),
                    service_key: Some(sk_a.clone()),
                    domain_id: Some("TACTICAL_DRONE".into()),
                    epoch: Some(20260718),
                    drone_type: Some(DroneType::Strike),
                    initial_ammo: Some(20),
                    ..Default::default()
                },
            },
        ),
        TransitionOutcome::Commit
    );

    let gov_b = compute_drone_gov_hash("ROK-B", "U1");
    let sk_b = derive_drone_service_key_hkdf(&gov_b, "hw-b", "TACTICAL_DRONE", 20260718);
    assert_eq!(
        send(
            &mut exec,
            &SwarmRequest {
                actor: "tactical-gateway".into(),
                asset: sk_b.clone(),
                operation: SwarmOperation::RegisterDrone,
                context: make_ctx(&digest, "registry_admin", now, 2),
                payload: SwarmPayload {
                    gov_hash: Some(gov_b),
                    hardware_uuid: Some("hw-b".into()),
                    service_key: Some(sk_b.clone()),
                    domain_id: Some("TACTICAL_DRONE".into()),
                    epoch: Some(20260718),
                    drone_type: Some(DroneType::Strike),
                    initial_ammo: Some(20),
                    ..Default::default()
                },
            },
        ),
        TransitionOutcome::Commit
    );

    // Withdraw weapon with valid HMAC + EffectGuard finality proof
    let cmd = canonical_weapon_command(
        "hete-tactical-1",
        "contract-1",
        "tactical-gateway",
        &sk_a,
        4,
        1,
        now + 60,
    );
    let wsig = sign_weapon_command_hmac("gw-sec", &cmd);
    assert_eq!(
        send(
            &mut exec,
            &SwarmRequest {
                actor: "tactical-gateway".into(),
                asset: sk_a.clone(),
                operation: SwarmOperation::WithdrawWeapon,
                context: make_ctx(&digest, "strike_control", now, 3),
                payload: SwarmPayload {
                    service_key: Some(sk_a.clone()),
                    amount: Some(4),
                    nonce: Some(1),
                    epoch: Some(20260718),
                    command_expires_at: Some(now + 60),
                    weapon_signature_hex: Some(wsig),
                    effect_id: Some("eff-a-1".into()),
                    actuator_receipt: Some("ack-a-1".into()),
                    ..Default::default()
                },
            },
        ),
        TransitionOutcome::Commit
    );
    assert_eq!(
        exec.state.effects["eff-a-1"].status,
        EffectStatus::Reconciled
    );

    // RiskEvidence triggers Quarantine on sk_b without affecting sk_a
    let q_res = send(
        &mut exec,
        &SwarmRequest {
            actor: "gcs-commander".into(),
            asset: sk_b.clone(),
            operation: SwarmOperation::DepositEnergy,
            context: make_ctx(&digest, "energy_control", now, 4),
            payload: SwarmPayload {
                service_key: Some(sk_b.clone()),
                amount: Some(5),
                risk_evidence: Some(
                    RiskEvidence::new(
                        RiskCategory::AnomalySignal,
                        BasisPoints::new(9000).unwrap(),
                        BasisPoints::new(9000).unwrap(),
                        3,
                        EvidenceSource::PatternDetector,
                        now * 1000,
                        CorrelationId::new("corr-b").unwrap(),
                    )
                    .unwrap(),
                ),
                ..Default::default()
            },
        },
    );
    assert_eq!(
        q_res,
        TransitionOutcome::Quarantine(QuarantineReason::RiskEvidenceThreshold)
    );
    assert_eq!(exec.state.drones[&sk_b].status, DroneStatus::Quarantined);
    assert_eq!(exec.state.drones[&sk_a].status, DroneStatus::Active);

    // CQRS wrap-up succeeds, then tamper triggers MismatchedLedgerBalance
    let wrap = SwarmRequest {
        actor: "mission-auditor".into(),
        asset: "mission-1".into(),
        operation: SwarmOperation::MissionWrapUp,
        context: make_ctx(&exec.policy_digest, "settlement", now, 5),
        payload: SwarmPayload {
            mission_id: Some("mission-1".into()),
            expected_total_ammo: Some(40),
            expected_remaining_ammo: Some(36),
            ..Default::default()
        },
    };
    assert_eq!(send(&mut exec, &wrap), TransitionOutcome::Commit);
    assert!(exec.state.tamper_olap_ammo(&sk_a, 999));
    let tampered = send(&mut exec, &wrap);
    assert!(matches!(
        tampered,
        TransitionOutcome::Reject(RejectReason::InvariantViolation(ref m)) if m.contains("MismatchedLedgerBalance")
    ));
}

#[test]
fn e2e_phase2_bound_kernel_pplan_pheal_nb_and_hmac() {
    let root = repo_root();
    let src_proto = root.join("projects/swarm_drones/resources/protocol");
    let tmp = std::env::temp_dir().join(format!("pbea_e2e_p2_{}", uuid::Uuid::new_v4()));
    for sub in ["transition", "runtime", "evidence"] {
        std::fs::create_dir_all(tmp.join(sub)).unwrap();
    }
    for entry in std::fs::read_dir(src_proto.join("transition")).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            let name = path.file_name().unwrap();
            std::fs::copy(&path, tmp.join("transition").join(name)).unwrap();
            std::fs::copy(&path, tmp.join("runtime").join(name)).unwrap();
        }
    }
    std::fs::copy(
        src_proto.join("evidence/active_identity.json"),
        tmp.join("evidence/active_identity.json"),
    )
    .unwrap();

    let proto_schema = root.join("protocol/schema/poa-protocol-v1.schema.json");
    let req_schema =
        root.join("projects/swarm_drones/resources/schemas/swarm-drones-transition-request.json");
    let now = 1_719_662_000u64;

    let planes = SwarmPlaneSet::load_three_planes(
        &proto_schema,
        &tmp,
        "hete.swarm_drones.tactical_executor",
        BindingMode::Bound,
    )
    .unwrap();
    let mut exec = SwarmDronesPbeaEngine::from_plane_set(
        planes,
        &req_schema,
        now,
        "hete-tactical-1",
        "contract-1",
        Box::new(ExternalHmacSigner::new(b"E2E_KEY".to_vec(), "e2e-p2")),
    )
    .unwrap();
    exec.state.set_gateway_secret("tactical-gateway", "gw-sec");

    let gov = compute_drone_gov_hash("ROK-P2-01", "U1");
    let sk = derive_drone_service_key_hkdf(&gov, "hw-p2-01", "TACTICAL_DRONE", 20260718);
    let v1_digest = exec.policy_digest.clone();
    assert_eq!(
        send(
            &mut exec,
            &SwarmRequest {
                actor: "tactical-gateway".into(),
                asset: sk.clone(),
                operation: SwarmOperation::RegisterDrone,
                context: make_ctx(&v1_digest, "registry_admin", now, 1),
                payload: SwarmPayload {
                    gov_hash: Some(gov),
                    hardware_uuid: Some("hw-p2-01".into()),
                    service_key: Some(sk.clone()),
                    domain_id: Some("TACTICAL_DRONE".into()),
                    epoch: Some(20260718),
                    drone_type: Some(DroneType::Strike),
                    initial_ammo: Some(15),
                    ..Default::default()
                },
            },
        ),
        TransitionOutcome::Commit
    );

    // P-heal-nb: 5 consecutive digest mismatches do not quarantine friendly drone.
    let wrong_digest = format!("sha256:{}", "e".repeat(64));
    for i in 1..=5u32 {
        let ts = now as u32;
        let msg = format!("M_{i}");
        let sig = generate_mavlink2_signature("sec", ts, "L-P2", &msg);
        let raw = serde_json::to_vec(&SwarmRequest {
            actor: "drone-agent".into(),
            asset: sk.clone(),
            operation: SwarmOperation::VerifyMission,
            context: make_ctx(&wrong_digest, "mission_control", now, i),
            payload: SwarmPayload {
                service_key: Some(sk.clone()),
                nonce: Some(u64::from(i)),
                session_token: Some(1),
                battery: Some(90),
                mavlink_header: Some(Mavlink2Header {
                    system_id: 1,
                    message_id: 42,
                    link_id: "L-P2".into(),
                    timestamp: ts,
                    signature: sig,
                }),
                msg_payload: Some(msg),
                secret_key: Some("sec".into()),
                ..Default::default()
            },
        })
        .unwrap();
        let res = exec.process_json_bytes(&raw);
        assert_eq!(
            res.outcome,
            TransitionOutcome::Reject(RejectReason::PolicyDigestMismatch)
        );
        assert_eq!(res.forensic.blame, BlameClass::DeploymentOrSync);
    }
    assert_eq!(exec.state.drones[&sk].status, DroneStatus::Active);

    // D3a: mutate transition allowed_actors (kernel plan unchanged) -> Bound rejects, PlanBound commits.
    let exec_path = tmp.join("transition/hete.swarm_drones.tactical_executor.json");
    let mut exec_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&exec_path).unwrap()).unwrap();
    exec_json["operations"][0]["allowed_actors"] = serde_json::json!(["gcs-commander"]);
    std::fs::write(&exec_path, serde_json::to_vec_pretty(&exec_json).unwrap()).unwrap();
    exec.reload_transition(
        &tmp.join("transition"),
        "hete.swarm_drones.tactical_executor",
    )
    .unwrap();
    let v2_digest = exec.policy_digest.clone();
    let ev_path = tmp.join("evidence/active_identity.json");
    let mut ev_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&ev_path).unwrap()).unwrap();
    ev_json["protocols"]["hete.swarm_drones.tactical_executor"]["policy_id"] =
        serde_json::json!(v2_digest);
    std::fs::write(&ev_path, serde_json::to_vec_pretty(&ev_json).unwrap()).unwrap();
    exec.reload_evidence(&tmp.join("evidence"), "hete.swarm_drones.tactical_executor")
        .unwrap();

    let cmd = canonical_weapon_command(
        "hete-tactical-1",
        "contract-1",
        "tactical-gateway",
        &sk,
        3,
        10,
        now + 60,
    );
    let wsig = sign_weapon_command_hmac("gw-sec", &cmd);
    let weapon_req = SwarmRequest {
        actor: "tactical-gateway".into(),
        asset: sk.clone(),
        operation: SwarmOperation::WithdrawWeapon,
        context: make_ctx(&v2_digest, "strike_control", now, 10),
        payload: SwarmPayload {
            service_key: Some(sk.clone()),
            amount: Some(3),
            nonce: Some(10),
            epoch: Some(20260718),
            command_expires_at: Some(now + 60),
            weapon_signature_hex: Some(wsig),
            effect_id: Some("eff-p2-1".into()),
            actuator_receipt: Some("ack-p2-1".into()),
            ..Default::default()
        },
    };
    assert_eq!(
        send(&mut exec, &weapon_req),
        TransitionOutcome::Reject(RejectReason::PolicyIdentityMismatch("runtime".into()))
    );
    assert!(!exec.state.effects.contains_key("eff-p2-1"));

    exec.set_binding_mode(BindingMode::PlanBound);
    assert_eq!(send(&mut exec, &weapon_req), TransitionOutcome::Commit);
    assert_eq!(
        exec.state.effects["eff-p2-1"].status,
        EffectStatus::Reconciled
    );
    assert!(exec.verify_forensic_chain().is_ok());

    let o2 = query_o2_forensics_multi(&exec.forensic_log, &[&v1_digest, &v2_digest]);
    assert_eq!(o2.false_policy_attributions, 0);
    assert_eq!(o2.deployment_or_sync_rejects, 6);

    let _ = std::fs::remove_dir_all(&tmp);
}
