//! PBEA AACO 5-stage execution engine for Swarm Drones tactical transitions,
//! integrating Phase 2 (Task 208) 4-way policy binding, `P-heal-nb` no-blame
//! error attribution, `Optimized` compile-once schema validation, `EffectRecord`
//! binding gate, and external keyed HMAC-SHA256 forensic chains.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::Context;
use chrono::Utc;
use poa_core::{
    AbortReason, AuditRecord, BasisPoints, EvidenceAggregation, QuarantinePolicy, QuarantineReason,
    RejectReason, RiskAwareAacoHooks, TransitionDescriptor, TransitionFailure, TransitionOutcome,
    TransitionResult, execute_transition_with_risk,
};
use poa_protocol::EffectivePolicy;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::audit::{
    BlameClass, ChainVerifyError, EvidenceSigner, ExternalHmacSigner, SwarmForensicRecord,
};
use crate::crypto::{
    canonical_weapon_command, verify_mavlink2_signature, verify_weapon_command_hmac,
};
use crate::domain::{
    DroneStatus, DroneType, KinematicsTelemetry, RequestContext, SwarmMissionContext,
    SwarmOperation, SwarmPayload, SwarmRequest, SwarmResponse,
};
use crate::ledger::{LedgerError, SwarmLedgerState};
use crate::planes::{BindingMode, BindingVerdict, BoundIdentities, SwarmPlaneSet};
use crate::policy::LoadedWorkerPolicy;
use crate::replay::SlidingReplayWindow;
use crate::schema::{CompiledSwarmSchema, RequestPathProfile, SchemaError};

const ALLOWED_DRIFT_SEC: u64 = 30;
const MAX_RATE_LIMIT_PER_WINDOW: u32 = 100;

#[derive(Debug, Clone)]
pub struct SwarmDronesExecutionResult {
    pub outcome: TransitionOutcome,
    pub response: SwarmResponse,
    pub audit: AuditRecord,
    pub forensic: SwarmForensicRecord,
}

pub struct SwarmDronesPbeaEngine {
    pub planes: SwarmPlaneSet,
    pub policy: EffectivePolicy,
    pub policy_digest: String,
    compiled_schema: CompiledSwarmSchema,
    pub profile: RequestPathProfile,
    pub no_blame: bool,
    quarantine_policy: Option<QuarantinePolicy>,
    pub state: SwarmLedgerState,
    pub violations: BTreeMap<String, u32>,
    pub quarantined_actors: BTreeSet<String>,
    pub audit_log: Vec<AuditRecord>,
    pub forensic_log: Vec<SwarmForensicRecord>,
    signer: Box<dyn EvidenceSigner>,
    pub clock_now: u64,
}

fn build_quarantine_policy(policy: &EffectivePolicy) -> anyhow::Result<Option<QuarantinePolicy>> {
    policy
        .risk_evidence
        .as_ref()
        .map(|r| {
            QuarantinePolicy::new(
                r.enabled,
                r.minimum_occurrences,
                BasisPoints::new(r.minimum_severity_bps)?,
                BasisPoints::new(r.minimum_confidence_bps)?,
                match r.aggregation {
                    poa_protocol::RiskEvidenceAggregation::AllThresholds => {
                        EvidenceAggregation::AllThresholds
                    }
                    poa_protocol::RiskEvidenceAggregation::AnyThreshold => {
                        EvidenceAggregation::AnyThreshold
                    }
                },
            )
        })
        .transpose()
        .map_err(Into::into)
}

impl SwarmDronesPbeaEngine {
    /// Phase 1 compatible constructor: initializes an aligned 3-plane set in `BindingMode::Bound`
    /// with `RequestPathProfile::Optimized` and `no_blame = true` (`P-heal-nb`).
    pub fn from_loaded(
        loaded: &LoadedWorkerPolicy,
        repo_root: &Path,
        clock_now: u64,
        chain_id: impl Into<String>,
        contract_address: impl Into<String>,
    ) -> anyhow::Result<Self> {
        let protocol_schema_path = repo_root.join("protocol/schema/poa-protocol-v1.schema.json");
        let planes = SwarmPlaneSet::from_aligned(loaded, protocol_schema_path, BindingMode::Bound);
        let request_schema_path = repo_root.join(&loaded.policy.data_constraints.input_schema);
        let signer = ExternalHmacSigner::new(
            b"PBEA_SWARM_EXTERNAL_SIGNER_KEY_2026".to_vec(),
            &loaded.protocol_id,
        );
        Self::from_plane_set(
            planes,
            &request_schema_path,
            clock_now,
            chain_id,
            contract_address,
            Box::new(signer),
        )
    }

    /// Phase 2 constructor accepting an independently loaded `SwarmPlaneSet` and external `EvidenceSigner`.
    pub fn from_plane_set(
        planes: SwarmPlaneSet,
        request_schema_path: &Path,
        clock_now: u64,
        chain_id: impl Into<String>,
        contract_address: impl Into<String>,
        signer: Box<dyn EvidenceSigner>,
    ) -> anyhow::Result<Self> {
        let schema_text = std::fs::read_to_string(request_schema_path)
            .with_context(|| format!("failed to read schema {}", request_schema_path.display()))?;
        let schema_val: Value = serde_json::from_str(&schema_text)?;
        let max_bytes = planes
            .transition_policy
            .data_constraints
            .maximum_message_bytes as usize;
        let max_depth = planes
            .transition_policy
            .data_constraints
            .maximum_nesting_depth;
        let compiled_schema =
            CompiledSwarmSchema::compile_once_with_limits(&schema_val, max_bytes, max_depth)
                .map_err(|e| anyhow::anyhow!(e))?;

        let quarantine_policy = build_quarantine_policy(&planes.transition_policy)?;
        let policy = planes.transition_policy.clone();
        let policy_digest = planes.transition_digest.clone();

        Ok(Self {
            planes,
            policy,
            policy_digest,
            compiled_schema,
            profile: RequestPathProfile::Optimized,
            no_blame: true,
            quarantine_policy,
            state: SwarmLedgerState::with_chain(chain_id, contract_address),
            violations: BTreeMap::new(),
            quarantined_actors: BTreeSet::new(),
            audit_log: Vec::new(),
            forensic_log: Vec::new(),
            signer,
            clock_now,
        })
    }

    pub fn set_binding_mode(&mut self, mode: BindingMode) {
        self.planes.mode = mode;
    }

    pub fn set_no_blame(&mut self, no_blame: bool) {
        self.no_blame = no_blame;
    }

    pub fn set_request_path_profile(&mut self, profile: RequestPathProfile) {
        self.profile = profile;
    }

    pub fn reload_transition(&mut self, dir: &Path, protocol_id: &str) -> Result<(), String> {
        self.planes.reload_transition(dir, protocol_id)?;
        self.policy = self.planes.transition_policy.clone();
        self.policy_digest = self.planes.transition_digest.clone();
        if let Ok(qp) = build_quarantine_policy(&self.policy) {
            self.quarantine_policy = qp;
        }
        Ok(())
    }

    pub fn reload_evidence(&mut self, dir: &Path, protocol_id: &str) -> Result<(), String> {
        self.planes.reload_evidence(dir, protocol_id)
    }

    pub fn reload_runtime(&mut self, dir: &Path, protocol_id: &str) -> Result<(), String> {
        self.planes.reload_runtime(dir, protocol_id)
    }

    pub fn verify_forensic_chain(&self) -> Result<(), ChainVerifyError> {
        self.signer.verify_chain(&self.forensic_log)
    }

    pub fn compiled_schema(&self) -> &CompiledSwarmSchema {
        &self.compiled_schema
    }

    /// Executes Algorithm 1 + `P-heal-nb` + 5-stage AACO transition + keyed HMAC forensic logging.
    pub fn process_json_bytes(&mut self, raw: &[u8]) -> SwarmDronesExecutionResult {
        let payload_hash = format!("sha256:{}", hex::encode(Sha256::digest(raw)));

        // Stage 0 (Pre-Kernel Gate): size, strict JSON (duplicate-key/depth), schema, deserialize.
        let req: SwarmRequest = match self
            .compiled_schema
            .parse_and_validate_with_profile(raw, self.profile)
        {
            Ok(r) => r,
            Err(err) => {
                let (actor_hint, op_hint) = best_effort_hints(raw);
                let reason = RejectReason::InvalidInput(err.to_string());
                let outcome = match err {
                    SchemaError::PayloadTooLarge { .. } => TransitionOutcome::Reject(reason),
                    _ => self.record_policy_violation(&actor_hint, reason),
                };
                let identities = self.planes.snapshot_identities("");
                return self.finalize(
                    &actor_hint,
                    None,
                    &op_hint,
                    None,
                    outcome,
                    BlameClass::RequesterViolation,
                    identities,
                    Vec::new(),
                    None,
                    payload_hash,
                );
            }
        };

        let target_sk = req
            .payload
            .service_key
            .as_deref()
            .unwrap_or(req.asset.as_str())
            .to_owned();

        // Stage 1 (4-Way Policy Binding Gate): evaluate before any AACO mutation or EffectRecord.
        let identities = match self.planes.evaluate_binding(&req.context.policy_digest) {
            BindingVerdict::Matched(ids) => ids,
            BindingVerdict::PlaneMismatch {
                identities,
                disagreeing_planes,
            } => {
                let names: Vec<String> = disagreeing_planes
                    .iter()
                    .map(|p| p.as_str().to_owned())
                    .collect();
                let outcome = TransitionOutcome::Reject(RejectReason::PolicyIdentityMismatch(
                    names.join(","),
                ));
                return self.finalize(
                    &req.actor,
                    Some(target_sk),
                    req.operation.as_str(),
                    None,
                    outcome,
                    BlameClass::DeploymentOrSync,
                    identities,
                    names,
                    None,
                    payload_hash,
                );
            }
            BindingVerdict::DigestMismatch {
                identities,
                worker_transition_digest: _,
            } => {
                let (outcome, blame) = if self.no_blame {
                    // P-heal-nb: never blame/quarantine requester on request-digest skew.
                    (
                        TransitionOutcome::Reject(RejectReason::PolicyDigestMismatch),
                        BlameClass::DeploymentOrSync,
                    )
                } else {
                    let escalated = self
                        .record_policy_violation(&req.actor, RejectReason::PolicyDigestMismatch);
                    if matches!(escalated, TransitionOutcome::Quarantine(_)) {
                        self.state.force_quarantine_drone(&target_sk);
                    }
                    (escalated, BlameClass::RequesterViolation)
                };
                return self.finalize(
                    &req.actor,
                    Some(target_sk),
                    req.operation.as_str(),
                    None,
                    outcome,
                    blame,
                    identities,
                    vec!["request".to_owned()],
                    None,
                    payload_hash,
                );
            }
        };

        // Stage 2 (5-Stage AACO Kernel): authorize -> validate -> mutate_candidate -> reconcile -> commit.
        let descriptor = TransitionDescriptor {
            actor: req.actor.clone(),
            asset: req.asset.clone(),
            context: req.context.clone(),
            operation: req.operation,
        };

        let mut hooks = SwarmTransitionHooks {
            engine_policy: &self.policy,
            binding_verified: true,
            quarantined_actors: &self.quarantined_actors,
            clock_now: self.clock_now,
            payload: &req.payload,
            committed_state: &mut self.state,
            committed_response: None,
        };

        let result: TransitionResult =
            execute_transition_with_risk(&mut hooks, &descriptor, self.quarantine_policy.as_ref());
        let maybe_resp = hooks.committed_response.take();

        let (final_outcome, blame) = match result.outcome {
            TransitionOutcome::Commit => (TransitionOutcome::Commit, BlameClass::None),
            TransitionOutcome::Quarantine(q) => {
                self.quarantined_actors.insert(req.actor.clone());
                self.state.force_quarantine_drone(&target_sk);
                (
                    TransitionOutcome::Quarantine(q),
                    BlameClass::RequesterViolation,
                )
            }
            TransitionOutcome::Reject(reason) => {
                let escalated = self.record_policy_violation(&req.actor, reason);
                if matches!(escalated, TransitionOutcome::Quarantine(_)) {
                    self.state.force_quarantine_drone(&target_sk);
                }
                (escalated, BlameClass::RequesterViolation)
            }
            TransitionOutcome::Abort(a) => {
                (TransitionOutcome::Abort(a), BlameClass::RequesterViolation)
            }
        };

        self.finalize(
            &req.actor,
            Some(target_sk),
            req.operation.as_str(),
            maybe_resp,
            final_outcome,
            blame,
            identities,
            Vec::new(),
            result.risk_assessment,
            payload_hash,
        )
    }

    fn record_policy_violation(&mut self, actor: &str, reason: RejectReason) -> TransitionOutcome {
        if self.quarantined_actors.contains(actor) {
            return TransitionOutcome::Quarantine(QuarantineReason::RepeatedPolicyViolation);
        }
        let count = self.violations.entry(actor.to_owned()).or_insert(0);
        *count += 1;
        if *count >= self.policy.failure_policy.quarantine_threshold {
            self.quarantined_actors.insert(actor.to_owned());
            TransitionOutcome::Quarantine(QuarantineReason::RepeatedPolicyViolation)
        } else {
            TransitionOutcome::Reject(reason)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize(
        &mut self,
        actor: &str,
        drone_service_key: Option<String>,
        operation: &str,
        committed_resp: Option<SwarmResponse>,
        outcome: TransitionOutcome,
        blame: BlameClass,
        bound_identities: BoundIdentities,
        disagreeing_planes: Vec<String>,
        risk_evidence: Option<poa_core::RiskAssessment>,
        payload_hash: String,
    ) -> SwarmDronesExecutionResult {
        let transition_id = uuid::Uuid::new_v4().to_string();
        let response = committed_resp.unwrap_or_else(|| error_response(&outcome));
        let effect_record_id = response.effect_id.clone();

        let audit = AuditRecord {
            transition_id: transition_id.clone(),
            protocol_id: self.policy.protocol_id.clone(),
            protocol_version: self.policy.version.clone(),
            policy_digest: self.policy_digest.clone(),
            actor: actor.to_owned(),
            operation: operation.to_owned(),
            outcome: outcome.label().to_owned(),
            timestamp: Utc::now(),
            payload_hash: Some(payload_hash.clone()),
            risk_evidence,
        };
        self.audit_log.push(audit.clone());

        let prev_mac = self
            .forensic_log
            .last()
            .map(|r| r.mac.clone())
            .unwrap_or_else(|| self.signer.genesis_mac().to_owned());
        let seq = (self.forensic_log.len() as u64) + 1;
        let mut forensic = SwarmForensicRecord {
            seq,
            transition_id,
            actor: actor.to_owned(),
            drone_service_key,
            operation: operation.to_owned(),
            outcome: outcome.label().to_owned(),
            blame,
            bound_identities,
            disagreeing_planes,
            effect_record_id,
            payload_hash,
            prev_mac,
            record_hash: String::new(),
            mac: String::new(),
        };
        forensic.record_hash = ExternalHmacSigner::compute_record_hash(&forensic)
            .unwrap_or_else(|e| format!("hash_error:{e}"));
        forensic.mac = self
            .signer
            .sign_record(&forensic.prev_mac, forensic.seq, &forensic.record_hash)
            .unwrap_or_else(|e| format!("mac_error:{e}"));
        self.forensic_log.push(forensic.clone());

        SwarmDronesExecutionResult {
            outcome,
            response,
            audit,
            forensic,
        }
    }
}

fn best_effort_hints(raw: &[u8]) -> (String, String) {
    if let Ok(v) = serde_json::from_slice::<Value>(raw) {
        let actor = v
            .get("actor")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let op = v
            .get("operation")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        (actor, op)
    } else {
        ("unknown".into(), "unknown".into())
    }
}

fn error_response(outcome: &TransitionOutcome) -> SwarmResponse {
    let (status_code, message) = match outcome {
        TransitionOutcome::Commit => ("OK".into(), "SUCCESS".into()),
        TransitionOutcome::Reject(r) => ("ZTA_REJECT".into(), format!("{r:?}")),
        TransitionOutcome::Quarantine(q) => ("ZTA_QUARANTINE".into(), format!("{q:?}")),
        TransitionOutcome::Abort(a) => ("ZTA_ABORT".into(), format!("{a:?}")),
    };
    SwarmResponse {
        status_code,
        message,
        service_key: None,
        remaining_ammo: None,
        total_swarm_ammo: None,
        expended_ammo_log: None,
        battery: None,
        effect_id: None,
        state_proof: None,
    }
}

struct SwarmTransitionHooks<'a> {
    engine_policy: &'a EffectivePolicy,
    binding_verified: bool,
    quarantined_actors: &'a BTreeSet<String>,
    clock_now: u64,
    payload: &'a SwarmPayload,
    committed_state: &'a mut SwarmLedgerState,
    committed_response: Option<SwarmResponse>,
}

struct CandidateExecution {
    next_state: SwarmLedgerState,
    response: SwarmResponse,
    require_olap_check: bool,
}

impl RiskAwareAacoHooks<String, String, RequestContext, SwarmOperation>
    for SwarmTransitionHooks<'_>
{
    type Candidate = CandidateExecution;
    type State = SwarmLedgerState;

    fn authorize(
        &self,
        descriptor: &TransitionDescriptor<String, String, RequestContext, SwarmOperation>,
    ) -> Result<(), TransitionFailure> {
        if self.quarantined_actors.contains(&descriptor.actor) {
            return Err(TransitionFailure::Policy(RejectReason::DisallowedActor));
        }

        let op_name = descriptor.operation.as_str();
        let op_policy = self
            .engine_policy
            .operations
            .iter()
            .find(|o| o.name == op_name)
            .ok_or(TransitionFailure::Policy(RejectReason::DisallowedOperation))?;

        if op_policy.allowed_actors.is_empty() {
            return Err(TransitionFailure::Policy(RejectReason::DisallowedOperation));
        }
        if !op_policy.allowed_actors.contains(&descriptor.actor) {
            return Err(TransitionFailure::Policy(RejectReason::DisallowedActor));
        }

        let target_sk = self
            .payload
            .service_key
            .as_deref()
            .unwrap_or(descriptor.asset.as_str());
        if let Some(drone) = self.committed_state.drones.get(target_sk)
            && matches!(
                drone.status,
                DroneStatus::Suspended | DroneStatus::Quarantined
            )
        {
            return Err(TransitionFailure::Policy(RejectReason::DisallowedActor));
        }

        Ok(())
    }

    fn validate(
        &self,
        descriptor: &TransitionDescriptor<String, String, RequestContext, SwarmOperation>,
    ) -> Result<(), TransitionFailure> {
        let ctx = &descriptor.context;
        if ctx.request_id.trim().is_empty() {
            return Err(TransitionFailure::Policy(RejectReason::MissingContext(
                "request_id".into(),
            )));
        }
        if ctx.expiry < self.clock_now {
            return Err(TransitionFailure::Policy(RejectReason::InvariantViolation(
                "request_expired".into(),
            )));
        }
        let drift = ctx.request_timestamp.abs_diff(self.clock_now);
        if drift > ALLOWED_DRIFT_SEC {
            return Err(TransitionFailure::Policy(RejectReason::InvariantViolation(
                format!("timestamp_drift_{drift}s_exceeds_{ALLOWED_DRIFT_SEC}s"),
            )));
        }
        if ctx.rate_limit_counter > MAX_RATE_LIMIT_PER_WINDOW {
            return Err(TransitionFailure::Policy(RejectReason::InvariantViolation(
                "rate_limit_exceeded".into(),
            )));
        }
        let required_scope = descriptor.operation.required_scope();
        if !ctx
            .api_scope
            .split_whitespace()
            .any(|s| s == required_scope)
        {
            return Err(TransitionFailure::Policy(RejectReason::MissingContext(
                format!("api_scope:{required_scope}"),
            )));
        }

        if let Some(evidence) = &self.payload.risk_evidence {
            return Err(TransitionFailure::Risk(evidence.clone()));
        }

        validate_operation_preconditions(
            self.committed_state,
            descriptor,
            self.payload,
            self.clock_now,
        )
    }

    fn mutate_candidate(
        &mut self,
        descriptor: &TransitionDescriptor<String, String, RequestContext, SwarmOperation>,
    ) -> Result<Self::Candidate, TransitionFailure> {
        let mut next_state = self.committed_state.clone();
        let target_sk = self
            .payload
            .service_key
            .as_deref()
            .unwrap_or(&descriptor.asset);

        let (response, require_olap_check) = match descriptor.operation {
            SwarmOperation::RegisterDrone => {
                let gov_hash = req_str(&self.payload.gov_hash, "gov_hash")?;
                let hardware_uuid = req_str(&self.payload.hardware_uuid, "hardware_uuid")?;
                let service_key = req_str(&self.payload.service_key, "service_key")?;
                let drone_type = self.payload.drone_type.unwrap_or(DroneType::Strike);
                let initial_ammo = self.payload.initial_ammo.unwrap_or(0);
                let pop_ch = self
                    .payload
                    .pop_challenge_hex
                    .as_deref()
                    .map(hex::decode)
                    .transpose()
                    .map_err(|_| {
                        TransitionFailure::Policy(RejectReason::InvalidInput(
                            "invalid pop_challenge_hex".into(),
                        ))
                    })?;
                let pop_resp = self
                    .payload
                    .pop_response_hex
                    .as_deref()
                    .map(hex::decode)
                    .transpose()
                    .map_err(|_| {
                        TransitionFailure::Policy(RejectReason::InvalidInput(
                            "invalid pop_response_hex".into(),
                        ))
                    })?;

                next_state
                    .register_drone(
                        gov_hash.to_owned(),
                        hardware_uuid.to_owned(),
                        service_key.to_owned(),
                        drone_type,
                        initial_ammo,
                        self.payload.domain_id.as_deref(),
                        self.payload.epoch,
                        pop_ch.as_deref(),
                        pop_resp.as_deref(),
                        self.clock_now,
                    )
                    .map_err(map_ledger_err)?;
                (
                    SwarmResponse {
                        status_code: "OK".into(),
                        message: "Drone registered".into(),
                        service_key: Some(service_key.to_owned()),
                        remaining_ammo: Some(initial_ammo),
                        total_swarm_ammo: Some(next_state.total_swarm_ammo),
                        expended_ammo_log: Some(next_state.expended_ammo_log),
                        battery: Some(100),
                        effect_id: None,
                        state_proof: None,
                    },
                    false,
                )
            }
            SwarmOperation::VerifyMission => {
                let header = self.payload.mavlink_header.as_ref().ok_or_else(|| {
                    TransitionFailure::Policy(RejectReason::InvalidInput(
                        "missing mavlink_header".into(),
                    ))
                })?;
                let nonce = self.payload.nonce.ok_or_else(|| {
                    TransitionFailure::Policy(RejectReason::InvalidInput("missing nonce".into()))
                })?;
                let battery = self.payload.battery.ok_or_else(|| {
                    TransitionFailure::Policy(RejectReason::InvalidInput("missing battery".into()))
                })?;
                let session_token = self.payload.session_token.unwrap_or(0);
                let proof = next_state
                    .record_mission_update(
                        target_sk,
                        &header.link_id,
                        nonce,
                        session_token,
                        battery,
                    )
                    .map_err(map_ledger_err)?;
                (
                    SwarmResponse {
                        status_code: "OK".into(),
                        message: "Mission verified".into(),
                        service_key: Some(target_sk.to_owned()),
                        remaining_ammo: next_state.drones.get(target_sk).map(|d| d.remaining_ammo),
                        total_swarm_ammo: Some(next_state.total_swarm_ammo),
                        expended_ammo_log: Some(next_state.expended_ammo_log),
                        battery: Some(battery),
                        effect_id: None,
                        state_proof: Some(proof),
                    },
                    false,
                )
            }
            SwarmOperation::CheckSpatial => {
                let x = self.payload.position_x.unwrap_or(0);
                let y = self.payload.position_y.unwrap_or(0);
                let z = self.payload.position_z.unwrap_or(0);
                (
                    SwarmResponse {
                        status_code: "OK".into(),
                        message: format!("Spatial telemetry verified at ({x}, {y}, {z})"),
                        service_key: Some(target_sk.to_owned()),
                        remaining_ammo: None,
                        total_swarm_ammo: None,
                        expended_ammo_log: None,
                        battery: None,
                        effect_id: None,
                        state_proof: None,
                    },
                    false,
                )
            }
            SwarmOperation::VerifyKinematics => {
                let pitch = self.payload.pitch.unwrap_or(0.0);
                let roll = self.payload.roll.unwrap_or(0.0);
                let yaw = self.payload.yaw.unwrap_or(0.0);
                let acc = self.payload.acceleration.unwrap_or(0.0);
                (
                    SwarmResponse {
                        status_code: "OK".into(),
                        message: format!(
                            "Kinematics verified (pitch={pitch}, roll={roll}, yaw={yaw}, acc={acc})"
                        ),
                        service_key: Some(target_sk.to_owned()),
                        remaining_ammo: None,
                        total_swarm_ammo: None,
                        expended_ammo_log: None,
                        battery: None,
                        effect_id: None,
                        state_proof: None,
                    },
                    false,
                )
            }
            SwarmOperation::VerifyConsensus => {
                let leader = self.payload.leader_did.as_deref().unwrap_or("unknown");
                (
                    SwarmResponse {
                        status_code: "OK".into(),
                        message: format!("Consensus verified for leader {leader}"),
                        service_key: Some(target_sk.to_owned()),
                        remaining_ammo: None,
                        total_swarm_ammo: None,
                        expended_ammo_log: None,
                        battery: None,
                        effect_id: None,
                        state_proof: None,
                    },
                    false,
                )
            }
            SwarmOperation::WithdrawWeapon => {
                if !self.binding_verified {
                    return Err(TransitionFailure::Policy(
                        RejectReason::PolicyIdentityMismatch("effect_guard_gate".into()),
                    ));
                }
                let amount = self.payload.amount.unwrap_or(0);
                let nonce = self.payload.nonce.unwrap_or(0);
                let expires_at = self
                    .payload
                    .command_expires_at
                    .unwrap_or(descriptor.context.expiry);
                let epoch = self.payload.epoch.unwrap_or(20260718);
                let chain_id = self
                    .payload
                    .chain_id
                    .as_deref()
                    .unwrap_or(&next_state.chain_id);
                let contract_addr = self
                    .payload
                    .contract_address
                    .as_deref()
                    .unwrap_or(&next_state.contract_address);
                let canonical = canonical_weapon_command(
                    chain_id,
                    contract_addr,
                    &descriptor.actor,
                    target_sk,
                    amount,
                    nonce,
                    expires_at,
                );
                let finality_sig = self
                    .payload
                    .finality_signature_hex
                    .as_deref()
                    .and_then(|s| hex::decode(s).ok())
                    .unwrap_or_else(|| b"valid_finality_proof".to_vec());
                let (effect_id, proof_hash) = next_state
                    .withdraw_weapon(
                        &descriptor.actor,
                        target_sk,
                        amount,
                        nonce,
                        epoch,
                        expires_at,
                        self.clock_now,
                        &canonical,
                        self.payload.effect_id.as_deref(),
                        self.payload.block_height.unwrap_or(1),
                        self.payload.finality_depth.unwrap_or(2),
                        finality_sig,
                        self.payload.actuator_receipt.as_deref(),
                    )
                    .map_err(map_ledger_err)?;
                (
                    SwarmResponse {
                        status_code: "OK".into(),
                        message: "Weapon actuation committed and proof-bound".into(),
                        service_key: Some(target_sk.to_owned()),
                        remaining_ammo: next_state.drones.get(target_sk).map(|d| d.remaining_ammo),
                        total_swarm_ammo: Some(next_state.total_swarm_ammo),
                        expended_ammo_log: Some(next_state.expended_ammo_log),
                        battery: next_state.drones.get(target_sk).map(|d| d.current_battery),
                        effect_id: Some(effect_id),
                        state_proof: Some(proof_hash),
                    },
                    false,
                )
            }
            SwarmOperation::DepositEnergy => {
                let amount = self.payload.amount.unwrap_or(0);
                let new_battery = next_state
                    .deposit_energy(target_sk, amount, self.clock_now)
                    .map_err(map_ledger_err)?;
                (
                    SwarmResponse {
                        status_code: "OK".into(),
                        message: "Drone energy recharged".into(),
                        service_key: Some(target_sk.to_owned()),
                        remaining_ammo: next_state.drones.get(target_sk).map(|d| d.remaining_ammo),
                        total_swarm_ammo: Some(next_state.total_swarm_ammo),
                        expended_ammo_log: Some(next_state.expended_ammo_log),
                        battery: Some(new_battery),
                        effect_id: None,
                        state_proof: None,
                    },
                    false,
                )
            }
            SwarmOperation::MissionWrapUp => {
                let _flushed = next_state.flush_cqrs_queue().map_err(map_ledger_err)?;
                let remaining = next_state.sum_remaining_ammo().map_err(map_ledger_err)?;
                (
                    SwarmResponse {
                        status_code: "Approved".into(),
                        message: "Mission wrap-up OLAP reconciliation approved".into(),
                        service_key: None,
                        remaining_ammo: Some(remaining),
                        total_swarm_ammo: Some(next_state.total_swarm_ammo),
                        expended_ammo_log: Some(next_state.expended_ammo_log),
                        battery: None,
                        effect_id: None,
                        state_proof: None,
                    },
                    true,
                )
            }
        };

        Ok(CandidateExecution {
            next_state,
            response,
            require_olap_check,
        })
    }

    fn reconcile(&self, candidate: &Self::Candidate) -> Result<(), TransitionFailure> {
        candidate
            .next_state
            .verify_double_entry_ammo_invariant()
            .map_err(map_ledger_err)?;

        if candidate.require_olap_check {
            let (olap_remaining, _olap_expended) = candidate
                .next_state
                .verify_olap_reconciliation()
                .map_err(map_ledger_err)?;
            if let Some(expected_total) = self.payload.expected_total_ammo
                && candidate.next_state.total_swarm_ammo != expected_total
            {
                return Err(TransitionFailure::Policy(RejectReason::InvariantViolation(
                    format!(
                        "ExpectedTotalAmmoMismatch: expected={expected_total}, actual={}",
                        candidate.next_state.total_swarm_ammo
                    ),
                )));
            }
            if let Some(expected_rem) = self.payload.expected_remaining_ammo
                && olap_remaining != expected_rem
            {
                return Err(TransitionFailure::Policy(RejectReason::InvariantViolation(
                    format!(
                        "MismatchedLedgerBalance: expected_remaining={expected_rem}, actual={olap_remaining}"
                    ),
                )));
            }
        }
        Ok(())
    }

    fn commit(&mut self, candidate: Self::Candidate) -> Result<(), TransitionFailure> {
        *self.committed_state = candidate.next_state;
        self.committed_response = Some(candidate.response);
        Ok(())
    }

    fn state(&self) -> &Self::State {
        self.committed_state
    }
}

fn req_str<'a>(opt: &'a Option<String>, field: &str) -> Result<&'a str, TransitionFailure> {
    opt.as_deref().ok_or_else(|| {
        TransitionFailure::Policy(RejectReason::InvalidInput(format!("missing {field}")))
    })
}

fn validate_operation_preconditions(
    state: &SwarmLedgerState,
    descriptor: &TransitionDescriptor<String, String, RequestContext, SwarmOperation>,
    payload: &SwarmPayload,
    clock_now: u64,
) -> Result<(), TransitionFailure> {
    let target_sk = payload.service_key.as_deref().unwrap_or(&descriptor.asset);

    match descriptor.operation {
        SwarmOperation::RegisterDrone => {
            req_str(&payload.gov_hash, "gov_hash")?;
            req_str(&payload.hardware_uuid, "hardware_uuid")?;
            req_str(&payload.service_key, "service_key")?;
        }
        SwarmOperation::VerifyMission => {
            let profile = state
                .drones
                .get(target_sk)
                .ok_or_else(|| map_ledger_err(LedgerError::DroneNotFound(target_sk.to_owned())))?;
            if profile.status != DroneStatus::Active && profile.status != DroneStatus::Recovered {
                return Err(TransitionFailure::Policy(RejectReason::DisallowedActor));
            }
            let battery = payload.battery.ok_or_else(|| {
                TransitionFailure::Policy(RejectReason::InvalidInput("missing battery".into()))
            })?;
            if battery == 0 {
                return Err(TransitionFailure::Policy(RejectReason::InvariantViolation(
                    "BatteryDepleted".into(),
                )));
            }
            let header = payload.mavlink_header.as_ref().ok_or_else(|| {
                TransitionFailure::Policy(RejectReason::InvalidInput(
                    "missing mavlink_header".into(),
                ))
            })?;
            let msg_payload = req_str(&payload.msg_payload, "msg_payload")?;
            let secret = payload
                .secret_key
                .as_deref()
                .or_else(|| state.mavlink_secrets.get(target_sk).map(String::as_str))
                .ok_or_else(|| {
                    TransitionFailure::Policy(RejectReason::InvalidInput(
                        "missing mavlink secret_key".into(),
                    ))
                })?;
            if !verify_mavlink2_signature(
                &header.signature,
                secret,
                header.timestamp,
                &header.link_id,
                msg_payload,
            ) {
                return Err(TransitionFailure::Policy(RejectReason::InvariantViolation(
                    "DroneSpoofingDetected: mavlink2 signature mismatch".into(),
                )));
            }
            let nonce = payload.nonce.ok_or_else(|| {
                TransitionFailure::Policy(RejectReason::InvalidInput("missing nonce".into()))
            })?;
            let session_token = payload.session_token.unwrap_or(0);
            let mut probe = state
                .replay_windows
                .get(&(target_sk.to_owned(), header.link_id.clone()))
                .cloned()
                .unwrap_or_else(|| SlidingReplayWindow::new(session_token));
            probe.check_and_update(nonce, session_token).map_err(|e| {
                TransitionFailure::Policy(RejectReason::InvariantViolation(format!(
                    "InvalidNonce: {e}"
                )))
            })?;
        }
        SwarmOperation::CheckSpatial => {
            let x = payload.position_x.ok_or_else(|| {
                TransitionFailure::Policy(RejectReason::InvalidInput("missing position_x".into()))
            })?;
            let y = payload.position_y.ok_or_else(|| {
                TransitionFailure::Policy(RejectReason::InvalidInput("missing position_y".into()))
            })?;
            let z = payload.position_z.ok_or_else(|| {
                TransitionFailure::Policy(RejectReason::InvalidInput("missing position_z".into()))
            })?;
            let ctx = SwarmMissionContext {
                packet_timestamp: descriptor.context.request_timestamp as u32,
                position_x: x,
                position_y: y,
                position_z: z,
                api_scope: descriptor.context.api_scope.clone(),
                requester_did: payload
                    .requester_did
                    .clone()
                    .unwrap_or_else(|| descriptor.actor.clone()),
            };
            ctx.verify_geofencing().map_err(|e| {
                TransitionFailure::Policy(RejectReason::InvariantViolation(format!(
                    "GeofencingViolation: {e}"
                )))
            })?;
        }
        SwarmOperation::VerifyKinematics => {
            let pitch = payload.pitch.ok_or_else(|| {
                TransitionFailure::Policy(RejectReason::InvalidInput("missing pitch".into()))
            })?;
            let roll = payload.roll.ok_or_else(|| {
                TransitionFailure::Policy(RejectReason::InvalidInput("missing roll".into()))
            })?;
            let yaw = payload.yaw.ok_or_else(|| {
                TransitionFailure::Policy(RejectReason::InvalidInput("missing yaw".into()))
            })?;
            let acc = payload.acceleration.ok_or_else(|| {
                TransitionFailure::Policy(RejectReason::InvalidInput("missing acceleration".into()))
            })?;
            let telemetry = KinematicsTelemetry {
                pitch,
                roll,
                yaw,
                acceleration: acc,
            };
            telemetry
                .verify_limits()
                .map_err(|e| TransitionFailure::Policy(RejectReason::InvariantViolation(e)))?;
        }
        SwarmOperation::VerifyConsensus => {
            let leader = req_str(&payload.leader_did, "leader_did")?;
            let sig = req_str(&payload.consensus_signature, "consensus_signature")?;
            if !leader.starts_with("did:roka:gcs:") || sig.trim().is_empty() {
                return Err(TransitionFailure::Policy(RejectReason::InvariantViolation(
                    "ConsensusViolation: invalid leader_did or empty signature".into(),
                )));
            }
            if let Some(cert_path) = payload.cert_read_path.as_deref()
                && (!cert_path.starts_with("/etc/hete/certs/") || cert_path.contains(".."))
            {
                return Err(TransitionFailure::Policy(RejectReason::InvariantViolation(
                    format!("UnveilPathDenied: {cert_path}"),
                )));
            }
        }
        SwarmOperation::WithdrawWeapon => {
            let amount = payload.amount.unwrap_or(0);
            if amount == 0 {
                return Err(TransitionFailure::Policy(RejectReason::InvalidInput(
                    "amount must be > 0".into(),
                )));
            }
            let expires_at = payload
                .command_expires_at
                .unwrap_or(descriptor.context.expiry);
            if clock_now > expires_at {
                return Err(TransitionFailure::Policy(RejectReason::InvariantViolation(
                    "CommandExpired".into(),
                )));
            }
            let gw_secret = state
                .gateway_hmac_keys
                .get(&descriptor.actor)
                .ok_or_else(|| {
                    TransitionFailure::Policy(RejectReason::InvariantViolation(
                        "GatewayKeyNotRegistered".into(),
                    ))
                })?;
            let sig_hex = req_str(&payload.weapon_signature_hex, "weapon_signature_hex")?;
            let nonce = payload.nonce.ok_or_else(|| {
                TransitionFailure::Policy(RejectReason::InvalidInput("missing nonce".into()))
            })?;
            let chain_id = payload.chain_id.as_deref().unwrap_or(&state.chain_id);
            let contract_addr = payload
                .contract_address
                .as_deref()
                .unwrap_or(&state.contract_address);
            let canonical = canonical_weapon_command(
                chain_id,
                contract_addr,
                &descriptor.actor,
                target_sk,
                amount,
                nonce,
                expires_at,
            );
            if !verify_weapon_command_hmac(gw_secret, &canonical, sig_hex) {
                return Err(TransitionFailure::Policy(RejectReason::InvariantViolation(
                    "DroneSpoofingDetected: weapon command signature invalid".into(),
                )));
            }
            let last_nonce = state.mission_nonces.get(target_sk).copied().unwrap_or(0);
            if nonce <= last_nonce {
                return Err(TransitionFailure::Policy(RejectReason::InvariantViolation(
                    "InvalidNonce: weapon command nonce not monotonic".into(),
                )));
            }
            let profile = state
                .drones
                .get(target_sk)
                .ok_or_else(|| map_ledger_err(LedgerError::DroneNotFound(target_sk.to_owned())))?;
            if profile.remaining_ammo < amount {
                return Err(TransitionFailure::Policy(RejectReason::InvariantViolation(
                    "InsufficientMunitions".into(),
                )));
            }
        }
        SwarmOperation::DepositEnergy => {
            let amount = payload.amount.unwrap_or(0);
            if amount == 0 {
                return Err(TransitionFailure::Policy(RejectReason::InvalidInput(
                    "amount must be > 0".into(),
                )));
            }
        }
        SwarmOperation::MissionWrapUp => {
            req_str(&payload.mission_id, "mission_id")?;
        }
    }
    Ok(())
}

fn map_ledger_err(err: LedgerError) -> TransitionFailure {
    match err {
        LedgerError::InvalidDidDerivation
        | LedgerError::InvalidPop
        | LedgerError::DroneQuarantinedOrSuspended(_) => {
            TransitionFailure::Policy(RejectReason::DisallowedActor)
        }
        LedgerError::DroneAlreadyRegistered(_)
        | LedgerError::DroneNotFound(_)
        | LedgerError::ZeroAmount => {
            TransitionFailure::Policy(RejectReason::InvalidInput(err.to_string()))
        }
        LedgerError::InvalidStatusTransition { .. }
        | LedgerError::Replay(_)
        | LedgerError::InsufficientMunitions(_)
        | LedgerError::Effect(_) => {
            TransitionFailure::Policy(RejectReason::InvariantViolation(err.to_string()))
        }
        LedgerError::AmmoSupplyMismatch => TransitionFailure::Policy(
            RejectReason::InvariantViolation("DoubleEntryAmmoSupplyMismatch".into()),
        ),
        LedgerError::OlapMismatch { .. } => TransitionFailure::Policy(
            RejectReason::InvariantViolation("MismatchedLedgerBalance".into()),
        ),
        LedgerError::Overflow => {
            TransitionFailure::Internal(AbortReason::InternalFailure(err.to_string()))
        }
    }
}
