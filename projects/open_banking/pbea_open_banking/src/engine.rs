//! PBEA AACO 5-stage execution engine for KFTC Open Banking transitions.
//!
//! Implements Task 208 Algorithm 1:
//! 1. Pre-kernel format check (size, strict JSON, nesting depth, compiled schema)
//! 2. 4-way / Plan-bound policy identity binding with `NoBlame` (`P-heal-nb`) support
//! 3. 3-Key DID & role authorization (`authorize`)
//! 4. Context & invariant preconditions + `RiskEvidence` (`validate`)
//! 5. Candidate isolation (`mutate_candidate`), read-only `reconcile`, atomic `commit`

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::Context;
use chrono::Utc;
use poa_core::{
    AbortReason, AuditRecord, BasisPoints, EvidenceAggregation, QuarantinePolicy, QuarantineReason,
    RejectReason, RiskAssessment, RiskAwareAacoHooks, TransitionDescriptor, TransitionFailure,
    TransitionOutcome, TransitionResult, execute_transition_with_risk,
};
use poa_protocol::EffectivePolicy;
use sha2::{Digest, Sha256};

use crate::audit::OpenBankingAuditRecord;
use crate::identity::{ActorStatus, ActorType};
use crate::kftc::{
    BankingOperation, BankingPayload, KftcResponse, OpenBankingRequest, RequestContext,
};
use crate::ledger::{BankingLedgerState, LedgerError};
use crate::planes::{BindingError, BindingMode, BlameMode, BoundIdentities, PlaneState};
use crate::policy::LoadedWorkerPolicy;
use crate::schema::{CompiledRequestValidator, ExecutionProfile, ParsedHints, SchemaError};

const ALLOWED_DRIFT_SEC: u64 = 5;
const MAX_RATE_LIMIT_PER_WINDOW: u32 = 30;

/// Combined result returned by `OpenBankingPbeaEngine::process_json_bytes`.
#[derive(Debug, Clone)]
pub struct OpenBankingExecutionResult {
    pub outcome: TransitionOutcome,
    pub response: KftcResponse,
    pub audit: AuditRecord,
}

/// Stateful PBEA transition engine for one Open Banking worker/verifier role.
pub struct OpenBankingPbeaEngine {
    pub planes: PlaneState,
    /// Active transition policy digest (`planes.transition_digest`), kept synced on reload.
    pub policy_digest: String,
    pub binding_mode: BindingMode,
    pub blame_mode: BlameMode,
    pub execution_profile: ExecutionProfile,
    validator: CompiledRequestValidator,
    quarantine_policy: Option<QuarantinePolicy>,
    pub state: BankingLedgerState,
    pub violations: BTreeMap<String, u32>,
    pub quarantined_actors: BTreeSet<String>,
    pub audit_log: Vec<AuditRecord>,
    pub phase2_audit_log: Vec<OpenBankingAuditRecord>,
    pub clock_now: u64,
}

impl OpenBankingPbeaEngine {
    /// Builds an engine from a single Phase 1 `LoadedWorkerPolicy` (all 3 planes aligned).
    pub fn from_loaded(
        loaded: &LoadedWorkerPolicy,
        repo_root: &Path,
        clock_now: u64,
    ) -> anyhow::Result<Self> {
        let planes = PlaneState::from_loaded(repo_root, loaded);
        Self::from_planes(
            planes,
            repo_root,
            clock_now,
            BindingMode::WholePolicy,
            BlameMode::LegacyDigestCounted,
            ExecutionProfile::Optimized,
        )
    }

    /// Builds an engine from an independently loaded 3-plane `PlaneState` and Phase 2 modes.
    pub fn from_planes(
        planes: PlaneState,
        repo_root: &Path,
        clock_now: u64,
        binding_mode: BindingMode,
        blame_mode: BlameMode,
        execution_profile: ExecutionProfile,
    ) -> anyhow::Result<Self> {
        let schema_path = repo_root.join(&planes.transition_policy.data_constraints.input_schema);
        let mut validator = CompiledRequestValidator::from_schema_path(&schema_path)
            .with_context(|| format!("failed to compile schema {}", schema_path.display()))?;
        validator.set_limits(
            planes
                .transition_policy
                .data_constraints
                .maximum_message_bytes as usize,
            planes
                .transition_policy
                .data_constraints
                .maximum_nesting_depth,
        );
        let quarantine_policy = build_quarantine_policy(&planes.transition_policy)?;
        let policy_digest = planes.transition_digest.clone();

        Ok(Self {
            planes,
            policy_digest,
            binding_mode,
            blame_mode,
            execution_profile,
            validator,
            quarantine_policy,
            state: BankingLedgerState::default(),
            violations: BTreeMap::new(),
            quarantined_actors: BTreeSet::new(),
            audit_log: Vec::new(),
            phase2_audit_log: Vec::new(),
            clock_now,
        })
    }

    /// Hot-reloads the transition plane from `dir` and refreshes the engine's
    /// active digest, data limits, and quarantine threshold without modifying `runtime_*`.
    /// Rejects Fail-Closed if `data_constraints.input_schema` changed.
    pub fn reload_transition_from(&mut self, dir: &Path) -> Result<(), String> {
        let prev_schema = self
            .planes
            .transition_policy
            .data_constraints
            .input_schema
            .clone();
        let protocol_id = self.planes.protocol_id.clone();
        let candidate =
            crate::policy::load_worker_policy_from_dir(&self.planes.repo_root, dir, &protocol_id)
                .map_err(|e| e.to_string())?;
        if candidate.policy.data_constraints.input_schema != prev_schema {
            return Err(format!(
                "request schema cannot change on hot reload ({prev_schema} != {})",
                candidate.policy.data_constraints.input_schema
            ));
        }
        self.planes.reload_transition_from(dir, &protocol_id)?;
        self.policy_digest = self.planes.transition_digest.clone();
        self.validator.set_limits(
            self.planes
                .transition_policy
                .data_constraints
                .maximum_message_bytes as usize,
            self.planes
                .transition_policy
                .data_constraints
                .maximum_nesting_depth,
        );
        self.quarantine_policy =
            build_quarantine_policy(&self.planes.transition_policy).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Hot-reloads the transition plane from in-memory JSON strings (for Null-Lock workers).
    pub fn reload_transition_inline(
        &mut self,
        schema_json: &str,
        spec_jsons: &[&str],
    ) -> Result<(), String> {
        let prev_schema = self
            .planes
            .transition_policy
            .data_constraints
            .input_schema
            .clone();
        let protocol_id = self.planes.protocol_id.clone();
        let candidate =
            crate::policy::load_worker_policy_from_json_strs(schema_json, spec_jsons, &protocol_id)
                .map_err(|e| e.to_string())?;
        if candidate.policy.data_constraints.input_schema != prev_schema {
            return Err(format!(
                "request schema cannot change on hot reload ({prev_schema} != {})",
                candidate.policy.data_constraints.input_schema
            ));
        }
        self.planes
            .reload_transition_inline(schema_json, spec_jsons, &protocol_id)?;
        self.policy_digest = self.planes.transition_digest.clone();
        self.validator.set_limits(
            self.planes
                .transition_policy
                .data_constraints
                .maximum_message_bytes as usize,
            self.planes
                .transition_policy
                .data_constraints
                .maximum_nesting_depth,
        );
        self.quarantine_policy =
            build_quarantine_policy(&self.planes.transition_policy).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Hot-reloads the evidence plane from `dir` without modifying `runtime_*`.
    pub fn reload_evidence_from(&mut self, dir: &Path) -> Result<(), String> {
        let protocol_id = self.planes.protocol_id.clone();
        self.planes.reload_evidence_from(dir, &protocol_id)
    }

    /// Attempts to reload the runtime plane; always fails closed.
    pub fn reload_runtime(&mut self) -> Result<(), String> {
        let protocol_id = self.planes.protocol_id.clone();
        self.planes.reload_runtime(&protocol_id)
    }

    /// Processes a serialized `OpenBankingRequest` JSON payload (Phase 1 compatibility wrapper).
    pub fn process_json_bytes(&mut self, raw: &[u8]) -> OpenBankingExecutionResult {
        let (outcome, response, ext_audit) = self.process_internal(raw);
        OpenBankingExecutionResult {
            outcome,
            response,
            audit: ext_audit.core,
        }
    }

    /// Task 208 Algorithm 1 execution path returning `(TransitionOutcome, OpenBankingAuditRecord)`.
    pub fn process_json_bytes_bound(
        &mut self,
        raw: &[u8],
    ) -> (TransitionOutcome, OpenBankingAuditRecord) {
        let (outcome, _resp, ext_audit) = self.process_internal(raw);
        (outcome, ext_audit)
    }

    /// Executes Algorithm 1 and returns outcome, KFTC response, and extended audit record.
    pub fn process_json_bytes_with_response(
        &mut self,
        raw: &[u8],
    ) -> (TransitionOutcome, KftcResponse, OpenBankingAuditRecord) {
        self.process_internal(raw)
    }

    fn process_internal(
        &mut self,
        raw: &[u8],
    ) -> (TransitionOutcome, KftcResponse, OpenBankingAuditRecord) {
        let payload_hash = format!("sha256:{}", hex::encode(Sha256::digest(raw)));

        // Step 1: Pre-kernel format & schema gate (count actor violation on invalid input).
        let req = match self
            .validator
            .parse_and_validate_with_profile(raw, self.execution_profile)
        {
            Ok(r) => r,
            Err((err, hints)) => {
                return self.reject_and_count_input(&hints, err, payload_hash);
            }
        };

        // Step 2: Bound-composition identity gate (Algorithm 1 Lines 2–6).
        if let Err(binding_err) = self
            .planes
            .verify_binding_fast(&req.context.policy_digest, self.binding_mode)
        {
            match binding_err {
                BindingError::DigestMismatch {
                    request_digest,
                    worker_transition_digest,
                } => {
                    let counted = matches!(self.blame_mode, BlameMode::LegacyDigestCounted);
                    return self.reject_digest_mismatch(
                        &req,
                        &request_digest,
                        worker_transition_digest,
                        counted,
                        payload_hash,
                    );
                }
                BindingError::PlaneMismatch {
                    disagreeing_planes,
                    identities,
                } => {
                    return self.reject_plane_mismatch(
                        &req,
                        disagreeing_planes,
                        identities,
                        payload_hash,
                    );
                }
            }
        }

        let identities = self.planes.identities_for(&req.context.policy_digest);
        let transition_id = req.context.request_id.clone();

        // Step 3–7: 5-stage AACO kernel (authorize -> validate -> mutate_candidate -> reconcile -> commit).
        let descriptor = TransitionDescriptor {
            actor: req.actor.clone(),
            asset: req.asset.clone(),
            context: req.context.clone(),
            operation: req.operation,
        };

        let mut hooks = BankingTransitionHooks {
            engine_policy: &self.planes.transition_policy,
            quarantined_actors: &self.quarantined_actors,
            clock_now: self.clock_now,
            payload: &req.payload,
            committed_state: &mut self.state,
            committed_response: None,
        };

        let result: TransitionResult =
            execute_transition_with_risk(&mut hooks, &descriptor, self.quarantine_policy.as_ref());
        let maybe_resp = hooks.committed_response.take();

        let (final_outcome, blame_counted) = match result.outcome {
            TransitionOutcome::Commit => (TransitionOutcome::Commit, false),
            TransitionOutcome::Quarantine(q) => {
                self.quarantined_actors.insert(req.actor.clone());
                if let Some(did) = &req.payload.requester_did {
                    let _ = self.state.set_actor_status(did, ActorStatus::Quarantined);
                }
                (TransitionOutcome::Quarantine(q), true)
            }
            TransitionOutcome::Reject(reason) => {
                (self.record_policy_violation(&req.actor, reason), true)
            }
            TransitionOutcome::Abort(a) => (TransitionOutcome::Abort(a), false),
        };

        self.finalize_record(
            transition_id,
            &req.actor,
            req.operation.as_str(),
            maybe_resp,
            final_outcome,
            result.risk_assessment,
            payload_hash,
            Some(identities),
            Vec::new(),
            None,
            blame_counted,
        )
    }

    fn reject_and_count_input(
        &mut self,
        hints: &ParsedHints,
        err: SchemaError,
        payload_hash: String,
    ) -> (TransitionOutcome, KftcResponse, OpenBankingAuditRecord) {
        let reason = RejectReason::InvalidInput(err.to_string());
        let outcome = self.record_policy_violation(&hints.actor, reason);
        let transition_id = hints
            .request_id
            .clone()
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        self.finalize_record(
            transition_id,
            &hints.actor,
            &hints.operation,
            None,
            outcome,
            None,
            payload_hash,
            None,
            Vec::new(),
            None,
            true,
        )
    }

    fn reject_digest_mismatch(
        &mut self,
        req: &OpenBankingRequest,
        request_digest: &str,
        worker_transition_digest: String,
        counted: bool,
        payload_hash: String,
    ) -> (TransitionOutcome, KftcResponse, OpenBankingAuditRecord) {
        let outcome = if counted {
            self.record_policy_violation(&req.actor, RejectReason::PolicyDigestMismatch)
        } else if self.quarantined_actors.contains(&req.actor) {
            TransitionOutcome::Quarantine(QuarantineReason::RepeatedPolicyViolation)
        } else {
            TransitionOutcome::Reject(RejectReason::PolicyDigestMismatch)
        };
        let identities = self.planes.identities_for(request_digest);
        self.finalize_record(
            req.context.request_id.clone(),
            &req.actor,
            req.operation.as_str(),
            None,
            outcome,
            None,
            payload_hash,
            Some(identities),
            Vec::new(),
            Some(worker_transition_digest),
            counted,
        )
    }

    fn reject_plane_mismatch(
        &mut self,
        req: &OpenBankingRequest,
        disagreeing_planes: Vec<String>,
        identities: BoundIdentities,
        payload_hash: String,
    ) -> (TransitionOutcome, KftcResponse, OpenBankingAuditRecord) {
        // Deployment plane drift is never counted against the requesting actor.
        let detail = disagreeing_planes.join(",");
        let outcome = TransitionOutcome::Reject(RejectReason::PolicyIdentityMismatch(detail));
        self.finalize_record(
            req.context.request_id.clone(),
            &req.actor,
            req.operation.as_str(),
            None,
            outcome,
            None,
            payload_hash,
            Some(identities),
            disagreeing_planes,
            None,
            false,
        )
    }

    fn record_policy_violation(&mut self, actor: &str, reason: RejectReason) -> TransitionOutcome {
        if self.quarantined_actors.contains(actor) {
            return TransitionOutcome::Quarantine(QuarantineReason::RepeatedPolicyViolation);
        }
        let count = self.violations.entry(actor.to_owned()).or_insert(0);
        *count += 1;
        if *count
            >= self
                .planes
                .transition_policy
                .failure_policy
                .quarantine_threshold
        {
            self.quarantined_actors.insert(actor.to_owned());
            TransitionOutcome::Quarantine(QuarantineReason::RepeatedPolicyViolation)
        } else {
            TransitionOutcome::Reject(reason)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_record(
        &mut self,
        transition_id: String,
        actor: &str,
        operation: &str,
        committed_resp: Option<KftcResponse>,
        outcome: TransitionOutcome,
        risk_evidence: Option<RiskAssessment>,
        payload_hash: String,
        identities: Option<BoundIdentities>,
        disagreeing_planes: Vec<String>,
        worker_transition_digest: Option<String>,
        blame_counted: bool,
    ) -> (TransitionOutcome, KftcResponse, OpenBankingAuditRecord) {
        let response = committed_resp.unwrap_or_else(|| error_response(&outcome));
        let core = AuditRecord {
            transition_id,
            protocol_id: self.planes.transition_policy.protocol_id.clone(),
            protocol_version: self.planes.transition_policy.version.clone(),
            policy_digest: self.planes.evidence_digest.clone(),
            actor: actor.to_owned(),
            operation: operation.to_owned(),
            outcome: outcome.label().to_owned(),
            timestamp: Utc::now(),
            payload_hash: Some(payload_hash),
            risk_evidence,
        };
        let ext = OpenBankingAuditRecord {
            core: core.clone(),
            binding_mode: self.binding_mode,
            blame_mode: self.blame_mode,
            identities,
            disagreeing_planes,
            worker_transition_digest,
            blame_counted,
        };
        self.audit_log.push(core);
        self.phase2_audit_log.push(ext.clone());
        (outcome, response, ext)
    }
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

fn error_response(outcome: &TransitionOutcome) -> KftcResponse {
    let (rsp_code, rsp_msg) = match outcome {
        TransitionOutcome::Commit => ("A0000".into(), "SUCCESS".into()),
        TransitionOutcome::Reject(r) => ("ZTA_REJECT".into(), format!("{r:?}")),
        TransitionOutcome::Quarantine(q) => ("ZTA_QUARANTINE".into(), format!("{q:?}")),
        TransitionOutcome::Abort(a) => ("ZTA_ABORT".into(), format!("{a:?}")),
    };
    KftcResponse {
        rsp_code,
        rsp_msg,
        account_num: None,
        account_holder_name: None,
        account_amt: None,
        total_supply: None,
        tx_id: None,
        settlement_status: None,
    }
}

struct BankingTransitionHooks<'a> {
    engine_policy: &'a EffectivePolicy,
    quarantined_actors: &'a BTreeSet<String>,
    clock_now: u64,
    payload: &'a BankingPayload,
    committed_state: &'a mut BankingLedgerState,
    committed_response: Option<KftcResponse>,
}

struct CandidateExecution {
    next_state: Option<BankingLedgerState>,
    response: KftcResponse,
    require_olap_check: bool,
}

impl RiskAwareAacoHooks<String, String, RequestContext, BankingOperation>
    for BankingTransitionHooks<'_>
{
    type Candidate = CandidateExecution;
    type State = BankingLedgerState;

    fn authorize(
        &self,
        descriptor: &TransitionDescriptor<String, String, RequestContext, BankingOperation>,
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

        authorize_requester_did(self.committed_state, descriptor, self.payload)
    }

    fn validate(
        &self,
        descriptor: &TransitionDescriptor<String, String, RequestContext, BankingOperation>,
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
        descriptor: &TransitionDescriptor<String, String, RequestContext, BankingOperation>,
    ) -> Result<Self::Candidate, TransitionFailure> {
        let account_num = self
            .payload
            .account_num
            .as_deref()
            .unwrap_or(&descriptor.asset);

        match descriptor.operation {
            BankingOperation::RealNameInquiry => {
                let acc = self
                    .committed_state
                    .accounts
                    .get(account_num)
                    .ok_or_else(|| {
                        map_ledger_err(LedgerError::AccountNotFound(account_num.into()))
                    })?;
                Ok(CandidateExecution {
                    next_state: None,
                    response: KftcResponse {
                        rsp_code: "A0000".into(),
                        rsp_msg: "SUCCESS".into(),
                        account_num: Some(acc.account_number.clone()),
                        account_holder_name: Some(acc.owner_name.clone()),
                        account_amt: None,
                        total_supply: None,
                        tx_id: None,
                        settlement_status: None,
                    },
                    require_olap_check: false,
                })
            }
            BankingOperation::BalanceInquiry => {
                let acc = self
                    .committed_state
                    .accounts
                    .get(account_num)
                    .ok_or_else(|| {
                        map_ledger_err(LedgerError::AccountNotFound(account_num.into()))
                    })?;
                Ok(CandidateExecution {
                    next_state: None,
                    response: KftcResponse {
                        rsp_code: "A0000".into(),
                        rsp_msg: "SUCCESS".into(),
                        account_num: Some(acc.account_number.clone()),
                        account_holder_name: Some(acc.owner_name.clone()),
                        account_amt: Some(acc.balance),
                        total_supply: Some(self.committed_state.total_supply),
                        tx_id: None,
                        settlement_status: None,
                    },
                    require_olap_check: false,
                })
            }
            BankingOperation::KftcRelay => {
                let payload_len = self
                    .payload
                    .kftc_payload
                    .as_deref()
                    .map(str::len)
                    .unwrap_or(0);
                Ok(CandidateExecution {
                    next_state: None,
                    response: KftcResponse {
                        rsp_code: "A0000".into(),
                        rsp_msg: format!("Relayed {payload_len} bytes under Null Lock"),
                        account_num: None,
                        account_holder_name: None,
                        account_amt: None,
                        total_supply: None,
                        tx_id: Some(format!("tx_relay_{}", descriptor.context.request_id)),
                        settlement_status: None,
                    },
                    require_olap_check: false,
                })
            }
            BankingOperation::WithdrawTransfer | BankingOperation::DepositTransfer => {
                let mut next_state = self.committed_state.clone();
                let counterparty =
                    self.payload
                        .counterparty_account
                        .as_deref()
                        .ok_or_else(|| {
                            TransitionFailure::Policy(RejectReason::InvalidInput(
                                "missing counterparty_account".into(),
                            ))
                        })?;
                let amount = self.payload.amount.unwrap_or(0);
                next_state
                    .transfer(account_num, counterparty, amount, self.clock_now)
                    .map_err(map_ledger_err)?;
                let prefix = if descriptor.operation == BankingOperation::WithdrawTransfer {
                    "tx_withdraw"
                } else {
                    "tx_deposit"
                };
                let bal = next_state.accounts[account_num].balance;
                let supply = next_state.total_supply;
                Ok(CandidateExecution {
                    next_state: Some(next_state),
                    response: KftcResponse {
                        rsp_code: "A0000".into(),
                        rsp_msg: "SUCCESS".into(),
                        account_num: Some(account_num.to_owned()),
                        account_holder_name: None,
                        account_amt: Some(bal),
                        total_supply: Some(supply),
                        tx_id: Some(format!("{prefix}_{}", uuid::Uuid::new_v4())),
                        settlement_status: None,
                    },
                    require_olap_check: false,
                })
            }
            BankingOperation::BurnStablecoin => {
                let mut next_state = self.committed_state.clone();
                let amount = self.payload.amount.unwrap_or(0);
                next_state
                    .burn(account_num, amount, self.clock_now)
                    .map_err(map_ledger_err)?;
                let bal = next_state.accounts[account_num].balance;
                let supply = next_state.total_supply;
                Ok(CandidateExecution {
                    next_state: Some(next_state),
                    response: KftcResponse {
                        rsp_code: "A0000".into(),
                        rsp_msg: "SUCCESS".into(),
                        account_num: Some(account_num.to_owned()),
                        account_holder_name: None,
                        account_amt: Some(bal),
                        total_supply: Some(supply),
                        tx_id: Some(format!("tx_burn_{}", uuid::Uuid::new_v4())),
                        settlement_status: None,
                    },
                    require_olap_check: false,
                })
            }
            BankingOperation::SettlementReconcile => {
                let mut next_state = self.committed_state.clone();
                let _ = next_state.flush_cqrs_queue().map_err(map_ledger_err)?;
                let sum = next_state.sum_account_balances();
                let supply = next_state.total_supply;
                Ok(CandidateExecution {
                    next_state: Some(next_state),
                    response: KftcResponse {
                        rsp_code: "A0000".into(),
                        rsp_msg: "SUCCESS".into(),
                        account_num: None,
                        account_holder_name: None,
                        account_amt: Some(sum),
                        total_supply: Some(supply),
                        tx_id: None,
                        settlement_status: Some("Approved".into()),
                    },
                    require_olap_check: true,
                })
            }
        }
    }

    fn reconcile(&self, candidate: &Self::Candidate) -> Result<(), TransitionFailure> {
        let state_ref = candidate
            .next_state
            .as_ref()
            .unwrap_or(self.committed_state);
        state_ref
            .verify_double_entry_invariant()
            .map_err(map_ledger_err)?;

        if candidate.require_olap_check {
            state_ref
                .verify_olap_reconciliation()
                .map_err(map_ledger_err)?;
            if let Some(expected) = self.payload.expected_total_supply
                && state_ref.total_supply != expected
            {
                return Err(TransitionFailure::Policy(RejectReason::InvariantViolation(
                    format!(
                        "ExpectedTotalSupplyMismatch: expected={expected}, actual={}",
                        state_ref.total_supply
                    ),
                )));
            }
        }
        Ok(())
    }

    fn commit(&mut self, candidate: Self::Candidate) -> Result<(), TransitionFailure> {
        if let Some(next) = candidate.next_state {
            *self.committed_state = next;
        }
        self.committed_response = Some(candidate.response);
        Ok(())
    }

    fn state(&self) -> &Self::State {
        self.committed_state
    }
}

fn authorize_requester_did(
    state: &BankingLedgerState,
    descriptor: &TransitionDescriptor<String, String, RequestContext, BankingOperation>,
    payload: &BankingPayload,
) -> Result<(), TransitionFailure> {
    let requires_did = matches!(
        descriptor.operation,
        BankingOperation::BalanceInquiry
            | BankingOperation::WithdrawTransfer
            | BankingOperation::DepositTransfer
    );
    let Some(did) = payload.requester_did.as_deref() else {
        if requires_did {
            return Err(TransitionFailure::Policy(RejectReason::DisallowedActor));
        }
        return Ok(());
    };

    let actor = state
        .actors
        .get(did)
        .ok_or(TransitionFailure::Policy(RejectReason::DisallowedActor))?;
    if !actor.verify_integrity() || actor.status != ActorStatus::Active {
        return Err(TransitionFailure::Policy(RejectReason::DisallowedActor));
    }

    let account_num = payload.account_num.as_deref().unwrap_or(&descriptor.asset);
    let Some(account) = state.accounts.get(account_num) else {
        return Ok(());
    };

    let authorized = match descriptor.operation {
        BankingOperation::BalanceInquiry | BankingOperation::WithdrawTransfer => {
            did == account.owner_did || actor.actor_type == ActorType::Institution
        }
        BankingOperation::DepositTransfer => {
            did == account.owner_did && actor.actor_type == ActorType::Institution
        }
        _ => true,
    };
    if !authorized {
        return Err(TransitionFailure::Policy(RejectReason::DisallowedActor));
    }
    Ok(())
}

fn validate_operation_preconditions(
    state: &BankingLedgerState,
    descriptor: &TransitionDescriptor<String, String, RequestContext, BankingOperation>,
    payload: &BankingPayload,
    clock_now: u64,
) -> Result<(), TransitionFailure> {
    let account_num = payload.account_num.as_deref().unwrap_or(&descriptor.asset);
    match descriptor.operation {
        BankingOperation::WithdrawTransfer
        | BankingOperation::DepositTransfer
        | BankingOperation::BurnStablecoin => {
            let amount = payload.amount.unwrap_or(0);
            if amount == 0 {
                return Err(TransitionFailure::Policy(RejectReason::InvalidInput(
                    "amount must be > 0".into(),
                )));
            }
            if let Some(acc) = state.accounts.get(account_num)
                && let Some(lock_until) = acc.lock_until
                && clock_now < lock_until
            {
                return Err(TransitionFailure::Policy(RejectReason::InvariantViolation(
                    format!("AssetLocked until {lock_until}"),
                )));
            }
        }
        BankingOperation::KftcRelay => {
            let empty_relay = payload
                .kftc_payload
                .as_deref()
                .is_none_or(|p| p.trim().is_empty());
            if empty_relay {
                return Err(TransitionFailure::Policy(RejectReason::InvalidInput(
                    "kftc_payload must not be empty".into(),
                )));
            }
        }
        _ => {}
    }
    Ok(())
}

fn map_ledger_err(err: LedgerError) -> TransitionFailure {
    match err {
        LedgerError::InvalidDidDerivation
        | LedgerError::ActorNotFound(_)
        | LedgerError::ActorAlreadyExists(_) => {
            TransitionFailure::Policy(RejectReason::DisallowedActor)
        }
        LedgerError::AccountNotFound(_)
        | LedgerError::AccountAlreadyExists(_)
        | LedgerError::ZeroAmount => {
            TransitionFailure::Policy(RejectReason::InvalidInput(err.to_string()))
        }
        LedgerError::AssetLocked(_) => {
            TransitionFailure::Policy(RejectReason::InvariantViolation("AssetLocked".into()))
        }
        LedgerError::InsufficientFunds(_) => {
            TransitionFailure::Policy(RejectReason::InvariantViolation("InsufficientFunds".into()))
        }
        LedgerError::SupplyMismatch => TransitionFailure::Policy(RejectReason::InvariantViolation(
            "DoubleEntrySupplyMismatch".into(),
        )),
        LedgerError::OlapMismatch { .. } => TransitionFailure::Policy(
            RejectReason::InvariantViolation("MismatchedLedgerBalance".into()),
        ),
        LedgerError::Overflow => {
            TransitionFailure::Internal(AbortReason::InternalFailure(err.to_string()))
        }
    }
}
