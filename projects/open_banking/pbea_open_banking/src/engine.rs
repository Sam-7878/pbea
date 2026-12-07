//! PBEA AACO 5-stage execution engine for KFTC Open Banking transitions.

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

use crate::identity::{ActorStatus, ActorType};
use crate::kftc::{
    BankingOperation, BankingPayload, KftcResponse, OpenBankingRequest, RequestContext,
};
use crate::ledger::{BankingLedgerState, LedgerError};
use crate::policy::LoadedWorkerPolicy;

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
    pub policy: EffectivePolicy,
    pub policy_digest: String,
    max_message_bytes: usize,
    validator: jsonschema::Validator,
    quarantine_policy: Option<QuarantinePolicy>,
    pub state: BankingLedgerState,
    pub violations: BTreeMap<String, u32>,
    pub quarantined_actors: BTreeSet<String>,
    pub audit_log: Vec<AuditRecord>,
    pub clock_now: u64,
}

impl OpenBankingPbeaEngine {
    /// Builds an engine from a resolved worker policy and its JSON request schema.
    pub fn from_loaded(
        loaded: &LoadedWorkerPolicy,
        repo_root: &Path,
        clock_now: u64,
    ) -> anyhow::Result<Self> {
        let schema_path = repo_root.join(&loaded.policy.data_constraints.input_schema);
        let schema_text = std::fs::read_to_string(&schema_path)
            .with_context(|| format!("failed to read schema {}", schema_path.display()))?;
        let schema_val: Value = serde_json::from_str(&schema_text)?;
        let validator = jsonschema::validator_for(&schema_val)
            .map_err(|e| anyhow::anyhow!("failed to compile request schema: {e}"))?;

        let quarantine_policy = loaded
            .policy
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
            .transpose()?;

        Ok(Self {
            policy: loaded.policy.clone(),
            policy_digest: loaded.policy_digest.clone(),
            max_message_bytes: loaded.policy.data_constraints.maximum_message_bytes as usize,
            validator,
            quarantine_policy,
            state: BankingLedgerState::default(),
            violations: BTreeMap::new(),
            quarantined_actors: BTreeSet::new(),
            audit_log: Vec::new(),
            clock_now,
        })
    }

    /// Processes a serialized `OpenBankingRequest` JSON payload through schema validation,
    /// the 5-stage `RiskAwareAacoHooks` kernel, repeated-violation escalation, and audit logging.
    pub fn process_json_bytes(&mut self, raw: &[u8]) -> OpenBankingExecutionResult {
        let payload_hash = format!("sha256:{}", hex::encode(Sha256::digest(raw)));

        if raw.len() > self.max_message_bytes {
            let reason = RejectReason::InvalidInput(format!(
                "message size {} exceeds maximum {}",
                raw.len(),
                self.max_message_bytes
            ));
            return self.finalize_non_kernel(
                "unknown",
                "unknown",
                None,
                TransitionOutcome::Reject(reason),
                None,
                payload_hash,
            );
        }

        let value: Value = match serde_json::from_slice(raw) {
            Ok(v) => v,
            Err(e) => {
                let reason = RejectReason::InvalidInput(format!("malformed json: {e}"));
                return self.finalize_non_kernel(
                    "unknown",
                    "unknown",
                    None,
                    TransitionOutcome::Reject(reason),
                    None,
                    payload_hash,
                );
            }
        };

        let actor_hint = value
            .get("actor")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let op_hint = value
            .get("operation")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();

        if let Err(err) = self.validator.validate(&value) {
            let reason = RejectReason::InvalidInput(format!("schema error: {err}"));
            let outcome = self.record_policy_violation(&actor_hint, reason);
            return self.finalize_non_kernel(
                &actor_hint,
                &op_hint,
                None,
                outcome,
                None,
                payload_hash,
            );
        }

        let req: OpenBankingRequest = match serde_json::from_value(value) {
            Ok(r) => r,
            Err(e) => {
                let reason = RejectReason::InvalidInput(format!("deserialization failed: {e}"));
                let outcome = self.record_policy_violation(&actor_hint, reason);
                return self.finalize_non_kernel(
                    &actor_hint,
                    &op_hint,
                    None,
                    outcome,
                    None,
                    payload_hash,
                );
            }
        };

        let descriptor = TransitionDescriptor {
            actor: req.actor.clone(),
            asset: req.asset.clone(),
            context: req.context.clone(),
            operation: req.operation,
        };

        let mut hooks = BankingTransitionHooks {
            engine_policy: &self.policy,
            expected_digest: &self.policy_digest,
            quarantined_actors: &self.quarantined_actors,
            clock_now: self.clock_now,
            payload: &req.payload,
            committed_state: &mut self.state,
            committed_response: None,
        };

        let result: TransitionResult =
            execute_transition_with_risk(&mut hooks, &descriptor, self.quarantine_policy.as_ref());
        let maybe_resp = hooks.committed_response.take();

        let final_outcome = match result.outcome {
            TransitionOutcome::Commit => TransitionOutcome::Commit,
            TransitionOutcome::Quarantine(q) => {
                self.quarantined_actors.insert(req.actor.clone());
                if let Some(did) = &req.payload.requester_did {
                    let _ = self.state.set_actor_status(did, ActorStatus::Quarantined);
                }
                TransitionOutcome::Quarantine(q)
            }
            TransitionOutcome::Reject(reason) => self.record_policy_violation(&req.actor, reason),
            TransitionOutcome::Abort(a) => TransitionOutcome::Abort(a),
        };

        self.finalize_non_kernel(
            &req.actor,
            req.operation.as_str(),
            maybe_resp,
            final_outcome,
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

    fn finalize_non_kernel(
        &mut self,
        actor: &str,
        operation: &str,
        committed_resp: Option<KftcResponse>,
        outcome: TransitionOutcome,
        risk_evidence: Option<poa_core::RiskAssessment>,
        payload_hash: String,
    ) -> OpenBankingExecutionResult {
        let response = committed_resp.unwrap_or_else(|| error_response(&outcome));
        let audit = AuditRecord {
            transition_id: uuid::Uuid::new_v4().to_string(),
            protocol_id: self.policy.protocol_id.clone(),
            protocol_version: self.policy.version.clone(),
            policy_digest: self.policy_digest.clone(),
            actor: actor.to_owned(),
            operation: operation.to_owned(),
            outcome: outcome.label().to_owned(),
            timestamp: Utc::now(),
            payload_hash: Some(payload_hash),
            risk_evidence,
        };
        self.audit_log.push(audit.clone());
        OpenBankingExecutionResult {
            outcome,
            response,
            audit,
        }
    }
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
    expected_digest: &'a str,
    quarantined_actors: &'a BTreeSet<String>,
    clock_now: u64,
    payload: &'a BankingPayload,
    committed_state: &'a mut BankingLedgerState,
    committed_response: Option<KftcResponse>,
}

struct CandidateExecution {
    next_state: BankingLedgerState,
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
        if descriptor.context.policy_digest != self.expected_digest {
            return Err(TransitionFailure::Policy(
                RejectReason::PolicyDigestMismatch,
            ));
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
        let mut next_state = self.committed_state.clone();
        let account_num = self
            .payload
            .account_num
            .as_deref()
            .unwrap_or(&descriptor.asset);

        let (response, require_olap_check) = match descriptor.operation {
            BankingOperation::RealNameInquiry => {
                let acc = next_state.accounts.get(account_num).ok_or_else(|| {
                    map_ledger_err(LedgerError::AccountNotFound(account_num.into()))
                })?;
                (
                    KftcResponse {
                        rsp_code: "A0000".into(),
                        rsp_msg: "SUCCESS".into(),
                        account_num: Some(acc.account_number.clone()),
                        account_holder_name: Some(acc.owner_name.clone()),
                        account_amt: None,
                        total_supply: None,
                        tx_id: None,
                        settlement_status: None,
                    },
                    false,
                )
            }
            BankingOperation::BalanceInquiry => {
                let acc = next_state.accounts.get(account_num).ok_or_else(|| {
                    map_ledger_err(LedgerError::AccountNotFound(account_num.into()))
                })?;
                (
                    KftcResponse {
                        rsp_code: "A0000".into(),
                        rsp_msg: "SUCCESS".into(),
                        account_num: Some(acc.account_number.clone()),
                        account_holder_name: Some(acc.owner_name.clone()),
                        account_amt: Some(acc.balance),
                        total_supply: Some(next_state.total_supply),
                        tx_id: None,
                        settlement_status: None,
                    },
                    false,
                )
            }
            BankingOperation::WithdrawTransfer | BankingOperation::DepositTransfer => {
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
                (
                    KftcResponse {
                        rsp_code: "A0000".into(),
                        rsp_msg: "SUCCESS".into(),
                        account_num: Some(account_num.to_owned()),
                        account_holder_name: None,
                        account_amt: Some(next_state.accounts[account_num].balance),
                        total_supply: Some(next_state.total_supply),
                        tx_id: Some(format!("{prefix}_{}", uuid::Uuid::new_v4())),
                        settlement_status: None,
                    },
                    false,
                )
            }
            BankingOperation::BurnStablecoin => {
                let amount = self.payload.amount.unwrap_or(0);
                next_state
                    .burn(account_num, amount, self.clock_now)
                    .map_err(map_ledger_err)?;
                (
                    KftcResponse {
                        rsp_code: "A0000".into(),
                        rsp_msg: "SUCCESS".into(),
                        account_num: Some(account_num.to_owned()),
                        account_holder_name: None,
                        account_amt: Some(next_state.accounts[account_num].balance),
                        total_supply: Some(next_state.total_supply),
                        tx_id: Some(format!("tx_burn_{}", uuid::Uuid::new_v4())),
                        settlement_status: None,
                    },
                    false,
                )
            }
            BankingOperation::SettlementReconcile => {
                let _ = next_state.flush_cqrs_queue().map_err(map_ledger_err)?;
                (
                    KftcResponse {
                        rsp_code: "A0000".into(),
                        rsp_msg: "SUCCESS".into(),
                        account_num: None,
                        account_holder_name: None,
                        account_amt: Some(next_state.sum_account_balances()),
                        total_supply: Some(next_state.total_supply),
                        tx_id: None,
                        settlement_status: Some("Approved".into()),
                    },
                    true,
                )
            }
            BankingOperation::KftcRelay => {
                let payload_len = self
                    .payload
                    .kftc_payload
                    .as_deref()
                    .map(str::len)
                    .unwrap_or(0);
                (
                    KftcResponse {
                        rsp_code: "A0000".into(),
                        rsp_msg: format!("Relayed {payload_len} bytes under Null Lock"),
                        account_num: None,
                        account_holder_name: None,
                        account_amt: None,
                        total_supply: None,
                        tx_id: Some(format!("tx_relay_{}", uuid::Uuid::new_v4())),
                        settlement_status: None,
                    },
                    false,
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
            .verify_double_entry_invariant()
            .map_err(map_ledger_err)?;

        if candidate.require_olap_check {
            candidate
                .next_state
                .verify_olap_reconciliation()
                .map_err(map_ledger_err)?;
            if let Some(expected) = self.payload.expected_total_supply
                && candidate.next_state.total_supply != expected
            {
                return Err(TransitionFailure::Policy(RejectReason::InvariantViolation(
                    format!(
                        "ExpectedTotalSupplyMismatch: expected={expected}, actual={}",
                        candidate.next_state.total_supply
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
