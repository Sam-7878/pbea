use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use chrono::Utc;
use poa_core::{
    AacoHooks, AbortReason, AuditRecord, BasisPoints, EvidenceAggregation, QuarantinePolicy,
    QuarantineReason, RejectReason, RiskModelError, TransitionDescriptor, TransitionOutcome,
    execute_transition,
};
use poa_protocol::{
    EffectivePolicy, EndpointRule, OperationPolicy, RiskEvidenceAggregation, RiskEvidencePolicy,
    canonicalize, policy_digest,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub mod adversarial;
pub mod binding;
pub use binding::RuntimePlan;
pub mod fault_injection;
pub mod inventory;
pub mod mode;
pub mod p205;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestContext {
    pub request_id: String,
    pub expiry: i64,
    pub policy_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentPayload {
    pub amount: u64,
    pub currency: String,
    #[serde(default)]
    pub inject_internal_error: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransitionRequest {
    pub actor: String,
    pub asset: String,
    pub context: RequestContext,
    pub operation: String,
    pub payload: PaymentPayload,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DomainState {
    pub committed_assets: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrustState {
    pub violations: BTreeMap<String, u32>,
    pub quarantined_actors: BTreeSet<String>,
}

#[derive(Debug)]
pub struct ProcessingResult {
    pub outcome: TransitionOutcome,
    pub audit: AuditRecord,
}

/// Implementation profile of the request path. `LEGACY_204` reproduces the
/// Task 204 source (`afe94eb`): the JSON Schema validator is compiled for every
/// request and the request bytes are parsed four times. The profiles only
/// change implementation cost; `tests/profile_equivalence.rs` checks that they
/// produce identical outcomes and audit fields for the same inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImplProfile {
    pub compile_schema_once: bool,
    pub single_parse: bool,
}

impl ImplProfile {
    pub const LEGACY_204: Self = Self {
        compile_schema_once: false,
        single_parse: false,
    };
    pub const COMPILE_ONCE: Self = Self {
        compile_schema_once: true,
        single_parse: false,
    };
    pub const OPTIMIZED: Self = Self {
        compile_schema_once: true,
        single_parse: true,
    };

    pub fn name(self) -> &'static str {
        match (self.compile_schema_once, self.single_parse) {
            (false, false) => "legacy-204",
            (true, false) => "compile-once",
            (true, true) => "optimized",
            (false, true) => "single-parse-only",
        }
    }

    pub fn from_name(name: &str) -> anyhow::Result<Self> {
        Ok(match name {
            "legacy-204" => Self::LEGACY_204,
            "compile-once" => Self::COMPILE_ONCE,
            "optimized" => Self::OPTIMIZED,
            "single-parse-only" => Self {
                compile_schema_once: false,
                single_parse: true,
            },
            _ => anyhow::bail!("unknown implementation profile {name}"),
        })
    }
}

/// Identities held by the other planes of a bound worker. When present
/// (mode P), every request is checked against them before protected dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundIdentities {
    pub runtime_policy_id: String,
    pub evidence_policy_id: String,
}

/// Per-request stage durations in nanoseconds (instrumented runs only).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageTimes {
    pub parse: u64,
    pub limits: u64,
    pub schema: u64,
    pub identity: u64,
    pub authorize: u64,
    pub transition: u64,
    pub audit: u64,
}

struct StageClock<'a> {
    times: &'a mut StageTimes,
    last: std::time::Instant,
}

impl StageClock<'_> {
    fn lap(&mut self) -> u64 {
        let now = std::time::Instant::now();
        let ns = now.duration_since(self.last).as_nanos() as u64;
        self.last = now;
        ns
    }
}

macro_rules! lap {
    ($clock:expr, $field:ident) => {
        if let Some(c) = $clock.as_mut() {
            let ns = c.lap();
            c.times.$field += ns;
        }
    };
}

pub struct Verifier {
    policy: EffectivePolicy,
    digest: String,
    request_schema: Value,
    validator: jsonschema::Validator,
    profile: ImplProfile,
    binding: Option<BoundIdentities>,
    pub domain_state: DomainState,
    pub trust_state: TrustState,
}

impl Verifier {
    pub fn new(policy: EffectivePolicy, request_schema: Value) -> anyhow::Result<Self> {
        Self::with_profile(policy, request_schema, ImplProfile::OPTIMIZED)
    }

    pub fn with_profile(
        policy: EffectivePolicy,
        request_schema: Value,
        profile: ImplProfile,
    ) -> anyhow::Result<Self> {
        let validator = jsonschema::validator_for(&request_schema)
            .map_err(|e| anyhow::anyhow!("request schema: {e}"))?;
        let digest = policy_digest(&policy)?;
        Ok(Self {
            policy,
            digest,
            request_schema,
            validator,
            profile,
            binding: None,
            domain_state: DomainState::default(),
            trust_state: TrustState::default(),
        })
    }

    pub fn policy_digest(&self) -> &str {
        &self.digest
    }

    pub fn profile(&self) -> ImplProfile {
        self.profile
    }

    /// Enables the bound-composition contract (mode P) on the request path.
    pub fn bind(&mut self, identities: BoundIdentities) {
        self.binding = Some(identities);
    }

    pub fn binding(&self) -> Option<&BoundIdentities> {
        self.binding.as_ref()
    }

    pub fn process_bytes(&mut self, bytes: &[u8]) -> ProcessingResult {
        self.process_impl(bytes, None)
    }

    /// Same request path with per-stage timing. Used only by instrumented
    /// runs that are separate from the primary latency benchmark.
    pub fn process_bytes_profiled(&mut self, bytes: &[u8]) -> (ProcessingResult, StageTimes) {
        let mut times = StageTimes::default();
        let result = self.process_impl(
            bytes,
            Some(StageClock {
                times: &mut times,
                last: std::time::Instant::now(),
            }),
        );
        (result, times)
    }

    fn process_impl(
        &mut self,
        bytes: &[u8],
        mut clock: Option<StageClock<'_>>,
    ) -> ProcessingResult {
        let parsed: Option<Result<Value, String>> = if self.profile.single_parse {
            Some(serde_json::from_slice::<Value>(bytes).map_err(|e| e.to_string()))
        } else {
            None
        };
        let (actor, operation) = match &parsed {
            Some(Ok(v)) => (
                v.get("actor")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_owned(),
                v.get("operation")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_owned(),
            ),
            Some(Err(_)) => ("unknown".to_owned(), "unknown".to_owned()),
            None => (
                extract_string(bytes, "actor").unwrap_or_else(|| "unknown".into()),
                extract_string(bytes, "operation").unwrap_or_else(|| "unknown".into()),
            ),
        };
        lap!(clock, parse);
        let outcome = self.process_bytes_inner(bytes, &actor, parsed.as_ref(), &mut clock);
        let transition_id = match &parsed {
            Some(Ok(v)) => v
                .pointer("/context/request_id")
                .and_then(Value::as_str)
                .map(str::to_owned),
            Some(Err(_)) => None,
            None => {
                let fallback = uuid::Uuid::new_v4().to_string();
                return self.finish(
                    bytes,
                    serde_json::from_slice::<Value>(bytes)
                        .ok()
                        .and_then(|v| {
                            v.pointer("/context/request_id")
                                .and_then(Value::as_str)
                                .map(str::to_owned)
                        })
                        .unwrap_or(fallback),
                    actor,
                    operation,
                    outcome,
                    clock,
                );
            }
        }
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        self.finish(bytes, transition_id, actor, operation, outcome, clock)
    }

    fn finish(
        &self,
        bytes: &[u8],
        transition_id: String,
        actor: String,
        operation: String,
        outcome: TransitionOutcome,
        mut clock: Option<StageClock<'_>>,
    ) -> ProcessingResult {
        let payload_hash = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
        let audit = AuditRecord {
            transition_id,
            protocol_id: self.policy.protocol_id.clone(),
            protocol_version: self.policy.version.clone(),
            policy_digest: self
                .binding
                .as_ref()
                .map_or_else(|| self.digest.clone(), |b| b.evidence_policy_id.clone()),
            actor,
            operation,
            outcome: outcome.label().into(),
            timestamp: Utc::now(),
            payload_hash: Some(payload_hash),
            risk_evidence: None,
        };
        lap!(clock, audit);
        ProcessingResult { outcome, audit }
    }

    fn process_bytes_inner(
        &mut self,
        bytes: &[u8],
        actor_hint: &str,
        parsed: Option<&Result<Value, String>>,
        clock: &mut Option<StageClock<'_>>,
    ) -> TransitionOutcome {
        if bytes.len() > self.policy.data_constraints.maximum_message_bytes as usize {
            return self.violation(
                actor_hint,
                RejectReason::InvalidInput("maximum_message_bytes exceeded".into()),
            );
        }
        let value: Value = match parsed {
            Some(Ok(v)) => v.clone(),
            Some(Err(e)) => {
                return self.violation(actor_hint, RejectReason::InvalidInput(e.clone()));
            }
            None => match serde_json::from_slice(bytes) {
                Ok(v) => v,
                Err(e) => {
                    return self.violation(actor_hint, RejectReason::InvalidInput(e.to_string()));
                }
            },
        };
        lap!(clock, parse);
        if nesting_depth(&value) > self.policy.data_constraints.maximum_nesting_depth {
            return self.violation(
                actor_hint,
                RejectReason::InvalidInput("maximum nesting depth exceeded".into()),
            );
        }
        lap!(clock, limits);
        let first_error = if self.profile.compile_schema_once {
            self.validator
                .iter_errors(&value)
                .next()
                .map(|e| e.to_string())
        } else {
            let validator = match jsonschema::validator_for(&self.request_schema) {
                Ok(v) => v,
                Err(e) => {
                    return TransitionOutcome::Abort(AbortReason::InternalFailure(e.to_string()));
                }
            };
            validator.iter_errors(&value).next().map(|e| e.to_string())
        };
        if let Some(error) = first_error {
            return self.violation(actor_hint, RejectReason::InvalidInput(error));
        }
        let request: TransitionRequest = match serde_json::from_value(value) {
            Ok(r) => r,
            Err(e) => return self.violation(actor_hint, RejectReason::InvalidInput(e.to_string())),
        };
        lap!(clock, schema);
        if request.context.policy_digest != self.digest {
            return self.violation(&request.actor, RejectReason::PolicyDigestMismatch);
        }
        if let Some(binding) = &self.binding {
            let mut skewed = Vec::new();
            if binding.runtime_policy_id != self.digest {
                skewed.push("runtime");
            }
            if binding.evidence_policy_id != self.digest {
                skewed.push("evidence");
            }
            if !skewed.is_empty() {
                // Deployment drift is not counted against the requesting actor.
                let detail = skewed.join(",");
                return TransitionOutcome::Reject(RejectReason::PolicyIdentityMismatch(detail));
            }
        }
        lap!(clock, identity);
        let operation = match self
            .policy
            .operations
            .iter()
            .find(|o| o.name == request.operation)
        {
            Some(op) => op.clone(),
            None => return self.violation(&request.actor, RejectReason::DisallowedOperation),
        };
        if !operation.allowed_actors.contains(&request.actor) {
            return self.violation(&request.actor, RejectReason::DisallowedActor);
        }
        for required in &operation.required_context {
            if !context_present(&request.context, required) {
                return self.violation(
                    &request.actor,
                    RejectReason::MissingContext(required.clone()),
                );
            }
        }
        lap!(clock, authorize);
        let descriptor = TransitionDescriptor {
            actor: request.actor.clone(),
            asset: request.asset.clone(),
            context: request.context.clone(),
            operation: request.operation.clone(),
        };
        let mut hooks = PaymentHooks {
            operation: &operation,
            request: &request,
            state: &mut self.domain_state,
        };
        let outcome = execute_transition(&mut hooks, &descriptor);
        lap!(clock, transition);
        outcome
    }

    fn violation(&mut self, actor: &str, reason: RejectReason) -> TransitionOutcome {
        let count = self
            .trust_state
            .violations
            .entry(actor.to_owned())
            .or_default();
        *count += 1;
        if *count >= self.policy.failure_policy.quarantine_threshold {
            self.trust_state.quarantined_actors.insert(actor.to_owned());
            TransitionOutcome::Quarantine(QuarantineReason::RepeatedPolicyViolation)
        } else {
            TransitionOutcome::Reject(reason)
        }
    }

    pub fn canonical_request(bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
        let value: Value = serde_json::from_slice(bytes)?;
        // serde_json maps are emitted deterministically; accepted input is normalized before use.
        Ok(serde_json::to_vec(&value)?)
    }

    pub fn authorize_inbound(&self, source: IpAddr, port: u16, protocol: &str) -> bool {
        self.policy.network_policy.as_ref().is_none_or(|n| {
            n.inbound
                .iter()
                .any(|r| endpoint_matches(r, source, port, protocol))
        })
    }

    pub fn authorize_outbound(&self, destination: IpAddr, port: u16, protocol: &str) -> bool {
        self.policy.network_policy.as_ref().is_some_and(|n| {
            n.outbound
                .iter()
                .any(|r| endpoint_matches(r, destination, port, protocol))
        })
    }
}

fn endpoint_matches(rule: &EndpointRule, address: IpAddr, port: u16, protocol: &str) -> bool {
    rule.protocol == protocol && rule.port == port && address_matches(&rule.address, address)
}

fn address_matches(rule: &str, address: IpAddr) -> bool {
    if let Ok(exact) = rule.parse::<IpAddr>() {
        return exact == address;
    }
    let Some((network, prefix)) = rule.split_once('/') else {
        return false;
    };
    let (Ok(network), Ok(prefix)) = (network.parse::<IpAddr>(), prefix.parse::<u8>()) else {
        return false;
    };
    match (network, address) {
        (IpAddr::V4(network), IpAddr::V4(address)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            u32::from(network) & mask == u32::from(address) & mask
        }
        (IpAddr::V6(network), IpAddr::V6(address)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            u128::from(network) & mask == u128::from(address) & mask
        }
        _ => false,
    }
}

fn context_present(context: &RequestContext, field: &str) -> bool {
    match field {
        "request_id" => !context.request_id.is_empty(),
        "expiry" => context.expiry > 0,
        "policy_digest" => !context.policy_digest.is_empty(),
        _ => false,
    }
}

pub fn nesting_depth_pub(value: &Value) -> usize {
    nesting_depth(value)
}

fn nesting_depth(value: &Value) -> usize {
    match value {
        Value::Array(values) => 1 + values.iter().map(nesting_depth).max().unwrap_or(0),
        Value::Object(values) => 1 + values.values().map(nesting_depth).max().unwrap_or(0),
        _ => 1,
    }
}

fn extract_string(bytes: &[u8], field: &str) -> Option<String> {
    serde_json::from_slice::<Value>(bytes)
        .ok()?
        .get(field)?
        .as_str()
        .map(str::to_owned)
}

struct PaymentHooks<'a> {
    operation: &'a OperationPolicy,
    request: &'a TransitionRequest,
    state: &'a mut DomainState,
}

impl AacoHooks<String, String, RequestContext, String> for PaymentHooks<'_> {
    type Candidate = (String, u64);
    type State = DomainState;

    fn authorize(
        &self,
        descriptor: &TransitionDescriptor<String, String, RequestContext, String>,
    ) -> Result<(), RejectReason> {
        if self.operation.allowed_actors.contains(&descriptor.actor) {
            Ok(())
        } else {
            Err(RejectReason::DisallowedActor)
        }
    }

    fn validate(
        &self,
        _: &TransitionDescriptor<String, String, RequestContext, String>,
    ) -> Result<(), RejectReason> {
        if self.request.payload.amount == 0 {
            Err(RejectReason::InvariantViolation(
                "amount must be positive".into(),
            ))
        } else {
            Ok(())
        }
    }

    fn mutate_candidate(
        &mut self,
        descriptor: &TransitionDescriptor<String, String, RequestContext, String>,
    ) -> Result<Self::Candidate, AbortReason> {
        Ok((descriptor.asset.clone(), self.request.payload.amount))
    }

    fn reconcile(&mut self, candidate: Self::Candidate) -> Result<(), AbortReason> {
        if self.request.payload.inject_internal_error {
            return Err(AbortReason::InternalFailure(
                "injected failure after candidate creation and before commit".into(),
            ));
        }
        self.state.committed_assets.insert(candidate.0, candidate.1);
        Ok(())
    }

    fn state(&self) -> &Self::State {
        self.state
    }
}

pub fn resolved_policy_canonical(policy: &EffectivePolicy) -> anyhow::Result<Vec<u8>> {
    Ok(canonicalize(policy)?)
}

pub fn quarantine_policy_from(
    policy: &RiskEvidencePolicy,
) -> Result<QuarantinePolicy, RiskModelError> {
    QuarantinePolicy::new(
        policy.enabled,
        policy.minimum_occurrences,
        BasisPoints::new(policy.minimum_severity_bps)?,
        BasisPoints::new(policy.minimum_confidence_bps)?,
        match policy.aggregation {
            RiskEvidenceAggregation::AllThresholds => EvidenceAggregation::AllThresholds,
            RiskEvidenceAggregation::AnyThreshold => EvidenceAggregation::AnyThreshold,
        },
    )
}
