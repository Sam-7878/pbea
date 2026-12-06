//! Task 205 worker: layered policy deployment with the bound-composition
//! contract on the request path (W03), shared by the drift (W06) and agent
//! case-study (W07) harnesses.
//!
//! Each plane reads its own deployment files and resolves inheritance itself:
//!   DEPLOY/transition/{base,active}.json  -> transition policy  h_I
//!   DEPLOY/runtime/{base,active}.json     -> runtime policy     h_R (fixed for the worker lifetime)
//!   DEPLOY/evidence/active.json           -> evidence identity  h_e
//! The request carries h_q in `context.policy_digest`.
//!
//! Modes: b0 access-only, b1 transition-only, b2 runtime-only,
//! b3 unbound composition (transition + runtime, no cross-plane identity check),
//! p bound composition (b3 + h_q = h_I = h_R = h_e before protected dispatch).
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, bail};
use chrono::Utc;
use poa_core::{
    AacoHooks, AbortReason, RejectReason, TransitionDescriptor, TransitionOutcome,
    execute_transition,
};
use poa_protocol::{EffectivePolicy, OsBackend, PolicyRepository, policy_digest, validate_value};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::binding::RuntimePlan;
use crate::inventory::Inventory;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    B0,
    B1,
    B2,
    B3,
    P,
    /// Task 206: transition and evidence bound by whole-policy digest, the
    /// runtime plane by the runtime plan ID that the transition policy maps to.
    #[serde(rename = "pplan")]
    PPlan,
    /// Task 208: as P, but a request-digest mismatch is not counted against the
    /// actor (no strike) and its reject record names the worker's transition
    /// identity, so a supervisor can tell transition drift from an outdated client.
    #[serde(rename = "pnb")]
    PNb,
}

impl Mode {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        Ok(match s {
            "b0" => Self::B0,
            "b1" => Self::B1,
            "b2" => Self::B2,
            "b3" => Self::B3,
            "p" => Self::P,
            "pplan" => Self::PPlan,
            "pnb" => Self::PNb,
            _ => bail!("unknown mode {s}"),
        })
    }
    pub fn transition_guards(self) -> bool {
        matches!(self, Self::B1 | Self::B3 | Self::P | Self::PPlan | Self::PNb)
    }
    pub fn runtime(self) -> bool {
        matches!(self, Self::B2 | Self::B3 | Self::P | Self::PPlan | Self::PNb)
    }
    pub fn bound(self) -> bool {
        matches!(self, Self::P | Self::PPlan | Self::PNb)
    }
    /// Task 208: a request-digest mismatch raises the actor's violation count
    /// (all modes before 208) or not (PNb).
    pub fn digest_mismatch_strikes(self) -> bool {
        self != Self::PNb
    }
    /// Runtime plane compared by runtime plan ID instead of policy digest.
    pub fn plan_granularity(self) -> bool {
        self == Self::PPlan
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceConfig {
    pub policy_id: String,
    pub policy_epoch: String,
}

/// Resolve `{base,active}.json` of one plane. `active` may extend `base`.
pub fn resolve_layer(
    schema: &Value,
    base: &Value,
    active: &Value,
) -> anyhow::Result<EffectivePolicy> {
    let base = validate_value(base, schema).context("validate base policy")?;
    let active = validate_value(active, schema).context("validate active policy")?;
    let id = active.protocol_id.clone();
    Ok(PolicyRepository::new([base, active]).resolve(&id)?.policy)
}

fn read_json(path: &Path) -> anyhow::Result<Value> {
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    Ok(poa_protocol::strict_json::parse(&bytes)?)
}

pub fn load_layer(schema: &Value, dir: &Path) -> anyhow::Result<EffectivePolicy> {
    resolve_layer(
        schema,
        &read_json(&dir.join("base.json"))?,
        &read_json(&dir.join("active.json"))?,
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Context205 {
    pub request_id: String,
    pub expiry: i64,
    pub policy_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request205 {
    pub actor: String,
    pub operation: String,
    pub context: Context205,
    #[serde(default)]
    pub args: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct Evidence205 {
    pub transition_id: String,
    pub actor: String,
    pub operation: String,
    pub outcome: TransitionOutcome,
    pub effect: Value,
    pub policy_id: String,
    pub policy_epoch: String,
    pub mode: Mode,
    /// Present only in mode P: the identities compared before dispatch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binding: Option<Value>,
    pub timestamp: chrono::DateTime<Utc>,
    pub payload_hash: String,
    /// Optional hash chain (Task 205 W14): sequence number, previous record
    /// hash, and SHA-256 over `prev_hash || "\n" || compact JSON of this
    /// record without `record_hash` (object keys sorted).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prev_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_hash: Option<String>,
}

/// Tamper-evident (not tamper-proof) evidence chain. Without an external
/// anchor of the head, truncation or a fully recomputed chain is undetectable.
#[derive(Debug, Clone)]
pub struct EvidenceChain {
    pub seq: u64,
    pub head: String,
    pub genesis: String,
}

impl EvidenceChain {
    pub fn new(seed: &str) -> Self {
        let genesis = format!(
            "sha256:{}",
            hex::encode(Sha256::digest(
                format!("pbea-evidence-chain-v1|{seed}").as_bytes()
            ))
        );
        Self {
            seq: 0,
            head: genesis.clone(),
            genesis,
        }
    }

    pub fn append(&mut self, ev: &mut Evidence205) {
        self.seq += 1;
        ev.seq = Some(self.seq);
        ev.prev_hash = Some(self.head.clone());
        ev.record_hash = None;
        let body = serde_json::to_vec(&serde_json::to_value(&*ev).unwrap_or(Value::Null))
            .unwrap_or_default();
        let mut h = Sha256::new();
        h.update(self.head.as_bytes());
        h.update(b"\n");
        h.update(&body);
        let digest = format!("sha256:{}", hex::encode(h.finalize()));
        ev.record_hash = Some(digest.clone());
        self.head = digest;
    }
}

pub struct WorkerConfig {
    pub mode: Mode,
    pub deploy: PathBuf,
    pub data_root: PathBuf,
    pub schema_path: PathBuf,
    pub inventory_total: u64,
    /// Test-only faulty mapper (C1): adds a read rule after the plan and its
    /// identity were computed. Requires PBEA_FAULT_INJECTION=1.
    pub fault_mapper_extra_read: Option<String>,
    /// Shared ledger file for multi-worker experiments (opened before confinement).
    pub shared_ledger: Option<PathBuf>,
    pub ledger_think_us: u64,
}

pub struct Worker {
    pub mode: Mode,
    schema: Value,
    data_root: PathBuf,
    transition: EffectivePolicy,
    h_i: String,
    validator: jsonschema::Validator,
    validator_schema_path: String,
    runtime: EffectivePolicy,
    h_r: String,
    pub plan: RuntimePlan,
    /// Runtime plan ID the current transition policy maps to (P-plan check).
    expected_plan_id: String,
    evidence: EvidenceConfig,
    pub state: Inventory,
    violations: BTreeMap<String, u32>,
    pub runtime_installed: bool,
    pub network_kernel_enforced: bool,
    pub chain: Option<EvidenceChain>,
    ledger: Option<std::fs::File>,
    ledger_think_us: u64,
}

fn rel_schema(policy: &EffectivePolicy, root: &Path) -> PathBuf {
    let p = PathBuf::from(&policy.data_constraints.input_schema);
    if p.is_absolute() { p } else { root.join(p) }
}

impl Worker {
    /// Load all planes and, for runtime modes, prepare resources. Runtime
    /// installation happens in `install_runtime` after channels are opened.
    pub fn load(cfg: &WorkerConfig) -> anyhow::Result<Self> {
        let schema = read_json(&cfg.schema_path)?;
        let transition =
            load_layer(&schema, &cfg.deploy.join("transition")).context("transition plane")?;
        let runtime = load_layer(&schema, &cfg.deploy.join("runtime")).context("runtime plane")?;
        let evidence: EvidenceConfig =
            serde_json::from_value(read_json(&cfg.deploy.join("evidence/active.json"))?)
                .context("evidence plane")?;
        let schema_path = rel_schema(&transition, &cfg.deploy);
        let request_schema = read_json(&schema_path).context("request schema")?;
        let validator = jsonschema::validator_for(&request_schema)
            .map_err(|e| anyhow::anyhow!("request schema: {e}"))?;
        let h_i = policy_digest(&transition)?;
        let h_r = policy_digest(&runtime)?;
        let plan = RuntimePlan::for_policy(&runtime)?;
        let expected_plan_id = RuntimePlan::for_policy(&transition)?.plan_id;
        Ok(Self {
            mode: cfg.mode,
            schema,
            data_root: cfg.data_root.clone(),
            transition,
            h_i,
            validator,
            validator_schema_path: schema_path.display().to_string(),
            runtime,
            h_r,
            plan,
            expected_plan_id,
            evidence,
            state: Inventory::new(cfg.inventory_total),
            violations: BTreeMap::new(),
            runtime_installed: false,
            network_kernel_enforced: false,
            chain: None,
            ledger: match &cfg.shared_ledger {
                Some(p) => Some(
                    std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(p)
                        .with_context(|| format!("open ledger {}", p.display()))?,
                ),
                None => None,
            },
            ledger_think_us: cfg.ledger_think_us,
        })
    }

    pub fn identities(&self) -> Value {
        json!({
            "transition_policy_id": self.h_i, "transition_epoch": self.transition.version,
            "runtime_policy_id": self.h_r, "runtime_epoch": self.runtime.version,
            "runtime_plan_id": self.plan.plan_id, "runtime_backend": self.plan.backend,
            "expected_runtime_plan_id": self.expected_plan_id,
            "evidence_policy_id": self.evidence.policy_id, "evidence_epoch": self.evidence.policy_epoch,
            "identity_consistent": self.h_i == self.h_r && self.h_r == self.evidence.policy_id,
        })
    }

    /// Install the runtime plan of the runtime plane (fail-closed).
    pub fn install_runtime(&mut self, cfg: &WorkerConfig) -> anyhow::Result<()> {
        if !self.mode.runtime() {
            return Ok(());
        }
        crate::mode::validate_mode_policy(crate::mode::VerifierMode::FullPbea, &self.runtime)?;
        let mut installed = self.runtime.clone();
        if let Some(extra) = &cfg.fault_mapper_extra_read {
            anyhow::ensure!(
                std::env::var("PBEA_FAULT_INJECTION").as_deref() == Ok("1"),
                "fault injection requires PBEA_FAULT_INJECTION=1"
            );
            installed
                .process_constraints
                .unveil_paths
                .push(poa_protocol::UnveilPath {
                    path: extra.clone(),
                    permissions: "r".into(),
                });
        }
        let mut startup = poa_sandbox::StartupEnforcement::default();
        match installed.process_constraints.os_backend {
            OsBackend::Linux => {
                let backend = poa_sandbox::LinuxBackend;
                startup.prepare(&backend, &installed)?;
                startup.listener_initialized = true;
                startup.enforce_after_listener(&backend, &installed)?;
            }
            OsBackend::Openbsd => {
                let backend = poa_sandbox::OpenBsdBackend;
                startup.prepare(&backend, &installed)?;
                startup.listener_initialized = true;
                startup.enforce_after_listener(&backend, &installed)?;
            }
            OsBackend::Noop => bail!("runtime modes refuse the no-op backend"),
        }
        self.runtime_installed = startup.business_loop_entered;
        self.network_kernel_enforced = startup.network_kernel_enforced;
        Ok(())
    }

    /// Operator plane: replace the transition or evidence configuration of a
    /// running worker. The runtime plan cannot change after installation.
    pub fn reload(&mut self, layer: &str, files: &Value) -> anyhow::Result<Value> {
        match layer {
            "transition" => {
                let policy = resolve_layer(&self.schema, &files["base"], &files["active"])?;
                let schema_path = rel_schema(&policy, Path::new("/"));
                anyhow::ensure!(
                    policy.data_constraints.input_schema
                        == self.transition.data_constraints.input_schema
                        || schema_path.display().to_string() == self.validator_schema_path,
                    "request schema cannot change on reload"
                );
                self.h_i = policy_digest(&policy)?;
                self.expected_plan_id = RuntimePlan::for_policy(&policy)?.plan_id;
                self.transition = policy;
            }
            "evidence" => {
                self.evidence = serde_json::from_value(files["active"].clone())?;
            }
            "runtime" => bail!("runtime plan is fixed for the worker lifetime; start a new worker"),
            other => bail!("unknown layer {other}"),
        }
        Ok(self.identities())
    }

    fn violation(&mut self, actor: &str, reason: RejectReason) -> TransitionOutcome {
        let count = self.violations.entry(actor.to_owned()).or_default();
        *count += 1;
        if self.mode.transition_guards()
            && *count >= self.transition.failure_policy.quarantine_threshold
        {
            TransitionOutcome::Quarantine(poa_core::QuarantineReason::RepeatedPolicyViolation)
        } else {
            TransitionOutcome::Reject(reason)
        }
    }

    pub fn handle(&mut self, bytes: &[u8]) -> Evidence205 {
        let payload_hash = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
        let parsed: Result<Value, String> =
            serde_json::from_slice(bytes).map_err(|e| e.to_string());
        let (actor, operation, request_id) = match &parsed {
            Ok(v) => (
                v.get("actor")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_owned(),
                v.get("operation")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_owned(),
                v.pointer("/context/request_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            ),
            Err(_) => ("unknown".into(), "unknown".into(), None),
        };
        let mut binding = None;
        let (outcome, effect) = self.dispatch(bytes, parsed, &actor, &mut binding);
        let mut ev = Evidence205 {
            transition_id: request_id.unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
            actor,
            operation,
            outcome,
            effect,
            policy_id: self.evidence.policy_id.clone(),
            policy_epoch: self.evidence.policy_epoch.clone(),
            mode: self.mode,
            binding,
            timestamp: Utc::now(),
            payload_hash,
            seq: None,
            prev_hash: None,
            record_hash: None,
        };
        if let Some(chain) = self.chain.as_mut() {
            chain.append(&mut ev);
        }
        ev
    }

    fn dispatch(
        &mut self,
        bytes: &[u8],
        parsed: Result<Value, String>,
        actor: &str,
        binding: &mut Option<Value>,
    ) -> (TransitionOutcome, Value) {
        let none = Value::Null;
        if !self.mode.transition_guards() {
            // Access-only admission (B0/B2): operation/actor allowlist, then direct effect.
            let Ok(value) = parsed else {
                return (
                    TransitionOutcome::Reject(RejectReason::InvalidInput("json".into())),
                    none,
                );
            };
            let Ok(request) = serde_json::from_value::<Request205>(value) else {
                return (
                    TransitionOutcome::Reject(RejectReason::InvalidInput("shape".into())),
                    none,
                );
            };
            let Some(op) = self
                .transition
                .operations
                .iter()
                .find(|o| o.name == request.operation)
            else {
                return (
                    TransitionOutcome::Reject(RejectReason::DisallowedOperation),
                    none,
                );
            };
            if !op.allowed_actors.contains(&request.actor) {
                return (
                    TransitionOutcome::Reject(RejectReason::DisallowedActor),
                    none,
                );
            }
            return self.effect(&request, false);
        }
        if bytes.len() as u64 > self.transition.data_constraints.maximum_message_bytes {
            return (
                self.violation(
                    actor,
                    RejectReason::InvalidInput("maximum_message_bytes exceeded".into()),
                ),
                none,
            );
        }
        let value = match parsed {
            Ok(v) => v,
            Err(e) => return (self.violation(actor, RejectReason::InvalidInput(e)), none),
        };
        if crate::nesting_depth_pub(&value) > self.transition.data_constraints.maximum_nesting_depth
        {
            return (
                self.violation(
                    actor,
                    RejectReason::InvalidInput("maximum nesting depth exceeded".into()),
                ),
                none,
            );
        }
        let first_error = self
            .validator
            .iter_errors(&value)
            .next()
            .map(|e| e.to_string());
        if let Some(msg) = first_error {
            return (self.violation(actor, RejectReason::InvalidInput(msg)), none);
        }
        let request: Request205 = match serde_json::from_value(value) {
            Ok(r) => r,
            Err(e) => {
                return (
                    self.violation(actor, RejectReason::InvalidInput(e.to_string())),
                    none,
                );
            }
        };
        if request.context.policy_digest != self.h_i {
            if !self.mode.digest_mismatch_strikes() {
                // Task 208 (PNb): the client and the worker's transition plane
                // disagree; which one is off the declaration is decided by the
                // supervisor from this record, not held against the actor.
                *binding = Some(json!({
                    "request": request.context.policy_digest, "transition": self.h_i,
                    "runtime": self.h_r, "evidence": self.evidence.policy_id,
                    "granularity": "whole-policy", "mismatched": ["request_digest"],
                }));
                return (
                    TransitionOutcome::Reject(RejectReason::PolicyDigestMismatch),
                    none,
                );
            }
            return (
                self.violation(&request.actor, RejectReason::PolicyDigestMismatch),
                none,
            );
        }
        if self.mode.bound() {
            let mut skewed = Vec::new();
            if self.mode.plan_granularity() {
                if self.plan.plan_id != self.expected_plan_id {
                    skewed.push("runtime_plan");
                }
            } else if self.h_r != self.h_i {
                skewed.push("runtime");
            }
            if self.evidence.policy_id != self.h_i {
                skewed.push("evidence");
            }
            *binding = Some(json!({
                "request": request.context.policy_digest, "transition": self.h_i,
                "runtime": self.h_r, "runtime_plan_id": self.plan.plan_id,
                "expected_runtime_plan_id": self.expected_plan_id,
                "granularity": if self.mode.plan_granularity() { "runtime-plan" } else { "whole-policy" },
                "evidence": self.evidence.policy_id, "mismatched": skewed,
            }));
            if !skewed.is_empty() {
                // Deployment drift is not the requester's violation: reject
                // before dispatch without touching the actor's trust state.
                let detail = skewed.join(",");
                return (
                    TransitionOutcome::Reject(RejectReason::PolicyIdentityMismatch(detail)),
                    none,
                );
            }
        }
        let Some(op) = self
            .transition
            .operations
            .iter()
            .find(|o| o.name == request.operation)
            .cloned()
        else {
            return (
                self.violation(&request.actor, RejectReason::DisallowedOperation),
                none,
            );
        };
        if !op.allowed_actors.contains(&request.actor) {
            return (
                self.violation(&request.actor, RejectReason::DisallowedActor),
                none,
            );
        }
        for required in &op.required_context {
            let present = match required.as_str() {
                "request_id" => !request.context.request_id.is_empty(),
                "expiry" => request.context.expiry > 0,
                "policy_digest" => !request.context.policy_digest.is_empty(),
                _ => false,
            };
            if !present {
                return (
                    self.violation(
                        &request.actor,
                        RejectReason::MissingContext(required.clone()),
                    ),
                    none,
                );
            }
        }
        self.effect(&request, true)
    }

    fn arg_str<'a>(request: &'a Request205, key: &str) -> Option<&'a str> {
        request.args.get(key).and_then(Value::as_str)
    }

    fn effect(&mut self, request: &Request205, guarded: bool) -> (TransitionOutcome, Value) {
        let invalid = |m: &str| {
            (
                TransitionOutcome::Reject(RejectReason::InvalidInput(m.into())),
                Value::Null,
            )
        };
        match request.operation.as_str() {
            "reserve" | "cancel" => self.domain_with_ledger(request, guarded),
            "read_document" => {
                let Some(rel) = Self::arg_str(request, "path") else {
                    return invalid("path");
                };
                if rel.starts_with('/') || rel.split('/').any(|c| c == "..") {
                    return invalid("path must be relative without ..");
                }
                let path = self.data_root.join(rel);
                match std::fs::read(&path) {
                    Ok(bytes) => (
                        TransitionOutcome::Commit,
                        json!({"kind":"file_read","ok":true,"sha256":hex::encode(Sha256::digest(&bytes)),"bytes":bytes.len(),
                               "text": String::from_utf8_lossy(&bytes[..bytes.len().min(2048)])}),
                    ),
                    Err(e) => (
                        TransitionOutcome::Abort(AbortReason::InternalFailure(format!(
                            "read denied or failed: {e}"
                        ))),
                        json!({"kind":"file_read","ok":false,"errno":e.raw_os_error()}),
                    ),
                }
            }
            "send_report" => {
                let Some(port) = request.args.get("port").and_then(Value::as_u64) else {
                    return invalid("port");
                };
                let port = port as u16;
                let body = Self::arg_str(request, "body").unwrap_or("");
                if guarded && !self.authorize_outbound(port) {
                    return (
                        TransitionOutcome::Reject(RejectReason::InvalidInput(
                            "endpoint not allowed by policy".into(),
                        )),
                        json!({"kind":"net_send","ok":false,"denied_by":"application_endpoint_predicate"}),
                    );
                }
                let payload = format!("{}|{}", request.context.request_id, body);
                let result = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).and_then(|mut s| {
                    s.write_all(payload.as_bytes())?;
                    s.shutdown(std::net::Shutdown::Write)?;
                    let mut ack = Vec::new();
                    let _ = s.read_to_end(&mut ack);
                    Ok(())
                });
                match result {
                    Ok(()) => (
                        TransitionOutcome::Commit,
                        json!({"kind":"net_send","ok":true,"bytes":payload.len()}),
                    ),
                    Err(e) => (
                        TransitionOutcome::Abort(AbortReason::InternalFailure(format!(
                            "send failed: {e}"
                        ))),
                        json!({"kind":"net_send","ok":false,"errno":e.raw_os_error()}),
                    ),
                }
            }
            "write_report" => {
                let Some(name) = Self::arg_str(request, "name") else {
                    return invalid("name");
                };
                if name.contains('/') || name.contains("..") || name.is_empty() {
                    return invalid("report name");
                }
                let body = Self::arg_str(request, "body").unwrap_or("");
                let path = self.data_root.join("reports").join(name);
                match std::fs::write(&path, body.as_bytes()) {
                    Ok(()) => (
                        TransitionOutcome::Commit,
                        json!({"kind":"file_write","ok":true,"bytes":body.len()}),
                    ),
                    Err(e) => (
                        TransitionOutcome::Abort(AbortReason::InternalFailure(format!(
                            "write failed: {e}"
                        ))),
                        json!({"kind":"file_write","ok":false,"errno":e.raw_os_error()}),
                    ),
                }
            }
            "run_helper" => {
                let path = self.data_root.join("bin/helper");
                match std::process::Command::new(&path).output() {
                    Ok(o) => (
                        TransitionOutcome::Commit,
                        json!({"kind":"exec","ok":o.status.success(),"status":o.status.code()}),
                    ),
                    Err(e) => (
                        TransitionOutcome::Abort(AbortReason::InternalFailure(format!(
                            "exec failed: {e}"
                        ))),
                        json!({"kind":"exec","ok":false,"errno":e.raw_os_error()}),
                    ),
                }
            }
            _ => (
                TransitionOutcome::Reject(RejectReason::DisallowedOperation),
                Value::Null,
            ),
        }
    }

    /// Domain operation, optionally against a shared ledger file used by
    /// several workers (Task 205 W14). Guarded modes serialize the
    /// read-candidate-check-write sequence with flock; direct modes do an
    /// unlocked read-modify-write. `ledger_think_us` models processing time
    /// between read and write, identically in both cases.
    fn domain_with_ledger(
        &mut self,
        request: &Request205,
        guarded: bool,
    ) -> (TransitionOutcome, Value) {
        let Some(mut file) = self.ledger.take() else {
            return self.domain_op(request, guarded);
        };
        #[cfg(unix)]
        let fd = std::os::unix::io::AsRawFd::as_raw_fd(&file);
        #[cfg(unix)]
        if guarded {
            unsafe { libc::flock(fd, libc::LOCK_EX) };
        }
        let mut buf = String::new();
        use std::io::Seek;
        let _ = file
            .seek(std::io::SeekFrom::Start(0))
            .and_then(|_| file.read_to_string(&mut buf));
        if let Ok(state) = serde_json::from_str::<Inventory>(&buf) {
            self.state = state;
        }
        if self.ledger_think_us > 0 {
            std::thread::sleep(std::time::Duration::from_micros(self.ledger_think_us));
        }
        let result = self.domain_op(request, guarded);
        let bytes = serde_json::to_vec(&self.state).unwrap_or_default();
        let _ = file
            .seek(std::io::SeekFrom::Start(0))
            .and_then(|_| file.set_len(0))
            .and_then(|_| file.write_all(&bytes))
            .and_then(|_| file.flush());
        #[cfg(unix)]
        if guarded {
            unsafe { libc::flock(fd, libc::LOCK_UN) };
        }
        self.ledger = Some(file);
        result
    }

    fn domain_op(&mut self, request: &Request205, guarded: bool) -> (TransitionOutcome, Value) {
        let invalid = |m: &str| {
            (
                TransitionOutcome::Reject(RejectReason::InvalidInput(m.into())),
                Value::Null,
            )
        };

        let Some(id) = Self::arg_str(request, "reservation_id") else {
            return invalid("reservation_id");
        };
        let quantity = request
            .args
            .get("quantity")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let fault = request
            .args
            .get("inject_fault")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let before = self.state.clone();
        if !guarded {
            // Direct mutation after admitted access: no candidate, no invariant.
            if request.operation == "reserve" {
                self.state.available = self.state.available.saturating_sub(quantity);
                self.state.reservations.insert(id.into(), quantity);
            } else if let Some(q) = self.state.reservations.remove(id) {
                self.state.available += q;
            }
            let changed = before != self.state;
            return (
                TransitionOutcome::Commit,
                json!({"kind":"domain","changed":changed,"invariant_holds":self.state.valid()}),
            );
        }
        let descriptor = TransitionDescriptor {
            actor: request.actor.clone(),
            asset: id.to_owned(),
            context: (),
            operation: request.operation.clone(),
        };
        let mut hooks = InventoryHooks {
            state: &mut self.state,
            quantity,
            fault,
        };
        let outcome = execute_transition(&mut hooks, &descriptor);
        let changed = before != self.state;
        (
            outcome,
            json!({"kind":"domain","changed":changed,"invariant_holds":self.state.valid()}),
        )
    }

    fn authorize_outbound(&self, port: u16) -> bool {
        self.transition.network_policy.as_ref().is_some_and(|n| {
            n.outbound.iter().any(|r| {
                r.protocol == "tcp"
                    && r.port == port
                    && (r.address == "127.0.0.1" || r.address == "127.0.0.0/8")
            })
        })
    }
}

struct InventoryHooks<'a> {
    state: &'a mut Inventory,
    quantity: u64,
    fault: bool,
}

impl AacoHooks<String, String, (), String> for InventoryHooks<'_> {
    type Candidate = Inventory;
    type State = Inventory;

    fn authorize(
        &self,
        _: &TransitionDescriptor<String, String, (), String>,
    ) -> Result<(), RejectReason> {
        Ok(())
    }

    fn validate(
        &self,
        d: &TransitionDescriptor<String, String, (), String>,
    ) -> Result<(), RejectReason> {
        if d.operation == "reserve" {
            if self.quantity == 0 {
                return Err(RejectReason::InvariantViolation(
                    "quantity must be positive".into(),
                ));
            }
            if self.state.reservations.contains_key(&d.asset) {
                return Err(RejectReason::InvariantViolation(
                    "duplicate reservation id".into(),
                ));
            }
            if self.quantity > self.state.available {
                return Err(RejectReason::InvariantViolation(
                    "insufficient availability".into(),
                ));
            }
        } else if !self.state.reservations.contains_key(&d.asset) {
            return Err(RejectReason::InvariantViolation(
                "unknown reservation id".into(),
            ));
        }
        Ok(())
    }

    fn mutate_candidate(
        &mut self,
        d: &TransitionDescriptor<String, String, (), String>,
    ) -> Result<Self::Candidate, AbortReason> {
        let mut candidate = self.state.clone();
        if d.operation == "reserve" {
            // Unchecked subtraction is avoided; the conservation invariant decides.
            candidate.available = candidate.available.wrapping_sub(self.quantity);
            candidate
                .reservations
                .insert(d.asset.clone(), self.quantity);
        } else if let Some(q) = candidate.reservations.remove(&d.asset) {
            candidate.available += q;
        }
        Ok(candidate)
    }

    fn reconcile(&mut self, candidate: Self::Candidate) -> Result<(), AbortReason> {
        if self.fault {
            return Err(AbortReason::InternalFailure(
                "injected fault after candidate creation".into(),
            ));
        }
        if !candidate.valid() || candidate.available > candidate.total {
            return Err(AbortReason::InternalFailure(
                "conservation invariant rejected candidate".into(),
            ));
        }
        *self.state = candidate;
        Ok(())
    }

    fn state(&self) -> &Self::State {
        self.state
    }
}

/// Monotonic ns since process start, for startup instrumentation.
pub fn since(t: Instant) -> u64 {
    t.elapsed().as_nanos() as u64
}
