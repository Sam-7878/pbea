//! PBEA v1 policy loader, inheritance resolver, and sandbox plan synthesizer.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Context;
use poa_protocol::{
    EffectivePolicy, PolicyRepository, ProtocolSpec, UnveilPath, canonicalize, canonicalize_value,
    load_and_validate, load_schema, policy_digest,
};
use poa_sandbox::mapper::{pledge_string, unveil_plan};
use poa_sandbox::{LinuxBackend, LinuxPlan, ProcessConstraintBackend, linux_plan};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Resolved worker policy paired with its canonical SHA-256 digest and OS sandbox plans.
#[derive(Debug, Clone, Serialize)]
pub struct LoadedWorkerPolicy {
    pub protocol_id: String,
    pub expansion_audit: Vec<String>,
    pub policy_digest: String,
    pub runtime_plan_id: String,
    #[serde(skip_serializing)]
    pub canonical_json: String,
    #[serde(skip_serializing)]
    pub policy: EffectivePolicy,
    pub linux_plan: LinuxPlan,
    pub openbsd_pledge: String,
    pub openbsd_unveil: Vec<UnveilPath>,
}

pub const PROTOCOL_FILES: &[&str] = &[
    "hete.open_banking.base.json",
    "hete.open_banking.query_worker.json",
    "hete.open_banking.transfer_executor.json",
    "hete.open_banking.kftc_gateway_relay.json",
];

/// Derives a deterministic SHA-256 runtime plan ID over the concrete Linux
/// Landlock/seccomp plan, OpenBSD `pledge`/`unveil` plan, and lock setting.
///
/// Operations, actors, failure policy, and rate limits do not affect this ID,
/// allowing `BindingMode::PlanBound` (`P-plan`) to accept safe policy updates
/// whose OS confinement plan is unchanged.
pub fn derive_runtime_plan_id(policy: &EffectivePolicy) -> anyhow::Result<String> {
    let plan = linux_plan(&policy.process_constraints, policy.network_policy.as_ref())?;
    let openbsd_pledge = pledge_string(&policy.process_constraints)?;
    let openbsd_unveil = unveil_plan(&policy.process_constraints)?;
    let bytes = canonicalize_value(&(
        &plan,
        &openbsd_pledge,
        &openbsd_unveil,
        policy.process_constraints.lock_after_initialization,
    ))?;
    Ok(format!("sha256:{}", hex::encode(Sha256::digest(bytes))))
}

/// Loads, schema-validates, resolves inheritance, and validates Linux/OpenBSD sandbox
/// plans for all Open Banking PBEA policies in the specified `protocol_dir`.
pub fn load_policies_from_dir(
    repo_root: &Path,
    protocol_dir: &Path,
) -> anyhow::Result<BTreeMap<String, LoadedWorkerPolicy>> {
    let schema_path = repo_root.join("protocol/schema/poa-protocol-v1.schema.json");
    let schema = load_schema(&schema_path)
        .with_context(|| format!("failed to load protocol schema {}", schema_path.display()))?;

    let mut specs: Vec<ProtocolSpec> = Vec::with_capacity(PROTOCOL_FILES.len());
    for file in PROTOCOL_FILES {
        let path = protocol_dir.join(file);
        let spec = load_and_validate(&path, &schema)
            .with_context(|| format!("failed to validate {}", path.display()))?;
        specs.push(spec);
    }

    let protocol_ids: Vec<String> = specs.iter().map(|s| s.protocol_id.clone()).collect();
    let repository = PolicyRepository::new(specs);
    let linux_backend = LinuxBackend;
    let mut resolved_map = BTreeMap::new();

    for id in protocol_ids {
        let resolved = repository
            .resolve(&id)
            .with_context(|| format!("failed to resolve policy inheritance for {id}"))?;
        linux_backend
            .validate_policy(&resolved.policy)
            .with_context(|| format!("LinuxBackend rejected policy {id}"))?;

        let canonical_bytes = canonicalize(&resolved.policy)?;
        let canonical_json =
            String::from_utf8(canonical_bytes).context("canonical JSON is not valid UTF-8")?;
        let digest = policy_digest(&resolved.policy)?;
        let plan = linux_plan(
            &resolved.policy.process_constraints,
            resolved.policy.network_policy.as_ref(),
        )?;
        let openbsd_pledge = pledge_string(&resolved.policy.process_constraints)?;
        let openbsd_unveil = unveil_plan(&resolved.policy.process_constraints)?;
        let runtime_plan_id = derive_runtime_plan_id(&resolved.policy)?;

        resolved_map.insert(
            id.clone(),
            LoadedWorkerPolicy {
                protocol_id: id,
                expansion_audit: resolved.expansion_audit,
                policy_digest: digest,
                runtime_plan_id,
                canonical_json,
                policy: resolved.policy,
                linux_plan: plan,
                openbsd_pledge,
                openbsd_unveil,
            },
        );
    }

    Ok(resolved_map)
}

/// Loads and resolves a single `protocol_id` from a plane directory.
pub fn load_worker_policy_from_dir(
    repo_root: &Path,
    protocol_dir: &Path,
    protocol_id: &str,
) -> anyhow::Result<LoadedWorkerPolicy> {
    let mut all = load_policies_from_dir(repo_root, protocol_dir)?;
    all.remove(protocol_id).with_context(|| {
        format!(
            "protocol_id `{protocol_id}` not found in {}",
            protocol_dir.display()
        )
    })
}

/// Loads and resolves a single `protocol_id` from in-memory JSON strings (used by
/// Null-Lock workers that cannot access the filesystem after confinement).
pub fn load_worker_policy_from_json_strs(
    schema_json: &str,
    spec_jsons: &[&str],
    protocol_id: &str,
) -> anyhow::Result<LoadedWorkerPolicy> {
    let schema_val: serde_json::Value = poa_protocol::strict_json::parse(schema_json.as_bytes())
        .context("failed to parse protocol schema JSON")?;
    let mut specs: Vec<ProtocolSpec> = Vec::with_capacity(spec_jsons.len());
    for raw in spec_jsons {
        let val: serde_json::Value = poa_protocol::strict_json::parse(raw.as_bytes())
            .context("failed to parse inline protocol spec JSON")?;
        let spec = poa_protocol::validate_value(&val, &schema_val)
            .context("failed to validate inline protocol spec")?;
        specs.push(spec);
    }

    let repository = PolicyRepository::new(specs);
    let resolved = repository.resolve(protocol_id).with_context(|| {
        format!("failed to resolve inline policy inheritance for {protocol_id}")
    })?;
    LinuxBackend
        .validate_policy(&resolved.policy)
        .with_context(|| format!("LinuxBackend rejected inline policy {protocol_id}"))?;

    let canonical_bytes = canonicalize(&resolved.policy)?;
    let canonical_json =
        String::from_utf8(canonical_bytes).context("canonical JSON is not valid UTF-8")?;
    let digest = policy_digest(&resolved.policy)?;
    let plan = linux_plan(
        &resolved.policy.process_constraints,
        resolved.policy.network_policy.as_ref(),
    )?;
    let openbsd_pledge = pledge_string(&resolved.policy.process_constraints)?;
    let openbsd_unveil = unveil_plan(&resolved.policy.process_constraints)?;
    let runtime_plan_id = derive_runtime_plan_id(&resolved.policy)?;

    Ok(LoadedWorkerPolicy {
        protocol_id: protocol_id.to_owned(),
        expansion_audit: resolved.expansion_audit,
        policy_digest: digest,
        runtime_plan_id,
        canonical_json,
        policy: resolved.policy,
        linux_plan: plan,
        openbsd_pledge,
        openbsd_unveil,
    })
}

/// Loads all Open Banking PBEA protocol specifications under
/// `projects/open_banking/resources/protocol/`.
pub fn load_open_banking_policies(
    repo_root: &Path,
) -> anyhow::Result<BTreeMap<String, LoadedWorkerPolicy>> {
    let protocol_dir = repo_root.join("projects/open_banking/resources/protocol");
    load_policies_from_dir(repo_root, &protocol_dir)
}
