//! PBEA v1 policy loader, inheritance resolver, and sandbox plan synthesizer.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Context;
use poa_protocol::{
    EffectivePolicy, PolicyRepository, ProtocolSpec, UnveilPath, canonicalize, load_and_validate,
    load_schema, policy_digest,
};
use poa_sandbox::mapper::{pledge_string, unveil_plan};
use poa_sandbox::{LinuxBackend, LinuxPlan, ProcessConstraintBackend, linux_plan};
use serde::Serialize;

/// Resolved worker policy paired with its canonical SHA-256 digest and OS sandbox plans.
#[derive(Debug, Clone, Serialize)]
pub struct LoadedWorkerPolicy {
    pub protocol_id: String,
    pub expansion_audit: Vec<String>,
    pub policy_digest: String,
    #[serde(skip_serializing)]
    pub canonical_json: String,
    #[serde(skip_serializing)]
    pub policy: EffectivePolicy,
    pub linux_plan: LinuxPlan,
    pub openbsd_pledge: String,
    pub openbsd_unveil: Vec<UnveilPath>,
}

const PROTOCOL_FILES: &[&str] = &[
    "hete.open_banking.base.json",
    "hete.open_banking.query_worker.json",
    "hete.open_banking.transfer_executor.json",
    "hete.open_banking.kftc_gateway_relay.json",
];

/// Loads, schema-validates, resolves inheritance, and validates Linux/OpenBSD sandbox
/// plans for all Open Banking PBEA protocol specifications under `projects/open_banking/resources/protocol/`.
pub fn load_open_banking_policies(
    repo_root: &Path,
) -> anyhow::Result<BTreeMap<String, LoadedWorkerPolicy>> {
    let schema_path = repo_root.join("protocol/schema/poa-protocol-v1.schema.json");
    let schema = load_schema(&schema_path)
        .with_context(|| format!("failed to load protocol schema {}", schema_path.display()))?;

    let protocol_dir = repo_root.join("projects/open_banking/resources/protocol");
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

        resolved_map.insert(
            id.clone(),
            LoadedWorkerPolicy {
                protocol_id: id,
                expansion_audit: resolved.expansion_audit,
                policy_digest: digest,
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
