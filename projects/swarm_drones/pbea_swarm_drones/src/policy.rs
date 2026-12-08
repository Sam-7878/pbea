//! PBEA v1 policy loader, inheritance resolver, and deterministic sandbox plan ID derivation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::Context;
use poa_protocol::{
    EffectivePolicy, OsBackend, PolicyRepository, ProtocolSpec, UnveilPath, canonicalize,
    canonicalize_value, load_and_validate, load_schema, policy_digest,
};
use poa_sandbox::mapper::{pledge_string, unveil_plan};
use poa_sandbox::{LinuxBackend, LinuxPlan, ProcessConstraintBackend, linux_plan};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize)]
pub struct LoadedWorkerPolicy {
    pub protocol_id: String,
    pub expansion_audit: Vec<String>,
    pub policy_digest: String,
    pub plan_id: String,
    #[serde(skip_serializing)]
    pub canonical_json: String,
    #[serde(skip_serializing)]
    pub policy: EffectivePolicy,
    pub linux_plan: LinuxPlan,
    pub openbsd_pledge: String,
    pub openbsd_unveil: Vec<UnveilPath>,
}

/// Derives the deterministic SHA-256 kernel plan ID (`plan_id`) from an effective policy.
///
/// Only `process_constraints` and `network_policy` contribute to `plan_id`, so pure
/// transition-plane changes (D3a: operations, risk_evidence, version) preserve `plan_id`.
pub fn derive_plan_id(policy: &EffectivePolicy) -> anyhow::Result<String> {
    match policy.process_constraints.os_backend {
        OsBackend::Linux => {
            let plan = linux_plan(&policy.process_constraints, policy.network_policy.as_ref())?;
            let bytes = canonicalize_value(&serde_json::to_value(&plan)?)?;
            Ok(format!("sha256:{}", hex::encode(Sha256::digest(bytes))))
        }
        OsBackend::Openbsd | OsBackend::Noop => {
            let pledge = pledge_string(&policy.process_constraints)?;
            let unveil = unveil_plan(&policy.process_constraints)?;
            let bytes = canonicalize_value(&(
                &pledge,
                &unveil,
                &policy.network_policy,
                policy.process_constraints.lock_after_initialization,
            ))?;
            Ok(format!("sha256:{}", hex::encode(Sha256::digest(bytes))))
        }
    }
}

/// Loads, validates, and resolves all protocol JSON specs in `protocol_dir` against `schema_path`.
pub fn load_policies_from_dir(
    schema_path: &Path,
    protocol_dir: &Path,
) -> anyhow::Result<BTreeMap<String, LoadedWorkerPolicy>> {
    let schema = load_schema(schema_path)
        .with_context(|| format!("failed to load protocol schema {}", schema_path.display()))?;

    let mut json_files: Vec<PathBuf> = Vec::new();
    for entry in std::fs::read_dir(protocol_dir)
        .with_context(|| format!("failed to read protocol dir {}", protocol_dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("json") {
            json_files.push(path);
        }
    }
    json_files.sort();
    anyhow::ensure!(
        !json_files.is_empty(),
        "no protocol JSON files found in {}",
        protocol_dir.display()
    );

    let mut specs: Vec<ProtocolSpec> = Vec::with_capacity(json_files.len());
    for path in json_files {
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
        if matches!(
            resolved.policy.process_constraints.os_backend,
            OsBackend::Linux
        ) {
            linux_backend
                .validate_policy(&resolved.policy)
                .with_context(|| format!("LinuxBackend rejected policy {id}"))?;
        }

        let canonical_bytes = canonicalize(&resolved.policy)?;
        let canonical_json =
            String::from_utf8(canonical_bytes).context("canonical JSON is not valid UTF-8")?;
        let digest = policy_digest(&resolved.policy)?;
        let plan_id = derive_plan_id(&resolved.policy)?;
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
                plan_id,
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

/// Loads and resolves a single `protocol_id` from `protocol_dir` (including its parent chain).
pub fn load_single_policy_from_dir(
    schema_path: &Path,
    protocol_dir: &Path,
    protocol_id: &str,
) -> anyhow::Result<LoadedWorkerPolicy> {
    let mut all = load_policies_from_dir(schema_path, protocol_dir)?;
    all.remove(protocol_id).with_context(|| {
        format!(
            "protocol_id '{protocol_id}' not found in {}",
            protocol_dir.display()
        )
    })
}

/// Loads, schema-validates, resolves inheritance, and validates Linux/OpenBSD sandbox
/// plans for all Swarm Drones PBEA protocol specifications under `projects/swarm_drones/resources/protocol/`.
pub fn load_swarm_drones_policies(
    repo_root: &Path,
) -> anyhow::Result<BTreeMap<String, LoadedWorkerPolicy>> {
    let schema_path = repo_root.join("protocol/schema/poa-protocol-v1.schema.json");
    let protocol_dir = repo_root.join("projects/swarm_drones/resources/protocol");
    load_policies_from_dir(&schema_path, &protocol_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .map(Path::to_path_buf)
            .expect("repo root")
    }

    #[test]
    fn plan_id_is_deterministic_and_invariant_under_d3a_transition_only_change() {
        let root = repo_root();
        let policies_a = load_swarm_drones_policies(&root).unwrap();
        let policies_b = load_swarm_drones_policies(&root).unwrap();

        let spatial_a = &policies_a["hete.swarm_drones.spatial_verifier"];
        let spatial_b = &policies_b["hete.swarm_drones.spatial_verifier"];
        assert_eq!(spatial_a.plan_id, spatial_b.plan_id);
        assert_eq!(spatial_a.policy_digest, spatial_b.policy_digest);

        // D3a: mutate allowed_actors only (process_constraints and network_policy unchanged).
        let mut d3a = spatial_a.policy.clone();
        d3a.operations[2].allowed_actors = vec!["tactical-gateway".into()];
        let d3a_digest = policy_digest(&d3a).unwrap();
        let d3a_plan_id = derive_plan_id(&d3a).unwrap();
        assert_ne!(d3a_digest, spatial_a.policy_digest);
        assert_eq!(d3a_plan_id, spatial_a.plan_id);

        // D3b: mutate process_constraints (remove inet) -> plan_id MUST change.
        let mut d3b = spatial_a.policy.clone();
        d3b.process_constraints.pledge_promises = vec!["stdio".into()];
        let d3b_plan_id = derive_plan_id(&d3b).unwrap();
        assert_ne!(d3b_plan_id, spatial_a.plan_id);
    }
}
