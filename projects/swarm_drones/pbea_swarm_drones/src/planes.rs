//! 3-plane independent policy management (`transition`, `runtime`, `evidence`),
//! 4-way identity binding (`Bound` / `PlanBound` / `Unbound`), and operator Hot Reload.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use poa_protocol::EffectivePolicy;
use serde::{Deserialize, Serialize};

use crate::policy::{LoadedWorkerPolicy, load_single_policy_from_dir};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingMode {
    /// B3: Request digest (`h_q == h_{P_I}`) only; no cross-plane binding.
    Unbound,
    /// P / P-heal / P-heal-nb: `h_q == h_{P_I} == h_{P_R} == h_e`.
    Bound,
    /// P-plan: `h_q == h_{P_I} == h_e && derived_plan_id(P_I) == installed_plan_id(P_R)`.
    PlanBound,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundIdentities {
    pub request_digest: String,
    pub transition_digest: String,
    pub runtime_digest: String,
    pub evidence_digest: String,
    pub derived_plan_id: String,
    pub installed_plan_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaneName {
    Request,
    Transition,
    Runtime,
    Evidence,
}

impl PlaneName {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Transition => "transition",
            Self::Runtime => "runtime",
            Self::Evidence => "evidence",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindingVerdict {
    Matched(BoundIdentities),
    /// `h_q != h_{P_I}` while internal worker planes agree (`P-heal-nb` does not strike requester).
    DigestMismatch {
        identities: BoundIdentities,
        worker_transition_digest: String,
    },
    /// Internal plane skew (`h_{P_I} != h_{P_R}`, `plan_id` skew, or `h_{P_I} != h_e`).
    PlaneMismatch {
        identities: BoundIdentities,
        disagreeing_planes: Vec<PlaneName>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastBindingStatus {
    Matched,
    DigestMismatch,
    PlaneMismatch,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceEntry {
    pub policy_id: String,
    pub policy_epoch: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum EvidenceFileWire {
    Multi {
        #[allow(dead_code)]
        schema_version: Option<String>,
        protocols: BTreeMap<String, EvidenceEntry>,
    },
    Single {
        protocol_id: Option<String>,
        policy_id: String,
        policy_epoch: String,
    },
}

fn load_evidence_entry(dir: &Path, protocol_id: &str) -> Result<EvidenceEntry, String> {
    let path = dir.join("active_identity.json");
    let bytes = std::fs::read(&path)
        .map_err(|e| format!("failed to read evidence identity {}: {e}", path.display()))?;
    let wire: EvidenceFileWire = serde_json::from_slice(&bytes)
        .map_err(|e| format!("failed to parse {}: {e}", path.display()))?;
    match wire {
        EvidenceFileWire::Multi { protocols, .. } => protocols
            .get(protocol_id)
            .cloned()
            .ok_or_else(|| format!("protocol_id '{protocol_id}' missing in {}", path.display())),
        EvidenceFileWire::Single {
            protocol_id: id_opt,
            policy_id,
            policy_epoch,
        } => {
            if let Some(id) = id_opt
                && id != protocol_id
            {
                return Err(format!(
                    "evidence identity protocol_id mismatch: expected {protocol_id}, got {id}"
                ));
            }
            Ok(EvidenceEntry {
                policy_id,
                policy_epoch,
            })
        }
    }
}

#[derive(Debug, Clone)]
pub struct SwarmPlaneSet {
    pub mode: BindingMode,
    pub protocol_id: String,
    pub schema_path: PathBuf,
    pub transition_policy: EffectivePolicy,
    pub transition_digest: String,
    pub derived_plan_id: String,
    /// Fixed for the worker lifetime (kernel sandboxing cannot be re-installed post-startup).
    pub runtime_digest: String,
    /// Fixed for the worker lifetime.
    pub installed_plan_id: String,
    pub evidence_digest: String,
    pub evidence_epoch: String,
}

impl SwarmPlaneSet {
    /// Builds an aligned 3-plane set from a single `LoadedWorkerPolicy` (Phase 1 compatibility).
    pub fn from_aligned(
        loaded: &LoadedWorkerPolicy,
        schema_path: PathBuf,
        mode: BindingMode,
    ) -> Self {
        Self {
            mode,
            protocol_id: loaded.protocol_id.clone(),
            schema_path,
            transition_policy: loaded.policy.clone(),
            transition_digest: loaded.policy_digest.clone(),
            derived_plan_id: loaded.plan_id.clone(),
            runtime_digest: loaded.policy_digest.clone(),
            installed_plan_id: loaded.plan_id.clone(),
            evidence_digest: loaded.policy_digest.clone(),
            evidence_epoch: loaded.policy.version.clone(),
        }
    }

    /// Loads `transition/`, `runtime/`, and `evidence/active_identity.json` independently.
    pub fn load_three_planes(
        schema_path: &Path,
        protocol_root: &Path,
        protocol_id: &str,
        mode: BindingMode,
    ) -> anyhow::Result<Self> {
        let transition = load_single_policy_from_dir(
            schema_path,
            &protocol_root.join("transition"),
            protocol_id,
        )?;
        let runtime =
            load_single_policy_from_dir(schema_path, &protocol_root.join("runtime"), protocol_id)?;
        let evidence = load_evidence_entry(&protocol_root.join("evidence"), protocol_id)
            .map_err(|e| anyhow::anyhow!(e))?;

        Ok(Self {
            mode,
            protocol_id: protocol_id.to_owned(),
            schema_path: schema_path.to_path_buf(),
            transition_policy: transition.policy,
            transition_digest: transition.policy_digest,
            derived_plan_id: transition.plan_id,
            runtime_digest: runtime.policy_digest,
            installed_plan_id: runtime.plan_id,
            evidence_digest: evidence.policy_id,
            evidence_epoch: evidence.policy_epoch,
        })
    }

    /// Zero-allocation fast binding check suitable for nanosecond-scale hot-path benchmarks.
    #[inline]
    pub fn check_binding_fast(&self, request_digest: &str) -> FastBindingStatus {
        match self.mode {
            BindingMode::Unbound => {
                if request_digest == self.transition_digest {
                    FastBindingStatus::Matched
                } else {
                    FastBindingStatus::DigestMismatch
                }
            }
            BindingMode::Bound => {
                if self.transition_digest != self.runtime_digest
                    || self.transition_digest != self.evidence_digest
                {
                    FastBindingStatus::PlaneMismatch
                } else if request_digest != self.transition_digest {
                    FastBindingStatus::DigestMismatch
                } else {
                    FastBindingStatus::Matched
                }
            }
            BindingMode::PlanBound => {
                if self.derived_plan_id != self.installed_plan_id
                    || self.transition_digest != self.evidence_digest
                {
                    FastBindingStatus::PlaneMismatch
                } else if request_digest != self.transition_digest {
                    FastBindingStatus::DigestMismatch
                } else {
                    FastBindingStatus::Matched
                }
            }
        }
    }

    pub fn snapshot_identities(&self, request_digest: &str) -> BoundIdentities {
        BoundIdentities {
            request_digest: request_digest.to_owned(),
            transition_digest: self.transition_digest.clone(),
            runtime_digest: self.runtime_digest.clone(),
            evidence_digest: self.evidence_digest.clone(),
            derived_plan_id: self.derived_plan_id.clone(),
            installed_plan_id: self.installed_plan_id.clone(),
        }
    }

    /// Evaluates the 4-way binding predicate (`Bound(q)`) according to `self.mode`.
    pub fn evaluate_binding(&self, request_digest: &str) -> BindingVerdict {
        let identities = self.snapshot_identities(request_digest);
        match self.mode {
            BindingMode::Unbound => {
                if request_digest == self.transition_digest {
                    BindingVerdict::Matched(identities)
                } else {
                    BindingVerdict::DigestMismatch {
                        identities,
                        worker_transition_digest: self.transition_digest.clone(),
                    }
                }
            }
            BindingMode::Bound => {
                let runtime_ok = self.transition_digest == self.runtime_digest;
                let evidence_ok = self.transition_digest == self.evidence_digest;
                if !runtime_ok || !evidence_ok {
                    let mut disagreeing_planes = Vec::with_capacity(3);
                    if !runtime_ok {
                        disagreeing_planes.push(PlaneName::Runtime);
                    }
                    if !evidence_ok {
                        disagreeing_planes.push(PlaneName::Evidence);
                    }
                    if request_digest != self.transition_digest {
                        disagreeing_planes.push(PlaneName::Request);
                    }
                    return BindingVerdict::PlaneMismatch {
                        identities,
                        disagreeing_planes,
                    };
                }
                if request_digest != self.transition_digest {
                    BindingVerdict::DigestMismatch {
                        identities,
                        worker_transition_digest: self.transition_digest.clone(),
                    }
                } else {
                    BindingVerdict::Matched(identities)
                }
            }
            BindingMode::PlanBound => {
                let runtime_ok = self.derived_plan_id == self.installed_plan_id;
                let evidence_ok = self.transition_digest == self.evidence_digest;
                if !runtime_ok || !evidence_ok {
                    let mut disagreeing_planes = Vec::with_capacity(3);
                    if !runtime_ok {
                        disagreeing_planes.push(PlaneName::Runtime);
                    }
                    if !evidence_ok {
                        disagreeing_planes.push(PlaneName::Evidence);
                    }
                    if request_digest != self.transition_digest {
                        disagreeing_planes.push(PlaneName::Request);
                    }
                    return BindingVerdict::PlaneMismatch {
                        identities,
                        disagreeing_planes,
                    };
                }
                if request_digest != self.transition_digest {
                    BindingVerdict::DigestMismatch {
                        identities,
                        worker_transition_digest: self.transition_digest.clone(),
                    }
                } else {
                    BindingVerdict::Matched(identities)
                }
            }
        }
    }

    /// Operator Hot Reload for the transition plane (`P_I`).
    pub fn reload_transition(&mut self, dir: &Path, protocol_id: &str) -> Result<(), String> {
        if protocol_id != self.protocol_id {
            return Err(format!(
                "cannot switch protocol_id from {} to {protocol_id} on reload",
                self.protocol_id
            ));
        }
        let loaded = load_single_policy_from_dir(&self.schema_path, dir, protocol_id)
            .map_err(|e| e.to_string())?;
        if loaded.policy.data_constraints.input_schema
            != self.transition_policy.data_constraints.input_schema
        {
            return Err("request input_schema cannot change on hot reload".to_owned());
        }
        self.transition_policy = loaded.policy;
        self.transition_digest = loaded.policy_digest;
        self.derived_plan_id = loaded.plan_id;
        Ok(())
    }

    /// Operator Hot Reload for the evidence plane (`h_e`).
    pub fn reload_evidence(&mut self, dir: &Path, protocol_id: &str) -> Result<(), String> {
        if protocol_id != self.protocol_id {
            return Err(format!(
                "cannot switch protocol_id from {} to {protocol_id} on reload",
                self.protocol_id
            ));
        }
        let entry = load_evidence_entry(dir, protocol_id)?;
        self.evidence_digest = entry.policy_id;
        self.evidence_epoch = entry.policy_epoch;
        Ok(())
    }

    /// Runtime plane (`P_R`) cannot be reloaded without starting a new confined worker.
    pub fn reload_runtime(&mut self, _dir: &Path, _protocol_id: &str) -> Result<(), String> {
        Err("runtime plan is fixed for the worker lifetime; start a new worker".to_owned())
    }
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

    fn make_temp_protocol_tree() -> PathBuf {
        let root = repo_root();
        let src_root = root.join("projects/swarm_drones/resources/protocol");
        let tmp = std::env::temp_dir().join(format!("pbea_planes_test_{}", uuid::Uuid::new_v4()));
        for sub in ["transition", "runtime", "evidence"] {
            std::fs::create_dir_all(tmp.join(sub)).unwrap();
        }
        for entry in std::fs::read_dir(src_root.join("transition")).unwrap() {
            let p = entry.unwrap().path();
            if p.is_file() {
                let name = p.file_name().unwrap();
                std::fs::copy(&p, tmp.join("transition").join(name)).unwrap();
                std::fs::copy(&p, tmp.join("runtime").join(name)).unwrap();
            }
        }
        std::fs::copy(
            src_root.join("evidence/active_identity.json"),
            tmp.join("evidence/active_identity.json"),
        )
        .unwrap();
        tmp
    }

    #[test]
    fn three_plane_binding_detects_drift_and_supports_d3a_pplan() {
        let root = repo_root();
        let schema_path = root.join("protocol/schema/poa-protocol-v1.schema.json");
        let tmp = make_temp_protocol_tree();
        let mut planes = SwarmPlaneSet::load_three_planes(
            &schema_path,
            &tmp,
            "hete.swarm_drones.tactical_executor",
            BindingMode::Bound,
        )
        .unwrap();

        let v1_digest = planes.transition_digest.clone();
        assert!(matches!(
            planes.evaluate_binding(&v1_digest),
            BindingVerdict::Matched(_)
        ));
        assert!(
            planes
                .reload_runtime(&tmp.join("runtime"), "hete.swarm_drones.tactical_executor")
                .is_err()
        );

        // D3a: Mutate only transition allowed_actors (kernel constraints untouched).
        let exec_path = tmp.join("transition/hete.swarm_drones.tactical_executor.json");
        let mut val: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&exec_path).unwrap()).unwrap();
        val["operations"][0]["allowed_actors"] = serde_json::json!(["gcs-commander"]);
        std::fs::write(&exec_path, serde_json::to_vec_pretty(&val).unwrap()).unwrap();

        planes
            .reload_transition(
                &tmp.join("transition"),
                "hete.swarm_drones.tactical_executor",
            )
            .unwrap();
        let v2_digest = planes.transition_digest.clone();
        assert_ne!(v1_digest, v2_digest);

        // Update evidence to v2 while runtime stays on v1.
        let ev_path = tmp.join("evidence/active_identity.json");
        let mut ev_val: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&ev_path).unwrap()).unwrap();
        ev_val["protocols"]["hete.swarm_drones.tactical_executor"]["policy_id"] =
            serde_json::json!(v2_digest);
        std::fs::write(&ev_path, serde_json::to_vec_pretty(&ev_val).unwrap()).unwrap();
        planes
            .reload_evidence(&tmp.join("evidence"), "hete.swarm_drones.tactical_executor")
            .unwrap();

        // Bound(P) rejects because transition != runtime.
        assert!(matches!(
            planes.evaluate_binding(&v2_digest),
            BindingVerdict::PlaneMismatch { ref disagreeing_planes, .. }
                if disagreeing_planes == &[PlaneName::Runtime]
        ));

        // Unbound(B3) permits execution despite runtime drift!
        planes.mode = BindingMode::Unbound;
        assert!(matches!(
            planes.evaluate_binding(&v2_digest),
            BindingVerdict::Matched(_)
        ));

        // PlanBound(P-plan) permits D3a because derived_plan_id == installed_plan_id.
        planes.mode = BindingMode::PlanBound;
        assert!(matches!(
            planes.evaluate_binding(&v2_digest),
            BindingVerdict::Matched(_)
        ));

        // D3b: Remove a filesystem path from transition -> derived_plan_id changes -> PlanBound rejects!
        val["process_constraints"]["unveil_paths"] =
            serde_json::json!([{ "path": "/var/hete/drone_ledger", "permissions": "rwc" }]);
        std::fs::write(&exec_path, serde_json::to_vec_pretty(&val).unwrap()).unwrap();
        planes
            .reload_transition(
                &tmp.join("transition"),
                "hete.swarm_drones.tactical_executor",
            )
            .unwrap();
        let v3_digest = planes.transition_digest.clone();
        ev_val["protocols"]["hete.swarm_drones.tactical_executor"]["policy_id"] =
            serde_json::json!(v3_digest);
        std::fs::write(&ev_path, serde_json::to_vec_pretty(&ev_val).unwrap()).unwrap();
        planes
            .reload_evidence(&tmp.join("evidence"), "hete.swarm_drones.tactical_executor")
            .unwrap();
        assert!(matches!(
            planes.evaluate_binding(&v3_digest),
            BindingVerdict::PlaneMismatch { ref disagreeing_planes, .. }
                if disagreeing_planes == &[PlaneName::Runtime]
        ));

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
