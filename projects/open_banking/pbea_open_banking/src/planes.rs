//! 3-Plane policy state, hot reload rules, and PBEA Task 208 bound-composition verification.

use std::path::{Path, PathBuf};

use poa_protocol::EffectivePolicy;
use serde::{Deserialize, Serialize};

use crate::policy::{LoadedWorkerPolicy, derive_runtime_plan_id, load_worker_policy_from_dir};

/// Policy-binding enforcement granularity across transition, runtime, and evidence planes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BindingMode {
    /// B3: Only `h_q == h_PI` is verified (no cross-plane identity binding).
    Unbound,
    /// P: `h_q == h_PI == h_PR == h_e`.
    WholePolicy,
    /// P-plan: `h_q == h_PI == h_e && plan_id(P_I) == plan_id(P_R)`.
    PlanBound,
}

/// Blame attribution policy for request vs. transition digest mismatch (`h_q != h_PI`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BlameMode {
    /// P / P-heal: request digest mismatch increments the requester's violation counter.
    LegacyDigestCounted,
    /// P-heal-nb: neither digest mismatch nor plane mismatch is counted against the requester.
    NoBlame,
}

/// Captured identity snapshot across request, transition, runtime, and evidence planes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundIdentities {
    pub request_digest: String,
    pub transition_digest: String,
    pub runtime_digest: String,
    pub evidence_digest: String,
    pub transition_plan_id: String,
    pub runtime_plan_id: String,
}

/// Binding check failure classified strictly into request-vs-transition vs. deployment-plane drift.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BindingError {
    DigestMismatch {
        request_digest: String,
        worker_transition_digest: String,
    },
    PlaneMismatch {
        disagreeing_planes: Vec<String>,
        identities: BoundIdentities,
    },
}

/// Independently loaded 3-plane policy state for an Open Banking worker.
#[derive(Debug, Clone)]
pub struct PlaneState {
    pub repo_root: PathBuf,
    pub protocol_id: String,
    pub transition_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub evidence_dir: PathBuf,
    pub transition_policy: EffectivePolicy,
    pub transition_digest: String,
    pub transition_plan_id: String,
    pub runtime_policy: EffectivePolicy,
    /// Fixed at worker startup; cannot be altered by Hot Reload.
    pub runtime_digest: String,
    /// Fixed at worker startup; cannot be altered by Hot Reload.
    pub runtime_plan_id: String,
    pub evidence_digest: String,
}

impl PlaneState {
    /// Loads `transition/`, `runtime/`, and `evidence/` independently from `protocol_root`.
    pub fn load(repo_root: &Path, protocol_root: &Path, protocol_id: &str) -> anyhow::Result<Self> {
        let transition_dir = protocol_root.join("transition");
        let runtime_dir = protocol_root.join("runtime");
        let evidence_dir = protocol_root.join("evidence");

        let transition = load_worker_policy_from_dir(repo_root, &transition_dir, protocol_id)?;
        let runtime = load_worker_policy_from_dir(repo_root, &runtime_dir, protocol_id)?;
        let evidence = load_worker_policy_from_dir(repo_root, &evidence_dir, protocol_id)?;

        Ok(Self {
            repo_root: repo_root.to_path_buf(),
            protocol_id: protocol_id.to_owned(),
            transition_dir,
            runtime_dir,
            evidence_dir,
            transition_policy: transition.policy,
            transition_digest: transition.policy_digest,
            transition_plan_id: transition.runtime_plan_id,
            runtime_policy: runtime.policy,
            runtime_digest: runtime.policy_digest,
            runtime_plan_id: runtime.runtime_plan_id,
            evidence_digest: evidence.policy_digest,
        })
    }

    /// Creates an aligned 3-plane state from a single Phase 1 `LoadedWorkerPolicy`.
    pub fn from_loaded(repo_root: &Path, loaded: &LoadedWorkerPolicy) -> Self {
        let base_dir = repo_root.join("projects/open_banking/resources/protocol");
        Self {
            repo_root: repo_root.to_path_buf(),
            protocol_id: loaded.protocol_id.clone(),
            transition_dir: base_dir.join("transition"),
            runtime_dir: base_dir.join("runtime"),
            evidence_dir: base_dir.join("evidence"),
            transition_policy: loaded.policy.clone(),
            transition_digest: loaded.policy_digest.clone(),
            transition_plan_id: loaded.runtime_plan_id.clone(),
            runtime_policy: loaded.policy.clone(),
            runtime_digest: loaded.policy_digest.clone(),
            runtime_plan_id: loaded.runtime_plan_id.clone(),
            evidence_digest: loaded.policy_digest.clone(),
        }
    }

    /// Hot-reloads the transition plane from `self.transition_dir` without touching `runtime_*`.
    pub fn reload_transition(&mut self, protocol_id: &str) -> Result<(), String> {
        let dir = self.transition_dir.clone();
        self.reload_transition_from(&dir, protocol_id)
    }

    /// Hot-reloads the transition plane from a specified directory (e.g., a drift variant).
    pub fn reload_transition_from(&mut self, dir: &Path, protocol_id: &str) -> Result<(), String> {
        let loaded = load_worker_policy_from_dir(&self.repo_root, dir, protocol_id)
            .map_err(|e| e.to_string())?;
        self.apply_transition_loaded(dir.to_path_buf(), loaded)
    }

    /// Hot-reloads the transition plane from in-memory JSON strings (for Null-Lock workers).
    pub fn reload_transition_inline(
        &mut self,
        schema_json: &str,
        spec_jsons: &[&str],
        protocol_id: &str,
    ) -> Result<(), String> {
        let loaded =
            crate::policy::load_worker_policy_from_json_strs(schema_json, spec_jsons, protocol_id)
                .map_err(|e| e.to_string())?;
        let dir = self.transition_dir.clone();
        self.apply_transition_loaded(dir, loaded)
    }

    fn apply_transition_loaded(
        &mut self,
        dir: PathBuf,
        loaded: LoadedWorkerPolicy,
    ) -> Result<(), String> {
        let plan_id = derive_runtime_plan_id(&loaded.policy).map_err(|e| e.to_string())?;
        self.transition_dir = dir;
        self.transition_policy = loaded.policy;
        self.transition_digest = loaded.policy_digest;
        self.transition_plan_id = plan_id;
        Ok(())
    }

    /// Hot-reloads the evidence plane from `self.evidence_dir` without touching `runtime_*`.
    pub fn reload_evidence(&mut self, protocol_id: &str) -> Result<(), String> {
        let dir = self.evidence_dir.clone();
        self.reload_evidence_from(&dir, protocol_id)
    }

    /// Hot-reloads the evidence plane from a specified directory.
    pub fn reload_evidence_from(&mut self, dir: &Path, protocol_id: &str) -> Result<(), String> {
        let loaded = load_worker_policy_from_dir(&self.repo_root, dir, protocol_id)
            .map_err(|e| e.to_string())?;
        self.evidence_dir = dir.to_path_buf();
        self.evidence_digest = loaded.policy_digest;
        Ok(())
    }

    /// Hot-reloads the evidence plane from in-memory JSON strings (for Null-Lock workers).
    pub fn reload_evidence_inline(
        &mut self,
        schema_json: &str,
        spec_jsons: &[&str],
        protocol_id: &str,
    ) -> Result<(), String> {
        let loaded =
            crate::policy::load_worker_policy_from_json_strs(schema_json, spec_jsons, protocol_id)
                .map_err(|e| e.to_string())?;
        self.evidence_digest = loaded.policy_digest;
        Ok(())
    }

    /// Runtime plane cannot be reloaded after OS confinement; always fails closed.
    pub fn reload_runtime(&mut self, _protocol_id: &str) -> Result<(), String> {
        Err("runtime plane is immutable after startup; spawn a new worker".into())
    }

    /// Captures the current `BoundIdentities` snapshot for audit records.
    pub fn identities_for(&self, request_digest: &str) -> BoundIdentities {
        BoundIdentities {
            request_digest: request_digest.to_owned(),
            transition_digest: self.transition_digest.clone(),
            runtime_digest: self.runtime_digest.clone(),
            evidence_digest: self.evidence_digest.clone(),
            transition_plan_id: self.transition_plan_id.clone(),
            runtime_plan_id: self.runtime_plan_id.clone(),
        }
    }

    /// Zero-allocation fast-path binding check (Algorithm 1 Lines 2–6).
    #[inline]
    #[allow(clippy::result_large_err)]
    pub fn verify_binding_fast(
        &self,
        request_digest: &str,
        mode: BindingMode,
    ) -> Result<(), BindingError> {
        if request_digest != self.transition_digest {
            return Err(BindingError::DigestMismatch {
                request_digest: request_digest.to_owned(),
                worker_transition_digest: self.transition_digest.clone(),
            });
        }

        if mode == BindingMode::Unbound {
            return Ok(());
        }

        let runtime_ok = match mode {
            BindingMode::WholePolicy => self.runtime_digest == self.transition_digest,
            BindingMode::PlanBound => self.runtime_plan_id == self.transition_plan_id,
            BindingMode::Unbound => true,
        };
        let evidence_ok = self.evidence_digest == self.transition_digest;

        if runtime_ok && evidence_ok {
            return Ok(());
        }

        let mut disagreeing_planes = Vec::with_capacity(2);
        if !runtime_ok {
            disagreeing_planes.push("runtime".into());
        }
        if !evidence_ok {
            disagreeing_planes.push("evidence".into());
        }

        Err(BindingError::PlaneMismatch {
            disagreeing_planes,
            identities: self.identities_for(request_digest),
        })
    }

    /// Verifies binding and returns the full `BoundIdentities` snapshot on success.
    #[allow(clippy::result_large_err)]
    pub fn verify_binding(
        &self,
        request_digest: &str,
        mode: BindingMode,
    ) -> Result<BoundIdentities, BindingError> {
        self.verify_binding_fast(request_digest, mode)?;
        Ok(self.identities_for(request_digest))
    }
}
