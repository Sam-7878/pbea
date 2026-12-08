//! Keyed HMAC-SHA256 forensic evidence chain and O2 post-incident forensics.
//!
//! The signing key lives inside an external `EvidenceSigner` boundary outside
//! the worker's direct state, detecting T1–T6 log tampering including T5
//! (mid-chain edit + full hash recomputation) and T6 (forged record insertion).

use std::collections::BTreeMap;

use poa_protocol::canonicalize_value;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::crypto::{ct_eq, hmac_sha256};
use crate::planes::BoundIdentities;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlameClass {
    None,
    /// Deployment/plane skew or `P-heal-nb` digest mismatch (never strikes drone).
    DeploymentOrSync,
    /// Actual malicious or policy-violating request (strikes requester).
    RequesterViolation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmForensicRecord {
    pub seq: u64,
    pub transition_id: String,
    pub actor: String,
    pub drone_service_key: Option<String>,
    pub operation: String,
    pub outcome: String,
    pub blame: BlameClass,
    pub bound_identities: BoundIdentities,
    pub disagreeing_planes: Vec<String>,
    pub effect_record_id: Option<String>,
    pub payload_hash: String,
    pub prev_mac: String,
    pub record_hash: String,
    pub mac: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ChainVerifyError {
    #[error("non-sequential forensic record index: expected {expected}, got {actual}")]
    NonSequentialIndex { expected: u64, actual: u64 },
    #[error("prev_mac mismatch at seq {seq}")]
    PrevMacMismatch { seq: u64 },
    #[error("record_hash mismatch at seq {seq}")]
    RecordHashMismatch { seq: u64 },
    #[error("invalid HMAC signature at seq {seq}")]
    InvalidMac { seq: u64 },
}

pub trait EvidenceSigner: Send + Sync {
    fn genesis_mac(&self) -> &str;
    fn sign_record(&self, prev_mac: &str, seq: u64, record_hash: &str) -> Result<String, String>;
    fn verify_chain(&self, records: &[SwarmForensicRecord]) -> Result<(), ChainVerifyError>;
}

/// External HMAC-SHA256 signer holding the key outside the worker execution state.
#[derive(Debug, Clone)]
pub struct ExternalHmacSigner {
    signer_key: Vec<u8>,
    genesis_mac: String,
}

impl ExternalHmacSigner {
    pub fn new(signer_key: impl Into<Vec<u8>>, chain_seed: &str) -> Self {
        let key = signer_key.into();
        let genesis = format!(
            "hmac-sha256:{}",
            hex::encode(hmac_sha256(
                &key,
                format!("pbea-swarm-forensic-genesis-v1|{chain_seed}").as_bytes()
            ))
        );
        Self {
            signer_key: key,
            genesis_mac: genesis,
        }
    }

    pub fn compute_record_hash(record: &SwarmForensicRecord) -> Result<String, String> {
        #[derive(Serialize)]
        struct Body<'a> {
            seq: u64,
            transition_id: &'a str,
            actor: &'a str,
            drone_service_key: &'a Option<String>,
            operation: &'a str,
            outcome: &'a str,
            blame: BlameClass,
            bound_identities: &'a BoundIdentities,
            disagreeing_planes: &'a [String],
            effect_record_id: &'a Option<String>,
            payload_hash: &'a str,
            prev_mac: &'a str,
        }
        let body = Body {
            seq: record.seq,
            transition_id: &record.transition_id,
            actor: &record.actor,
            drone_service_key: &record.drone_service_key,
            operation: &record.operation,
            outcome: &record.outcome,
            blame: record.blame,
            bound_identities: &record.bound_identities,
            disagreeing_planes: &record.disagreeing_planes,
            effect_record_id: &record.effect_record_id,
            payload_hash: &record.payload_hash,
            prev_mac: &record.prev_mac,
        };
        let bytes = canonicalize_value(&body).map_err(|e| e.to_string())?;
        Ok(format!("sha256:{}", hex::encode(Sha256::digest(bytes))))
    }
}

impl EvidenceSigner for ExternalHmacSigner {
    fn genesis_mac(&self) -> &str {
        &self.genesis_mac
    }

    fn sign_record(&self, prev_mac: &str, seq: u64, record_hash: &str) -> Result<String, String> {
        let mut msg = Vec::with_capacity(prev_mac.len() + 10 + record_hash.len());
        msg.extend_from_slice(prev_mac.as_bytes());
        msg.push(b'|');
        msg.extend_from_slice(&seq.to_be_bytes());
        msg.push(b'|');
        msg.extend_from_slice(record_hash.as_bytes());
        Ok(format!(
            "hmac-sha256:{}",
            hex::encode(hmac_sha256(&self.signer_key, &msg))
        ))
    }

    fn verify_chain(&self, records: &[SwarmForensicRecord]) -> Result<(), ChainVerifyError> {
        let mut expected_prev = self.genesis_mac.as_str();
        for (idx, rec) in records.iter().enumerate() {
            let expected_seq = (idx as u64) + 1;
            if rec.seq != expected_seq {
                return Err(ChainVerifyError::NonSequentialIndex {
                    expected: expected_seq,
                    actual: rec.seq,
                });
            }
            if !ct_eq(rec.prev_mac.as_bytes(), expected_prev.as_bytes()) {
                return Err(ChainVerifyError::PrevMacMismatch { seq: rec.seq });
            }
            let recomputed_hash = Self::compute_record_hash(rec)
                .map_err(|_| ChainVerifyError::RecordHashMismatch { seq: rec.seq })?;
            if !ct_eq(rec.record_hash.as_bytes(), recomputed_hash.as_bytes()) {
                return Err(ChainVerifyError::RecordHashMismatch { seq: rec.seq });
            }
            let expected_mac = self
                .sign_record(&rec.prev_mac, rec.seq, &rec.record_hash)
                .map_err(|_| ChainVerifyError::InvalidMac { seq: rec.seq })?;
            if !ct_eq(rec.mac.as_bytes(), expected_mac.as_bytes()) {
                return Err(ChainVerifyError::InvalidMac { seq: rec.seq });
            }
            expected_prev = &rec.mac;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct O2ForensicSummary {
    pub total_records: usize,
    pub commits: usize,
    pub deployment_or_sync_rejects: usize,
    pub requester_violations: usize,
    pub disagreeing_plane_counts: BTreeMap<String, usize>,
    pub false_policy_attributions: usize,
}

/// Summarizes O2 post-incident forensics across `SwarmForensicRecord` entries
/// for a single declared policy digest.
pub fn query_o2_forensics(
    records: &[SwarmForensicRecord],
    expected_declared_digest: &str,
) -> O2ForensicSummary {
    query_o2_forensics_multi(records, &[expected_declared_digest])
}

/// Summarizes O2 post-incident forensics across `SwarmForensicRecord` entries
/// allowing a slice of valid declared policy digests (e.g., across D3a hot reloads).
pub fn query_o2_forensics_multi(
    records: &[SwarmForensicRecord],
    valid_declared_digests: &[&str],
) -> O2ForensicSummary {
    let mut commits = 0usize;
    let mut deployment_or_sync_rejects = 0usize;
    let mut requester_violations = 0usize;
    let mut disagreeing_plane_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut false_policy_attributions = 0usize;

    for rec in records {
        if rec.outcome == "commit" {
            commits += 1;
            if !valid_declared_digests.contains(&rec.bound_identities.transition_digest.as_str())
                && rec.disagreeing_planes.is_empty()
            {
                false_policy_attributions += 1;
            }
        }
        match rec.blame {
            BlameClass::DeploymentOrSync => deployment_or_sync_rejects += 1,
            BlameClass::RequesterViolation => requester_violations += 1,
            BlameClass::None => {}
        }
        for plane in &rec.disagreeing_planes {
            *disagreeing_plane_counts.entry(plane.clone()).or_insert(0) += 1;
        }
    }

    O2ForensicSummary {
        total_records: records.len(),
        commits,
        deployment_or_sync_rejects,
        requester_violations,
        disagreeing_plane_counts,
        false_policy_attributions,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_identities(d: &str) -> BoundIdentities {
        BoundIdentities {
            request_digest: d.to_owned(),
            transition_digest: d.to_owned(),
            runtime_digest: d.to_owned(),
            evidence_digest: d.to_owned(),
            derived_plan_id: "sha256:plan1".to_owned(),
            installed_plan_id: "sha256:plan1".to_owned(),
        }
    }

    fn append_signed(
        signer: &ExternalHmacSigner,
        chain: &mut Vec<SwarmForensicRecord>,
        op: &str,
        outcome: &str,
        blame: BlameClass,
        disagreeing: Vec<String>,
    ) {
        let prev_mac = chain
            .last()
            .map(|r| r.mac.clone())
            .unwrap_or_else(|| signer.genesis_mac().to_owned());
        let seq = (chain.len() as u64) + 1;
        let mut rec = SwarmForensicRecord {
            seq,
            transition_id: format!("tx-{seq}"),
            actor: "tactical-gateway".into(),
            drone_service_key: Some("drone-1".into()),
            operation: op.into(),
            outcome: outcome.into(),
            blame,
            bound_identities: sample_identities("sha256:digest_v1"),
            disagreeing_planes: disagreeing,
            effect_record_id: None,
            payload_hash: "sha256:payload".into(),
            prev_mac,
            record_hash: String::new(),
            mac: String::new(),
        };
        rec.record_hash = ExternalHmacSigner::compute_record_hash(&rec).unwrap();
        rec.mac = signer
            .sign_record(&rec.prev_mac, rec.seq, &rec.record_hash)
            .unwrap();
        chain.push(rec);
    }

    #[test]
    fn keyed_hmac_detects_t1_through_t6_tampering() {
        let signer = ExternalHmacSigner::new(b"EXTERNAL_BLACKBOX_KEY_2026".to_vec(), "swarm-1");
        let mut chain = Vec::new();
        append_signed(
            &signer,
            &mut chain,
            "verify_mission",
            "commit",
            BlameClass::None,
            vec![],
        );
        append_signed(
            &signer,
            &mut chain,
            "withdraw_weapon",
            "reject",
            BlameClass::DeploymentOrSync,
            vec!["runtime".into()],
        );
        append_signed(
            &signer,
            &mut chain,
            "check_spatial",
            "commit",
            BlameClass::None,
            vec![],
        );
        assert!(signer.verify_chain(&chain).is_ok());

        // T1: Field modification without updating hashes
        let mut t1 = chain.clone();
        t1[1].outcome = "commit".into();
        assert!(matches!(
            signer.verify_chain(&t1),
            Err(ChainVerifyError::RecordHashMismatch { seq: 2 })
        ));

        // T2: Record deletion
        let mut t2 = chain.clone();
        t2.remove(1);
        assert!(matches!(
            signer.verify_chain(&t2),
            Err(ChainVerifyError::NonSequentialIndex {
                expected: 2,
                actual: 3
            })
        ));

        // T3: Record reordering
        let mut t3 = chain.clone();
        t3.swap(0, 1);
        assert!(matches!(
            signer.verify_chain(&t3),
            Err(ChainVerifyError::NonSequentialIndex {
                expected: 1,
                actual: 2
            })
        ));

        // T4: prev_mac break
        let mut t4 = chain.clone();
        t4[2].prev_mac = "hmac-sha256:tampered".into();
        assert!(matches!(
            signer.verify_chain(&t4),
            Err(ChainVerifyError::PrevMacMismatch { seq: 3 })
        ));

        // T5: Mid-chain edit + full hash/MAC recomputation with attacker key
        let attacker = ExternalHmacSigner::new(b"ATTACKER_GUESS_KEY".to_vec(), "swarm-1");
        let mut t5 = chain.clone();
        t5[1].outcome = "commit".into();
        t5[1].blame = BlameClass::None;
        for i in 1..t5.len() {
            if i > 1 {
                t5[i].prev_mac = t5[i - 1].mac.clone();
            }
            t5[i].record_hash = ExternalHmacSigner::compute_record_hash(&t5[i]).unwrap();
            t5[i].mac = attacker
                .sign_record(&t5[i].prev_mac, t5[i].seq, &t5[i].record_hash)
                .unwrap();
        }
        assert!(matches!(
            signer.verify_chain(&t5),
            Err(ChainVerifyError::InvalidMac { seq: 2 })
        ));

        // T6: Forged record insertion at tail using attacker key
        let mut t6 = chain.clone();
        append_signed(
            &attacker,
            &mut t6,
            "withdraw_weapon",
            "commit",
            BlameClass::None,
            vec![],
        );
        t6[3].prev_mac = chain[2].mac.clone();
        t6[3].record_hash = ExternalHmacSigner::compute_record_hash(&t6[3]).unwrap();
        t6[3].mac = attacker
            .sign_record(&t6[3].prev_mac, t6[3].seq, &t6[3].record_hash)
            .unwrap();
        assert!(matches!(
            signer.verify_chain(&t6),
            Err(ChainVerifyError::InvalidMac { seq: 4 })
        ));
    }
}
