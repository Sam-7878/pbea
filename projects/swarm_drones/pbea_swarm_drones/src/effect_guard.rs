//! Two-phase Commit-Proof-Before-Actuate effect guard state machine.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedEffect<T> {
    pub effect_id: String,
    pub command_id: String,
    pub command: T,
    pub effect_digest: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedProof {
    pub chain_id: String,
    pub contract_address: String,
    pub transaction_id: String,
    pub block_height: u64,
    pub state_root: String,
    pub effect_digest: String,
    pub finality_depth: u64,
    pub finality_signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EffectStatus {
    Prepared,
    Committed,
    OutboxPending,
    Dispatched,
    Acknowledged,
    Reconciled,
    Cancelled,
    Expired,
    FailedEscalated,
}

impl EffectStatus {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Reconciled | Self::Cancelled | Self::Expired | Self::FailedEscalated
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectRecord<T> {
    pub prepared: PreparedEffect<T>,
    pub status: EffectStatus,
    pub proof: Option<CommittedProof>,
    pub retry_count: u32,
    pub next_attempt_at: u64,
    pub actuator_receipt: Option<String>,
    pub last_error: Option<String>,
    pub revision: u64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum EffectError {
    #[error("effect already reached a terminal state")]
    Terminal,
    #[error("invalid effect transition from {from:?} to {to:?}")]
    InvalidTransition {
        from: EffectStatus,
        to: EffectStatus,
    },
    #[error("effect expired")]
    Expired,
    #[error("commit proof does not match the prepared effect")]
    ProofMismatch,
    #[error("commit proof has insufficient finality")]
    InsufficientFinality,
    #[error("commit proof signature is invalid")]
    InvalidProofSignature,
    #[error("duplicate acknowledgement conflicts with the recorded receipt")]
    ConflictingAcknowledgement,
}

pub trait FinalityVerifier {
    fn verify(&self, proof: &CommittedProof) -> bool;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryAction {
    Enqueue,
    QueryActuator { command_id: String },
    None,
}

impl<T: Clone> EffectRecord<T> {
    #[allow(clippy::too_many_arguments)]
    pub fn prepare(
        effect_id: String,
        tx_id: &str,
        actor: &str,
        operation: &str,
        epoch: u64,
        command: T,
        canonical_command: &[u8],
        expires_at: u64,
    ) -> Self {
        let effect_digest = sha256_hex(canonical_command);
        let cmd_id = command_id(tx_id, actor, operation, epoch);
        Self {
            prepared: PreparedEffect {
                effect_id,
                command_id: cmd_id,
                command,
                effect_digest,
                expires_at,
            },
            status: EffectStatus::Prepared,
            proof: None,
            retry_count: 0,
            next_attempt_at: 0,
            actuator_receipt: None,
            last_error: None,
            revision: 0,
        }
    }

    pub fn accept_commit_proof(
        &mut self,
        proof: CommittedProof,
        expected_chain: &str,
        expected_contract: &str,
        minimum_finality: u64,
        now: u64,
        verifier: &impl FinalityVerifier,
    ) -> Result<(), EffectError> {
        self.require_nonterminal()?;
        if self.status != EffectStatus::Prepared {
            return self.invalid(EffectStatus::Committed);
        }
        if now > self.prepared.expires_at {
            self.status = EffectStatus::Expired;
            self.revision += 1;
            return Err(EffectError::Expired);
        }
        if proof.chain_id != expected_chain
            || proof.contract_address != expected_contract
            || proof.effect_digest != self.prepared.effect_digest
        {
            return Err(EffectError::ProofMismatch);
        }
        if proof.finality_depth < minimum_finality {
            return Err(EffectError::InsufficientFinality);
        }
        if !verifier.verify(&proof) {
            return Err(EffectError::InvalidProofSignature);
        }
        self.proof = Some(proof);
        self.status = EffectStatus::Committed;
        self.revision += 1;
        Ok(())
    }

    pub fn enqueue(&mut self) -> Result<(), EffectError> {
        self.transition(EffectStatus::Committed, EffectStatus::OutboxPending)
    }

    pub fn dispatch(&mut self, now: u64) -> Result<&str, EffectError> {
        self.require_nonterminal()?;
        if now > self.prepared.expires_at {
            self.status = EffectStatus::Expired;
            self.revision += 1;
            return Err(EffectError::Expired);
        }
        if self.proof.is_none() || self.status != EffectStatus::OutboxPending {
            return self.invalid(EffectStatus::Dispatched);
        }
        self.status = EffectStatus::Dispatched;
        self.revision += 1;
        Ok(&self.prepared.command_id)
    }

    pub fn acknowledge(&mut self, receipt: String) -> Result<(), EffectError> {
        if self.status == EffectStatus::Acknowledged
            && self.actuator_receipt.as_deref() == Some(receipt.as_str())
        {
            return Ok(());
        }
        if self.status == EffectStatus::Acknowledged {
            self.status = EffectStatus::FailedEscalated;
            self.last_error = Some("conflicting actuator acknowledgement".into());
            self.revision += 1;
            return Err(EffectError::ConflictingAcknowledgement);
        }
        self.transition(EffectStatus::Dispatched, EffectStatus::Acknowledged)?;
        self.actuator_receipt = Some(receipt);
        Ok(())
    }

    pub fn reconcile(&mut self) -> Result<(), EffectError> {
        self.transition(EffectStatus::Acknowledged, EffectStatus::Reconciled)
    }

    pub fn cancel(&mut self) -> Result<(), EffectError> {
        self.require_nonterminal()?;
        if !matches!(
            self.status,
            EffectStatus::Prepared | EffectStatus::Committed | EffectStatus::OutboxPending
        ) {
            return self.invalid(EffectStatus::Cancelled);
        }
        self.status = EffectStatus::Cancelled;
        self.revision += 1;
        Ok(())
    }

    pub fn recover_action(&self) -> RecoveryAction {
        match self.status {
            EffectStatus::Committed | EffectStatus::OutboxPending => RecoveryAction::Enqueue,
            EffectStatus::Dispatched => RecoveryAction::QueryActuator {
                command_id: self.prepared.command_id.clone(),
            },
            _ => RecoveryAction::None,
        }
    }

    fn transition(&mut self, from: EffectStatus, to: EffectStatus) -> Result<(), EffectError> {
        self.require_nonterminal()?;
        if self.status != from {
            return self.invalid(to);
        }
        self.status = to;
        self.revision += 1;
        Ok(())
    }

    fn require_nonterminal(&self) -> Result<(), EffectError> {
        if self.status.is_terminal() {
            Err(EffectError::Terminal)
        } else {
            Ok(())
        }
    }

    fn invalid<R>(&self, to: EffectStatus) -> Result<R, EffectError> {
        Err(EffectError::InvalidTransition {
            from: self.status.clone(),
            to,
        })
    }
}

pub fn command_id(tx_id: &str, actor: &str, operation: &str, epoch: u64) -> String {
    sha256_hex(format!("HETE-PCA-V1|{tx_id}|{actor}|{operation}|{epoch}").as_bytes())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Accept;
    impl FinalityVerifier for Accept {
        fn verify(&self, proof: &CommittedProof) -> bool {
            proof.finality_signature == b"valid"
        }
    }

    fn sample_record() -> EffectRecord<String> {
        EffectRecord::prepare(
            "effect-1".into(),
            "tx-1",
            "gcs-commander",
            "withdraw_weapon",
            20260718,
            "FIRE_3".into(),
            b"canonical-weapon-command",
            100,
        )
    }

    fn sample_proof(rec: &EffectRecord<String>) -> CommittedProof {
        CommittedProof {
            chain_id: "hete-tactical-1".into(),
            contract_address: "contract-1".into(),
            transaction_id: "tx-1".into(),
            block_height: 10,
            state_root: "root".into(),
            effect_digest: rec.prepared.effect_digest.clone(),
            finality_depth: 2,
            finality_signature: b"valid".to_vec(),
        }
    }

    #[test]
    fn no_proof_means_no_dispatch() {
        let mut rec = sample_record();
        assert!(rec.dispatch(10).is_err());
        assert_eq!(rec.status, EffectStatus::Prepared);
    }

    #[test]
    fn full_lifecycle_and_conflicting_ack_escalation() {
        let mut rec = sample_record();
        rec.accept_commit_proof(
            sample_proof(&rec),
            "hete-tactical-1",
            "contract-1",
            2,
            10,
            &Accept,
        )
        .unwrap();
        rec.enqueue().unwrap();
        let cmd = rec.dispatch(10).unwrap().to_string();
        assert_eq!(cmd, rec.prepared.command_id);
        assert_eq!(
            rec.recover_action(),
            RecoveryAction::QueryActuator {
                command_id: rec.prepared.command_id.clone()
            }
        );
        rec.acknowledge("receipt-1".into()).unwrap();
        let rev = rec.revision;
        rec.acknowledge("receipt-1".into()).unwrap();
        assert_eq!(rec.revision, rev);
        assert_eq!(
            rec.acknowledge("receipt-conflict".into()),
            Err(EffectError::ConflictingAcknowledgement)
        );
        assert_eq!(rec.status, EffectStatus::FailedEscalated);
    }

    #[test]
    fn forged_proof_rejected() {
        let mut rec = sample_record();
        let mut forged = sample_proof(&rec);
        forged.effect_digest = "deadbeef".into();
        assert_eq!(
            rec.accept_commit_proof(forged, "hete-tactical-1", "contract-1", 2, 10, &Accept),
            Err(EffectError::ProofMismatch)
        );
        assert_eq!(rec.status, EffectStatus::Prepared);
    }
}
