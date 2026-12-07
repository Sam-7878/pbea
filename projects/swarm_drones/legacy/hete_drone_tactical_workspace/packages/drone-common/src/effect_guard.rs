use cosmwasm_schema::cw_serde;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// A serializable command which has passed policy validation but is not yet
/// eligible for external actuation.
#[cw_serde]
pub struct PreparedEffect<T> {
    pub effect_id: String,
    pub command_id: String,
    pub command: T,
    pub effect_digest: String,
    pub expires_at: u64,
}

impl<T> PreparedEffect<T> {
    pub fn into_inner(self) -> T {
        self.command
    }
}

/// Evidence binding ledger finality to exactly one prepared effect.
#[cw_serde]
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

#[cw_serde]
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

/// Durable representation of an effect. Persist this record after every
/// transition; the event sequence is sufficient to reconstruct its lifecycle.
#[cw_serde]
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

#[derive(Debug, Error, PartialEq)]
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

impl<T: Clone> EffectRecord<T> {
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
        let command_id = command_id(tx_id, actor, operation, epoch);
        Self {
            prepared: PreparedEffect {
                effect_id,
                command_id,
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

    /// Claims a command for delivery. A worker must never call the actuator
    /// unless this method succeeds, because it proves a verified commit exists.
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

    /// ACK handling is idempotent. An identical duplicate is accepted without
    /// changing revision; a conflicting receipt is escalated rather than retried.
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

    /// Recovery never blindly repeats a dispatched command. It requires the
    /// worker to query the actuator by command_id and then ACK or escalate.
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

#[cw_serde]
pub enum RecoveryAction {
    Enqueue,
    QueryActuator { command_id: String },
    None,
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

    fn record() -> EffectRecord<String> {
        EffectRecord::prepare(
            "effect-1".into(),
            "tx-1",
            "actor-1",
            "withdraw",
            3,
            "ACTUATE".into(),
            b"canonical-command",
            100,
        )
    }

    fn proof(record: &EffectRecord<String>) -> CommittedProof {
        CommittedProof {
            chain_id: "chain-A".into(),
            contract_address: "contract-A".into(),
            transaction_id: "tx-1".into(),
            block_height: 10,
            state_root: "root".into(),
            effect_digest: record.prepared.effect_digest.clone(),
            finality_depth: 2,
            finality_signature: b"valid".to_vec(),
        }
    }

    #[test]
    fn no_proof_means_no_dispatch() {
        let mut record = record();
        assert!(record.dispatch(10).is_err());
        assert_eq!(record.status, EffectStatus::Prepared);
    }

    #[test]
    fn full_lifecycle_and_duplicate_ack_are_idempotent() {
        let mut record = record();
        record
            .accept_commit_proof(proof(&record), "chain-A", "contract-A", 2, 10, &Accept)
            .unwrap();
        record.enqueue().unwrap();
        let command = record.dispatch(10).unwrap().to_string();
        assert_eq!(command, record.prepared.command_id);
        record.acknowledge("receipt-1".into()).unwrap();
        let revision = record.revision;
        record.acknowledge("receipt-1".into()).unwrap();
        assert_eq!(record.revision, revision);
        record.reconcile().unwrap();
        assert!(record.status.is_terminal());
    }

    #[test]
    fn forged_or_mismatched_proof_cannot_leave_prepared() {
        let mut record = record();
        let mut forged = proof(&record);
        forged.effect_digest = "other".into();
        assert_eq!(
            record.accept_commit_proof(forged, "chain-A", "contract-A", 2, 10, &Accept),
            Err(EffectError::ProofMismatch)
        );
        assert_eq!(record.status, EffectStatus::Prepared);
    }

    #[test]
    fn crash_recovery_queries_dispatched_command_instead_of_blind_retry() {
        let mut record = record();
        record
            .accept_commit_proof(proof(&record), "chain-A", "contract-A", 2, 10, &Accept)
            .unwrap();
        record.enqueue().unwrap();
        record.dispatch(10).unwrap();
        assert_eq!(
            record.recover_action(),
            RecoveryAction::QueryActuator {
                command_id: record.prepared.command_id.clone()
            }
        );
    }
}
