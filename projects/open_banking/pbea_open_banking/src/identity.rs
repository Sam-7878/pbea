//! Three-key Zero-Trust DID identity derivation and credential checks.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Classification of an Open Banking actor in the KFTC trust model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActorType {
    User,
    Institution,
}

/// Lifecycle status of a registered identity credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActorStatus {
    Active,
    Suspended,
    Quarantined,
}

/// Identity credential binding Key 1 (`gov_hash`), Key 2 (`wallet_uuid`),
/// and Key 3 (`service_key = SHA256(gov_hash || wallet_uuid)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityCredential {
    pub gov_hash: String,
    pub wallet_uuid: String,
    pub service_key: String,
    pub actor_type: ActorType,
    pub status: ActorStatus,
}

impl IdentityCredential {
    /// Constructs a new active credential with deterministically derived `service_key`.
    pub fn new_active(gov_hash: String, wallet_uuid: String, actor_type: ActorType) -> Self {
        let service_key = derive_service_key(&gov_hash, &wallet_uuid);
        Self {
            gov_hash,
            wallet_uuid,
            service_key,
            actor_type,
            status: ActorStatus::Active,
        }
    }

    /// Verifies that the 3-key DID binding is non-empty and cryptographically consistent.
    pub fn verify_integrity(&self) -> bool {
        if self.gov_hash.trim().is_empty() || self.wallet_uuid.trim().is_empty() {
            return false;
        }
        self.service_key == derive_service_key(&self.gov_hash, &self.wallet_uuid)
    }
}

/// Computes Key 1 (`gov_hash`) as `SHA256(rrn.trim() || origin_address.trim())`.
pub fn compute_gov_hash(rrn: &str, origin_address: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rrn.trim().as_bytes());
    hasher.update(origin_address.trim().as_bytes());
    hex::encode(hasher.finalize())
}

/// Derives Key 3 (`service_key`) as `SHA256(gov_hash.trim() || wallet_uuid.trim())`.
pub fn derive_service_key(gov_hash: &str, wallet_uuid: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(gov_hash.trim().as_bytes());
    hasher.update(wallet_uuid.trim().as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_key_derivation_is_deterministic_and_verifiable() {
        let gov = compute_gov_hash("800101-1234567", "Seoul, South Korea");
        let cred = IdentityCredential::new_active(
            gov,
            "8fbc9234-789a-4123-bcde-56789abcdef0".into(),
            ActorType::User,
        );
        assert!(cred.verify_integrity());

        let mut tampered = cred;
        tampered.service_key = "00".repeat(32);
        assert!(!tampered.verify_integrity());
    }
}
