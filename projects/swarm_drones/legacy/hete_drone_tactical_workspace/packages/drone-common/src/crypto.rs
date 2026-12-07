use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

#[derive(Debug, thiserror::Error)]
pub enum HkdfError {
    #[error("HKDF key derivation failed: {0}")]
    DerivationError(String),
    #[error("Invalid key size or format")]
    InvalidKeyFormat,
    #[error("HMAC verification failed")]
    VerificationFailed,
}

/// Calculates the National Military Drone Registration Hash (Key 1)
/// GovHash = SHA256(DroneRegNum || "|" || UnitCode)
pub fn compute_drone_gov_hash(drone_reg_num: &str, unit_code: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(drone_reg_num.trim().as_bytes());
    hasher.update(b"|");
    hasher.update(unit_code.trim().as_bytes());
    hex::encode(hasher.finalize())
}

/// Legacy Service Key derivation using simple SHA256 concatenation
pub fn derive_drone_service_key_legacy(gov_hash: &str, hardware_uuid: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"DRONE_SERVICE_KEY_V1|");
    hasher.update(gov_hash.trim().as_bytes());
    hasher.update(b"|");
    hasher.update(hardware_uuid.trim().as_bytes());
    hex::encode(hasher.finalize())
}

/// Helper function to match existing code usage which doesn't know about HKDF parameters yet
pub fn derive_drone_service_key(gov_hash: &str, hardware_uuid: &str) -> String {
    derive_drone_service_key_legacy(gov_hash, hardware_uuid)
}

/// TASK 1: HKDF-SHA256 기반 3-Key DID 유도 함수
/// IKM  = GovHash || HardwareUuid
/// Salt = DomainID
/// Info = HETE-DRONE-V2 | Epoch
/// OKM  = 32 bytes hex encoded DID
pub fn derive_drone_service_key_hkdf(
    gov_hash: &str,
    hardware_uuid: &str,
    domain_id: &str,
    epoch: u64,
) -> Result<String, HkdfError> {
    let ikm = [
        gov_hash.trim().as_bytes(),
        b"|",
        hardware_uuid.trim().as_bytes(),
    ]
    .concat();
    let salt = domain_id.as_bytes();
    let info = [b"HETE-DRONE-V2|", &epoch.to_be_bytes()[..]].concat();

    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut okm = [0u8; 32];
    hk.expand(&info, &mut okm)
        .map_err(|e| HkdfError::DerivationError(format!("{:?}", e)))?;

    Ok(hex::encode(okm))
}

/// Proof of Possession (PoP) 트레이트
pub trait ProofOfPossession {
    fn generate_pop_response(
        &self,
        challenge: &[u8],
        domain_id: &str,
        epoch: u64,
    ) -> Result<Vec<u8>, HkdfError>;

    fn verify_pop_response(
        &self,
        challenge: &[u8],
        response: &[u8],
        domain_id: &str,
        epoch: u64,
    ) -> bool;
}

/// Simple helper structure that holds service key and credentials to perform PoP
pub struct DroneCredential {
    pub gov_hash: String,
    pub hardware_uuid: String,
}

impl ProofOfPossession for DroneCredential {
    fn generate_pop_response(
        &self,
        challenge: &[u8],
        domain_id: &str,
        epoch: u64,
    ) -> Result<Vec<u8>, HkdfError> {
        let service_key =
            derive_drone_service_key_hkdf(&self.gov_hash, &self.hardware_uuid, domain_id, epoch)?;
        let key_bytes = hex::decode(&service_key).map_err(|_| HkdfError::InvalidKeyFormat)?;

        let mut mac =
            Hmac::<Sha256>::new_from_slice(&key_bytes).map_err(|_| HkdfError::InvalidKeyFormat)?;
        mac.update(challenge);
        Ok(mac.finalize().into_bytes().to_vec())
    }

    fn verify_pop_response(
        &self,
        challenge: &[u8],
        response: &[u8],
        domain_id: &str,
        epoch: u64,
    ) -> bool {
        if let Ok(expected) = self.generate_pop_response(challenge, domain_id, epoch) {
            expected == response
        } else {
            false
        }
    }
}

/// Simulates signature creation for MAVLink 2 Message Signing.
/// Signature = SHA256(secret_key || timestamp || link_id || message_payload)
pub fn generate_mavlink2_signature(
    secret_key: &str,
    timestamp: u32,
    link_id: &str,
    msg_payload: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(secret_key.as_bytes());
    hasher.update(&timestamp.to_be_bytes());
    hasher.update(link_id.as_bytes());
    hasher.update(msg_payload.as_bytes());
    let full_hash = hex::encode(hasher.finalize());
    // Truncate to 6 bytes (12 hex characters) to match MAVLink 2 standard spec size
    full_hash[..12].to_string()
}

/// Verifies a MAVLink 2 Packet Signature
pub fn verify_mavlink2_signature(
    signature: &str,
    secret_key: &str,
    timestamp: u32,
    link_id: &str,
    msg_payload: &str,
) -> bool {
    let expected = generate_mavlink2_signature(secret_key, timestamp, link_id, msg_payload);
    signature == expected
}

/// Canonical, domain-separated bytes signed by an authorized gateway before a
/// safety-critical actuator command is accepted by the contract.
pub fn canonical_weapon_command(
    chain_id: &str,
    contract_address: &str,
    gateway_address: &str,
    service_key: &str,
    amount: u32,
    nonce: u64,
    expires_at: u64,
) -> Vec<u8> {
    format!(
        "HETE-POA-V1|{}|{}|{}|WITHDRAW_WEAPON|{}|{}|{}|{}",
        chain_id, contract_address, gateway_address, service_key, amount, nonce, expires_at
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_drone_gov_hash() {
        let gh1 = compute_drone_gov_hash("ROK-A-001", "301-BATTALION");
        let gh2 = compute_drone_gov_hash("ROK-A-001", "301-BATTALION");
        assert_eq!(gh1, gh2);
        assert_eq!(gh1.len(), 64);
    }

    #[test]
    fn test_derive_drone_service_key_legacy() {
        let gov_hash = compute_drone_gov_hash("ROK-A-001", "301-BATTALION");
        let hardware_uuid = "8fbc9234-789a-4123-bcde-56789abcdef0";
        let sk1 = derive_drone_service_key_legacy(&gov_hash, hardware_uuid);
        let sk2 = derive_drone_service_key_legacy(&gov_hash, hardware_uuid);
        assert_eq!(sk1, sk2);
        assert_eq!(sk1.len(), 64);
    }

    #[test]
    fn test_hkdf_deterministic() {
        let gov_hash = compute_drone_gov_hash("ROK-A-001", "301-BATTALION");
        let hardware_uuid = "8fbc9234-789a-4123-bcde-56789abcdef0";
        let sk1 =
            derive_drone_service_key_hkdf(&gov_hash, hardware_uuid, "TACTICAL_DRONE", 20260718)
                .unwrap();
        let sk2 =
            derive_drone_service_key_hkdf(&gov_hash, hardware_uuid, "TACTICAL_DRONE", 20260718)
                .unwrap();
        assert_eq!(sk1, sk2);
        assert_eq!(sk1.len(), 64);
    }

    #[test]
    fn test_hkdf_domain_separation() {
        let gov_hash = compute_drone_gov_hash("ROK-A-001", "301-BATTALION");
        let hardware_uuid = "8fbc9234-789a-4123-bcde-56789abcdef0";
        let sk1 =
            derive_drone_service_key_hkdf(&gov_hash, hardware_uuid, "TACTICAL_DRONE", 20260718)
                .unwrap();
        let sk2 =
            derive_drone_service_key_hkdf(&gov_hash, hardware_uuid, "BANKING", 20260718).unwrap();
        assert_ne!(sk1, sk2);
    }

    #[test]
    fn test_hkdf_epoch_binding() {
        let gov_hash = compute_drone_gov_hash("ROK-A-001", "301-BATTALION");
        let hardware_uuid = "8fbc9234-789a-4123-bcde-56789abcdef0";
        let sk1 =
            derive_drone_service_key_hkdf(&gov_hash, hardware_uuid, "TACTICAL_DRONE", 20260718)
                .unwrap();
        let sk2 =
            derive_drone_service_key_hkdf(&gov_hash, hardware_uuid, "TACTICAL_DRONE", 20260719)
                .unwrap();
        assert_ne!(sk1, sk2);
    }

    #[test]
    fn test_pop_roundtrip() {
        let gov_hash = compute_drone_gov_hash("ROK-A-001", "301-BATTALION");
        let hardware_uuid = "8fbc9234-789a-4123-bcde-56789abcdef0";
        let cred = DroneCredential {
            gov_hash,
            hardware_uuid: hardware_uuid.to_string(),
        };
        let challenge = b"random_challenge_12345";

        let response = cred
            .generate_pop_response(challenge, "TACTICAL_DRONE", 20260718)
            .unwrap();
        assert!(cred.verify_pop_response(challenge, &response, "TACTICAL_DRONE", 20260718));

        // Tampered challenge should fail verification
        assert!(!cred.verify_pop_response(
            b"tampered_challenge",
            &response,
            "TACTICAL_DRONE",
            20260718
        ));
    }

    #[test]
    fn test_verify_mavlink2_signature_valid() {
        let secret = "TACTICAL_DRONE_SECRET_KEY_2026";
        let timestamp = 1719600000;
        let link_id = "LINK-01";
        let payload = "WAYPOINT_XYZ_ALT_100";

        let sig = generate_mavlink2_signature(secret, timestamp, link_id, payload);
        assert!(verify_mavlink2_signature(
            &sig, secret, timestamp, link_id, payload
        ));
    }

    #[test]
    fn test_weapon_command_is_domain_and_operation_bound() {
        let first = canonical_weapon_command("chain-a", "contract", "gateway", "drone", 1, 7, 100);
        let other_chain =
            canonical_weapon_command("chain-b", "contract", "gateway", "drone", 1, 7, 100);
        let other_amount =
            canonical_weapon_command("chain-a", "contract", "gateway", "drone", 2, 7, 100);
        assert_ne!(first, other_chain);
        assert_ne!(first, other_amount);
    }
}
