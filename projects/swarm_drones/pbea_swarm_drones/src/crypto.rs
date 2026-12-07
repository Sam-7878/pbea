//! Pure-Rust cryptographic primitives over `sha2::Sha256` for Swarm Drones:
//! RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256 3-Key DID derivation,
//! Proof-of-Possession (PoP), MAVLink2 packet signing, and canonical weapon commands.

use sha2::{Digest, Sha256};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid hex or key format")]
    InvalidKeyFormat,
}

/// Constant-time slice equality to avoid timing leaks on MAC comparisons.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// RFC 2104 HMAC-SHA256 over `sha2::Sha256`.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut key_block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_LEN];
    let mut opad = [0x5cu8; BLOCK_LEN];
    for i in 0..BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

/// RFC 5869 HKDF-Extract using HMAC-SHA256.
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let effective_salt: &[u8] = if salt.is_empty() { &[0u8; 32] } else { salt };
    hmac_sha256(effective_salt, ikm)
}

/// RFC 5869 HKDF-Expand for a single 32-byte OKM block (`T(1) = HMAC(PRK, info || 0x01)`).
pub fn hkdf_sha256_expand_32(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(info.len() + 1);
    msg.extend_from_slice(info);
    msg.push(0x01);
    hmac_sha256(prk, &msg)
}

/// RFC 5869 one-shot HKDF-SHA256 producing 32 bytes.
pub fn hkdf_sha256_32(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let prk = hkdf_sha256_extract(salt, ikm);
    hkdf_sha256_expand_32(&prk, info)
}

/// Key 1: National military drone registration hash `SHA256(reg || "|" || unit_code)`.
pub fn compute_drone_gov_hash(drone_reg_num: &str, unit_code: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(drone_reg_num.trim().as_bytes());
    hasher.update(b"|");
    hasher.update(unit_code.trim().as_bytes());
    hex::encode(hasher.finalize())
}

/// Legacy v1 Service Key derivation `SHA256("DRONE_SERVICE_KEY_V1|" || gov_hash || "|" || hw)`.
pub fn derive_drone_service_key_legacy(gov_hash: &str, hardware_uuid: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"DRONE_SERVICE_KEY_V1|");
    hasher.update(gov_hash.trim().as_bytes());
    hasher.update(b"|");
    hasher.update(hardware_uuid.trim().as_bytes());
    hex::encode(hasher.finalize())
}

/// HKDF-SHA256 3-Key DID derivation bound to `domain_id` and `epoch`.
pub fn derive_drone_service_key_hkdf(
    gov_hash: &str,
    hardware_uuid: &str,
    domain_id: &str,
    epoch: u64,
) -> String {
    let ikm = [
        gov_hash.trim().as_bytes(),
        b"|",
        hardware_uuid.trim().as_bytes(),
    ]
    .concat();
    let info = [b"HETE-DRONE-V2|", &epoch.to_be_bytes()[..]].concat();
    let okm = hkdf_sha256_32(domain_id.as_bytes(), &ikm, &info);
    hex::encode(okm)
}

/// Drone credential capable of generating and verifying Proof-of-Possession (PoP) tags.
#[derive(Debug, Clone)]
pub struct DroneCredential {
    pub gov_hash: String,
    pub hardware_uuid: String,
}

impl DroneCredential {
    pub fn generate_pop_response(
        &self,
        challenge: &[u8],
        domain_id: &str,
        epoch: u64,
    ) -> Result<Vec<u8>, CryptoError> {
        let service_key =
            derive_drone_service_key_hkdf(&self.gov_hash, &self.hardware_uuid, domain_id, epoch);
        let key_bytes = hex::decode(&service_key).map_err(|_| CryptoError::InvalidKeyFormat)?;
        Ok(hmac_sha256(&key_bytes, challenge).to_vec())
    }

    pub fn verify_pop_response(
        &self,
        challenge: &[u8],
        response: &[u8],
        domain_id: &str,
        epoch: u64,
    ) -> bool {
        self.generate_pop_response(challenge, domain_id, epoch)
            .map(|expected| ct_eq(&expected, response))
            .unwrap_or(false)
    }
}

/// Generates a 6-byte (12 hex char) MAVLink 2 packet signature.
pub fn generate_mavlink2_signature(
    secret_key: &str,
    timestamp: u32,
    link_id: &str,
    msg_payload: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(secret_key.as_bytes());
    hasher.update(timestamp.to_be_bytes());
    hasher.update(link_id.as_bytes());
    hasher.update(msg_payload.as_bytes());
    let full_hash = hex::encode(hasher.finalize());
    full_hash[..12].to_string()
}

/// Constant-time verification of a MAVLink 2 packet signature.
pub fn verify_mavlink2_signature(
    signature: &str,
    secret_key: &str,
    timestamp: u32,
    link_id: &str,
    msg_payload: &str,
) -> bool {
    let expected = generate_mavlink2_signature(secret_key, timestamp, link_id, msg_payload);
    ct_eq(signature.as_bytes(), expected.as_bytes())
}

/// Canonical domain- and operation-bound weapon actuation command bytes.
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
        "HETE-POA-V1|{chain_id}|{contract_address}|{gateway_address}|WITHDRAW_WEAPON|{service_key}|{amount}|{nonce}|{expires_at}"
    )
    .into_bytes()
}

/// Signs a canonical weapon command with the gateway's HMAC-SHA256 key, returning lowercase hex.
pub fn sign_weapon_command_hmac(gateway_secret: &str, canonical_cmd: &[u8]) -> String {
    hex::encode(hmac_sha256(gateway_secret.as_bytes(), canonical_cmd))
}

/// Constant-time verification of a hex-encoded gateway HMAC-SHA256 weapon signature.
pub fn verify_weapon_command_hmac(
    gateway_secret: &str,
    canonical_cmd: &[u8],
    sig_hex: &str,
) -> bool {
    let Ok(provided) = hex::decode(sig_hex.trim()) else {
        return false;
    };
    let expected = hmac_sha256(gateway_secret.as_bytes(), canonical_cmd);
    ct_eq(&provided, &expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc5869_test_case_1_matches_vector() {
        // RFC 5869 Appendix A.1 (first 32 bytes of 42-byte OKM)
        let ikm = hex::decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap();
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();

        let prk = hkdf_sha256_extract(&salt, &ikm);
        assert_eq!(
            hex::encode(prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let okm = hkdf_sha256_expand_32(&prk, &info);
        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        );
    }

    #[test]
    fn hkdf_is_deterministic_domain_and_epoch_bound() {
        let gov = compute_drone_gov_hash("ROK-A-001", "301-BATTALION");
        let hw = "8fbc9234-789a-4123-bcde-56789abcdef0";
        let sk1 = derive_drone_service_key_hkdf(&gov, hw, "TACTICAL_DRONE", 20260718);
        let sk2 = derive_drone_service_key_hkdf(&gov, hw, "TACTICAL_DRONE", 20260718);
        let sk_domain = derive_drone_service_key_hkdf(&gov, hw, "BANKING", 20260718);
        let sk_epoch = derive_drone_service_key_hkdf(&gov, hw, "TACTICAL_DRONE", 20260719);

        assert_eq!(sk1, sk2);
        assert_eq!(sk1.len(), 64);
        assert_ne!(sk1, sk_domain);
        assert_ne!(sk1, sk_epoch);
    }

    #[test]
    fn pop_roundtrip_and_tamper_rejection() {
        let gov = compute_drone_gov_hash("ROK-A-001", "301-BATTALION");
        let cred = DroneCredential {
            gov_hash: gov,
            hardware_uuid: "hw-001".into(),
        };
        let challenge = b"pop_challenge_nonce";
        let resp = cred
            .generate_pop_response(challenge, "TACTICAL_DRONE", 20260718)
            .unwrap();
        assert!(cred.verify_pop_response(challenge, &resp, "TACTICAL_DRONE", 20260718));
        assert!(!cred.verify_pop_response(b"tampered", &resp, "TACTICAL_DRONE", 20260718));
    }

    #[test]
    fn mavlink2_and_weapon_command_signatures() {
        let sig = generate_mavlink2_signature("sec", 1719600000, "LINK-01", "PAYLOAD");
        assert_eq!(sig.len(), 12);
        assert!(verify_mavlink2_signature(
            &sig, "sec", 1719600000, "LINK-01", "PAYLOAD"
        ));
        assert!(!verify_mavlink2_signature(
            &sig, "wrong", 1719600000, "LINK-01", "PAYLOAD"
        ));

        let cmd = canonical_weapon_command("c1", "addr1", "gw1", "sk1", 5, 1, 999);
        let wsig = sign_weapon_command_hmac("gw-secret", &cmd);
        assert!(verify_weapon_command_hmac("gw-secret", &cmd, &wsig));
        let tampered_cmd = canonical_weapon_command("c1", "addr1", "gw1", "sk1", 6, 1, 999);
        assert!(!verify_weapon_command_hmac(
            "gw-secret",
            &tampered_cmd,
            &wsig
        ));
    }
}
