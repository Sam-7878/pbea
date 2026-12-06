//! Task 208 W04 (T-evid-keyed): keyed evidence chain signer, run as a separate
//! process so the key never enters the worker.
//!
//! usage: evidence_signer --key-file PATH --genesis HASH
//! stdin:  one JSON object per line {"seq": n, "record_hash": "sha256:..."}
//! stdout: one JSON object per line {"seq": n, "mac": "hmac-sha256:...", "ns": compute_ns}
//!
//! mac_0 = HMAC(key, "pbea-keyed-chain-v1|" || genesis)
//! mac_n = HMAC(key, mac_{n-1} || "\n" || n || "\n" || record_hash_n)
//! HMAC-SHA256 follows RFC 2104 (block size 64), built on the sha2 crate already in
//! use, so no new dependency is added. The key file holds hex-encoded key bytes.
use std::io::{BufRead, Write};
use std::time::Instant;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let inner = Sha256::new().chain_update(ipad).chain_update(msg).finalize();
    Sha256::new().chain_update(opad).chain_update(inner).finalize().into()
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let arg = |name: &str| -> anyhow::Result<String> {
        let i = args
            .iter()
            .position(|a| a == name)
            .ok_or_else(|| anyhow::anyhow!("missing {name}"))?;
        args.get(i + 1)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("missing value for {name}"))
    };
    let key = hex::decode(std::fs::read_to_string(arg("--key-file")?)?.trim())?;
    anyhow::ensure!(key.len() >= 16, "key too short");
    let genesis = arg("--genesis")?;
    let mut prev = format!(
        "hmac-sha256:{}",
        hex::encode(hmac_sha256(&key, format!("pbea-keyed-chain-v1|{genesis}").as_bytes()))
    );
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    writeln!(out, "{}", json!({"seq": 0, "mac": prev}))?;
    out.flush()?;
    for line in std::io::stdin().lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(&line)?;
        let seq = v["seq"].as_u64().ok_or_else(|| anyhow::anyhow!("seq"))?;
        let rh = v["record_hash"].as_str().ok_or_else(|| anyhow::anyhow!("record_hash"))?;
        let t = Instant::now();
        let msg = format!("{prev}\n{seq}\n{rh}");
        let mac = format!("hmac-sha256:{}", hex::encode(hmac_sha256(&key, msg.as_bytes())));
        let ns = t.elapsed().as_nanos() as u64;
        writeln!(out, "{}", json!({"seq": seq, "mac": mac, "ns": ns}))?;
        out.flush()?;
        prev = mac;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::hmac_sha256;
    #[test]
    fn rfc4231_case_2() {
        // RFC 4231 test case 2: key "Jefe", data "what do ya want for nothing?"
        assert_eq!(
            hex::encode(hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
    #[test]
    fn rfc4231_case_6_long_key() {
        let key = [0xaau8; 131];
        assert_eq!(
            hex::encode(hmac_sha256(&key, b"Test Using Larger Than Block-Size Key - Hash Key First")),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }
}
